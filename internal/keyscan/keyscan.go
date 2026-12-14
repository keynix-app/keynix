// Package keyscan finds OpenPGP keys that already exist on this computer — in GnuPG
// keyrings and in key files under the user's home folder — so the user can choose to
// import them into the Keynix vault. It works on Linux, macOS and Windows.
//
// Scanning only reads public material and key listings. Secret keys held by GnuPG are
// exported only by ExportGnuPGSecret, which the UI calls after the user confirms; gpg
// then asks for the passphrase through its own pinentry.
package keyscan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/keynix-app/keynix/internal/pgp"
)

// Origin says where a found key lives.
type Origin string

const (
	OriginGnuPG Origin = "gnupg"
	OriginFile  Origin = "file"
)

// Found is one key discovered on the machine.
type Found struct {
	Key    pgp.StoredKey
	Origin Origin
	// Path is the key file (OriginFile) or the gpg executable (OriginGnuPG).
	Path string
	// GnuPGSecret is true when GnuPG holds the secret key; Key then only has the public
	// part until ExportGnuPGSecret is called.
	GnuPGSecret bool
}

// HasSecret reports whether importing this entry yields a private key.
func (f Found) HasSecret() bool { return f.Key.Kind == "keypair" || f.GnuPGSecret }

// Result is the outcome of a scan.
type Result struct {
	Keys      []Found
	GnuPGBins []string // gpg executables that were queried
	Files     int      // candidate key files read
	Truncated bool     // the file walk hit its time or file budget
}

// Options bounds a scan. Zero values use the defaults.
type Options struct {
	Roots      []string      // folders to walk; default: the user's home folder
	MaxDepth   int           // default 3
	MaxFiles   int           // directory entries visited, default 60 000
	MaxFileLen int64         // default 1 MiB
	Timeout    time.Duration // whole scan, default 8 s
	SkipGnuPG  bool
	GnuPGBins  []string // override gpg discovery (tests)
}

var keyExts = map[string]bool{".asc": true, ".gpg": true, ".pgp": true, ".key": true, ".pub": true, ".sec": true}

// skipDirs are folder names never descended into on any OS: they are large, generated,
// or hold application data rather than user files.
var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "target": true, "build": true, "dist": true,
	"__pycache__": true, "venv": true, "site-packages": true, "go": true, "snap": true,
	// macOS
	"Library": true, "Applications": true, "Pictures": true, "Movies": true, "Music": true,
	"Photos Library.photoslibrary": true,
	// Windows
	"AppData": true, "Application Data": true, "Local Settings": true, "NTUSER.DAT": true,
	"$Recycle.Bin": true, "Saved Games": true, "Videos": true,
}

// Scan looks for keys in GnuPG and in key files. Keys whose ID is in known are left out
// unless the scan found a secret key for an ID that is known only as public.
func Scan(ctx context.Context, opts Options, known map[string]string) Result {
	if opts.MaxDepth == 0 {
		opts.MaxDepth = 3
	}
	if opts.MaxFiles == 0 {
		opts.MaxFiles = 60000
	}
	if opts.MaxFileLen == 0 {
		opts.MaxFileLen = 1 << 20
	}
	if opts.Timeout == 0 {
		opts.Timeout = 8 * time.Second
	}
	if len(opts.Roots) == 0 {
		if home, err := os.UserHomeDir(); err == nil {
			opts.Roots = []string{home}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var res Result
	var all []Found
	if !opts.SkipGnuPG {
		bins := opts.GnuPGBins
		if bins == nil {
			bins = FindGnuPG()
		}
		for _, bin := range bins {
			keys, err := scanGnuPG(ctx, bin)
			if err != nil {
				continue
			}
			res.GnuPGBins = append(res.GnuPGBins, bin)
			all = append(all, keys...)
		}
	}
	fileKeys, files, truncated := scanFiles(ctx, opts)
	res.Files, res.Truncated = files, truncated
	all = append(all, fileKeys...)
	res.Keys = dedupe(all, known)
	return res
}

// dedupe keeps one entry per key ID, preferring entries that carry a secret key, and
// drops keys the vault already has (same ID, and the vault copy is at least as complete).
func dedupe(all []Found, known map[string]string) []Found {
	best := map[string]Found{}
	rank := func(f Found) int {
		switch {
		case f.Key.Kind == "keypair":
			return 3 // a private key file needs no extra step
		case f.GnuPGSecret:
			return 2
		default:
			return 1
		}
	}
	for _, f := range all {
		id := strings.ToUpper(f.Key.ID)
		if cur, ok := best[id]; !ok || rank(f) > rank(cur) {
			best[id] = f
		}
	}
	var out []Found
	for id, f := range best {
		if kind, ok := known[id]; ok && (kind == "keypair" || !f.HasSecret()) {
			continue
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HasSecret() != out[j].HasSecret() {
			return out[i].HasSecret()
		}
		return strings.ToLower(out[i].Key.PrimaryUserID) < strings.ToLower(out[j].Key.PrimaryUserID)
	})
	return out
}

// ---------- key files ----------

func scanFiles(ctx context.Context, opts Options) (found []Found, files int, truncated bool) {
	visited := 0
	for _, root := range opts.Roots {
		rootDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil || visited >= opts.MaxFiles {
				truncated = true
				return filepath.SkipAll
			}
			visited++
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if path == root {
					return nil
				}
				if strings.HasPrefix(name, ".") || skipDirs[name] ||
					strings.Count(path, string(filepath.Separator))-rootDepth >= opts.MaxDepth {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || !keyExts[strings.ToLower(filepath.Ext(name))] {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() == 0 || info.Size() > opts.MaxFileLen {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			art := pgp.DetectPgpArtifact(data, name)
			if art != "pgp-public-key" && art != "pgp-private-key" && art != "pgp-binary" {
				return nil
			}
			keys, err := pgp.ParseKeys(data, "file")
			if err != nil {
				return nil // encrypted messages and signatures also use these extensions
			}
			files++
			for _, k := range keys {
				found = append(found, Found{Key: k, Origin: OriginFile, Path: path})
			}
			return nil
		})
	}
	return found, files, truncated
}

// ---------- GnuPG ----------

// FindGnuPG returns the gpg executables installed on this machine, PATH first, then the
// usual install locations. GUI apps on macOS do not inherit the shell PATH, and Windows
// installers do not always add GnuPG to PATH, so both are probed explicitly.
func FindGnuPG() []string {
	var cands []string
	for _, name := range []string{"gpg", "gpg2"} {
		if p, err := exec.LookPath(name); err == nil {
			cands = append(cands, p)
		}
	}
	switch runtime.GOOS {
	case "darwin":
		cands = append(cands,
			"/opt/homebrew/bin/gpg",       // Homebrew, Apple Silicon
			"/usr/local/bin/gpg",          // Homebrew, Intel
			"/usr/local/MacGPG2/bin/gpg",  // GPG Suite
			"/usr/local/MacGPG2/bin/gpg2", // GPG Suite (older)
			"/opt/local/bin/gpg",          // MacPorts
			"/Applications/GPG Keychain.app/Contents/MacOS/gpg",
		)
	case "windows":
		for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"} {
			if base := os.Getenv(env); base != "" {
				cands = append(cands,
					filepath.Join(base, "GnuPG", "bin", "gpg.exe"),   // Gpg4win / Kleopatra
					filepath.Join(base, "Gpg4win", "bin", "gpg.exe"), // older Gpg4win
					filepath.Join(base, "Git", "usr", "bin", "gpg.exe"),
				)
			}
		}
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			cands = append(cands, filepath.Join(local, "Programs", "Git", "usr", "bin", "gpg.exe"))
		}
	default:
		cands = append(cands, "/usr/bin/gpg", "/usr/local/bin/gpg", "/run/current-system/sw/bin/gpg")
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range cands {
		real, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		if info, err := os.Stat(real); err != nil || info.IsDir() {
			continue
		}
		key := real
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			key = strings.ToLower(real)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}

func gpgCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	hideWindow(cmd)
	return cmd
}

// scanGnuPG lists public keys (armored export) and marks those GnuPG holds a secret for.
func scanGnuPG(ctx context.Context, bin string) ([]Found, error) {
	pub, err := gpgCommand(ctx, bin, "--batch", "--no-tty", "--armor", "--export").Output()
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(pub)) == 0 {
		return nil, nil
	}
	keys, err := pgp.ParseKeys(pub, "gnupg")
	if err != nil {
		return nil, err
	}
	secretFprs := map[string]bool{}
	if out, err := gpgCommand(ctx, bin, "--batch", "--no-tty", "--with-colons", "--list-secret-keys").Output(); err == nil {
		secretFprs = parseSecretFingerprints(out)
	}
	found := make([]Found, 0, len(keys))
	for _, k := range keys {
		found = append(found, Found{
			Key: k, Origin: OriginGnuPG, Path: bin,
			GnuPGSecret: secretFprs[strings.ToUpper(k.Fingerprint)],
		})
	}
	return found, nil
}

// parseSecretFingerprints reads `gpg --with-colons --list-secret-keys` and returns the
// fingerprints of primary keys that have a secret part.
func parseSecretFingerprints(out []byte) map[string]bool {
	fprs := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	inSec := false
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		switch f[0] {
		case "sec":
			inSec = true
		case "fpr":
			if inSec && len(f) > 9 {
				fprs[strings.ToUpper(f[9])] = true
			}
			inSec = false
		case "ssb", "uid":
			inSec = false
		}
	}
	return fprs
}

// ErrNoSecretExported means gpg ran but returned no secret key (cancelled pinentry, or
// the key lives on a smartcard and cannot be exported).
var ErrNoSecretExported = errors.New("GnuPG did not export a secret key (cancelled, or the key is on a smartcard)")

// ExportGnuPGSecret exports one secret key from GnuPG. gpg asks for its passphrase
// through pinentry; the exported key stays protected by that same passphrase.
func ExportGnuPGSecret(ctx context.Context, bin, fingerprint string) ([]pgp.StoredKey, error) {
	if !isHex(fingerprint) {
		return nil, errors.New("invalid key fingerprint")
	}
	var stderr bytes.Buffer
	cmd := gpgCommand(ctx, bin, "--armor", "--export-secret-keys", "--", fingerprint)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, errors.New(msg)
		}
		return nil, err
	}
	if !bytes.Contains(out, []byte("PRIVATE KEY BLOCK")) {
		return nil, ErrNoSecretExported
	}
	return pgp.ParseKeys(out, "gnupg")
}

func isHex(s string) bool {
	if len(s) < 16 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
