// Package fsutil holds filesystem helpers that treat file names coming from
// untrusted sources (PGP literal packets, HTTP headers, URLs) as hostile.
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

const maxNameLen = 200

// SanitizeFilename reduces an untrusted name to a single safe path element.
// Directory parts, "." / "..", control characters and Windows-reserved
// characters are removed. It returns fallback when nothing usable is left.
func SanitizeFilename(name, fallback string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case unicode.IsControl(r):
			continue
		case strings.ContainsRune(`<>:"|?*`, r):
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	name = strings.Trim(strings.TrimSpace(b.String()), ". ")
	if name == "" {
		if fallback == "" || fallback == "." || fallback == ".." {
			return "keynix-output"
		}
		return SanitizeFilename(fallback, "")
	}
	if len(name) > maxNameLen {
		ext := filepath.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		name = name[:maxNameLen-len(ext)] + ext
	}
	return name
}

// WriteNewFile writes data into dir under a sanitized version of name without
// ever overwriting an existing file: "a.txt" becomes "a (1).txt", "a (2).txt"…
// It returns the path that was written.
func WriteNewFile(dir, name string, data []byte, perm os.FileMode) (string, error) {
	return WriteStreamNew(dir, name, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteStreamNew creates a collision-free file in dir using O_EXCL and invokes
// writeFn with the open file writer. On error, the partially created file is removed.
func WriteStreamNew(dir, name string, perm os.FileMode, writeFn func(io.Writer) error) (string, error) {
	name = SanitizeFilename(name, "")
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 0; i < 1000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		p := filepath.Join(dir, candidate)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := writeFn(f); err != nil {
			_ = f.Close()
			_ = os.Remove(p)
			return "", err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(p)
			return "", err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(p)
			return "", err
		}
		return p, nil
	}
	return "", errors.New("too many files with the same name")
}

// WriteFileAtomic replaces path with data: it writes a temp file in the same
// directory, fsyncs it, renames it over path and fsyncs the directory, so a
// crash leaves either the old or the new content, never a truncated file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return WriteStreamAtomic(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// WriteStreamAtomic streams output into a temp file in path's directory, fsyncs,
// and atomically renames it over path.
func WriteStreamAtomic(path string, perm os.FileMode, writeFn func(io.Writer) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := writeFn(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// DefaultInboxDir returns the default writable local directory used when
// decrypting files located inside a read-only mount or shared folder.
func DefaultInboxDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Downloads", "Keynix-Inbox"), nil
}

// IsDirWritable reports whether the current process can create and remove a
// file inside dir. Using a short-lived temp file handles NFS read-only exports,
// root_squash, and platform ACLs reliably without modifying existing files.
func IsDirWritable(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	tmp, err := os.CreateTemp(dir, ".keynix-write-probe-*")
	if err != nil {
		return false
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return true
}
