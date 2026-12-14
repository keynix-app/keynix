package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/fsutil"
	"github.com/keynix-app/keynix/internal/fyneui"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/update"
	"github.com/keynix-app/keynix/internal/vault"
	"github.com/keynix-app/keynix/internal/version"
	"golang.org/x/term"
)

func main() {
	store, err := vault.NewStore("")
	if err != nil {
		fmt.Fprintf(os.Stderr, tr("không khởi tạo được Keynix vault: %v\n", "failed to initialize Keynix vault: %v\n"), err)
		os.Exit(1)
	}

	args := os.Args[1:]
	if len(args) == 0 || args[0] == "gui" {
		fyneui.Run(store)
		return
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "version", "-v", "--version":
		fmt.Printf("Keynix %s — %s\n", version.String(), tr("Trình quản lý khóa & mã hóa", "Secure Key & Encryption Manager"))
	case "check-update":
		runCheckUpdate()
	case "help", "-h", "--help":
		printUsage()
	case "recover":
		runRecover(store, rest)
	case "keys":
		ensureCLIUnlocked(store)
		runKeys(store)
	case "keygen":
		ensureCLIUnlocked(store)
		runKeygen(store, rest)
	case "import":
		ensureCLIUnlocked(store)
		runImport(store, rest)
	case "encrypt":
		ensureCLIUnlocked(store)
		runEncrypt(store, rest)
	case "decrypt":
		ensureCLIUnlocked(store)
		runDecrypt(store, rest)
	case "sign":
		ensureCLIUnlocked(store)
		runSign(store, rest)
	case "verify":
		ensureCLIUnlocked(store)
		runVerify(store, rest)
	case "fetch-link":
		runFetchLink(rest)
	default:
		fmt.Fprintf(os.Stderr, tr("Lệnh không hợp lệ: %s\n", "Unknown command: %s\n"), cmd)
		printUsage()
		os.Exit(1)
	}
}

func readSecret(prompt string) string {
	fmt.Print(prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fatal(err)
	}
	return string(b)
}

func ensureCLIUnlocked(store *vault.Store) {
	initialized, unlocked := store.Status()
	if unlocked {
		return
	}
	pass := os.Getenv("KEYNIX_VAULT_PASS")
	if pass == "" {
		if initialized {
			pass = readSecret(tr("Mật khẩu chính: ", "Master Password: "))
		} else {
			pass = readSecret(fmt.Sprintf(tr("Khởi tạo Keynix Vault — đặt mật khẩu chính (tối thiểu %d ký tự): ",
				"Initialize Keynix Vault — set Master Password (min %d chars): "), vault.MinPasswordLen))
			if confirm := readSecret(tr("Nhập lại mật khẩu chính: ", "Confirm Master Password: ")); confirm != pass {
				fatal(errors.New(tr("mật khẩu xác nhận không khớp", "passwords do not match")))
			}
		}
	}
	if !initialized {
		if err := store.Setup(pass); err != nil {
			fatal(err)
		}
		return
	}
	if hwReq, label, _ := store.RequiresHardwareKey(); hwReq {
		pin := os.Getenv("KEYNIX_FIDO2_PIN")
		if pin == "" {
			pin = readSecret(fmt.Sprintf(tr("PIN FIDO2 cho %s (Enter nếu không có): ", "FIDO2 PIN for %s (press Enter if none): "), label))
		}
		fmt.Println(tr("Hãy chạm vào Security Key FIDO2...", "Touch your FIDO2 security key now..."))
		if err := store.UnlockWithHardware(pass, pin, ""); err != nil {
			fatal(err)
		}
		return
	}
	if err := store.Unlock(pass); err != nil {
		fatal(err)
	}
}

func runRecover(store *vault.Store, args []string) {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	code := fs.String("code", "", tr("Mã khôi phục (KNX-XXXX-...)", "Recovery key (KNX-XXXX-...)"))
	newPass := fs.String("new-pass", "", tr("Mật khẩu chính mới (để trống để nhập ẩn)", "New Master Password (leave empty to be prompted)"))
	_ = fs.Parse(args)
	if *code == "" {
		fatal(errors.New(tr("cách dùng: keynix recover --code KNX-... [--new-pass MẬT_KHẨU]", "usage: keynix recover --code KNX-... [--new-pass NEW_PASSWORD]")))
	}
	pw := *newPass
	if pw == "" {
		pw = readSecret(tr("Mật khẩu chính mới: ", "New Master Password: "))
		if readSecret(tr("Nhập lại: ", "Confirm: ")) != pw {
			fatal(errors.New(tr("mật khẩu xác nhận không khớp", "passwords do not match")))
		}
	}
	if err := store.UnlockWithRecoveryKey(*code, pw); err != nil {
		fatal(err)
	}
	fmt.Println(tr("Đã khôi phục vault, gỡ liên kết FIDO2 và lưu Mật khẩu chính mới.",
		"Vault recovered, FIDO2 binding cleared, and new Master Password saved."))
}

func printUsage() {
	if lang == "vi" {
		fmt.Print(`Keynix — Trình quản lý khóa & mã hóa (Desktop + CLI)

Cách dùng:
  keynix [gui]                           Mở ứng dụng desktop
  keynix keys                            Liệt kê khóa trong vault
  keynix keygen --name N --email E       Tạo cặp khóa OpenPGP mới
  keynix import <file.asc>               Nhập khóa public/private
  keynix encrypt --in F --to email/id    Mã hóa file (hoặc --symmetric --pass P)
  keynix decrypt --in F [--pass P]       Giải mã file
  keynix sign --in F --key ID [--pass P] Tạo chữ ký tách rời (.sig.asc)
  keynix verify --in F --sig S           Xác minh chữ ký tách rời
  keynix fetch-link --url URL [--out F]  Tải file từ Google Drive / Dropbox / URL
  keynix recover --code C                Khôi phục vault khi mất Security Key FIDO2
  keynix version                         Hiện phiên bản
  keynix check-update                    Kiểm tra bản mới trên GitHub

Biến môi trường:
  KEYNIX_VAULT_PASS   Mật khẩu chính cho script (tiến trình khác có thể đọc được — cẩn thận)
  KEYNIX_FIDO2_PIN    PIN Security Key FIDO2 cho script
  KEYNIX_LANG         vi | en (mặc định theo LANG)
`)
		return
	}
	fmt.Print(`Keynix — Secure Key & Encryption Manager (Desktop + CLI)

Usage:
  keynix [gui]                           Launch the desktop app
  keynix keys                            List keys in the vault
  keynix keygen --name N --email E       Generate a new OpenPGP key pair
  keynix import <file.asc>               Import public/private key file
  keynix encrypt --in F --to email/id    Encrypt file (or --symmetric --pass P)
  keynix decrypt --in F [--pass P]       Decrypt file
  keynix sign --in F --key ID [--pass P] Create detached signature (.sig.asc)
  keynix verify --in F --sig S           Verify detached signature
  keynix fetch-link --url URL [--out F]  Fetch file from Google Drive / Dropbox / URL
  keynix recover --code C                Recover vault if the FIDO2 security key is lost
  keynix version                         Show version
  keynix check-update                    Check GitHub for a newer release

Environment:
  KEYNIX_VAULT_PASS   Master password for scripting (visible to other processes — use with care)
  KEYNIX_FIDO2_PIN    FIDO2 security key PIN for scripting
  KEYNIX_LANG         vi | en (defaults to LANG)
`)
}

func runKeys(store *vault.Store) {
	snap, err := store.Snapshot()
	if err != nil {
		fatal(err)
	}
	if len(snap.Keyring) == 0 {
		fmt.Println(tr("Kho khóa trống. Dùng 'keynix keygen' hoặc 'keynix import'.", "Keyring is empty. Use 'keynix keygen' or 'keynix import'."))
		return
	}
	for _, k := range snap.Keyring {
		fmt.Printf("%-16s  %-8s  %-22s  %s\n", k.ID, k.Kind, k.Algorithm, k.PrimaryUserID)
	}
}

func runKeygen(store *vault.Store, args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "", tr("Họ tên", "Full name"))
	email := fs.String("email", "", tr("Email", "Email address"))
	pass := fs.String("pass", "", tr("Passphrase (không bắt buộc)", "Passphrase (optional)"))
	algo := fs.String("algo", "ecc", tr("Thuật toán: ecc | rsa4096 | rsa2048", "Algorithm: ecc | rsa4096 | rsa2048"))
	days := fs.Int("days", 0, tr("Số ngày hết hạn (0 = không hết hạn)", "Expiration days (0 = never)"))
	_ = fs.Parse(args)

	sk, err := pgp.GenerateKeyPair(*name, *email, *pass, *algo, *days)
	if err != nil {
		fatal(err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		fatal(err)
	}
	fmt.Printf(tr("Đã tạo khóa %s %s (%s)\nFingerprint: %s\n", "Created %s key %s (%s)\nFingerprint: %s\n"),
		sk.Algorithm, sk.ID, sk.PrimaryUserID, sk.Fingerprint)
}

func runImport(store *vault.Store, args []string) {
	if len(args) == 0 {
		fatal(errors.New(tr("cách dùng: keynix import <file-khóa>", "usage: keynix import <keyfile>")))
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fatal(err)
	}
	parsed, err := pgp.ParseKeys(data, "file")
	if err != nil {
		fatal(err)
	}
	if err := store.UpsertKeys(parsed); err != nil {
		fatal(err)
	}
	fmt.Printf(tr("Đã nhập %d khóa.\n", "Imported %d key(s).\n"), len(parsed))
}

// resolveRecipients matches each --to entry exactly against key ID, fingerprint or
// email, and fails on anything ambiguous or unknown instead of guessing.
func resolveRecipients(keyring []pgp.StoredKey, to string) ([]pgp.StoredKey, error) {
	var out []pgp.StoredKey
	seen := map[string]bool{}
	for _, raw := range strings.Split(to, ",") {
		t := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "0x"))
		if t == "" {
			continue
		}
		var hits []pgp.StoredKey
		for _, k := range keyring {
			if strings.ToLower(k.ID) == t || strings.ToLower(k.Fingerprint) == t || strings.ToLower(k.Email) == t {
				hits = append(hits, k)
			}
		}
		switch len(hits) {
		case 0:
			return nil, fmt.Errorf(tr("không tìm thấy người nhận: %s", "recipient not found: %s"), raw)
		case 1:
			if !seen[hits[0].ID] {
				seen[hits[0].ID] = true
				out = append(out, hits[0])
			}
		default:
			return nil, fmt.Errorf(tr("%q khớp nhiều khóa — hãy dùng Key ID", "%q matches several keys — use the Key ID"), raw)
		}
	}
	return out, nil
}

func runEncrypt(store *vault.Store, args []string) {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	inPath := fs.String("in", "", tr("File đầu vào", "Input file"))
	outPath := fs.String("out", "", tr("File đầu ra", "Output file"))
	to := fs.String("to", "", tr("Key ID, fingerprint hoặc email người nhận, cách nhau bởi dấu phẩy", "Comma-separated recipient Key IDs, fingerprints or emails"))
	sym := fs.Bool("symmetric", false, tr("Mã hóa đối xứng bằng passphrase", "Use symmetric passphrase"))
	pass := fs.String("pass", "", tr("Passphrase đối xứng", "Symmetric passphrase"))
	armorOut := fs.Bool("armor", false, tr("Xuất ASCII Armor", "ASCII Armor output"))
	_ = fs.Parse(args)

	if *inPath == "" {
		fatal(errors.New(tr("thiếu --in", "--in is required")))
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fatal(err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		fatal(err)
	}

	var recs []pgp.StoredKey
	symPass := ""
	if *sym {
		symPass = *pass
		if symPass == "" {
			symPass = readSecret(tr("Passphrase đối xứng: ", "Symmetric passphrase: "))
		}
	} else if recs, err = resolveRecipients(snap.Keyring, *to); err != nil {
		fatal(err)
	}

	enc, err := pgp.EncryptBytes(raw, filepath.Base(*inPath), recs, symPass, nil, "", *armorOut, true)
	if err != nil {
		fatal(err)
	}
	dest := *outPath
	if dest == "" {
		ext := ".pgp"
		if *armorOut {
			ext = ".asc"
		}
		dest, err = fsutil.WriteNewFile(filepath.Dir(*inPath), filepath.Base(*inPath)+ext, enc, 0o644)
	} else {
		err = os.WriteFile(dest, enc, 0o644)
	}
	if err != nil {
		fatal(err)
	}
	fmt.Printf(tr("Đã mã hóa -> %s (%d byte)\n", "Encrypted -> %s (%d bytes)\n"), dest, len(enc))
}

func runDecrypt(store *vault.Store, args []string) {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	inPath := fs.String("in", "", tr("File đã mã hóa", "Encrypted input file"))
	outPath := fs.String("out", "", tr("File giải mã đầu ra", "Decrypted output file"))
	pass := fs.String("pass", "", "Passphrase")
	_ = fs.Parse(args)

	if *inPath == "" {
		fatal(errors.New(tr("thiếu --in", "--in is required")))
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fatal(err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		fatal(err)
	}
	passMap := map[string]string{}
	for _, k := range snap.Keyring {
		if k.Kind == "keypair" {
			passMap[k.ID] = *pass
		}
	}
	res, err := pgp.DecryptBytes(raw, snap.Keyring, passMap, *pass)
	if err != nil {
		fatal(err)
	}
	dest := *outPath
	if dest == "" {
		// Never use the sender's embedded name as a path and never overwrite an existing file.
		dest, err = fsutil.WriteNewFile(filepath.Dir(*inPath), pgp.StripPgpExtension(filepath.Base(*inPath)), res.Data, 0o600)
	} else {
		err = os.WriteFile(dest, res.Data, 0o600)
	}
	if err != nil {
		fatal(err)
	}
	fmt.Printf(tr("Đã giải mã -> %s (%d byte)\n", "Decrypted -> %s (%d bytes)\n"), dest, len(res.Data))
	for _, s := range res.Signatures {
		valid := s.Valid != nil && *s.Valid
		fmt.Printf(tr("Chữ ký: hợp lệ=%v  KeyID=%s  %s\n", "Signature: valid=%v  KeyID=%s  %s\n"), valid, s.KeyID, s.SignerName)
	}
}

func runSign(store *vault.Store, args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	inPath := fs.String("in", "", tr("File đầu vào", "Input file"))
	outPath := fs.String("out", "", tr("Đường dẫn file chữ ký", "Signature output path"))
	keyID := fs.String("key", "", tr("Key ID dùng để ký", "Signing Key ID"))
	pass := fs.String("pass", "", tr("Passphrase của khóa", "Key passphrase"))
	_ = fs.Parse(args)

	if *inPath == "" {
		fatal(errors.New(tr("thiếu --in", "--in is required")))
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fatal(err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		fatal(err)
	}
	var signer *pgp.StoredKey
	for i := range snap.Keyring {
		if snap.Keyring[i].Kind == "keypair" && (*keyID == "" || strings.EqualFold(snap.Keyring[i].ID, *keyID)) {
			signer = &snap.Keyring[i]
			break
		}
	}
	if signer == nil {
		fatal(errors.New(tr("không tìm thấy private key phù hợp", "no matching private key found")))
	}
	sig, err := pgp.SignDetached(raw, *signer, *pass)
	if err != nil {
		fatal(err)
	}
	dest := *outPath
	if dest == "" {
		dest = *inPath + ".sig.asc"
	}
	if err := os.WriteFile(dest, []byte(sig), 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf(tr("Đã ký -> %s\n", "Signed -> %s\n"), dest)
}

func runVerify(store *vault.Store, args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	inPath := fs.String("in", "", tr("File gốc", "Original file"))
	sigPath := fs.String("sig", "", tr("File chữ ký tách rời", "Detached signature file"))
	_ = fs.Parse(args)

	if *inPath == "" || *sigPath == "" {
		fatal(errors.New(tr("cần cả --in và --sig", "--in and --sig are required")))
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fatal(err)
	}
	sigBytes, err := os.ReadFile(*sigPath)
	if err != nil {
		fatal(err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		fatal(err)
	}
	sigs, err := pgp.VerifyDetached(raw, sigBytes, snap.Keyring)
	if err != nil {
		fatal(err)
	}
	for _, s := range sigs {
		valid := s.Valid != nil && *s.Valid
		fmt.Printf(tr("Hợp lệ=%v  KeyID=%s  Người ký=%s  Lỗi=%s\n", "Valid=%v  KeyID=%s  Signer=%s  Err=%s\n"), valid, s.KeyID, s.SignerName, s.Error)
		if !valid {
			os.Exit(2)
		}
	}
}

func runFetchLink(args []string) {
	fs := flag.NewFlagSet("fetch-link", flag.ExitOnError)
	rawURL := fs.String("url", "", tr("URL Google Drive / Dropbox / GitHub / trực tiếp", "Google Drive / Dropbox / GitHub / direct URL"))
	outPath := fs.String("out", "", tr("Tên file đầu ra", "Output filename"))
	_ = fs.Parse(args)

	if *rawURL == "" {
		fatal(errors.New(tr("thiếu --url", "--url is required")))
	}
	res, err := cloud.FetchRemoteLink(context.Background(), *rawURL)
	if err != nil {
		fatal(err)
	}
	var dest string
	if *outPath != "" {
		dest = *outPath
		err = os.WriteFile(dest, res.Bytes, 0o600)
	} else {
		// res.Filename comes from the server: keep it in the current directory and never overwrite.
		dest, err = fsutil.WriteNewFile(".", res.Filename, res.Bytes, 0o600)
	}
	if err != nil {
		fatal(err)
	}
	fmt.Printf(tr("Đã tải (%s) -> %s (%d byte)\n", "Fetched (%s) -> %s (%d bytes)\n"), res.Provider, dest, res.Size)
}

func runCheckUpdate() {
	info, err := update.Check(context.Background(), version.Repo, version.Version)
	if err != nil {
		fatal(err)
	}
	if !info.Available {
		fmt.Printf(tr("Đang dùng bản mới nhất (%s).\n", "You are on the latest version (%s).\n"), version.Version)
		return
	}
	fmt.Printf(tr("Có bản mới %s (đang dùng %s).\nTải về: %s\n", "Keynix %s is available (you have %s).\nDownload: %s\n"),
		info.Latest.Version(), version.Version, info.Download)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", tr("lỗi", "error"), localizeErr(err))
	os.Exit(1)
}
