package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/fyneui"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/update"
	"github.com/keynix-app/keynix/internal/vault"
	"github.com/keynix-app/keynix/internal/version"
	"golang.org/x/term"
)

type cliEnv struct {
	store      *vault.Store
	stdout     io.Writer
	stderr     io.Writer
	readSecret func(prompt string) (string, error)
}

type exitCodeError struct {
	code int
	err  error
}

func (e exitCodeError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}

func defaultCLIEnv(store *vault.Store) cliEnv {
	return cliEnv{
		store:  store,
		stdout: os.Stdout,
		stderr: os.Stderr,
		readSecret: func(prompt string) (string, error) {
			fmt.Print(prompt)
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				return "", err
			}
			defer clear(b)
			return string(b), nil
		},
	}
}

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
	if code := runCLI(args, defaultCLIEnv(store)); code != 0 {
		os.Exit(code)
	}
}

func runCLI(args []string, env cliEnv) int {
	if env.stdout == nil {
		env.stdout = os.Stdout
	}
	if env.stderr == nil {
		env.stderr = os.Stderr
	}
	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "version", "-v", "--version":
		fmt.Fprintf(env.stdout, "Keynix %s — %s\n", version.String(), tr("Trình quản lý khóa & mã hóa", "Secure Key & Encryption Manager"))
	case "check-update":
		err = runCheckUpdate(env)
	case "help", "-h", "--help":
		printUsage(env.stdout)
	case "recover":
		err = runRecover(env, rest)
	case "recovery-key":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runRecoveryKeyCLI(env, rest)
		}
	case "keys":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runKeys(env)
		}
	case "keygen":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runKeygen(env, rest)
		}
	case "import":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runImport(env, rest)
		}
	case "encrypt":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runEncrypt(env, rest)
		}
	case "decrypt":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runDecrypt(env, rest)
		}
	case "sign":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runSign(env, rest)
		}
	case "verify":
		if err = ensureUnlockedWithEnv(env); err == nil {
			err = runVerify(env, rest)
		}
	case "fetch-link":
		err = runFetchLink(env, rest)
	default:
		fmt.Fprintf(env.stderr, tr("Lệnh không hợp lệ: %s\n", "Unknown command: %s\n"), cmd)
		printUsage(env.stdout)
		return 1
	}

	if err != nil {
		var codeErr exitCodeError
		if errors.As(err, &codeErr) {
			if codeErr.err != nil {
				fmt.Fprintf(env.stderr, "%s: %s\n", tr("lỗi", "error"), localizeErr(codeErr.err))
			}
			return codeErr.code
		}
		fmt.Fprintf(env.stderr, "%s: %s\n", tr("lỗi", "error"), localizeErr(err))
		return 1
	}
	return 0
}

func warnPassFlag(env cliEnv, flagName string) {
	fmt.Fprintf(env.stderr, tr(
		"cảnh báo: tham số %s có thể bị lộ qua danh sách tiến trình (ps); nên để trống để nhập ẩn qua TTY.\n",
		"warning: %s exposes secrets in process arguments (ps); omit it to use an interactive prompt.\n",
	), flagName)
}

func ensureUnlockedCLI(store *vault.Store) error {
	return ensureUnlockedWithEnv(defaultCLIEnv(store))
}

func ensureUnlockedWithEnv(env cliEnv) error {
	initialized, unlocked := env.store.Status()
	if unlocked {
		return nil
	}
	pass := os.Getenv("KEYNIX_VAULT_PASS")
	if pass == "" {
		if env.readSecret == nil {
			return errors.New("secret prompt unavailable")
		}
		var err error
		if initialized {
			pass, err = env.readSecret(tr("Mật khẩu chính: ", "Master Password: "))
			if err != nil {
				return err
			}
		} else {
			pass, err = env.readSecret(fmt.Sprintf(tr("Khởi tạo Keynix Vault — đặt mật khẩu chính (tối thiểu %d ký tự): ",
				"Initialize Keynix Vault — set Master Password (min %d chars): "), vault.MinPasswordLen))
			if err != nil {
				return err
			}
			confirm, err := env.readSecret(tr("Nhập lại mật khẩu chính: ", "Confirm Master Password: "))
			if err != nil {
				return err
			}
			if confirm != pass {
				return errors.New(tr("mật khẩu xác nhận không khớp", "passwords do not match"))
			}
		}
	}
	if !initialized {
		return env.store.Setup(pass)
	}
	if hwReq, label, _ := env.store.RequiresHardwareKey(); hwReq {
		pin := os.Getenv("KEYNIX_FIDO2_PIN")
		if pin == "" {
			if env.readSecret == nil {
				return errors.New("FIDO2 PIN prompt unavailable")
			}
			var err error
			pin, err = env.readSecret(fmt.Sprintf(tr("PIN FIDO2 cho %s (Enter nếu không có): ", "FIDO2 PIN for %s (press Enter if none): "), label))
			if err != nil {
				return err
			}
		}
		fmt.Fprintln(env.stdout, tr("Hãy chạm vào Security Key FIDO2...", "Touch your FIDO2 security key now..."))
		return env.store.UnlockWithHardware(pass, pin, "")
	}
	return env.store.Unlock(pass)
}

func recoverVaultCLI(store *vault.Store, code, newPass string) error {
	if code == "" {
		return errors.New(tr("cách dùng: keynix recover --code KNX-... [--new-pass MẬT_KHẨU]", "usage: keynix recover --code KNX-... [--new-pass NEW_PASSWORD]"))
	}
	return store.UnlockWithRecoveryKey(code, newPass)
}

func runRecover(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	code := fs.String("code", "", tr("Mã khôi phục (KNX-XXXX-...)", "Recovery key (KNX-XXXX-...)"))
	newPass := fs.String("new-pass", "", tr("Mật khẩu chính mới (để trống để nhập ẩn)", "New Master Password (leave empty to be prompted)"))
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *code == "" {
		return errors.New(tr("cách dùng: keynix recover --code KNX-... [--new-pass MẬT_KHẨU]", "usage: keynix recover --code KNX-... [--new-pass NEW_PASSWORD]"))
	}
	pw := *newPass
	if pw != "" {
		warnPassFlag(env, "--new-pass")
	} else {
		var err error
		pw, err = env.readSecret(tr("Mật khẩu chính mới: ", "New Master Password: "))
		if err != nil {
			return err
		}
		confirm, err := env.readSecret(tr("Nhập lại: ", "Confirm: "))
		if err != nil {
			return err
		}
		if confirm != pw {
			return errors.New(tr("mật khẩu xác nhận không khớp", "passwords do not match"))
		}
	}
	if err := recoverVaultCLI(env.store, *code, pw); err != nil {
		return err
	}
	fmt.Fprintln(env.stdout, tr("Đã khôi phục vault, gỡ liên kết FIDO2 và lưu Mật khẩu chính mới.",
		"Vault recovered, FIDO2 binding cleared, and new Master Password saved."))
	return nil
}

func runRecoveryKeyCLI(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("recovery-key", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	disable := fs.Bool("disable", false, tr("Hủy Mã khôi phục (chỉ áp dụng cho vault không bật FIDO2)", "Disable Recovery Key (password-only vaults)"))
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw, err := env.readSecret(tr("Mật khẩu chính hiện tại: ", "Current Master Password: "))
	if err != nil {
		return err
	}
	if *disable {
		if err := env.store.DisableRecoveryKey(pw); err != nil {
			return err
		}
		fmt.Fprintln(env.stdout, tr("Đã hủy Mã khôi phục vault.", "Vault Recovery Key disabled."))
		return nil
	}
	hwOn, _, _ := env.store.RequiresHardwareKey()
	var code string
	if hwOn {
		code, err = env.store.GenerateRecoveryKeyWithHardware(pw, os.Getenv("KEYNIX_FIDO2_PIN"), "")
	} else {
		code, err = env.store.GenerateRecoveryKey(pw)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr(
		"Mã khôi phục dùng 1 lần (KHÔNG lưu chung thư mục với vault.enc):\n%s\n",
		"One-time Recovery Key (NEVER store unencrypted next to vault.enc):\n%s\n",
	), code)
	return nil
}

func printUsage(w io.Writer) {
	if lang == "vi" {
		fmt.Fprint(w, `Keynix — Trình quản lý khóa & mã hóa (Desktop + CLI)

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
  keynix recover --code C                Khôi phục vault khi mất Security Key FIDO2 hoặc quên mật khẩu
  keynix recovery-key [--disable]        Tạo/xoay hoặc hủy Mã khôi phục phòng quên mật khẩu
  keynix version                         Hiện phiên bản
  keynix check-update                    Kiểm tra bản mới trên GitHub

Biến môi trường:
  KEYNIX_VAULT_PASS   Mật khẩu chính cho script (tiến trình khác có thể đọc được — cẩn thận)
  KEYNIX_FIDO2_PIN    PIN Security Key FIDO2 cho script
  KEYNIX_LANG         vi | en (mặc định theo LANG)
`)
		return
	}
	fmt.Fprint(w, `Keynix — Secure Key & Encryption Manager (Desktop + CLI)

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
  keynix recover --code C                Recover vault if FIDO2 key is lost or password is forgotten
  keynix recovery-key [--disable]        Create/rotate or disable one-time Vault Recovery Key
  keynix version                         Show version
  keynix check-update                    Check GitHub for a newer release

Environment:
  KEYNIX_VAULT_PASS   Master password for scripting (visible to other processes — use with care)
  KEYNIX_FIDO2_PIN    FIDO2 security key PIN for scripting
  KEYNIX_LANG         vi | en (defaults to LANG)
`)
}

func listKeysCLI(store *vault.Store) ([]pgp.StoredKey, error) {
	snap, err := store.Snapshot()
	if err != nil {
		return nil, err
	}
	return snap.Keyring, nil
}

func runKeys(env cliEnv) error {
	keys, err := listKeysCLI(env.store)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(env.stdout, tr("Kho khóa trống. Dùng 'keynix keygen' hoặc 'keynix import'.", "Keyring is empty. Use 'keynix keygen' or 'keynix import'."))
		return nil
	}
	for _, k := range keys {
		fmt.Fprintf(env.stdout, "%-16s  %-8s  %-22s  %s\n", k.ID, k.Kind, k.Algorithm, k.PrimaryUserID)
	}
	return nil
}

func keygenCLI(store *vault.Store, name, email, pass, algo string, days int) (pgp.StoredKey, error) {
	sk, err := pgp.GenerateKeyPair(name, email, pass, algo, days)
	if err != nil {
		return pgp.StoredKey{}, err
	}
	if err := store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		return pgp.StoredKey{}, err
	}
	return sk, nil
}

func runKeygen(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	name := fs.String("name", "", tr("Họ tên", "Full name"))
	email := fs.String("email", "", tr("Email", "Email address"))
	pass := fs.String("pass", "", tr("Passphrase (không bắt buộc)", "Passphrase (optional)"))
	algo := fs.String("algo", "ecc", tr("Thuật toán: ecc | rsa4096 | rsa2048", "Algorithm: ecc | rsa4096 | rsa2048"))
	days := fs.Int("days", 0, tr("Số ngày hết hạn (0 = không hết hạn)", "Expiration days (0 = never)"))
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pass != "" {
		warnPassFlag(env, "--pass")
	}

	sk, err := keygenCLI(env.store, *name, *email, *pass, *algo, *days)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr("Đã tạo khóa %s %s (%s)\nFingerprint: %s\n", "Created %s key %s (%s)\nFingerprint: %s\n"),
		sk.Algorithm, sk.ID, sk.PrimaryUserID, sk.Fingerprint)
	return nil
}

const maxKeyImportBytes = 10 << 20 // 10 MB

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	return app.ReadRegularFileLimited(path, maxBytes)
}

func writeCLIOutputFile(outPath, defaultDir, defaultName string, data []byte, perm os.FileMode, force bool) (string, error) {
	return app.WriteOutputStream(outPath, defaultDir, defaultName, perm, force, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

func importKeysCLI(store *vault.Store, path string) ([]pgp.StoredKey, error) {
	return app.NewService(store, nil).ImportKeysFromFile(path, "file", maxKeyImportBytes)
}

func runImport(env cliEnv, args []string) error {
	if len(args) == 0 {
		return errors.New(tr("cách dùng: keynix import <file-khóa>", "usage: keynix import <keyfile>"))
	}
	parsed, err := importKeysCLI(env.store, args[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr("Đã nhập %d khóa.\n", "Imported %d key(s).\n"), len(parsed))
	return nil
}

// resolveRecipients matches each --to entry exactly against key ID, fingerprint or
// email, and fails on anything ambiguous or unknown instead of guessing.
func resolveRecipients(keyring []pgp.StoredKey, to string) ([]pgp.StoredKey, error) {
	out, err := app.ResolveRecipients(keyring, to)
	if err != nil {
		var amb app.AmbiguousRecipientError
		if errors.As(err, &amb) {
			return nil, fmt.Errorf(tr("%q khớp nhiều khóa — hãy dùng Key ID", "%q matches several keys — use the Key ID"), amb.Query)
		}
		if strings.HasPrefix(err.Error(), "recipient not found: ") {
			return nil, fmt.Errorf(tr("không tìm thấy người nhận: %s", "recipient not found: %s"), strings.TrimPrefix(err.Error(), "recipient not found: "))
		}
		return nil, err
	}
	return out, nil
}

func encryptFileCLI(store *vault.Store, inPath, outPath, to, symPass string, sym, armorOut, force bool) (string, int, error) {
	if inPath == "" {
		return "", 0, errors.New(tr("thiếu --in", "--in is required"))
	}
	snap, err := store.Snapshot()
	if err != nil {
		return "", 0, err
	}
	var recs []pgp.StoredKey
	if !sym {
		recs, err = resolveRecipients(snap.Keyring, to)
		if err != nil {
			return "", 0, err
		}
		symPass = ""
	}
	res, err := app.NewService(store, nil).EncryptFiles(context.Background(), app.EncryptFilesRequest{
		Paths:               []string{inPath},
		OutPath:             outPath,
		ForceOverwrite:      force,
		Recipients:          recs,
		SymmetricPassphrase: symPass,
		UseArmor:            armorOut,
		Compress:            true,
	})
	if err != nil {
		return "", 0, err
	}
	return res.OutputPath, int(res.BytesWritten), nil
}

func runEncrypt(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	inPath := fs.String("in", "", tr("File đầu vào", "Input file"))
	outPath := fs.String("out", "", tr("File đầu ra", "Output file"))
	to := fs.String("to", "", tr("Key ID, fingerprint hoặc email người nhận, cách nhau bởi dấu phẩy", "Comma-separated recipient Key IDs, fingerprints or emails"))
	sym := fs.Bool("symmetric", false, tr("Mã hóa đối xứng bằng passphrase", "Use symmetric passphrase"))
	pass := fs.String("pass", "", tr("Passphrase đối xứng", "Symmetric passphrase"))
	armorOut := fs.Bool("armor", false, tr("Xuất ASCII Armor", "ASCII Armor output"))
	force := fs.Bool("force", false, tr("Ghi đè nếu --out đã tồn tại", "Overwrite --out if it exists"))
	if err := fs.Parse(args); err != nil {
		return err
	}

	symPass := *pass
	if symPass != "" {
		warnPassFlag(env, "--pass")
	}
	if *sym && symPass == "" {
		var err error
		symPass, err = env.readSecret(tr("Passphrase đối xứng: ", "Symmetric passphrase: "))
		if err != nil {
			return err
		}
	}
	dest, n, err := encryptFileCLI(env.store, *inPath, *outPath, *to, symPass, *sym, *armorOut, *force)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr("Đã mã hóa -> %s (%d byte)\n", "Encrypted -> %s (%d bytes)\n"), dest, n)
	return nil
}

func decryptFileCLI(store *vault.Store, inPath, outPath, pass string, force bool) (string, pgp.DecryptOutcome, error) {
	if inPath == "" {
		return "", pgp.DecryptOutcome{}, errors.New(tr("thiếu --in", "--in is required"))
	}
	snap, err := store.Snapshot()
	if err != nil {
		return "", pgp.DecryptOutcome{}, err
	}
	passMap := map[string]string{}
	for _, k := range snap.Keyring {
		if k.Kind == "keypair" {
			passMap[k.ID] = pass
		}
	}
	res, err := app.NewService(store, nil).DecryptFile(app.DecryptFileRequest{
		InPath:              inPath,
		OutPath:             outPath,
		ForceOverwrite:      force,
		UseSenderFilename:   false,
		PassphrasesByKeyID:  passMap,
		SymmetricPassphrase: pass,
	})
	if err != nil {
		return "", pgp.DecryptOutcome{}, err
	}
	return res.OutputPath, res.Outcome, nil
}

func runDecrypt(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	inPath := fs.String("in", "", tr("File đã mã hóa", "Encrypted input file"))
	outPath := fs.String("out", "", tr("File giải mã đầu ra", "Decrypted output file"))
	pass := fs.String("pass", "", "Passphrase")
	force := fs.Bool("force", false, tr("Ghi đè nếu --out đã tồn tại", "Overwrite --out if it exists"))
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pass != "" {
		warnPassFlag(env, "--pass")
	}

	dest, res, err := decryptFileCLI(env.store, *inPath, *outPath, *pass, *force)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr("Đã giải mã -> %s (%d byte)\n", "Decrypted -> %s (%d bytes)\n"), dest, res.DecryptedSize)
	if len(res.Signatures) == 0 {
		fmt.Fprintln(env.stdout, tr("Chữ ký: không có chữ ký người gửi", "Signature: unsigned (no sender signature)"))
	}
	for _, s := range res.Signatures {
		valid := s.Valid != nil && *s.Valid
		fmt.Fprintf(env.stdout, tr("Chữ ký: hợp lệ=%v  KeyID=%s  %s\n", "Signature: valid=%v  KeyID=%s  %s\n"), valid, s.KeyID, s.SignerName)
	}
	return nil
}

func signFileCLI(store *vault.Store, inPath, outPath, keyID, pass string, force bool) (string, error) {
	if inPath == "" {
		return "", errors.New(tr("thiếu --in", "--in is required"))
	}
	snap, err := store.Snapshot()
	if err != nil {
		return "", err
	}
	var signer *pgp.StoredKey
	for i := range snap.Keyring {
		if snap.Keyring[i].Kind == "keypair" && (keyID == "" || strings.EqualFold(snap.Keyring[i].ID, keyID)) {
			signer = &snap.Keyring[i]
			break
		}
	}
	if signer == nil {
		return "", errors.New(tr("không tìm thấy private key phù hợp", "no matching private key found"))
	}
	return app.NewService(store, nil).SignFile(app.SignFileRequest{
		InPath:         inPath,
		OutPath:        outPath,
		ForceOverwrite: force,
		Signer:         *signer,
		Passphrase:     pass,
	})
}

func runSign(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	inPath := fs.String("in", "", tr("File đầu vào", "Input file"))
	outPath := fs.String("out", "", tr("Đường dẫn file chữ ký", "Signature output path"))
	keyID := fs.String("key", "", tr("Key ID dùng để ký", "Signing Key ID"))
	pass := fs.String("pass", "", tr("Passphrase của khóa", "Key passphrase"))
	force := fs.Bool("force", false, tr("Ghi đè nếu file đầu ra đã tồn tại", "Overwrite output file if it exists"))
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pass != "" {
		warnPassFlag(env, "--pass")
	}

	dest, err := signFileCLI(env.store, *inPath, *outPath, *keyID, *pass, *force)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr("Đã ký -> %s\n", "Signed -> %s\n"), dest)
	return nil
}

func verifyFileCLI(store *vault.Store, inPath, sigPath string) ([]pgp.SignatureInfo, error) {
	if inPath == "" || sigPath == "" {
		return nil, errors.New(tr("cần cả --in và --sig", "--in and --sig are required"))
	}
	return app.NewService(store, nil).VerifyFile(inPath, sigPath)
}

func runVerify(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	inPath := fs.String("in", "", tr("File gốc", "Original file"))
	sigPath := fs.String("sig", "", tr("File chữ ký tách rời", "Detached signature file"))
	if err := fs.Parse(args); err != nil {
		return err
	}

	sigs, err := verifyFileCLI(env.store, *inPath, *sigPath)
	if err != nil {
		return err
	}
	for _, s := range sigs {
		valid := s.Valid != nil && *s.Valid
		fmt.Fprintf(env.stdout, tr("Hợp lệ=%v  KeyID=%s  Người ký=%s  Lỗi=%s\n", "Valid=%v  KeyID=%s  Signer=%s  Err=%s\n"), valid, s.KeyID, s.SignerName, s.Error)
		if !valid {
			return exitCodeError{code: 2}
		}
	}
	return nil
}

func fetchLinkCLI(ctx context.Context, rawURL, outPath string, force bool) (cloud.FetchResult, string, error) {
	if rawURL == "" {
		return cloud.FetchResult{}, "", errors.New(tr("thiếu --url", "--url is required"))
	}
	res, err := cloud.FetchRemoteLink(ctx, rawURL)
	if err != nil {
		return cloud.FetchResult{}, "", err
	}
	// res.Filename comes from the server: keep it in the current directory and never overwrite by default.
	dest, err := writeCLIOutputFile(outPath, ".", res.Filename, res.Bytes, 0o600, force)
	if err != nil {
		return cloud.FetchResult{}, "", err
	}
	return res, dest, nil
}

func runFetchLink(env cliEnv, args []string) error {
	fs := flag.NewFlagSet("fetch-link", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	rawURL := fs.String("url", "", tr("URL Google Drive / Dropbox / GitHub / trực tiếp", "Google Drive / Dropbox / GitHub / direct URL"))
	outPath := fs.String("out", "", tr("Tên file đầu ra", "Output filename"))
	force := fs.Bool("force", false, tr("Ghi đè nếu --out đã tồn tại", "Overwrite --out if it exists"))
	if err := fs.Parse(args); err != nil {
		return err
	}

	res, dest, err := fetchLinkCLI(context.Background(), *rawURL, *outPath, *force)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.stdout, tr("Đã tải (%s) -> %s (%d byte)\n", "Fetched (%s) -> %s (%d bytes)\n"), res.Provider, dest, res.Size)
	return nil
}

func checkUpdateCLI(ctx context.Context, repo, cur string) (update.Info, error) {
	return update.Check(ctx, repo, cur)
}

func runCheckUpdate(env cliEnv) error {
	info, err := checkUpdateCLI(context.Background(), version.Repo, version.Version)
	if err != nil {
		return err
	}
	if !info.Available {
		fmt.Fprintf(env.stdout, tr("Đang dùng bản mới nhất (%s).\n", "You are on the latest version (%s).\n"), version.Version)
		return nil
	}
	fmt.Fprintf(env.stdout, tr("Có bản mới %s (đang dùng %s).\nTải về: %s\n", "Keynix %s is available (you have %s).\nDownload: %s\n"),
		info.Latest.Version(), version.Version, info.Download)
	return nil
}
