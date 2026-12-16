package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/update"
	"github.com/keynix-app/keynix/internal/vault"
)

func TestResolveRecipientsIsExact(t *testing.T) {
	ring := []pgp.StoredKey{
		{ID: "AAAAAAAAAAAAAAAA", Fingerprint: "1111", Email: "bob@example.com", PrimaryUserID: "Bob <bob@example.com>"},
		{ID: "BBBBBBBBBBBBBBBB", Fingerprint: "2222", Email: "bobby@example.com", PrimaryUserID: "Bobby <bobby@example.com>"},
		{ID: "CCCCCCCCCCCCCCCC", Fingerprint: "3333", Email: "bob@example.com", PrimaryUserID: "Bob (old) <bob@example.com>"},
	}
	if _, err := resolveRecipients(ring, "bob"); err == nil {
		t.Fatal("substring 'bob' must not match")
	}
	if _, err := resolveRecipients(ring, "bob@example.com"); err == nil {
		t.Fatal("ambiguous e-mail must be an error")
	}
	got, err := resolveRecipients(ring, "bobby@example.com, 0xaaaaaaaaaaaaaaaa, BBBBBBBBBBBBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "BBBBBBBBBBBBBBBB" || got[1].ID != "AAAAAAAAAAAAAAAA" {
		t.Fatalf("unexpected recipients: %+v", got)
	}
}

func TestCLISafeFileReadAndWrite(t *testing.T) {
	dir := t.TempDir()
	if _, err := readRegularFileLimited(dir, 1024); err == nil {
		t.Fatalf("expected directory to be rejected by readRegularFileLimited")
	}
	bigFile := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(bigFile, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFileLimited(bigFile, 5); err == nil {
		t.Fatalf("expected oversized file to be rejected")
	}

	outFile := filepath.Join(dir, "out.pgp")
	if _, err := writeCLIOutputFile(outFile, dir, "out.pgp", []byte("first"), 0o600, false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(outFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %v err=%v", info.Mode().Perm(), err)
	}
	if _, err := writeCLIOutputFile(outFile, dir, "out.pgp", []byte("second"), 0o600, false); err == nil {
		t.Fatalf("expected O_EXCL refusal without --force")
	}
	if _, err := writeCLIOutputFile(outFile, dir, "out.pgp", []byte("second"), 0o600, true); err != nil {
		t.Fatalf("expected --force overwrite to succeed, got %v", err)
	}
}

func TestCLIEncryptAndDecryptRoundTrip(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("cli-test-master-password"); err != nil {
		t.Fatal(err)
	}
	sk, err := pgp.GenerateKeyPair("CLI Alice", "alice@cli.test", "keypass", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	src := filepath.Join(workDir, "secret.txt")
	if err := os.WriteFile(src, []byte("cli payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	encPath, _, err := encryptFileCLI(store, src, "", sk.ID, "", false, false, false)
	if err != nil {
		t.Fatalf("encryptFileCLI failed: %v", err)
	}
	if info, err := os.Stat(encPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected encrypted CLI output mode 0600, got %v err=%v", info.Mode().Perm(), err)
	}

	decOut := filepath.Join(workDir, "decrypted.txt")
	decPath, _, err := decryptFileCLI(store, encPath, decOut, "keypass", false)
	if err != nil {
		t.Fatalf("decryptFileCLI failed: %v", err)
	}
	got, err := os.ReadFile(decPath)
	if err != nil || string(got) != "cli payload" {
		t.Fatalf("unexpected decrypted output: err=%v data=%q", err, string(got))
	}
}

func TestCLIKeygenImportSignAndVerify(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("cli-sign-master-password-9"); err != nil {
		t.Fatal(err)
	}

	sk, err := keygenCLI(store, "CLI Signer", "signer@cli.test", "sigpass", "ecc", 365)
	if err != nil {
		t.Fatalf("keygenCLI failed: %v", err)
	}

	workDir := t.TempDir()
	pubFile := filepath.Join(workDir, "pub.asc")
	if err := os.WriteFile(pubFile, []byte(sk.PublicKeyArmored), 0o600); err != nil {
		t.Fatal(err)
	}
	imported, err := importKeysCLI(store, pubFile)
	if err != nil || len(imported) != 1 {
		t.Fatalf("importKeysCLI failed: err=%v len=%d", err, len(imported))
	}

	payload := filepath.Join(workDir, "doc.txt")
	if err := os.WriteFile(payload, []byte("signed document body"), 0o600); err != nil {
		t.Fatal(err)
	}
	sigPath, err := signFileCLI(store, payload, "", sk.ID, "sigpass", false)
	if err != nil {
		t.Fatalf("signFileCLI failed: %v", err)
	}
	sigs, err := verifyFileCLI(store, payload, sigPath)
	if err != nil || len(sigs) != 1 || sigs[0].Valid == nil || !*sigs[0].Valid {
		t.Fatalf("verifyFileCLI expected valid signature, err=%v sigs=%+v", err, sigs)
	}

	// Tampering payload invalidates signature
	if err := os.WriteFile(payload, []byte("tampered document body"), 0o600); err != nil {
		t.Fatal(err)
	}
	badSigs, err := verifyFileCLI(store, payload, sigPath)
	if err != nil || len(badSigs) != 1 || badSigs[0].Valid == nil || *badSigs[0].Valid {
		t.Fatalf("expected invalid signature on tampered payload, err=%v sigs=%+v", err, badSigs)
	}
}

func TestCLIRecoverAndSymmetricEncrypt(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("cli-init-master-pass-1"); err != nil {
		t.Fatal(err)
	}
	enrolled := &hwkey.EnrolledCredential{
		RPID:         hwkey.DefaultRPID,
		Label:        "Mock Key",
		CredentialID: []byte("cred-1"),
		Salt:         bytes.Repeat([]byte{1}, 32),
		Secret:       bytes.Repeat([]byte{2}, 32),
	}
	recKey, err := store.EnableHardware2FA("cli-init-master-pass-1", enrolled)
	if err != nil {
		t.Fatal(err)
	}
	store.Lock()
	if err := recoverVaultCLI(store, recKey, "cli-recovered-master-2"); err != nil {
		t.Fatalf("recoverVaultCLI failed: %v", err)
	}

	workDir := t.TempDir()
	src := filepath.Join(workDir, "sym.txt")
	if err := os.WriteFile(src, []byte("symmetric cli secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	encPath, _, err := encryptFileCLI(store, src, "", "", "sym-pass-99", true, true, false)
	if err != nil {
		t.Fatalf("symmetric encryptFileCLI failed: %v", err)
	}
	decPath, _, err := decryptFileCLI(store, encPath, filepath.Join(workDir, "sym.dec.txt"), "sym-pass-99", false)
	if err != nil {
		t.Fatalf("symmetric decryptFileCLI failed: %v", err)
	}
	got, err := os.ReadFile(decPath)
	if err != nil || string(got) != "symmetric cli secret" {
		t.Fatalf("unexpected symmetric output: err=%v data=%q", err, string(got))
	}
}

func TestCLIUnlockListKeysFetchGuardAndUpdate(t *testing.T) {
	vaultDir := t.TempDir()
	store, err := vault.NewStore(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYNIX_VAULT_PASS", "env-master-password-2026")
	if err := ensureUnlockedCLI(store); err != nil {
		t.Fatalf("ensureUnlockedCLI setup failed: %v", err)
	}
	store.Lock()
	if err := ensureUnlockedCLI(store); err != nil {
		t.Fatalf("ensureUnlockedCLI unlock failed: %v", err)
	}
	t.Setenv("KEYNIX_VAULT_PASS", "wrong-master-password-2026")
	store.Lock()
	if err := ensureUnlockedCLI(store); err == nil {
		t.Fatalf("expected ensureUnlockedCLI to fail with wrong password")
	}

	t.Setenv("KEYNIX_VAULT_PASS", "env-master-password-2026")
	if err := ensureUnlockedCLI(store); err != nil {
		t.Fatal(err)
	}
	if _, err := keygenCLI(store, "CLI List", "list@cli.test", "", "ecc", 0); err != nil {
		t.Fatal(err)
	}
	keys, err := listKeysCLI(store)
	if err != nil || len(keys) != 1 {
		t.Fatalf("listKeysCLI failed: err=%v len=%d", err, len(keys))
	}

	// fetchLinkCLI rejects empty URL and SSRF localhost URL
	if _, _, err := fetchLinkCLI(context.Background(), "", "", false); err == nil {
		t.Fatalf("expected error for empty URL")
	}
	if _, _, err := fetchLinkCLI(context.Background(), "http://127.0.0.1:8080/secret.pgp", "", false); err == nil {
		t.Fatalf("expected SSRF rejection for 127.0.0.1")
	}

	// checkUpdateCLI against mock GitHub API
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/keynix-app/keynix/releases/tag/v9.9.9"}`))
	}))
	defer srv.Close()
	prevAPI, prevWeb := update.APIBase, update.WebBase
	update.APIBase, update.WebBase = srv.URL, "https://github.com"
	defer func() { update.APIBase, update.WebBase = prevAPI, prevWeb }()

	info, err := checkUpdateCLI(context.Background(), "keynix-app/keynix", "2.2.0")
	if err != nil || !info.Available || info.Latest.Version() != "9.9.9" {
		t.Fatalf("checkUpdateCLI unexpected result: info=%+v err=%v", info, err)
	}
}

func TestCLIDispatchEndToEndAndPassWarning(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var outBuf, errBuf bytes.Buffer
	secret := "Strong!CLI#PromptPass2026"
	env := cliEnv{
		store:  store,
		stdout: &outBuf,
		stderr: &errBuf,
		readSecret: func(string) (string, error) {
			return secret, nil
		},
	}

	if code := runCLI([]string{"version"}, env); code != 0 || !strings.Contains(outBuf.String(), "Keynix") {
		t.Fatalf("version failed: code=%d out=%q", code, outBuf.String())
	}
	outBuf.Reset()
	if code := runCLI([]string{"help"}, env); code != 0 || !strings.Contains(outBuf.String(), "keynix") {
		t.Fatalf("help failed: code=%d out=%q", code, outBuf.String())
	}
	if code := runCLI([]string{"unknown-cmd"}, env); code != 1 {
		t.Fatalf("expected exit 1 for unknown command, got %d", code)
	}

	// Setup via readSecret prompt and inspect empty keys
	outBuf.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"keys"}, env); code != 0 {
		t.Fatalf("keys setup failed: code=%d stderr=%q", code, errBuf.String())
	}

	// keygen + keys + encrypt/decrypt with --pass (verifying warning) + sign/verify (valid & invalid exit 2)
	workDir := t.TempDir()
	outBuf.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"keygen", "--name", "Dispatch User", "--email", "disp@cli.test", "--pass", "key-secret-1"}, env); code != 0 {
		t.Fatalf("keygen failed: code=%d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--pass") {
		t.Fatalf("expected --pass security warning in stderr, got %q", errBuf.String())
	}
	outBuf.Reset()
	if code := runCLI([]string{"keys"}, env); code != 0 || !strings.Contains(outBuf.String(), "Dispatch User") {
		t.Fatalf("keys list failed: code=%d out=%q", code, outBuf.String())
	}

	plain := filepath.Join(workDir, "msg.txt")
	encOut := filepath.Join(workDir, "msg.txt.pgp")
	decOut := filepath.Join(workDir, "msg.dec.txt")
	sigOut := filepath.Join(workDir, "msg.txt.sig.asc")
	if err := os.WriteFile(plain, []byte("dispatch body"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCLI([]string{"encrypt", "--in", plain, "--out", encOut, "--to", "disp@cli.test"}, env); code != 0 {
		t.Fatalf("encrypt failed: code=%d stderr=%q", code, errBuf.String())
	}
	if code := runCLI([]string{"decrypt", "--in", encOut, "--out", decOut, "--pass", "key-secret-1"}, env); code != 0 {
		t.Fatalf("decrypt failed: code=%d stderr=%q", code, errBuf.String())
	}
	if code := runCLI([]string{"sign", "--in", plain, "--out", sigOut, "--pass", "key-secret-1"}, env); code != 0 {
		t.Fatalf("sign failed: code=%d stderr=%q", code, errBuf.String())
	}
	if code := runCLI([]string{"verify", "--in", plain, "--sig", sigOut}, env); code != 0 {
		t.Fatalf("verify valid failed: code=%d stderr=%q", code, errBuf.String())
	}
	if err := os.WriteFile(plain, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCLI([]string{"verify", "--in", plain, "--sig", sigOut}, env); code != 2 {
		t.Fatalf("expected exit 2 for tampered verify, got %d", code)
	}

	// check-update against mock GitHub server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v2.2.0","html_url":"https://github.com/keynix-app/keynix/releases/tag/v2.2.0"}`))
	}))
	defer srv.Close()
	prevAPI, prevWeb := update.APIBase, update.WebBase
	update.APIBase, update.WebBase = srv.URL, "https://github.com"
	defer func() { update.APIBase, update.WebBase = prevAPI, prevWeb }()
	if code := runCLI([]string{"check-update"}, env); code != 0 {
		t.Fatalf("check-update failed: code=%d stderr=%q", code, errBuf.String())
	}
	if code := runCLI([]string{"fetch-link", "--url", ""}, env); code != 1 {
		t.Fatalf("expected fetch-link missing url exit 1, got %d", code)
	}

	// recovery-key CLI generate & disable
	outBuf.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"recovery-key"}, env); code != 0 || !strings.Contains(outBuf.String(), "KNX-") {
		t.Fatalf("recovery-key enable failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	if code := runCLI([]string{"recovery-key", "--disable"}, env); code != 0 {
		t.Fatalf("recovery-key disable failed: code=%d err=%q", code, errBuf.String())
	}
}

func TestCLIV240ParityFeatures(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("Strong!CLI#ParityPass2026"); err != nil {
		t.Fatal(err)
	}

	alice, err := pgp.GenerateKeyPair("CLI Alice", "alice@parity.test", "alice-pass", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	alice.OwnerTrust = "ultimate"
	alice.Tags = []string{"Finance"}
	bob, err := pgp.GenerateKeyPair("CLI Bob", "bob@parity.test", "bob-pass", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{alice, bob}); err != nil {
		t.Fatal(err)
	}

	var outBuf, errBuf bytes.Buffer
	env := cliEnv{
		store:  store,
		stdout: &outBuf,
		stderr: &errBuf,
		readSecret: func(prompt string) (string, error) {
			if strings.Contains(strings.ToLower(prompt), "passphrase") {
				return "bob-pass", nil
			}
			return "Strong!CLI#ParityPass2026", nil
		},
	}

	// 1. keys filter by #tag and export --dir
	if code := runCLI([]string{"keys", "#finance"}, env); code != 0 || !strings.Contains(outBuf.String(), "VALID") || strings.Contains(outBuf.String(), "CLI Bob") {
		t.Fatalf("keys #finance filter failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	exportDir := t.TempDir()
	outBuf.Reset()
	if code := runCLI([]string{"export", "--key", alice.ID, "--dir", exportDir}, env); code != 0 {
		t.Fatalf("export --dir failed: code=%d err=%q", code, errBuf.String())
	}
	exportedEntries, err := os.ReadDir(exportDir)
	if err != nil || len(exportedEntries) != 1 || !strings.HasSuffix(exportedEntries[0].Name(), ".pub.asc") {
		t.Fatalf("expected exported .pub.asc file, got err=%v entries=%v", err, exportedEntries)
	}

	// 2. encrypt --sign + decrypt --require-signed (passphrase via prompt for bob)
	workDir := t.TempDir()
	plain := filepath.Join(workDir, "contract.txt")
	if err := os.WriteFile(plain, []byte("signed & encrypted contract"), 0o600); err != nil {
		t.Fatal(err)
	}
	encSigned := filepath.Join(workDir, "contract.txt.pgp")
	if code := runCLI([]string{"encrypt", "--in", plain, "--out", encSigned, "--to", bob.ID, "--sign", alice.ID, "--sign-pass", "alice-pass"}, env); code != 0 {
		t.Fatalf("encrypt --sign failed: code=%d err=%q", code, errBuf.String())
	}
	decSigned := filepath.Join(workDir, "contract.dec.txt")
	outBuf.Reset()
	if code := runCLI([]string{"decrypt", "--in", encSigned, "--out", decSigned, "--require-signed"}, env); code != 0 {
		t.Fatalf("decrypt --require-signed failed: code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "CLI Alice") {
		t.Fatalf("expected signer attribution in decrypt output, got %q", outBuf.String())
	}

	// Unsigned file must fail under --require-signed
	encUnsigned := filepath.Join(workDir, "unsigned.txt.pgp")
	if code := runCLI([]string{"encrypt", "--in", plain, "--out", encUnsigned, "--to", bob.ID}, env); code != 0 {
		t.Fatalf("unsigned encrypt failed: code=%d err=%q", code, errBuf.String())
	}
	if code := runCLI([]string{"decrypt", "--in", encUnsigned, "--out", filepath.Join(workDir, "unsigned.dec.txt"), "--pass", "bob-pass", "--require-signed"}, env); code == 0 {
		t.Fatalf("expected unsigned decrypt with --require-signed to fail")
	}

	// 3. stealth round-trip (encrypt --stealth + decrypt --stealth --require-signed)
	stealthDir := filepath.Join(workDir, "stealth-box")
	if code := runCLI([]string{"encrypt", "--in", plain, "--stealth", "--out-dir", stealthDir, "--to", bob.ID, "--sign", alice.ID, "--sign-pass", "alice-pass", "--title", "CLI Stealth"}, env); code != 0 {
		t.Fatalf("encrypt --stealth failed: code=%d err=%q", code, errBuf.String())
	}
	extractDir := filepath.Join(workDir, "stealth-out")
	if code := runCLI([]string{"decrypt", "--stealth", "--in", stealthDir, "--out-dir", extractDir, "--pass", "bob-pass", "--require-signed"}, env); code != 0 {
		t.Fatalf("decrypt --stealth failed: code=%d err=%q", code, errBuf.String())
	}
	gotStealth, err := os.ReadFile(filepath.Join(extractDir, "contract.txt"))
	if err != nil || string(gotStealth) != "signed & encrypted contract" {
		t.Fatalf("unexpected stealth output: err=%v data=%q", err, string(gotStealth))
	}

	// 4. cleartext sign + auto-detect verify (valid + tampered exit 2)
	clearSigned := filepath.Join(workDir, "note.signed.asc")
	if code := runCLI([]string{"sign", "--in", plain, "--out", clearSigned, "--key", alice.ID, "--pass", "alice-pass", "--cleartext"}, env); code != 0 {
		t.Fatalf("cleartext sign failed: code=%d err=%q", code, errBuf.String())
	}
	if code := runCLI([]string{"verify", "--in", clearSigned}, env); code != 0 {
		t.Fatalf("cleartext verify failed: code=%d err=%q", code, errBuf.String())
	}
	rawClear, _ := os.ReadFile(clearSigned)
	_ = os.WriteFile(clearSigned, []byte(strings.ReplaceAll(string(rawClear), "contract", "tampered")), 0o600)
	if code := runCLI([]string{"verify", "--in", clearSigned}, env); code != 2 {
		t.Fatalf("expected tampered cleartext verify exit 2, got %d", code)
	}

	// 5. shred path restriction, confirm cancel vs execute
	shredTarget := filepath.Join(workDir, "temp-secret.txt")
	if err := os.WriteFile(shredTarget, []byte("delete me"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Outside $HOME must be refused
	if code := runCLI([]string{"shred", "--in", shredTarget, "--yes"}, env); code == 0 {
		t.Fatalf("expected shred outside $HOME to be rejected")
	}
	t.Setenv("HOME", workDir)
	envCancel := env
	envCancel.stdin = strings.NewReader("n\n")
	if code := runCLI([]string{"shred", "--in", shredTarget}, envCancel); code == 0 {
		t.Fatalf("expected shred cancel to return non-zero")
	}
	if _, err := os.Stat(shredTarget); err != nil {
		t.Fatalf("expected file to remain after cancelling shred: %v", err)
	}
	if code := runCLI([]string{"shred", "--in", shredTarget, "--yes"}, env); code != 0 {
		t.Fatalf("shred --yes failed: code=%d err=%q", code, errBuf.String())
	}
	if _, err := os.Stat(shredTarget); !os.IsNotExist(err) {
		t.Fatalf("expected shredded file deleted, stat err=%v", err)
	}
}
