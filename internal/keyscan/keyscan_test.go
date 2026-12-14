package keyscan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keynix-app/keynix/internal/pgp"
)

func writeKey(t *testing.T, path string, armored string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(armored), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanFilesFindsKeysAndSkipsNoise(t *testing.T) {
	root := t.TempDir()
	alice, _ := pgp.GenerateKeyPair("Alice", "alice@example.com", "", "ecc", 0)
	bob, _ := pgp.GenerateKeyPair("Bob", "bob@example.com", "", "ecc", 0)
	carol, _ := pgp.GenerateKeyPair("Carol", "carol@example.com", "", "ecc", 0)

	writeKey(t, filepath.Join(root, "Downloads", "alice.ASC"), alice.PublicKeyArmored)
	writeKey(t, filepath.Join(root, "Documents", "keys", "bob-secret.key"), bob.PrivateKeyArmored)
	writeKey(t, filepath.Join(root, "Documents", "keys", "bob.pub"), bob.PublicKeyArmored)
	writeKey(t, filepath.Join(root, ".hidden", "carol.asc"), carol.PublicKeyArmored)          // hidden dir
	writeKey(t, filepath.Join(root, "AppData", "carol.asc"), carol.PublicKeyArmored)          // Windows app data
	writeKey(t, filepath.Join(root, "Library", "carol.asc"), carol.PublicKeyArmored)          // macOS Library
	writeKey(t, filepath.Join(root, "a", "b", "c", "d", "carol.asc"), carol.PublicKeyArmored) // too deep
	writeKey(t, filepath.Join(root, "notes.txt"), alice.PublicKeyArmored)                     // wrong extension
	writeKey(t, filepath.Join(root, "msg.asc"), "-----BEGIN PGP MESSAGE-----\nxx\n-----END PGP MESSAGE-----\n")

	res := Scan(context.Background(), Options{Roots: []string{root}, SkipGnuPG: true}, map[string]string{})
	got := map[string]Found{}
	for _, f := range res.Keys {
		got[f.Key.ID] = f
	}
	if len(got) != 2 {
		t.Fatalf("expected alice + bob, got %d: %+v", len(got), res.Keys)
	}
	if got[bob.ID].Key.Kind != "keypair" {
		t.Fatal("bob's secret key file should win over his public key file")
	}
	if _, ok := got[carol.ID]; ok {
		t.Fatal("carol is only in skipped folders")
	}
	if !res.Keys[0].HasSecret() {
		t.Fatal("secret keys should be listed first")
	}

	// Already in the vault: alice as public, bob as public -> only bob's secret is new.
	res = Scan(context.Background(), Options{Roots: []string{root}, SkipGnuPG: true},
		map[string]string{alice.ID: "public", bob.ID: "public"})
	if len(res.Keys) != 1 || res.Keys[0].Key.ID != bob.ID {
		t.Fatalf("expected only bob's secret key, got %+v", res.Keys)
	}
}

func TestParseSecretFingerprints(t *testing.T) {
	out := "sec:u:255:22:AAAA:1:::u:::scESC:::+:::ed25519:::0:\n" +
		"fpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\n" +
		"uid:u::::1::X::Alice <a@x>::::::::::0:\n" +
		"ssb:u:255:18:BBBB:1::::::e:::+:::cv25519::\n" +
		"fpr:::::::::FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:\n"
	fprs := parseSecretFingerprints([]byte(out))
	if !fprs["0123456789ABCDEF0123456789ABCDEF01234567"] || fprs["FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"] {
		t.Fatalf("unexpected fingerprints: %v", fprs)
	}
}

// TestGnuPGRoundTrip uses a throwaway GNUPGHOME, never the user's keyring.
func TestGnuPGRoundTrip(t *testing.T) {
	bin, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not installed")
	}
	home, err := os.MkdirTemp("", "kx-gpg-") // short path: gpg-agent socket length limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run()
		_ = os.RemoveAll(home)
	})
	t.Setenv("GNUPGHOME", home)
	gen := exec.Command(bin, "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--quick-gen-key", "Gina Test <gina@example.com>", "ed25519", "sign", "never")
	if out, err := gen.CombinedOutput(); err != nil {
		t.Skipf("cannot create test key with gpg: %v %s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res := Scan(ctx, Options{Roots: []string{t.TempDir()}, GnuPGBins: []string{bin}}, map[string]string{})
	if len(res.Keys) != 1 || res.Keys[0].Origin != OriginGnuPG || !res.Keys[0].GnuPGSecret {
		t.Fatalf("expected one GnuPG key with secret, got %+v", res.Keys)
	}
	if !strings.Contains(res.Keys[0].Key.PrimaryUserID, "gina@example.com") {
		t.Fatalf("unexpected uid %q", res.Keys[0].Key.PrimaryUserID)
	}
	keys, err := ExportGnuPGSecret(ctx, bin, res.Keys[0].Key.Fingerprint)
	if err != nil {
		t.Fatalf("export secret: %v", err)
	}
	if len(keys) != 1 || keys[0].Kind != "keypair" {
		t.Fatalf("expected an exported keypair, got %+v", keys)
	}
	if _, err := ExportGnuPGSecret(ctx, bin, "not-a-fingerprint; rm -rf"); err == nil {
		t.Fatal("invalid fingerprint must be rejected before running gpg")
	}
}
