package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/pgp"
)

func TestEncryptedVaultLifecycle(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	init, unlocked := store.Status()
	if init || unlocked {
		t.Fatalf("expected uninitialized locked vault, got init=%v unlocked=%v", init, unlocked)
	}

	if err := store.Setup("master-secret-99"); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	init, unlocked = store.Status()
	if !init || !unlocked {
		t.Fatalf("expected initialized unlocked vault")
	}

	sk, err := pgp.GenerateKeyPair("Vault Test", "vault@test.io", "keypass", "ecc", 0)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		t.Fatalf("UpsertKeys failed: %v", err)
	}
	if err := store.Update(func(d *VaultData) error {
		d.CloudAuth.SetBackendAuth("google", cloud.BackendAuth{AccessToken: "super-secret-oauth-token"})
		return nil
	}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	// Verify vault.enc on disk does NOT contain plaintext token or private key block
	rawDisk, err := os.ReadFile(filepath.Join(dir, "vault.enc"))
	if err != nil {
		t.Fatalf("ReadFile vault.enc failed: %v", err)
	}
	if strings.Contains(string(rawDisk), "super-secret-oauth-token") {
		t.Fatalf("vault.enc leaked plaintext cloud token on disk")
	}
	if strings.Contains(string(rawDisk), "BEGIN PGP PRIVATE KEY BLOCK") {
		t.Fatalf("vault.enc leaked unencrypted PGP armor on disk")
	}

	store.Lock()
	if _, unlocked = store.Status(); unlocked {
		t.Fatalf("expected vault locked after Lock()")
	}
	if err := store.Unlock("wrong-password"); err == nil {
		t.Fatalf("expected wrong password to fail")
	}
	if err := store.Unlock("master-secret-99"); err != nil {
		t.Fatalf("Unlock with right password failed: %v", err)
	}

	snap, err := store.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if len(snap.Keyring) != 1 || snap.CloudAuth.GetBackendAuth("google").AccessToken != "super-secret-oauth-token" {
		t.Fatalf("restored vault mismatch: %+v", snap)
	}
}

func TestVaultHardware2FAAndRecovery(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	if err := store.Setup("master-secret-99"); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	enrolled := &hwkey.EnrolledCredential{
		RPID:         hwkey.DefaultRPID,
		Label:        "YubiKey 5C NFC",
		CredentialID: []byte("fake-cred-id-1234"),
		Salt:         bytes.Repeat([]byte{0x5A}, 32),
		Secret:       bytes.Repeat([]byte{0xA5}, 32),
	}
	recKey, err := store.EnableHardware2FA("master-secret-99", enrolled)
	if err != nil {
		t.Fatalf("EnableHardware2FA failed: %v", err)
	}
	if !strings.HasPrefix(recKey, "KNX-") {
		t.Fatalf("expected KNX- prefixed recovery key, got %q", recKey)
	}
	store.Lock()

	enabled, label, hasRec := store.RequiresHardwareKey()
	if !enabled || label != "YubiKey 5C NFC" || !hasRec {
		t.Fatalf("unexpected hardware peek: enabled=%v label=%q hasRec=%v", enabled, label, hasRec)
	}

	// Password-only unlock must fail when FIDO2 is active
	if err := store.Unlock("master-secret-99"); err != ErrHardwareRequired {
		t.Fatalf("expected ErrHardwareRequired, got %v", err)
	}
	// Wrong hardware secret must fail
	if err := store.UnlockWithHardwareSecret("master-secret-99", bytes.Repeat([]byte{0x01}, 32)); err == nil {
		t.Fatalf("expected wrong hardware secret to fail")
	}
	// Matching hardware secret + master password must succeed
	if err := store.UnlockWithHardwareSecret("master-secret-99", enrolled.Secret); err != nil {
		t.Fatalf("expected matching hardware 2FA unlock to pass, got %v", err)
	}

	// Simulated lost YubiKey recovery flow
	store.Lock()
	if err := store.UnlockWithRecoveryKey(recKey, "brand-new-master-88"); err != nil {
		t.Fatalf("UnlockWithRecoveryKey failed: %v", err)
	}
	enabledAfter, _, _ := store.RequiresHardwareKey()
	if enabledAfter {
		t.Fatalf("expected hardware binding cleared after recovery")
	}
}

func newEnrolled(fill byte) *hwkey.EnrolledCredential {
	return &hwkey.EnrolledCredential{
		RPID:         hwkey.DefaultRPID,
		Label:        "Test Key",
		CredentialID: []byte("cred-" + string(rune('a'+fill))),
		Salt:         bytes.Repeat([]byte{fill}, 32),
		Secret:       bytes.Repeat([]byte{fill + 1}, 32),
	}
}

func TestHardware2FAChangesRequireReauthentication(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("master-secret-99"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnableHardware2FA("wrong-password-1", newEnrolled(3)); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("enable with wrong password: got %v", err)
	}
	first := newEnrolled(3)
	if _, err := store.EnableHardware2FA("master-secret-99", first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnableHardware2FA("master-secret-99", newEnrolled(5)); !errors.Is(err, ErrHardwareAlreadyEnabled) {
		t.Fatalf("re-enroll over existing key: got %v", err)
	}
	if err := store.DisableHardware2FAWithSecret("attacker-password", first.Secret); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("disable with wrong password: got %v", err)
	}
	if err := store.DisableHardware2FAWithSecret("master-secret-99", bytes.Repeat([]byte{9}, 32)); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("disable with wrong hardware secret: got %v", err)
	}
	if err := store.ChangeMasterPassword("master-secret-99", "another-passphrase-77"); !errors.Is(err, ErrHardwareActive) {
		t.Fatalf("change password while 2FA active: got %v", err)
	}
	if err := store.DisableHardware2FAWithSecret("master-secret-99", first.Secret); err != nil {
		t.Fatal(err)
	}
	store.Lock()
	if err := store.Unlock("master-secret-99"); err != nil {
		t.Fatalf("password-only unlock after disabling 2FA: %v", err)
	}
	if err := store.ChangeMasterPassword("wrong-password-1", "another-passphrase-77"); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("change password with wrong current: got %v", err)
	}
	if err := store.ChangeMasterPassword("master-secret-99", "short"); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short new password: got %v", err)
	}
	if err := store.ChangeMasterPassword("master-secret-99", "another-passphrase-77"); err != nil {
		t.Fatal(err)
	}
	store.Lock()
	if err := store.Unlock("another-passphrase-77"); err != nil {
		t.Fatalf("unlock with new password: %v", err)
	}
}

func TestAutoLockIdleTimer(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("master-secret-99"); err != nil {
		t.Fatal(err)
	}
	store.Touch()
	now := time.Now()
	if store.ShouldAutoLock(now.Add(time.Minute)) {
		t.Fatal("locked too early")
	}
	if !store.ShouldAutoLock(now.Add(DefaultAutoLockMinutes*time.Minute + time.Second)) {
		t.Fatal("expected auto-lock after idle timeout")
	}
	_ = store.Update(func(d *VaultData) error { d.Settings.AutoLockMinutes = -1; return nil })
	if store.ShouldAutoLock(now.Add(24 * time.Hour)) {
		t.Fatal("auto-lock should be off")
	}
}

func TestUpdateQuietDoesNotPostponeAutoLock(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("master-secret-99"); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.lastUse = time.Now().Add(-time.Hour)
	store.mu.Unlock()
	_ = store.UpdateQuiet(func(d *VaultData) error { d.Settings.LastUpdateCheck = 1; return nil })
	if !store.ShouldAutoLock(time.Now()) {
		t.Fatal("background write must not count as activity")
	}
}

func TestInstanceLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	a, _ := NewStore(dir)
	b, _ := NewStore(dir)
	l1, err := a.AcquireInstanceLock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcquireInstanceLock(); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second instance must be refused, got %v", err)
	}
	l1.Release()
	l2, err := b.AcquireInstanceLock()
	if err != nil {
		t.Fatalf("lock must be free after release: %v", err)
	}
	l2.Release()
}

func TestPassphraseCacheClearedAndBlockedWhenLocked(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("test-master-password-123"); err != nil {
		t.Fatal(err)
	}
	store.CachePassphrase("KEY1", "secret-pass")
	if got, ok := store.GetCachedPassphrase("KEY1"); !ok || got != "secret-pass" {
		t.Fatalf("expected cached passphrase when unlocked")
	}
	store.Lock()
	if _, ok := store.GetCachedPassphrase("KEY1"); ok {
		t.Fatalf("expected cached passphrase unavailable when locked")
	}
	if store.CachedPassphraseCount() != 0 {
		t.Fatalf("expected 0 cached passphrases when locked")
	}
}
