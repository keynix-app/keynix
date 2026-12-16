package vault

import (
	"bytes"
	"encoding/json"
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
	enabledAfter, _, hasRecAfter := store.RequiresHardwareKey()
	if enabledAfter || hasRecAfter {
		t.Fatalf("expected hardware binding and one-time recovery slot cleared after recovery, enabled=%v hasRec=%v", enabledAfter, hasRecAfter)
	}
	store.Lock()
	if err := store.UnlockWithRecoveryKey(recKey, "another-pass-9999"); !errors.Is(err, ErrNoRecoverySlot) {
		t.Fatalf("expected reused recovery key to fail with ErrNoRecoverySlot, got %v", err)
	}
	if err := store.Unlock("brand-new-master-88"); err != nil {
		t.Fatalf("expected new master password unlock after recovery, got %v", err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	seenActions := map[string]bool{}
	for _, h := range snap.History {
		seenActions[h.Action] = true
	}
	if !seenActions["2fa-enable"] || !seenActions["recover"] {
		t.Fatalf("expected audit history for 2fa-enable and recover, got %+v", snap.History)
	}
	if _, err := store.EnableHardware2FA("brand-new-master-88", newEnrolled(5)); err != nil {
		t.Fatal(err)
	}
	if err := store.DisableHardware2FAWithSecret("brand-new-master-88", newEnrolled(5).Secret); err != nil {
		t.Fatal(err)
	}
	if err := store.ChangeMasterPassword("brand-new-master-88", "rotated-master-9999"); err != nil {
		t.Fatal(err)
	}
	snap2, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	seen2 := map[string]bool{}
	for _, h := range snap2.History {
		seen2[h.Action] = true
	}
	if !seen2["2fa-disable"] || !seen2["password-change"] {
		t.Fatalf("expected audit history for 2fa-disable and password-change, got %+v", snap2.History)
	}
}

func TestPasswordOnlyRecoveryKeyLifecycle(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "vault"))
	if err != nil {
		t.Fatal(err)
	}
	pw := "master-only-secret-2026"
	if err := store.Setup(pw); err != nil {
		t.Fatal(err)
	}
	if _, _, hasRec := store.RequiresHardwareKey(); hasRec {
		t.Fatalf("expected new password-only vault to have no recovery slot by default")
	}
	if _, err := store.GenerateRecoveryKey("wrong-pass"); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("expected wrong password rejection, got %v", err)
	}

	code1, err := store.GenerateRecoveryKey(pw)
	if err != nil || !strings.HasPrefix(code1, "KNX-") {
		t.Fatalf("GenerateRecoveryKey failed: code=%q err=%v", code1, err)
	}
	if hwOn, _, hasRec := store.RequiresHardwareKey(); hwOn || !hasRec {
		t.Fatalf("expected password-only vault with recovery slot, hwOn=%v hasRec=%v", hwOn, hasRec)
	}

	// Rotating recovery key invalidates code1 and authorizes code2
	code2, err := store.GenerateRecoveryKey(pw)
	if err != nil || code2 == code1 {
		t.Fatalf("expected rotated distinct recovery code, code1=%q code2=%q err=%v", code1, code2, err)
	}
	store.Lock()
	if err := store.UnlockWithRecoveryKey(code1, "new-pw-must-fail-16"); !errors.Is(err, ErrIncorrectRecoveryKey) {
		t.Fatalf("expected invalidated old recovery code to fail, got %v", err)
	}
	if err := store.UnlockWithRecoveryKey(code2, "Recovered!Master#2026"); err != nil {
		t.Fatalf("UnlockWithRecoveryKey with password-only recovery slot failed: %v", err)
	}
	if _, _, hasRec := store.RequiresHardwareKey(); hasRec {
		t.Fatalf("expected one-time recovery slot cleared after UnlockWithRecoveryKey")
	}

	// Re-create recovery key and verify DisableRecoveryKey works on password-only vaults
	if _, err := store.GenerateRecoveryKey("Recovered!Master#2026"); err != nil {
		t.Fatal(err)
	}
	if err := store.DisableRecoveryKey("wrong-password-xx"); !errors.Is(err, ErrIncorrectPassword) {
		t.Fatalf("expected DisableRecoveryKey to check password, got %v", err)
	}
	if err := store.DisableRecoveryKey("Recovered!Master#2026"); err != nil {
		t.Fatalf("DisableRecoveryKey failed: %v", err)
	}
	if _, _, hasRec := store.RequiresHardwareKey(); hasRec {
		t.Fatalf("expected recovery slot cleared after DisableRecoveryKey")
	}

	// DisableRecoveryKey must refuse when FIDO2 2FA is active
	if _, err := store.EnableHardware2FA("Recovered!Master#2026", newEnrolled(9)); err != nil {
		t.Fatal(err)
	}
	if err := store.DisableRecoveryKey("Recovered!Master#2026"); err == nil {
		t.Fatalf("expected DisableRecoveryKey to be refused while FIDO2 2FA is active")
	}
}

func TestReadVaultEnvelopeRejectsSymlinkAndDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := readVaultEnvelope(dir); !errors.Is(err, ErrUnsupportedVault) {
		t.Fatalf("expected directory rejected with ErrUnsupportedVault, got %v", err)
	}
	realFile := filepath.Join(dir, "real.enc")
	if err := os.WriteFile(realFile, []byte(`{"version":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(dir, "link.enc")
	if err := os.Symlink(realFile, linkFile); err == nil {
		if _, err := readVaultEnvelope(linkFile); !errors.Is(err, ErrUnsupportedVault) {
			t.Fatalf("expected symlink rejected with ErrUnsupportedVault, got %v", err)
		}
	}
}

func TestVaultEnvelopeAADDetectsHeaderTampering(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("master-secret-99"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnableHardware2FA("master-secret-99", newEnrolled(4)); err != nil {
		t.Fatal(err)
	}
	store.Lock()

	vaultFile := filepath.Join(dir, "vault.enc")
	raw, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatal(err)
	}
	var env vaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env.HardwareSlot.Label = "Tampered Device Label"
	tampered, _ := json.MarshalIndent(env, "", "  ")
	if err := os.WriteFile(vaultFile, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := store.UnlockWithHardwareSecret("master-secret-99", newEnrolled(4).Secret); err == nil {
		t.Fatalf("expected header tampering to fail GCM AAD authentication")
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

func TestPasswordStrengthAndKeyRevocationUpsert(t *testing.T) {
	if st := EvaluatePasswordStrength("short"); st.Score != 0 {
		t.Fatalf("expected short password score 0, got %+v", st)
	}
	if st := EvaluatePasswordStrength("aaaaaaaaaaaaaaaa"); st.Score != 1 {
		t.Fatalf("expected repetitive 16-char password score 1, got %+v", st)
	}
	if st := EvaluatePasswordStrength("Correct!Horse#Battery99"); st.Score < 3 || st.EntropyBits < 80 {
		t.Fatalf("expected strong passphrase score >= 3, got %+v", st)
	}

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("aaaaaaaaaaaaaaaa"); !errors.Is(err, ErrPasswordTooWeak) {
		t.Fatalf("expected ErrPasswordTooWeak for repetitive password, got %v", err)
	}
	if err := store.Setup("Strong!Master#Passphrase2026"); err != nil {
		t.Fatalf("Setup failed for strong passphrase: %v", err)
	}

	// Simulate importing a revoked update over an existing public key in the keyring.
	orig := pgp.StoredKey{ID: "ABCD1234ABCD1234", Fingerprint: "0000111122223333444455556666777788889999", Kind: "public", PublicKeyArmored: "old-pub"}
	if err := store.UpsertKeys([]pgp.StoredKey{orig}); err != nil {
		t.Fatal(err)
	}
	rev := orig
	rev.PublicKeyArmored = "revoked-pub"
	rev.Revoked = true
	if err := store.UpsertKeys([]pgp.StoredKey{rev}); err != nil {
		t.Fatal(err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Keyring) != 1 || !snap.Keyring[0].Revoked || snap.Keyring[0].PublicKeyArmored != "revoked-pub" {
		t.Fatalf("expected UpsertKeys to propagate revocation, got %+v", snap.Keyring)
	}
}

func TestUnlockMigratesLegacyNilAADEnvelopeToAADBound(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const pw = "Strong!Master#Passphrase2026"
	if err := store.Setup(pw); err != nil {
		t.Fatal(err)
	}

	// Simulate a legacy v2 vault payload encrypted without envelopeAAD.
	raw, err := os.ReadFile(store.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var env vaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	plain, err := openAESGCMWithAAD(store.dek, env.Nonce, env.Data, envelopeAAD(env))
	if err != nil {
		t.Fatal(err)
	}
	env.Nonce, env.Data, err = sealAESGCM(store.dek, plain)
	if err != nil {
		t.Fatal(err)
	}
	legacyBytes, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.vaultPath, legacyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	store.Lock()

	// Unlock should accept legacy nil-AAD vault once and upgrade it on disk to AAD-bound.
	if err := store.Unlock(pw); err != nil {
		t.Fatalf("Unlock of legacy nil-AAD vault failed: %v", err)
	}
	upgradedRaw, err := os.ReadFile(store.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	var upgradedEnv vaultEnvelope
	if err := json.Unmarshal(upgradedRaw, &upgradedEnv); err != nil {
		t.Fatal(err)
	}
	if _, err := openAESGCMWithAAD(store.dek, upgradedEnv.Nonce, upgradedEnv.Data, envelopeAAD(upgradedEnv)); err != nil {
		t.Fatalf("expected vault.enc to be re-sealed with envelopeAAD after unlock: %v", err)
	}
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.History) == 0 || snap.History[0].Action != "vault-upgrade" {
		t.Fatalf("expected vault-upgrade audit history entry, got %+v", snap.History)
	}
}

func TestLiveFIDO2VaultEnableUnlockDisableRoundTrip(t *testing.T) {
	if os.Getenv("KEYNIX_TEST_FIDO2_ROUNDTRIP") != "1" {
		t.Skip("set KEYNIX_TEST_FIDO2_ROUNDTRIP=1 to run live USB FIDO2 Vault 2FA test")
	}
	devs, err := hwkey.EnumerateDevices()
	if err != nil || len(devs) == 0 {
		t.Fatalf("expected connected USB FIDO2 key: devs=%d err=%v", len(devs), err)
	}
	pin := os.Getenv("KEYNIX_TEST_FIDO2_PIN")
	enrolled, err := hwkey.EnrollHMACSecret(devs[0].Path, hwkey.DefaultRPID, "Keynix Vault Live Test", pin)
	if err != nil {
		t.Fatalf("EnrollHMACSecret failed: %v", err)
	}

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const pw = "Live!FIDO2#MasterPass2026"
	if err := store.Setup(pw); err != nil {
		t.Fatal(err)
	}
	recKey, err := store.EnableHardware2FA(pw, enrolled)
	if err != nil || recKey == "" {
		t.Fatalf("EnableHardware2FA failed: err=%v recKey=%q", err, recKey)
	}
	store.Lock()

	// Password-only unlock must be refused when FIDO2 2FA is active.
	if err := store.Unlock(pw); !errors.Is(err, ErrHardwareRequired) {
		t.Fatalf("expected ErrHardwareRequired without hardware key, got %v", err)
	}
	// Full hardware unlock must succeed using live USB device.
	if err := store.UnlockWithHardware(pw, pin, devs[0].Path); err != nil {
		t.Fatalf("UnlockWithHardware with live device failed: %v", err)
	}
	// Disable 2FA using live USB device and verify password-only unlock works again.
	if err := store.DisableHardware2FA(pw, pin, devs[0].Path); err != nil {
		t.Fatalf("DisableHardware2FA with live device failed: %v", err)
	}
	store.Lock()
	if err := store.Unlock(pw); err != nil {
		t.Fatalf("expected password-only Unlock to work after DisableHardware2FA: %v", err)
	}
}

func BenchmarkVaultUnlockArgon2id(b *testing.B) {
	store, err := NewStore(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	const pw = "Benchmark!Master#Passphrase2026"
	if err := store.Setup(pw); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.Lock()
		if err := store.Unlock(pw); err != nil {
			b.Fatal(err)
		}
	}
}
