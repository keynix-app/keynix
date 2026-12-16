package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/fsutil"
	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/pgp"
	"golang.org/x/crypto/argon2"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
)

// MinPasswordLen is the minimum Master Password length (in characters) for new passwords.
const MinPasswordLen = 16

// DefaultAutoLockMinutes is used when a vault has no auto-lock setting yet.
const DefaultAutoLockMinutes = 10

// MaxVaultBytes caps vault envelope reads to protect against malformed or symlinked files.
const MaxVaultBytes int64 = 64 << 20

var (
	ErrHardwareRequired       = errors.New("FIDO2 hardware security key touch required")
	ErrPasswordTooShort       = fmt.Errorf("master password must be at least %d characters", MinPasswordLen)
	ErrPasswordTooWeak        = errors.New("master password is too repetitive or weak")
	ErrIncorrectPassword      = errors.New("incorrect master password or hardware key mismatch")
	ErrIncorrectRecoveryKey   = errors.New("incorrect recovery key")
	ErrNoRecoverySlot         = errors.New("this vault does not have a recovery key slot")
	ErrVaultLocked            = errors.New("vault is locked")
	ErrVaultExists            = errors.New("vault is already initialized")
	ErrUnsupportedVault       = errors.New("unsupported vault format")
	ErrHardwareAlreadyEnabled = errors.New("hardware 2FA is already enabled: disable it first")
	ErrHardwareNotEnabled     = errors.New("hardware 2FA is not enabled")
	ErrHardwareActive         = errors.New("hardware 2FA is active: disable FIDO2 before changing the password")
	ErrInvalidEnrollment      = errors.New("invalid FIDO2 enrollment data")
)

// PasswordStrength summarizes estimated Master Password entropy and UI strength tier.
type PasswordStrength struct {
	Length      int
	UniqueRunes int
	EntropyBits int
	Score       int     // 0=too short, 1=weak, 2=fair, 3=good, 4=strong
	Ratio       float64 // 0.0..1.0 progress bar fill
	LabelEN     string
	LabelVI     string
}

var knownWeakPasswords = map[string]struct{}{
	"1234567890123456": {},
	"0123456789012345": {},
	"password12345678": {},
	"qwertyuiopasdfgh": {},
	"abcdefghijklmnop": {},
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func isWeakPasswordPattern(p string) bool {
	seen := make(map[rune]struct{})
	for _, r := range p {
		seen[r] = struct{}{}
	}
	if len(seen) < 4 {
		return true
	}
	_, common := knownWeakPasswords[asciiLower(p)]
	return common
}

func checkPasswordLen(p string) error {
	if utf8.RuneCountInString(p) < MinPasswordLen {
		return ErrPasswordTooShort
	}
	if isWeakPasswordPattern(p) {
		return ErrPasswordTooWeak
	}
	return nil
}

// EvaluatePasswordStrength estimates password entropy and maps it to a 0-4 tier.
func EvaluatePasswordStrength(p string) PasswordStrength {
	length := utf8.RuneCountInString(p)
	if length == 0 {
		return PasswordStrength{Score: 0, Ratio: 0, LabelEN: "Empty", LabelVI: "Trống"}
	}
	seen := make(map[rune]struct{})
	var hasLower, hasUpper, hasDigit, hasSymbol, hasUnicode bool
	for _, r := range p {
		seen[r] = struct{}{}
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		case r > 127:
			hasUnicode = true
		default:
			hasSymbol = true
		}
	}
	pool := 0
	if hasLower {
		pool += 26
	}
	if hasUpper {
		pool += 26
	}
	if hasDigit {
		pool += 10
	}
	if hasSymbol {
		pool += 32
	}
	if hasUnicode {
		pool += 64
	}
	if pool < 10 {
		pool = 10
	}

	// Approximate bits/char via integer log2 + linear interpolation in [2^k, 2^(k+1)].
	k := 0
	pow := 1
	for (pow << 1) <= pool {
		pow <<= 1
		k++
	}
	bitsPerChar := float64(k) + float64(pool-pow)/float64(pow)

	// Cap effective length bonus when characters heavily repeat.
	effectiveLen := length
	if len(seen)*2 < length {
		effectiveLen = len(seen) + (length-len(seen))/3
	}
	bits := int(float64(effectiveLen) * bitsPerChar)
	if isWeakPasswordPattern(p) && bits > 28 {
		bits = 28
	}

	out := PasswordStrength{
		Length:      length,
		UniqueRunes: len(seen),
		EntropyBits: bits,
	}
	switch {
	case length < MinPasswordLen:
		out.Score = 0
		out.Ratio = float64(length) / float64(MinPasswordLen) * 0.25
		out.LabelEN = fmt.Sprintf("Too short (%d/%d chars)", length, MinPasswordLen)
		out.LabelVI = fmt.Sprintf("Quá ngắn (%d/%d ký tự)", length, MinPasswordLen)
	case isWeakPasswordPattern(p) || bits < 64:
		out.Score = 1
		out.Ratio = 0.30
		out.LabelEN = fmt.Sprintf("Weak (~%d bits)", bits)
		out.LabelVI = fmt.Sprintf("Yếu (~%d bits)", bits)
	case bits < 84:
		out.Score = 2
		out.Ratio = 0.55
		out.LabelEN = fmt.Sprintf("Fair (~%d bits)", bits)
		out.LabelVI = fmt.Sprintf("Trung bình (~%d bits)", bits)
	case bits < 110:
		out.Score = 3
		out.Ratio = 0.80
		out.LabelEN = fmt.Sprintf("Good (~%d bits)", bits)
		out.LabelVI = fmt.Sprintf("Tốt (~%d bits)", bits)
	default:
		out.Score = 4
		out.Ratio = 1.0
		out.LabelEN = fmt.Sprintf("Strong (~%d bits)", bits)
		out.LabelVI = fmt.Sprintf("Mạnh (~%d bits)", bits)
	}
	return out
}

type MonitoredItem struct {
	ID                 string   `json:"id"`
	SourceName         string   `json:"sourceName"`
	DecryptedName      string   `json:"decryptedName"`
	SourceType         string   `json:"sourceType"`
	CloudProvider      string   `json:"cloudProvider,omitempty"`
	CloudFileID        string   `json:"cloudFileId,omitempty"`
	CloudPath          string   `json:"cloudPath,omitempty"`
	SourceURL          string   `json:"sourceUrl,omitempty"`
	RecipientKeyIDs    []string `json:"recipientKeyIds"`
	RecipientLabels    []string `json:"recipientLabels"`
	EncryptedSHA256    string   `json:"encryptedSha256"`
	DecryptedSHA256    string   `json:"decryptedSha256"`
	ContentBytesBase64 string   `json:"contentBytesBase64,omitempty"`
	MimeType           string   `json:"mimeType"`
	DecryptedAt        string   `json:"decryptedAt"`
	LastModifiedAt     string   `json:"lastModifiedAt"`
	IsDirty            bool     `json:"isDirty"`
	IsSymmetric        bool     `json:"isSymmetric,omitempty"`
	ReadOnly           bool     `json:"readOnly,omitempty"`
	LocalOutputPath    string   `json:"localOutputPath,omitempty"`
	SignatureSummary   string   `json:"signatureSummary,omitempty"`
}

type HistoryEntry struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Status    string `json:"status"`
	Details   string `json:"details,omitempty"`
}

type CloudAuthConfig struct {
	Accounts map[string]cloud.BackendAuth `json:"accounts,omitempty"`
}

// GetBackendAuth returns the stored credentials for a registered storage backend.
func (c CloudAuthConfig) GetBackendAuth(provider string) cloud.BackendAuth {
	if acc, ok := c.Accounts[provider]; ok {
		return acc
	}
	return cloud.BackendAuth{Provider: provider}
}

// SetBackendAuth persists credentials for a storage backend.
func (c *CloudAuthConfig) SetBackendAuth(provider string, auth cloud.BackendAuth) {
	if c.Accounts == nil {
		c.Accounts = map[string]cloud.BackendAuth{}
	}
	auth.Provider = provider
	c.Accounts[provider] = auth
}

// ConnectedProviders returns display names of all connected storage backends.
func (c CloudAuthConfig) ConnectedProviders() []string {
	var out []string
	for _, b := range cloud.ListBackends() {
		d := b.Descriptor()
		auth := c.GetBackendAuth(d.ID)
		if auth.AccessToken != "" || auth.Endpoint != "" {
			out = append(out, d.DisplayName)
		}
	}
	return out
}

type AppSettings struct {
	Theme                  string   `json:"theme"`
	Language               string   `json:"language"`
	PassphraseCacheMinutes int      `json:"passphraseCacheMinutes"`
	ClipboardClearSeconds  int      `json:"clipboardClearSeconds"`
	AutoLockMinutes        int      `json:"autoLockMinutes"` // -1 = off, 0 = not set (use default)
	DefaultArmorOutput     bool     `json:"defaultArmorOutput"`
	DefaultCompress        bool     `json:"defaultCompress"`
	DismissedHints         []string `json:"dismissedHints"`
	DisableUpdateCheck     bool     `json:"disableUpdateCheck,omitempty"`
	LastUpdateCheck        int64    `json:"lastUpdateCheck,omitempty"` // unix seconds
	SkippedVersion         string   `json:"skippedVersion,omitempty"`
	TrustedSharedDirs      []string `json:"trustedSharedDirs,omitempty"`
	LocalInboxDir          string   `json:"localInboxDir,omitempty"`
	RequireTrustedSigner   bool     `json:"requireTrustedSigner,omitempty"`
}

type VaultData struct {
	Keyring   []pgp.StoredKey `json:"keyring"`
	Monitored []MonitoredItem `json:"monitored"`
	History   []HistoryEntry  `json:"history"`
	CloudAuth CloudAuthConfig `json:"cloudAuth"`
	Settings  AppSettings     `json:"settings"`
}

type keySlot struct {
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	WrappedDEK string `json:"wrappedDek"`
}

type HardwareSlot struct {
	RPID         string `json:"rpid"`
	Label        string `json:"label"`
	CredentialID string `json:"credentialId"`
	HWSalt       string `json:"hwSalt"`
}

type vaultEnvelope struct {
	Version      int           `json:"version"`
	KDF          string        `json:"kdf"`
	PasswordSlot *keySlot      `json:"passwordSlot,omitempty"`
	HardwareSlot *HardwareSlot `json:"hardwareSlot,omitempty"`
	RecoverySlot *keySlot      `json:"recoverySlot,omitempty"`
	Nonce        string        `json:"nonce"`
	Data         string        `json:"data"`
}

type cachedPass struct {
	pass      []byte
	expiresAt time.Time
}

type Store struct {
	mu        sync.RWMutex
	baseDir   string
	vaultPath string
	dek       []byte
	pwSlot    *keySlot
	hwSlot    *HardwareSlot
	recSlot   *keySlot
	unlocked  bool
	data      VaultData
	passCache map[string]cachedPass
	lastUse   time.Time
}

func DefaultSettings() AppSettings {
	return AppSettings{
		Theme:                  "system",
		Language:               "vi",
		PassphraseCacheMinutes: 15,
		ClipboardClearSeconds:  45,
		AutoLockMinutes:        DefaultAutoLockMinutes,
		DefaultArmorOutput:     false,
		DefaultCompress:        true,
		DismissedHints:         []string{},
	}
}

func NewStore(baseDir string) (*Store, error) {
	if baseDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		baseDir = filepath.Join(home, ".keynix")
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return nil, err
		}
	} else if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, err
	}
	return &Store{
		baseDir:   baseDir,
		vaultPath: filepath.Join(baseDir, "vault.enc"),
		passCache: map[string]cachedPass{},
		data: VaultData{
			Keyring:   []pgp.StoredKey{},
			Monitored: []MonitoredItem{},
			History:   []HistoryEntry{},
			Settings:  DefaultSettings(),
		},
	}, nil
}

func (s *Store) BaseDir() string {
	return s.baseDir
}

func (s *Store) Status() (initialized bool, unlocked bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, err := os.Stat(s.vaultPath)
	return err == nil, s.unlocked
}

func readVaultEnvelope(path string) (vaultEnvelope, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return vaultEnvelope{}, err
	}
	if !info.Mode().IsRegular() {
		return vaultEnvelope{}, ErrUnsupportedVault
	}
	if info.Size() > MaxVaultBytes {
		return vaultEnvelope{}, ErrUnsupportedVault
	}
	f, err := os.Open(path)
	if err != nil {
		return vaultEnvelope{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxVaultBytes+1))
	if err != nil {
		return vaultEnvelope{}, err
	}
	if int64(len(raw)) > MaxVaultBytes {
		return vaultEnvelope{}, ErrUnsupportedVault
	}
	var env vaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return vaultEnvelope{}, err
	}
	return env, nil
}

// RequiresHardwareKey peeks at the vault header without unlocking to see if FIDO2 2FA is active.
func (s *Store) RequiresHardwareKey() (enabled bool, label string, hasRecovery bool) {
	s.mu.RLock()
	if s.unlocked {
		defer s.mu.RUnlock()
		if s.hwSlot != nil {
			return true, s.hwSlot.Label, s.recSlot != nil
		}
		return false, "", s.recSlot != nil
	}
	s.mu.RUnlock()

	env, err := readVaultEnvelope(s.vaultPath)
	if err != nil {
		return false, "", false
	}
	if env.HardwareSlot != nil && env.HardwareSlot.CredentialID != "" {
		return true, env.HardwareSlot.Label, env.RecoverySlot != nil
	}
	return false, "", env.RecoverySlot != nil
}

func envelopeAAD(env vaultEnvelope) []byte {
	hdr := vaultEnvelope{
		Version:      env.Version,
		KDF:          env.KDF,
		PasswordSlot: env.PasswordSlot,
		HardwareSlot: env.HardwareSlot,
		RecoverySlot: env.RecoverySlot,
	}
	b, _ := json.Marshal(hdr)
	return b
}

func sealAESGCM(key, plaintext []byte) (nonceB64, ctB64 string, err error) {
	return sealAESGCMWithAAD(key, plaintext, nil)
}

func sealAESGCMWithAAD(key, plaintext, aad []byte) (nonceB64, ctB64 string, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ct), nil
}

func openAESGCM(key []byte, nonceB64, ctB64 string) ([]byte, error) {
	return openAESGCMWithAAD(key, nonceB64, ctB64, nil)
}

func openAESGCMWithAAD(key []byte, nonceB64, ctB64 string, aad []byte) ([]byte, error) {
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrUnsupportedVault
	}
	return gcm.Open(nil, nonce, ct, aad)
}

// openVaultPayload decrypts the vault payload, returning legacyNoAAD=true when a
// pre-AAD v2 vault fell back to nil AAD so Unlock can upgrade it automatically.
func openVaultPayload(dek []byte, env vaultEnvelope) (plain []byte, legacyNoAAD bool, err error) {
	aad := envelopeAAD(env)
	if plain, err := openAESGCMWithAAD(dek, env.Nonce, env.Data, aad); err == nil {
		return plain, false, nil
	}
	// Legacy v2 vaults created before envelope AAD was bound.
	// Scheduled for removal in v3 once upgraded vaults are re-sealed with envelopeAAD.
	plain, err = openAESGCMWithAAD(dek, env.Nonce, env.Data, nil)
	if err != nil {
		return nil, false, err
	}
	return plain, true, nil
}

func wrapDEKWithSecret(secret, dek []byte) (*keySlot, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	kek := argon2.IDKey(secret, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer zeroBytes(kek)
	nonceB64, ctB64, err := sealAESGCM(kek, dek)
	if err != nil {
		return nil, err
	}
	return &keySlot{
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      nonceB64,
		WrappedDEK: ctB64,
	}, nil
}

func wrapDEKWithPasswordAndHW(password string, hwSecret, dek []byte) (*keySlot, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	pwBytes := []byte(password)
	defer zeroBytes(pwBytes)
	pwKey := argon2.IDKey(pwBytes, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer zeroBytes(pwKey)

	kek := pwKey
	if len(hwSecret) == 32 {
		mixed, err := hwkey.CombineMasterAndHardwareKey(pwKey, hwSecret)
		if err != nil {
			return nil, err
		}
		defer zeroBytes(mixed)
		kek = mixed
	}

	nonceB64, ctB64, err := sealAESGCM(kek, dek)
	if err != nil {
		return nil, err
	}
	return &keySlot{
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      nonceB64,
		WrappedDEK: ctB64,
	}, nil
}

func unwrapDEK(slot *keySlot, password string, hwSecret []byte) ([]byte, error) {
	if slot == nil {
		return nil, errors.New("missing key slot")
	}
	salt, err := base64.StdEncoding.DecodeString(slot.Salt)
	if err != nil {
		return nil, err
	}
	pwBytes := []byte(password)
	defer zeroBytes(pwBytes)
	pwKey := argon2.IDKey(pwBytes, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer zeroBytes(pwKey)

	kek := pwKey
	if len(hwSecret) == 32 {
		mixed, err := hwkey.CombineMasterAndHardwareKey(pwKey, hwSecret)
		if err != nil {
			return nil, err
		}
		defer zeroBytes(mixed)
		kek = mixed
	}
	dek, err := openAESGCM(kek, slot.Nonce, slot.WrappedDEK)
	if err != nil {
		return nil, err
	}
	return dek, nil
}

func (s *Store) Setup(masterPassword string) error {
	if err := checkPasswordLen(masterPassword); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(s.vaultPath); err == nil {
		return ErrVaultExists
	}
	dek := make([]byte, argonKeyLen)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	slot, err := wrapDEKWithPasswordAndHW(masterPassword, nil, dek)
	if err != nil {
		zeroBytes(dek)
		return err
	}

	initialData := VaultData{
		Keyring:   []pgp.StoredKey{},
		Monitored: []MonitoredItem{},
		History:   []HistoryEntry{},
		Settings:  DefaultSettings(),
	}

	s.dek = dek
	s.pwSlot = slot
	s.hwSlot = nil
	s.recSlot = nil
	s.data = initialData
	s.unlocked = true
	if err := s.persistLocked(); err != nil {
		s.lockLocked()
		return err
	}
	return nil
}

// Unlock opens password-only vaults; returns ErrHardwareRequired if FIDO2 2FA is active.
func (s *Store) Unlock(masterPassword string) error {
	return s.UnlockWithHardwareSecret(masterPassword, nil)
}

// UnlockWithHardware derives the FIDO2 hmac-secret from a connected security key and unlocks the vault.
func (s *Store) UnlockWithHardware(masterPassword, pin, devicePath string) error {
	env, err := readVaultEnvelope(s.vaultPath)
	if err != nil {
		return err
	}
	if env.HardwareSlot == nil {
		return s.UnlockWithHardwareSecret(masterPassword, nil)
	}
	credID, err := base64.StdEncoding.DecodeString(env.HardwareSlot.CredentialID)
	if err != nil {
		return err
	}
	hwSalt, err := base64.StdEncoding.DecodeString(env.HardwareSlot.HWSalt)
	if err != nil {
		return err
	}
	hwSecret, err := hwkey.DeriveHMACSecret(devicePath, env.HardwareSlot.RPID, credID, hwSalt, pin)
	if err != nil {
		return err
	}
	defer zeroBytes(hwSecret)
	return s.UnlockWithHardwareSecret(masterPassword, hwSecret)
}

// UnlockWithHardwareSecret performs vault decryption given an optional 32-byte FIDO2 secret.
func (s *Store) UnlockWithHardwareSecret(masterPassword string, hwSecret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := readVaultEnvelope(s.vaultPath)
	if err != nil {
		return err
	}

	if env.Version != 2 || env.PasswordSlot == nil {
		return ErrUnsupportedVault
	}
	if env.HardwareSlot != nil && env.HardwareSlot.CredentialID != "" && len(hwSecret) != 32 {
		return ErrHardwareRequired
	}
	pwSlot := env.PasswordSlot
	dek, err := unwrapDEK(pwSlot, masterPassword, hwSecret)
	if err != nil {
		return ErrIncorrectPassword
	}

	plain, legacyNoAAD, err := openVaultPayload(dek, env)
	if err != nil {
		zeroBytes(dek)
		return errors.New("failed to decrypt vault payload")
	}
	if err := s.finishUnlockLocked(plain, dek, pwSlot, env.HardwareSlot, env.RecoverySlot); err != nil {
		return err
	}
	if legacyNoAAD {
		// Re-seal immediately with envelopeAAD so legacy pre-AAD vaults are upgraded on first unlock.
		appendHistoryLocked(&s.data, "vault-upgrade", "vault.enc", "success", "aad-bound")
		return s.persistLocked()
	}
	return nil
}

// UnlockWithRecoveryKey recovers access when a FIDO2 device is lost, replaces master password,
// clears FIDO2 binding, invalidates the used one-time recovery slot, and rotates the DEK.
func (s *Store) UnlockWithRecoveryKey(recoveryCode, newMasterPassword string) error {
	if err := checkPasswordLen(newMasterPassword); err != nil {
		return err
	}
	norm, err := hwkey.NormalizeRecoveryKey(recoveryCode)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := readVaultEnvelope(s.vaultPath)
	if err != nil {
		return err
	}
	if env.Version != 2 || env.RecoverySlot == nil {
		if env.Version != 2 {
			return ErrUnsupportedVault
		}
		return ErrNoRecoverySlot
	}
	oldDek, err := unwrapDEK(env.RecoverySlot, norm, nil)
	if err != nil {
		return ErrIncorrectRecoveryKey
	}
	plain, _, err := openVaultPayload(oldDek, env)
	zeroBytes(oldDek)
	if err != nil {
		return err
	}
	newDek := make([]byte, argonKeyLen)
	if _, err := rand.Read(newDek); err != nil {
		zeroBytes(plain)
		return err
	}
	newPwSlot, err := wrapDEKWithPasswordAndHW(newMasterPassword, nil, newDek)
	if err != nil {
		zeroBytes(plain)
		zeroBytes(newDek)
		return err
	}
	if err := s.finishUnlockLocked(plain, newDek, newPwSlot, nil, nil); err != nil {
		return err
	}
	appendHistoryLocked(&s.data, "recover", "vault", "success", "dek-rotated")
	return s.persistLocked()
}

func (s *Store) finishUnlockLocked(plain, dek []byte, pwSlot *keySlot, hwSlot *HardwareSlot, recSlot *keySlot) error {
	defer zeroBytes(plain)
	var loaded VaultData
	if err := json.Unmarshal(plain, &loaded); err != nil {
		zeroBytes(dek)
		return err
	}
	if loaded.Keyring == nil {
		loaded.Keyring = []pgp.StoredKey{}
	}
	if loaded.Monitored == nil {
		loaded.Monitored = []MonitoredItem{}
	}
	if loaded.History == nil {
		loaded.History = []HistoryEntry{}
	}
	if loaded.Settings.Language == "" {
		loaded.Settings = DefaultSettings()
	}
	if loaded.Settings.AutoLockMinutes == 0 {
		loaded.Settings.AutoLockMinutes = DefaultAutoLockMinutes
	}
	s.lastUse = time.Now()

	zeroBytes(s.dek)
	s.dek = dek
	s.pwSlot = pwSlot
	s.hwSlot = hwSlot
	s.recSlot = recSlot
	s.data = loaded
	s.unlocked = true
	return nil
}

// verifyPasswordLocked checks masterPassword (and hwSecret when 2FA is on) against the
// current password slot without touching the in-memory state. Caller holds s.mu.
func (s *Store) verifyPasswordLocked(masterPassword string, hwSecret []byte) error {
	if !s.unlocked || len(s.dek) != int(argonKeyLen) || s.pwSlot == nil {
		return ErrVaultLocked
	}
	if s.hwSlot != nil && len(hwSecret) != 32 {
		return ErrHardwareRequired
	}
	if s.hwSlot == nil {
		hwSecret = nil
	}
	dek, err := unwrapDEK(s.pwSlot, masterPassword, hwSecret)
	if err != nil {
		return ErrIncorrectPassword
	}
	zeroBytes(dek)
	return nil
}

// deriveHardwareSecret asks the bound FIDO2 key for its hmac-secret (touch required).
func (s *Store) deriveHardwareSecret(pin, devicePath string) ([]byte, error) {
	s.mu.RLock()
	slot := s.hwSlot
	s.mu.RUnlock()
	if slot == nil {
		return nil, ErrHardwareNotEnabled
	}
	credID, err := base64.StdEncoding.DecodeString(slot.CredentialID)
	if err != nil {
		return nil, err
	}
	hwSalt, err := base64.StdEncoding.DecodeString(slot.HWSalt)
	if err != nil {
		return nil, err
	}
	return hwkey.DeriveHMACSecret(devicePath, slot.RPID, credID, hwSalt, pin)
}

func generateRecoverySlotLocked(dek []byte) (string, *keySlot, error) {
	recCode, err := hwkey.GenerateRecoveryKey()
	if err != nil {
		return "", nil, err
	}
	normRec, _ := hwkey.NormalizeRecoveryKey(recCode)
	normRecBytes := []byte(normRec)
	defer zeroBytes(normRecBytes)

	newRecSlot, err := wrapDEKWithSecret(normRecBytes, dek)
	if err != nil {
		return "", nil, err
	}
	return recCode, newRecSlot, nil
}

// EnableHardware2FA binds a FIDO2 hmac-secret credential as mandatory 2FA and returns a
// one-time Recovery Key. The current Master Password is always re-verified, and an
// existing binding must be removed first.
func (s *Store) EnableHardware2FA(masterPassword string, enrolled *hwkey.EnrolledCredential) (string, error) {
	if enrolled == nil || len(enrolled.CredentialID) == 0 || len(enrolled.Salt) != 32 || len(enrolled.Secret) != 32 {
		return "", ErrInvalidEnrollment
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hwSlot != nil {
		return "", ErrHardwareAlreadyEnabled
	}
	if err := s.verifyPasswordLocked(masterPassword, nil); err != nil {
		return "", err
	}

	recCode, newRecSlot, err := generateRecoverySlotLocked(s.dek)
	if err != nil {
		return "", err
	}

	newPwSlot, err := wrapDEKWithPasswordAndHW(masterPassword, enrolled.Secret, s.dek)
	if err != nil {
		return "", err
	}

	s.pwSlot = newPwSlot
	s.recSlot = newRecSlot
	s.hwSlot = &HardwareSlot{
		RPID:         enrolled.RPID,
		Label:        enrolled.Label,
		CredentialID: base64.StdEncoding.EncodeToString(enrolled.CredentialID),
		HWSalt:       base64.StdEncoding.EncodeToString(enrolled.Salt),
	}
	appendHistoryLocked(&s.data, "2fa-enable", enrolled.Label, "success", enrolled.RPID)
	if err := s.persistLocked(); err != nil {
		return "", err
	}
	return recCode, nil
}

// GenerateRecoveryKey creates or rotates a one-time Recovery Key slot for password-only vaults
// after re-verifying the current Master Password.
func (s *Store) GenerateRecoveryKey(currentPassword string) (string, error) {
	return s.GenerateRecoveryKeyWithSecret(currentPassword, nil)
}

// GenerateRecoveryKeyWithHardware creates or rotates a one-time Recovery Key slot for FIDO2-protected
// vaults after re-verifying both Master Password and a touch on the bound security key.
func (s *Store) GenerateRecoveryKeyWithHardware(currentPassword, pin, devicePath string) (string, error) {
	hwSecret, err := s.deriveHardwareSecret(pin, devicePath)
	if err != nil {
		return "", err
	}
	defer zeroBytes(hwSecret)
	return s.GenerateRecoveryKeyWithSecret(currentPassword, hwSecret)
}

// GenerateRecoveryKeyWithSecret creates or rotates a one-time Recovery Key slot using an
// already-derived FIDO2 hmac-secret (nil for password-only vaults).
func (s *Store) GenerateRecoveryKeyWithSecret(currentPassword string, hwSecret []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.verifyPasswordLocked(currentPassword, hwSecret); err != nil {
		return "", err
	}
	recCode, newRecSlot, err := generateRecoverySlotLocked(s.dek)
	if err != nil {
		return "", err
	}
	s.recSlot = newRecSlot
	appendHistoryLocked(&s.data, "recovery-enable", "vault", "success", "")
	if err := s.persistLocked(); err != nil {
		return "", err
	}
	return recCode, nil
}

// DisableRecoveryKey removes the one-time Recovery Key slot on password-only vaults
// after re-verifying the current Master Password. Disabling is refused while FIDO2 2FA is active.
func (s *Store) DisableRecoveryKey(currentPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hwSlot != nil {
		return errors.New("cannot remove recovery key while FIDO2 2FA is active")
	}
	if err := s.verifyPasswordLocked(currentPassword, nil); err != nil {
		return err
	}
	if s.recSlot == nil {
		return nil
	}
	s.recSlot = nil
	appendHistoryLocked(&s.data, "recovery-disable", "vault", "success", "")
	return s.persistLocked()
}

// DisableHardware2FA removes the FIDO2 binding after re-verifying the current Master
// Password together with a touch on the bound security key.
func (s *Store) DisableHardware2FA(currentPassword, pin, devicePath string) error {
	hwSecret, err := s.deriveHardwareSecret(pin, devicePath)
	if err != nil {
		return err
	}
	defer zeroBytes(hwSecret)
	return s.DisableHardware2FAWithSecret(currentPassword, hwSecret)
}

// DisableHardware2FAWithSecret is DisableHardware2FA with an already derived hmac-secret.
func (s *Store) DisableHardware2FAWithSecret(currentPassword string, hwSecret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hwSlot == nil {
		return ErrHardwareNotEnabled
	}
	if err := s.verifyPasswordLocked(currentPassword, hwSecret); err != nil {
		return err
	}
	newPwSlot, err := wrapDEKWithPasswordAndHW(currentPassword, nil, s.dek)
	if err != nil {
		return err
	}
	s.pwSlot = newPwSlot
	s.hwSlot = nil
	s.recSlot = nil
	appendHistoryLocked(&s.data, "2fa-disable", "fido2", "success", "")
	return s.persistLocked()
}

// ChangeMasterPassword re-wraps the data key under a new password (password-only vaults).
func (s *Store) ChangeMasterPassword(currentPassword, newPassword string) error {
	if err := checkPasswordLen(newPassword); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hwSlot != nil {
		return ErrHardwareActive
	}
	if err := s.verifyPasswordLocked(currentPassword, nil); err != nil {
		return err
	}
	newPwSlot, err := wrapDEKWithPasswordAndHW(newPassword, nil, s.dek)
	if err != nil {
		return err
	}
	s.pwSlot = newPwSlot
	appendHistoryLocked(&s.data, "password-change", "vault", "success", "")
	return s.persistLocked()
}

// HintDismissed reports whether a one-time prompt was turned off ("don't ask again").
func (d VaultData) HintDismissed(id string) bool {
	for _, h := range d.Settings.DismissedHints {
		if h == id {
			return true
		}
	}
	return false
}

// Touch records user activity for the auto-lock timer.
func (s *Store) Touch() {
	s.mu.Lock()
	s.lastUse = time.Now()
	s.mu.Unlock()
}

// ShouldAutoLock reports whether the vault is unlocked and idle longer than its setting.
func (s *Store) ShouldAutoLock(now time.Time) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.unlocked {
		return false
	}
	m := s.data.Settings.AutoLockMinutes
	if m <= 0 {
		return false
	}
	return now.Sub(s.lastUse) >= time.Duration(m)*time.Minute
}

func (s *Store) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockLocked()
}

func (s *Store) clearPassCacheLocked() {
	for k, item := range s.passCache {
		zeroBytes(item.pass)
		delete(s.passCache, k)
	}
	s.passCache = map[string]cachedPass{}
}

func (s *Store) lockLocked() {
	zeroBytes(s.dek)
	s.dek = nil
	s.pwSlot = nil
	s.hwSlot = nil
	s.recSlot = nil
	s.unlocked = false
	s.clearPassCacheLocked()
	s.data = VaultData{
		Keyring:   []pgp.StoredKey{},
		Monitored: []MonitoredItem{},
		History:   []HistoryEntry{},
		Settings:  DefaultSettings(),
	}
}

func (s *Store) persistLocked() error {
	if !s.unlocked || len(s.dek) != int(argonKeyLen) {
		return ErrVaultLocked
	}
	plain, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	defer zeroBytes(plain)

	env := vaultEnvelope{
		Version:      2,
		KDF:          "argon2id",
		PasswordSlot: s.pwSlot,
		HardwareSlot: s.hwSlot,
		RecoverySlot: s.recSlot,
	}
	nonceB64, ctB64, err := sealAESGCMWithAAD(s.dek, plain, envelopeAAD(env))
	if err != nil {
		return err
	}
	env.Nonce = nonceB64
	env.Data = ctB64
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.vaultPath, out, 0o600)
}

func (s *Store) Snapshot() (VaultData, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.unlocked {
		return VaultData{}, ErrVaultLocked
	}
	out := s.data
	if len(s.data.Keyring) > 0 {
		out.Keyring = make([]pgp.StoredKey, len(s.data.Keyring))
		for i, k := range s.data.Keyring {
			out.Keyring[i] = k
			if len(k.UserIDs) > 0 {
				out.Keyring[i].UserIDs = append([]string(nil), k.UserIDs...)
			}
			if len(k.Tags) > 0 {
				out.Keyring[i].Tags = append([]string(nil), k.Tags...)
			}
		}
	}
	if len(s.data.Monitored) > 0 {
		out.Monitored = make([]MonitoredItem, len(s.data.Monitored))
		for i, m := range s.data.Monitored {
			out.Monitored[i] = m
			if len(m.RecipientKeyIDs) > 0 {
				out.Monitored[i].RecipientKeyIDs = append([]string(nil), m.RecipientKeyIDs...)
			}
			if len(m.RecipientLabels) > 0 {
				out.Monitored[i].RecipientLabels = append([]string(nil), m.RecipientLabels...)
			}
		}
	}
	if len(s.data.History) > 0 {
		out.History = append([]HistoryEntry(nil), s.data.History...)
	}
	if len(s.data.Settings.DismissedHints) > 0 {
		out.Settings.DismissedHints = append([]string(nil), s.data.Settings.DismissedHints...)
	}
	if len(s.data.Settings.TrustedSharedDirs) > 0 {
		out.Settings.TrustedSharedDirs = append([]string(nil), s.data.Settings.TrustedSharedDirs...)
	}
	return out, nil
}

func (s *Store) Update(fn func(d *VaultData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked {
		return ErrVaultLocked
	}
	s.lastUse = time.Now()
	if err := fn(&s.data); err != nil {
		return err
	}
	return s.persistLocked()
}

// UpdateQuiet is Update for background bookkeeping: it does not count as user
// activity, so it never postpones auto-lock.
func (s *Store) UpdateQuiet(fn func(d *VaultData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked {
		return ErrVaultLocked
	}
	if err := fn(&s.data); err != nil {
		return err
	}
	return s.persistLocked()
}

func (s *Store) UpsertKeys(incoming []pgp.StoredKey) error {
	return s.Update(func(d *VaultData) error {
		index := map[string]int{}
		for i, k := range d.Keyring {
			index[k.ID] = i
		}
		for _, k := range incoming {
			if idx, ok := index[k.ID]; ok {
				prev := d.Keyring[idx]
				if prev.Kind == "public" && k.Kind == "keypair" {
					if k.Alias == "" {
						k.Alias = prev.Alias
					}
					if len(k.Tags) == 0 {
						k.Tags = append([]string(nil), prev.Tags...)
					}
					if k.OwnerTrust == "" {
						k.OwnerTrust = prev.OwnerTrust
					}
					k.Favorite = k.Favorite || prev.Favorite
					if k.Notes == "" {
						k.Notes = prev.Notes
					}
					if prev.Revoked && !k.Revoked {
						k.Revoked = true
						k.PublicKeyArmored = prev.PublicKeyArmored
					}
					d.Keyring[idx] = k
				} else if k.Revoked && !prev.Revoked {
					prev.Revoked = true
					prev.PublicKeyArmored = k.PublicKeyArmored
					d.Keyring[idx] = prev
				}
			} else {
				index[k.ID] = len(d.Keyring)
				d.Keyring = append(d.Keyring, k)
			}
		}
		return nil
	})
}

func appendHistoryLocked(d *VaultData, action, target, status, details string) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	entry := HistoryEntry{
		ID:        base64.RawURLEncoding.EncodeToString(b),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Action:    action,
		Target:    target,
		Status:    status,
		Details:   details,
	}
	d.History = append([]HistoryEntry{entry}, d.History...)
	if len(d.History) > 200 {
		d.History = d.History[:200]
	}
}

func (s *Store) AddHistory(action, target, status, details string) {
	_ = s.Update(func(d *VaultData) error {
		appendHistoryLocked(d, action, target, status, details)
		return nil
	})
}

// Passphrase Session Cache inside Go RAM

func (s *Store) CachePassphrase(keyID, pass string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked || s.data.Settings.PassphraseCacheMinutes <= 0 {
		return
	}
	if prev, ok := s.passCache[keyID]; ok {
		zeroBytes(prev.pass)
	}
	buf := []byte(pass)
	s.passCache[keyID] = cachedPass{
		pass:      buf,
		expiresAt: time.Now().Add(time.Duration(s.data.Settings.PassphraseCacheMinutes) * time.Minute),
	}
}

func (s *Store) GetCachedPassphrase(keyID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked {
		return "", false
	}
	item, ok := s.passCache[keyID]
	if !ok {
		return "", false
	}
	if time.Now().After(item.expiresAt) {
		zeroBytes(item.pass)
		delete(s.passCache, keyID)
		return "", false
	}
	return string(item.pass), true
}

func (s *Store) ClearPassphraseCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearPassCacheLocked()
}

func (s *Store) CachedPassphraseCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked {
		return 0
	}
	now := time.Now()
	count := 0
	for k, v := range s.passCache {
		if now.After(v.expiresAt) {
			zeroBytes(v.pass)
			delete(s.passCache, k)
		} else {
			count++
		}
	}
	return count
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
