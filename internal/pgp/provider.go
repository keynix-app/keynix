package pgp

import "io"

// EncryptStreamOptions configures streaming OpenPGP encryption.
type EncryptStreamOptions struct {
	Filename                 string
	TotalSize                int64 // Optional expected size for progress percentages (-1 if unknown).
	MaxInputBytes            int64 // Optional cap on plaintext bytes read (<= 0 means uncapped at stream layer).
	Recipients               []StoredKey
	AllowUntrustedRecipients bool // Explicit override to encrypt to revoked, expired, or never-trusted keys.
	SymmetricPassphrase      string
	SigningKey          *StoredKey
	SigningPassphrase   string
	UseArmor            bool
	Compress            bool
	OnProgress          func(written, total int64)
}

// DecryptStreamOptions configures streaming OpenPGP decryption and verification.
type DecryptStreamOptions struct {
	Keyring             []StoredKey
	PassphrasesByKeyID  map[string]string
	SymmetricPassphrase string
	MaxOutputBytes      int64 // <= 0 defaults to MaxDecryptedSize
	OnProgress          func(written int64)
}

// ZipStreamEntry provides a streaming source for a single zip archive entry.
type ZipStreamEntry struct {
	Path string
	Open func() (io.ReadCloser, error)
}

// Encryptor handles buffered and streaming encryption.
type Encryptor interface {
	EncryptStream(dst io.Writer, src io.Reader, opts EncryptStreamOptions) error
	EncryptBytesWithProgress(
		data []byte,
		filename string,
		recipients []StoredKey,
		symmetricPassphrase string,
		signingKey *StoredKey,
		signingPass string,
		useArmor bool,
		compress bool,
		onProgress func(written, total int64),
	) ([]byte, error)
}

// Decryptor handles buffered and streaming decryption.
type Decryptor interface {
	DecryptStream(dst io.Writer, src io.Reader, opts DecryptStreamOptions) (DecryptOutcome, error)
	DecryptBytes(rawInput []byte, keyring []StoredKey, passphrasesByKeyID map[string]string, symmetricPassphrase string) (DecryptOutcome, error)
}

// Signer creates detached or cleartext signatures.
type Signer interface {
	SignDetached(data []byte, signer StoredKey, pass string) (string, error)
	SignDetachedStream(dst io.Writer, src io.Reader, signer StoredKey, pass string) error
	SignCleartext(text string, signer StoredKey, pass string) (string, error)
}

// Verifier verifies detached or cleartext signatures.
type Verifier interface {
	VerifyDetached(data, sigBytes []byte, keyring []StoredKey) ([]SignatureInfo, error)
	VerifyDetachedStream(src io.Reader, sigBytes []byte, keyring []StoredKey) ([]SignatureInfo, error)
	VerifyCleartext(signedText string, keyring []StoredKey) (string, []SignatureInfo, error)
}

// Provider abstracts cryptographic backends (default OpenPGP, or future HSM/PKCS#11/TPM adapters).
type Provider interface {
	Name() string
	Encryptor
	Decryptor
	Signer
	Verifier
}

// OpenPGPProvider is the built-in ProtonMail/go-crypto OpenPGP implementation of Provider.
type OpenPGPProvider struct{}

// DefaultProvider returns the built-in OpenPGP provider.
func DefaultProvider() Provider {
	return OpenPGPProvider{}
}

func (OpenPGPProvider) Name() string { return "openpgp" }

func (OpenPGPProvider) EncryptStream(dst io.Writer, src io.Reader, opts EncryptStreamOptions) error {
	return EncryptStream(dst, src, opts)
}

func (OpenPGPProvider) EncryptBytesWithProgress(
	data []byte,
	filename string,
	recipients []StoredKey,
	symmetricPassphrase string,
	signingKey *StoredKey,
	signingPass string,
	useArmor bool,
	compress bool,
	onProgress func(written, total int64),
) ([]byte, error) {
	return EncryptBytesWithProgress(data, filename, recipients, symmetricPassphrase, signingKey, signingPass, useArmor, compress, onProgress)
}

func (OpenPGPProvider) DecryptStream(dst io.Writer, src io.Reader, opts DecryptStreamOptions) (DecryptOutcome, error) {
	return DecryptStream(dst, src, opts)
}

func (OpenPGPProvider) DecryptBytes(rawInput []byte, keyring []StoredKey, passphrasesByKeyID map[string]string, symmetricPassphrase string) (DecryptOutcome, error) {
	return DecryptBytes(rawInput, keyring, passphrasesByKeyID, symmetricPassphrase)
}

func (OpenPGPProvider) SignDetached(data []byte, signer StoredKey, pass string) (string, error) {
	return SignDetached(data, signer, pass)
}

func (OpenPGPProvider) SignDetachedStream(dst io.Writer, src io.Reader, signer StoredKey, pass string) error {
	return SignDetachedStream(dst, src, signer, pass)
}

func (OpenPGPProvider) SignCleartext(text string, signer StoredKey, pass string) (string, error) {
	return SignCleartext(text, signer, pass)
}

func (OpenPGPProvider) VerifyDetached(data, sigBytes []byte, keyring []StoredKey) ([]SignatureInfo, error) {
	return VerifyDetached(data, sigBytes, keyring)
}

func (OpenPGPProvider) VerifyDetachedStream(src io.Reader, sigBytes []byte, keyring []StoredKey) ([]SignatureInfo, error) {
	return VerifyDetachedStream(src, sigBytes, keyring)
}

func (OpenPGPProvider) VerifyCleartext(signedText string, keyring []StoredKey) (string, []SignatureInfo, error) {
	return VerifyCleartext(signedText, keyring)
}
