package pgp

import (
	"github.com/keynix-app/keynix/internal/fsutil"

	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

type StoredKey struct {
	ID                    string   `json:"id"`
	Fingerprint           string   `json:"fingerprint"`
	Kind                  string   `json:"kind"` // "keypair" | "public"
	PrimaryUserID         string   `json:"primaryUserId"`
	Alias                 string   `json:"alias,omitempty"`
	Tags                  []string `json:"tags,omitempty"`
	Name                  string   `json:"name"`
	Email                 string   `json:"email"`
	UserIDs               []string `json:"userIds"`
	Algorithm             string   `json:"algorithm"`
	CreatedAt             string   `json:"createdAt"`
	ExpiresAt             *string  `json:"expiresAt"`
	Revoked               bool     `json:"revoked"`
	PublicKeyArmored      string   `json:"publicKeyArmored"`
	PrivateKeyArmored     string   `json:"privateKeyArmored,omitempty"`
	Favorite              bool     `json:"favorite,omitempty"`
	ExportedPrivateBackup bool     `json:"exportedPrivateBackup,omitempty"`
	OwnerTrust            string   `json:"ownerTrust,omitempty"`
	Notes                 string   `json:"notes,omitempty"`
	ImportedAt            string   `json:"importedAt"`
	Source                string   `json:"source,omitempty"`
}

type SubkeyInfo struct {
	KeyID        string   `json:"keyId"`
	Fingerprint  string   `json:"fingerprint"`
	Algorithm    string   `json:"algorithm"`
	CreatedAt    string   `json:"createdAt"`
	ExpiresAt    *string  `json:"expiresAt"`
	Capabilities []string `json:"capabilities"`
	Revoked      bool     `json:"revoked"`
	IsPrimary    bool     `json:"isPrimary"`
}

type KeyCertificationInfo struct {
	UserID          string   `json:"userId"`
	CertifierKeyIDs []string `json:"certifierKeyIds"`
}

type KeyDetailInspection struct {
	Subkeys        []SubkeyInfo           `json:"subkeys"`
	Certifications []KeyCertificationInfo `json:"certifications"`
}

type SignatureInfo struct {
	KeyID      string `json:"keyId"`
	Valid      *bool  `json:"valid"`
	SignerName string `json:"signerName,omitempty"`
	SignedAt   string `json:"signedAt,omitempty"`
	Error      string `json:"error,omitempty"`
}

type DecryptOutcome struct {
	Data             []byte          `json:"data,omitempty"`
	Plaintext        string          `json:"plaintext,omitempty"`
	OriginalFilename string          `json:"originalFilename,omitempty"`
	RecipientKeyIDs  []string        `json:"recipientKeyIds"`
	UsedKeyID        string          `json:"usedKeyId,omitempty"`
	IsSymmetric      bool            `json:"isSymmetric"`
	Signatures       []SignatureInfo `json:"signatures"`
}

var uidEmailRe = regexp.MustCompile(`^(.*?)\s*<([^>]+)>\s*$`)

func parseUserIDParts(uid string) (name, email string) {
	if m := uidEmailRe.FindStringSubmatch(uid); len(m) == 3 {
		name = strings.TrimSpace(m[1])
		email = strings.TrimSpace(m[2])
		if name == "" {
			name = email
		}
		return name, email
	}
	if strings.Contains(uid, "@") && !strings.Contains(uid, " ") {
		return strings.TrimSpace(uid), strings.TrimSpace(uid)
	}
	return strings.TrimSpace(uid), ""
}

func formatPubAlgo(pk *packet.PublicKey) string {
	bitLen, _ := pk.BitLength()
	switch pk.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		return fmt.Sprintf("RSA %d-bit", bitLen)
	case packet.PubKeyAlgoEdDSA:
		return "EdDSA (Curve25519)"
	case packet.PubKeyAlgoECDH:
		return "ECDH (Curve25519)"
	case packet.PubKeyAlgoECDSA:
		return fmt.Sprintf("ECDSA %d-bit", bitLen)
	case packet.PubKeyAlgoDSA:
		return fmt.Sprintf("DSA %d-bit", bitLen)
	default:
		return fmt.Sprintf("Algo(%d)", pk.PubKeyAlgo)
	}
}

func entityToArmored(e *openpgp.Entity, includePrivate bool) (string, error) {
	var buf bytes.Buffer
	blockType := openpgp.PublicKeyType
	if includePrivate {
		blockType = openpgp.PrivateKeyType
	}
	w, err := armor.Encode(&buf, blockType, nil)
	if err != nil {
		return "", err
	}
	if includePrivate {
		if err := e.SerializePrivateWithoutSigning(w, nil); err != nil {
			_ = w.Close()
			return "", err
		}
	} else {
		if err := e.Serialize(w); err != nil {
			_ = w.Close()
			return "", err
		}
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func InspectEntity(e *openpgp.Entity, source string) (StoredKey, error) {
	pubArmored, err := entityToArmored(e, false)
	if err != nil {
		return StoredKey{}, err
	}
	var privArmored string
	kind := "public"
	ownerTrust := "unknown"
	if e.PrivateKey != nil {
		kind = "keypair"
		ownerTrust = "ultimate"
		privArmored, err = entityToArmored(e, true)
		if err != nil {
			return StoredKey{}, err
		}
	}

	var userIDs []string
	primaryUID := e.PrimaryKey.KeyIdString()
	var primaryLifetime *uint32
	for name, ident := range e.Identities {
		userIDs = append(userIDs, name)
		if ident.SelfSignature != nil && ident.SelfSignature.IsPrimaryId != nil && *ident.SelfSignature.IsPrimaryId {
			primaryUID = name
			primaryLifetime = ident.SelfSignature.KeyLifetimeSecs
		}
	}
	if primaryUID == e.PrimaryKey.KeyIdString() && len(userIDs) > 0 {
		primaryUID = userIDs[0]
		if ident, ok := e.Identities[primaryUID]; ok && ident.SelfSignature != nil {
			primaryLifetime = ident.SelfSignature.KeyLifetimeSecs
		}
	}

	name, email := parseUserIDParts(primaryUID)
	var expiresAt *string
	if primaryLifetime != nil && *primaryLifetime > 0 {
		exp := e.PrimaryKey.CreationTime.Add(time.Duration(*primaryLifetime) * time.Second).UTC().Format(time.RFC3339)
		expiresAt = &exp
	}

	return StoredKey{
		ID:                strings.ToUpper(e.PrimaryKey.KeyIdString()),
		Fingerprint:       strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)),
		Kind:              kind,
		PrimaryUserID:     primaryUID,
		Name:              name,
		Email:             email,
		UserIDs:           userIDs,
		Algorithm:         formatPubAlgo(e.PrimaryKey),
		CreatedAt:         e.PrimaryKey.CreationTime.UTC().Format(time.RFC3339),
		ExpiresAt:         expiresAt,
		Revoked:           len(e.Revocations) > 0,
		PublicKeyArmored:  pubArmored,
		PrivateKeyArmored: privArmored,
		OwnerTrust:        ownerTrust,
		ImportedAt:        time.Now().UTC().Format(time.RFC3339),
		Source:            source,
	}, nil
}

func ParseKeys(data []byte, source string) ([]StoredKey, error) {
	trimmed := bytes.TrimSpace(data)
	var el openpgp.EntityList
	var err error
	if bytes.Contains(trimmed, []byte("-----BEGIN PGP ")) {
		el, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(trimmed))
	} else {
		el, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	}
	if err != nil {
		return nil, err
	}
	if len(el) == 0 {
		return nil, errors.New("no PGP keys found in input")
	}
	out := make([]StoredKey, 0, len(el))
	for _, e := range el {
		sk, err := InspectEntity(e, source)
		if err != nil {
			return nil, err
		}
		out = append(out, sk)
	}
	return out, nil
}

func GenerateKeyPair(name, email, passphrase, algorithm string, expirationDays int) (StoredKey, error) {
	if strings.TrimSpace(name) == "" {
		return StoredKey{}, errors.New("name is required")
	}
	cfg := &packet.Config{
		DefaultHash:   crypto.SHA256,
		DefaultCipher: packet.CipherAES256,
	}
	if expirationDays > 0 {
		cfg.KeyLifetimeSecs = uint32(expirationDays) * 86400
	}
	switch strings.ToLower(algorithm) {
	case "rsa4096":
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 4096
	case "rsa2048":
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 2048
	default:
		cfg.Algorithm = packet.PubKeyAlgoEdDSA
		cfg.Curve = packet.Curve25519
	}

	entity, err := openpgp.NewEntity(strings.TrimSpace(name), "", strings.TrimSpace(email), cfg)
	if err != nil {
		return StoredKey{}, err
	}

	if passphrase != "" {
		passBytes := []byte(passphrase)
		if err := entity.PrivateKey.Encrypt(passBytes); err != nil {
			return StoredKey{}, err
		}
		for _, sub := range entity.Subkeys {
			if sub.PrivateKey != nil {
				if err := sub.PrivateKey.Encrypt(passBytes); err != nil {
					return StoredKey{}, err
				}
			}
		}
	}

	return InspectEntity(entity, "generated")
}

func LoadEntityFromStoredKey(sk StoredKey, preferPrivate bool) (*openpgp.Entity, error) {
	armored := sk.PublicKeyArmored
	if preferPrivate && sk.PrivateKeyArmored != "" {
		armored = sk.PrivateKeyArmored
	}
	el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(el) == 0 {
		return nil, fmt.Errorf("failed to load key %s: %w", sk.ID, err)
	}
	return el[0], nil
}

func DecryptEntity(e *openpgp.Entity, passphrase string) error {
	pass := []byte(passphrase)
	if e.PrivateKey != nil && e.PrivateKey.Encrypted {
		if err := e.PrivateKey.Decrypt(pass); err != nil {
			return errors.New("incorrect passphrase for private key")
		}
	}
	for _, sub := range e.Subkeys {
		if sub.PrivateKey != nil && sub.PrivateKey.Encrypted {
			if err := sub.PrivateKey.Decrypt(pass); err != nil {
				return errors.New("incorrect passphrase for subkey")
			}
		}
	}
	return nil
}

func ChangePassphrase(sk StoredKey, oldPass, newPass string) (StoredKey, error) {
	e, err := LoadEntityFromStoredKey(sk, true)
	if err != nil {
		return StoredKey{}, err
	}
	if err := DecryptEntity(e, oldPass); err != nil {
		return StoredKey{}, err
	}
	if newPass != "" {
		pass := []byte(newPass)
		if e.PrivateKey != nil {
			if err := e.PrivateKey.Encrypt(pass); err != nil {
				return StoredKey{}, err
			}
		}
		for _, sub := range e.Subkeys {
			if sub.PrivateKey != nil {
				if err := sub.PrivateKey.Encrypt(pass); err != nil {
					return StoredKey{}, err
				}
			}
		}
	}
	updated, err := InspectEntity(e, sk.Source)
	if err != nil {
		return StoredKey{}, err
	}
	updated.Alias = sk.Alias
	updated.Tags = append([]string(nil), sk.Tags...)
	updated.OwnerTrust = sk.OwnerTrust
	updated.Favorite = sk.Favorite
	updated.ExportedPrivateBackup = sk.ExportedPrivateBackup
	updated.Notes = sk.Notes
	updated.ImportedAt = sk.ImportedAt
	return updated, nil
}

func InspectKeyDetails(sk StoredKey) (KeyDetailInspection, error) {
	e, err := LoadEntityFromStoredKey(sk, false)
	if err != nil {
		return KeyDetailInspection{}, err
	}
	var primaryCaps []string
	var primaryExp *string
	for _, ident := range e.Identities {
		if ident.SelfSignature != nil {
			primaryCaps = decodeSigFlags(ident.SelfSignature, []string{"C", "S"})
			if ident.SelfSignature.KeyLifetimeSecs != nil && *ident.SelfSignature.KeyLifetimeSecs > 0 {
				exp := e.PrimaryKey.CreationTime.Add(time.Duration(*ident.SelfSignature.KeyLifetimeSecs) * time.Second).UTC().Format(time.RFC3339)
				primaryExp = &exp
			}
			break
		}
	}
	if len(primaryCaps) == 0 {
		primaryCaps = []string{"C", "S"}
	}

	subkeys := []SubkeyInfo{
		{
			KeyID:        strings.ToUpper(e.PrimaryKey.KeyIdString()),
			Fingerprint:  strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)),
			Algorithm:    formatPubAlgo(e.PrimaryKey),
			CreatedAt:    e.PrimaryKey.CreationTime.UTC().Format(time.RFC3339),
			ExpiresAt:    primaryExp,
			Capabilities: primaryCaps,
			Revoked:      len(e.Revocations) > 0,
			IsPrimary:    true,
		},
	}

	for _, sub := range e.Subkeys {
		var subExp *string
		caps := []string{"E"}
		if sub.Sig != nil {
			caps = decodeSigFlags(sub.Sig, []string{"E"})
			if sub.Sig.KeyLifetimeSecs != nil && *sub.Sig.KeyLifetimeSecs > 0 {
				exp := sub.PublicKey.CreationTime.Add(time.Duration(*sub.Sig.KeyLifetimeSecs) * time.Second).UTC().Format(time.RFC3339)
				subExp = &exp
			}
		}
		subkeys = append(subkeys, SubkeyInfo{
			KeyID:        strings.ToUpper(sub.PublicKey.KeyIdString()),
			Fingerprint:  strings.ToUpper(hex.EncodeToString(sub.PublicKey.Fingerprint)),
			Algorithm:    formatPubAlgo(sub.PublicKey),
			CreatedAt:    sub.PublicKey.CreationTime.UTC().Format(time.RFC3339),
			ExpiresAt:    subExp,
			Capabilities: caps,
			Revoked:      len(sub.Revocations) > 0,
			IsPrimary:    false,
		})
	}

	var certs []KeyCertificationInfo
	for uid, ident := range e.Identities {
		seen := map[string]bool{}
		var certifiers []string
		for _, sig := range ident.Signatures {
			if sig.IssuerKeyId != nil {
				kid := strings.ToUpper(fmt.Sprintf("%016X", *sig.IssuerKeyId))
				if !seen[kid] {
					seen[kid] = true
					certifiers = append(certifiers, kid)
				}
			}
		}
		certs = append(certs, KeyCertificationInfo{
			UserID:          uid,
			CertifierKeyIDs: certifiers,
		})
	}

	return KeyDetailInspection{Subkeys: subkeys, Certifications: certs}, nil
}

func decodeSigFlags(sig *packet.Signature, fallback []string) []string {
	if sig == nil || !sig.FlagsValid {
		return fallback
	}
	var caps []string
	if sig.FlagCertify {
		caps = append(caps, "C")
	}
	if sig.FlagSign {
		caps = append(caps, "S")
	}
	if sig.FlagEncryptCommunications || sig.FlagEncryptStorage {
		caps = append(caps, "E")
	}
	if sig.FlagAuthenticate {
		caps = append(caps, "A")
	}
	if len(caps) == 0 {
		return fallback
	}
	return caps
}

func CertifyPublicKey(target, signer StoredKey, signerPass string) (StoredKey, error) {
	targetEnt, err := LoadEntityFromStoredKey(target, target.Kind == "keypair")
	if err != nil {
		return StoredKey{}, err
	}
	signerEnt, err := LoadEntityFromStoredKey(signer, true)
	if err != nil {
		return StoredKey{}, err
	}
	if err := DecryptEntity(signerEnt, signerPass); err != nil {
		return StoredKey{}, err
	}
	for uid := range targetEnt.Identities {
		if err := targetEnt.SignIdentity(uid, signerEnt, nil); err != nil {
			return StoredKey{}, err
		}
	}
	inspected, err := InspectEntity(targetEnt, target.Source)
	if err != nil {
		return StoredKey{}, err
	}
	target.PublicKeyArmored = inspected.PublicKeyArmored
	if target.PrivateKeyArmored != "" {
		target.PrivateKeyArmored = inspected.PrivateKeyArmored
	}
	return target, nil
}

func EncryptBytes(
	data []byte,
	filename string,
	recipients []StoredKey,
	symmetricPassphrase string,
	signingKey *StoredKey,
	signingPass string,
	useArmor bool,
	compress bool,
) ([]byte, error) {
	return EncryptBytesWithProgress(data, filename, recipients, symmetricPassphrase, signingKey, signingPass, useArmor, compress, nil)
}

func EncryptBytesWithProgress(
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
	if len(recipients) == 0 && symmetricPassphrase == "" {
		return nil, errors.New("select at least one recipient or symmetric passphrase")
	}

	cfg := &packet.Config{
		DefaultHash:   crypto.SHA256,
		DefaultCipher: packet.CipherAES256,
	}
	if compress {
		cfg.DefaultCompressionAlgo = packet.CompressionZLIB
	}

	var out bytes.Buffer
	var target io.WriteCloser = nopWriteCloser{&out}
	if useArmor {
		aw, err := armor.Encode(&out, "PGP MESSAGE", nil)
		if err != nil {
			return nil, err
		}
		target = aw
	}

	hints := &openpgp.FileHints{
		FileName: fsutil.SanitizeFilename(filename, ""), // never leak local directories to recipients
		IsBinary: true,
		ModTime:  time.Now(),
	}

	var pt io.WriteCloser
	var err error
	if symmetricPassphrase != "" && len(recipients) == 0 {
		pt, err = openpgp.SymmetricallyEncrypt(target, []byte(symmetricPassphrase), hints, cfg)
	} else {
		var recEntities []*openpgp.Entity
		for _, r := range recipients {
			ent, err := LoadEntityFromStoredKey(r, false)
			if err != nil {
				return nil, err
			}
			recEntities = append(recEntities, ent)
		}
		var signerEnt *openpgp.Entity
		if signingKey != nil {
			signerEnt, err = LoadEntityFromStoredKey(*signingKey, true)
			if err != nil {
				return nil, err
			}
			if err := DecryptEntity(signerEnt, signingPass); err != nil {
				return nil, err
			}
		}
		pt, err = openpgp.Encrypt(target, recEntities, signerEnt, hints, cfg)
	}
	if err != nil {
		return nil, err
	}
	total := int64(len(data))
	const chunkSize = 64 * 1024
	var written int64
	for offset := 0; offset < len(data); offset += chunkSize {
		end := offset + chunkSize
		if end > len(data) {
			end = len(data)
		}
		n, wErr := pt.Write(data[offset:end])
		written += int64(n)
		if wErr != nil {
			return nil, wErr
		}
		if onProgress != nil {
			onProgress(written, total)
		}
	}
	if len(data) == 0 && onProgress != nil {
		onProgress(0, 0)
	}
	if err := pt.Close(); err != nil {
		return nil, err
	}
	if useArmor {
		if err := target.Close(); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

// MaxDecryptedSize caps the plaintext (after decompression) of one message so a
// small compressed file cannot exhaust memory.
const MaxDecryptedSize int64 = 512 << 20

// ErrMessageTooLarge is returned when a decrypted message exceeds MaxDecryptedSize.
var ErrMessageTooLarge = errors.New("decrypted message exceeds the 512 MB limit")

func DecryptBytes(
	rawInput []byte,
	keyring []StoredKey,
	passphrasesByKeyID map[string]string,
	symmetricPassphrase string,
) (DecryptOutcome, error) {
	var bodyReader io.Reader = bytes.NewReader(rawInput)
	trimmed := bytes.TrimSpace(rawInput)
	if bytes.Contains(trimmed, []byte("-----BEGIN PGP MESSAGE-----")) {
		block, err := armor.Decode(bytes.NewReader(trimmed))
		if err != nil {
			return DecryptOutcome{}, err
		}
		bodyReader = block.Body
	}

	var entityList openpgp.EntityList
	keyMap := map[string]StoredKey{}
	for _, k := range keyring {
		ent, err := LoadEntityFromStoredKey(k, k.Kind == "keypair")
		if err != nil {
			continue
		}
		entityList = append(entityList, ent)
		keyMap[strings.ToUpper(ent.PrimaryKey.KeyIdString())] = k
		for _, sub := range ent.Subkeys {
			keyMap[strings.ToUpper(sub.PublicKey.KeyIdString())] = k
		}
	}

	usedSym := false
	usedKeyID := ""
	triedSym := false
	promptFn := func(keys []openpgp.Key, symmetric bool) ([]byte, error) {
		if symmetric {
			if triedSym || symmetricPassphrase == "" {
				return nil, errors.New("symmetric passphrase required")
			}
			triedSym = true
			usedSym = true
			return []byte(symmetricPassphrase), nil
		}
		for _, k := range keys {
			kid := strings.ToUpper(k.PublicKey.KeyIdString())
			if stored, ok := keyMap[kid]; ok {
				if pass, okP := passphrasesByKeyID[stored.ID]; okP {
					if err := k.PrivateKey.Decrypt([]byte(pass)); err == nil {
						usedKeyID = stored.ID
						return nil, nil
					}
				}
				if pass, okP := passphrasesByKeyID[kid]; okP {
					if err := k.PrivateKey.Decrypt([]byte(pass)); err == nil {
						usedKeyID = stored.ID
						return nil, nil
					}
				}
			}
		}
		return nil, errors.New("passphrase required for private key")
	}

	maxSize := MaxDecryptedSize
	md, err := openpgp.ReadMessage(bodyReader, entityList, promptFn, &packet.Config{MaxDecompressedMessageSize: &maxSize})
	if err != nil {
		return DecryptOutcome{}, err
	}
	plain, err := io.ReadAll(io.LimitReader(md.UnverifiedBody, MaxDecryptedSize+1))
	if err != nil {
		return DecryptOutcome{}, err
	}
	if int64(len(plain)) > MaxDecryptedSize {
		return DecryptOutcome{}, ErrMessageTooLarge
	}

	var recIDs []string
	seen := map[string]bool{}
	for _, id := range md.EncryptedToKeyIds {
		hexID := strings.ToUpper(fmt.Sprintf("%016X", id))
		if stored, ok := keyMap[hexID]; ok {
			hexID = stored.ID
		}
		if !seen[hexID] {
			seen[hexID] = true
			recIDs = append(recIDs, hexID)
		}
	}

	var sigs []SignatureInfo
	if md.IsSigned {
		hexID := strings.ToUpper(fmt.Sprintf("%016X", md.SignedByKeyId))
		var validPtr *bool
		var signerName string
		if md.SignedBy != nil && md.SignedBy.Entity != nil {
			if stored, ok := keyMap[strings.ToUpper(md.SignedBy.Entity.PrimaryKey.KeyIdString())]; ok {
				signerName = stored.PrimaryUserID
			}
		}
		if md.SignatureError == nil && md.SignedBy != nil {
			v := true
			validPtr = &v
		} else if md.SignatureError != nil {
			v := false
			validPtr = &v
		}
		var errStr string
		if md.SignatureError != nil {
			errStr = md.SignatureError.Error()
		}
		sigs = append(sigs, SignatureInfo{
			KeyID:      hexID,
			Valid:      validPtr,
			SignerName: signerName,
			Error:      errStr,
		})
	}

	// The literal-data file name is chosen by the sender: never trust it as a path.
	var origName string
	if md.LiteralData != nil && md.LiteralData.FileName != "" && md.LiteralData.FileName != "_CONSOLE" {
		origName = fsutil.SanitizeFilename(md.LiteralData.FileName, "")
	}

	return DecryptOutcome{
		Data:             plain,
		Plaintext:        string(plain),
		OriginalFilename: origName,
		RecipientKeyIDs:  recIDs,
		UsedKeyID:        usedKeyID,
		IsSymmetric:      usedSym,
		Signatures:       sigs,
	}, nil
}

func SignCleartext(text string, signer StoredKey, pass string) (string, error) {
	ent, err := LoadEntityFromStoredKey(signer, true)
	if err != nil {
		return "", err
	}
	if err := DecryptEntity(ent, pass); err != nil {
		return "", err
	}
	var out bytes.Buffer
	w, err := clearsign.Encode(&out, ent.PrivateKey, nil)
	if err != nil {
		return "", err
	}
	if _, err := w.Write([]byte(text)); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return out.String(), nil
}

func VerifyCleartext(signedText string, keyring []StoredKey) (string, []SignatureInfo, error) {
	block, _ := clearsign.Decode([]byte(signedText))
	if block == nil {
		return "", nil, errors.New("invalid PGP clearsigned message")
	}
	var el openpgp.EntityList
	for _, k := range keyring {
		if ent, err := LoadEntityFromStoredKey(k, false); err == nil {
			el = append(el, ent)
		}
	}
	signer, err := openpgp.CheckDetachedSignature(el, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil)
	var sigs []SignatureInfo
	if err != nil {
		v := false
		sigs = append(sigs, SignatureInfo{Valid: &v, Error: err.Error()})
	} else {
		v := true
		kid := strings.ToUpper(signer.PrimaryKey.KeyIdString())
		sigs = append(sigs, SignatureInfo{KeyID: kid, Valid: &v, SignerName: firstIdentity(signer)})
	}
	return string(block.Plaintext), sigs, nil
}

func SignDetached(data []byte, signer StoredKey, pass string) (string, error) {
	ent, err := LoadEntityFromStoredKey(signer, true)
	if err != nil {
		return "", err
	}
	if err := DecryptEntity(ent, pass); err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&out, ent, bytes.NewReader(data), nil); err != nil {
		return "", err
	}
	return out.String(), nil
}

func VerifyDetached(data, sigBytes []byte, keyring []StoredKey) ([]SignatureInfo, error) {
	var el openpgp.EntityList
	for _, k := range keyring {
		if ent, err := LoadEntityFromStoredKey(k, false); err == nil {
			el = append(el, ent)
		}
	}
	var signer *openpgp.Entity
	var err error
	if bytes.Contains(sigBytes, []byte("-----BEGIN PGP SIGNATURE-----")) {
		signer, err = openpgp.CheckArmoredDetachedSignature(el, bytes.NewReader(data), bytes.NewReader(sigBytes), nil)
	} else {
		signer, err = openpgp.CheckDetachedSignature(el, bytes.NewReader(data), bytes.NewReader(sigBytes), nil)
	}
	if err != nil {
		v := false
		return []SignatureInfo{{Valid: &v, Error: err.Error()}}, nil
	}
	v := true
	return []SignatureInfo{{
		KeyID:      strings.ToUpper(signer.PrimaryKey.KeyIdString()),
		Valid:      &v,
		SignerName: firstIdentity(signer),
	}}, nil
}

func firstIdentity(e *openpgp.Entity) string {
	for k := range e.Identities {
		return k
	}
	return strings.ToUpper(e.PrimaryKey.KeyIdString())
}

func ComputeSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func IsPassphraseProtected(sk StoredKey) bool {
	if sk.PrivateKeyArmored == "" {
		return false
	}
	ent, err := LoadEntityFromStoredKey(sk, true)
	if err != nil || ent.PrivateKey == nil {
		return false
	}
	return ent.PrivateKey.Encrypted
}

func InspectEncryptedRecipients(rawInput []byte) (recipientKeyIDs []string, isSymmetric bool, err error) {
	var body io.Reader = bytes.NewReader(rawInput)
	trimmed := bytes.TrimSpace(rawInput)
	if bytes.Contains(trimmed, []byte("-----BEGIN PGP MESSAGE-----")) {
		blk, err := armor.Decode(bytes.NewReader(trimmed))
		if err != nil {
			return nil, false, err
		}
		body = blk.Body
	}
	pr := packet.NewReader(body)
	seen := map[string]bool{}
	hasSym := false
	for {
		pkt, err := pr.Next()
		if err != nil {
			break
		}
		switch p := pkt.(type) {
		case *packet.EncryptedKey:
			id := strings.ToUpper(fmt.Sprintf("%016X", p.KeyId))
			if !seen[id] {
				seen[id] = true
				recipientKeyIDs = append(recipientKeyIDs, id)
			}
		case *packet.SymmetricKeyEncrypted:
			hasSym = true
		case *packet.SymmetricallyEncrypted, *packet.AEADEncrypted:
			return recipientKeyIDs, hasSym && len(recipientKeyIDs) == 0, nil
		}
	}
	return recipientKeyIDs, hasSym && len(recipientKeyIDs) == 0, nil
}

func FindMatchingPrivateKeys(keyring []StoredKey, recipientKeyIDs []string) []StoredKey {
	if len(recipientKeyIDs) == 0 {
		return nil
	}
	wanted := map[string]bool{}
	for _, id := range recipientKeyIDs {
		wanted[strings.ToUpper(id)] = true
	}
	var matched []StoredKey
	for _, k := range keyring {
		if k.Kind != "keypair" || k.PrivateKeyArmored == "" {
			continue
		}
		if wanted[strings.ToUpper(k.ID)] {
			matched = append(matched, k)
			continue
		}
		ent, err := LoadEntityFromStoredKey(k, false)
		if err != nil {
			continue
		}
		for _, sub := range ent.Subkeys {
			if wanted[strings.ToUpper(sub.PublicKey.KeyIdString())] {
				matched = append(matched, k)
				break
			}
		}
	}
	return matched
}

var emailExtractRe = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)

func MatchEmailsFromText(keyring []StoredKey, text string) (matchedIDs []string, missingEmails []string) {
	rawMatches := emailExtractRe.FindAllString(text, -1)
	seenEmail := map[string]bool{}
	seenID := map[string]bool{}
	for _, em := range rawMatches {
		lower := strings.ToLower(em)
		if seenEmail[lower] {
			continue
		}
		seenEmail[lower] = true
		found := false
		for _, k := range keyring {
			if strings.ToLower(k.Email) == lower {
				found = true
				if !seenID[k.ID] {
					seenID[k.ID] = true
					matchedIDs = append(matchedIDs, k.ID)
				}
			} else {
				for _, uid := range k.UserIDs {
					if strings.Contains(strings.ToLower(uid), "<"+lower+">") || strings.ToLower(uid) == lower {
						found = true
						if !seenID[k.ID] {
							seenID[k.ID] = true
							matchedIDs = append(matchedIDs, k.ID)
						}
					}
				}
			}
		}
		if !found {
			missingEmails = append(missingEmails, lower)
		}
	}
	return matchedIDs, missingEmails
}

func DetectPgpArtifact(data []byte, filename string) string {
	sample := data
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	txt := string(sample)
	switch {
	case strings.Contains(txt, "-----BEGIN PGP PRIVATE KEY BLOCK-----"):
		return "pgp-private-key"
	case strings.Contains(txt, "-----BEGIN PGP PUBLIC KEY BLOCK-----"):
		return "pgp-public-key"
	case strings.Contains(txt, "-----BEGIN PGP SIGNED MESSAGE-----"):
		return "pgp-signed-message"
	case strings.Contains(txt, "-----BEGIN PGP SIGNATURE-----"):
		return "pgp-signature"
	case strings.Contains(txt, "-----BEGIN PGP MESSAGE-----"):
		return "pgp-message"
	}
	lower := strings.ToLower(filename)
	if strings.HasSuffix(lower, ".pgp") || strings.HasSuffix(lower, ".gpg") || strings.HasSuffix(lower, ".asc") {
		return "pgp-binary"
	}
	if strings.HasSuffix(lower, ".sig") {
		return "pgp-signature"
	}
	return "plain-file"
}

func ExportAllPublicKeys(keys []StoredKey) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, strings.TrimSpace(k.PublicKeyArmored))
	}
	return strings.Join(parts, "\n\n")
}

func PackZipFiles(entries []struct {
	Path string
	Data []byte
}) ([]byte, error) {
	return PackZipFilesWithProgress(entries, nil)
}

func sanitizeZipEntryPath(p string) string {
	clean := strings.ReplaceAll(p, "\\", "/")
	clean = strings.TrimLeft(clean, "/")
	parts := strings.Split(clean, "/")
	kept := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		kept = append(kept, fsutil.SanitizeFilename(seg, "item"))
	}
	return strings.Join(kept, "/")
}

func PackZipFilesWithProgress(entries []struct {
	Path string
	Data []byte
}, onProgress func(done, total int, current string)) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	total := len(entries)
	for i, e := range entries {
		safePath := sanitizeZipEntryPath(e.Path)
		if safePath == "" {
			continue
		}
		w, err := zw.Create(safePath)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(e.Data); err != nil {
			_ = zw.Close()
			return nil, err
		}
		if onProgress != nil {
			onProgress(i+1, total, safePath)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func StripPgpExtension(filename string) string {
	for _, ext := range []string{".pgp", ".gpg", ".asc", ".PGP", ".GPG", ".ASC"} {
		if strings.HasSuffix(filename, ext) {
			trimmed := strings.TrimSuffix(filename, ext)
			if trimmed != "" {
				return trimmed
			}
		}
	}
	return filename + ".decrypted"
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }
