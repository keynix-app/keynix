package hwkey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/ldclabs/cose/key"
	"github.com/mohammadv184/go-fido2"
	"github.com/mohammadv184/go-fido2/protocol/ctap2"
	"github.com/mohammadv184/go-fido2/protocol/webauthn"
	"golang.org/x/crypto/hkdf"
)

const DefaultRPID = "org.keynix.desktop"

// DeviceInfo describes a connected USB FIDO2 authenticator.
type DeviceInfo struct {
	Path               string `json:"path"`
	VendorID           uint16 `json:"vendorId"`
	ProductID          uint16 `json:"productId"`
	SerialNumber       string `json:"serialNumber"`
	Manufacturer       string `json:"manufacturer"`
	Product            string `json:"product"`
	SupportsHMACSecret bool   `json:"supportsHmacSecret"`
	HasPIN             bool   `json:"hasPin"`
	SupportsUV         bool   `json:"supportsUv"`
}

// DisplayName formats a human-friendly device label.
func (d DeviceInfo) DisplayName() string {
	name := strings.TrimSpace(d.Product)
	if name == "" {
		name = "FIDO2 Security Key"
	}
	if mfg := strings.TrimSpace(d.Manufacturer); mfg != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(mfg)) {
		name = mfg + " " + name
	}
	return name
}

// EnrolledCredential captures a newly registered FIDO2 credential bound to hmac-secret.
type EnrolledCredential struct {
	RPID         string
	Label        string
	CredentialID []byte
	Salt         []byte
	Secret       []byte
}

// EnumerateDevices lists connected USB FIDO2 devices and inspects CTAP2 capabilities.
func EnumerateDevices() ([]DeviceInfo, error) {
	descs, err := fido2.Enumerate()
	if err != nil {
		return nil, err
	}
	out := make([]DeviceInfo, 0, len(descs))
	for _, desc := range descs {
		info := DeviceInfo{
			Path:         desc.Path,
			VendorID:     desc.VendorID,
			ProductID:    desc.ProductID,
			SerialNumber: desc.SerialNumber,
			Manufacturer: desc.Manufacturer,
			Product:      desc.Product,
		}
		if dev, oErr := fido2.Open(desc); oErr == nil {
			if ci := dev.Info(); ci != nil {
				info.SupportsHMACSecret = slices.Contains(ci.Extensions, webauthn.ExtensionIdentifierHMACSecret)
				info.HasPIN = ci.Options[ctap2.OptionClientPIN]
				info.SupportsUV = ci.Options[ctap2.OptionUserVerification]
			}
			_ = dev.Close()
		}
		out = append(out, info)
	}
	return out, nil
}

func acquireAuthToken(dev *fido2.Device, perm ctap2.Permission, rpID, pin string, forMakeCred bool) ([]byte, error) {
	ci := dev.Info()
	if ci == nil {
		return nil, errors.New("missing authenticator GetInfo")
	}
	uvNotReq := ci.Options[ctap2.OptionMakeCredentialUvNotRequired]
	hasPIN := ci.Options[ctap2.OptionClientPIN]
	hasUV := ci.Options[ctap2.OptionUserVerification]

	if pin != "" {
		if !hasPIN {
			return nil, errors.New("authenticator does not have a PIN configured")
		}
		return dev.GetPinUvAuthTokenUsingPIN(pin, perm, rpID)
	}
	if hasUV {
		return dev.GetPinUvAuthTokenUsingUV(perm, rpID)
	}
	if forMakeCred && !uvNotReq && hasPIN {
		return nil, errors.New("FIDO2 PIN required by this device")
	}
	if hasPIN && !uvNotReq {
		return nil, errors.New("FIDO2 PIN required by this device")
	}
	return nil, nil
}

// EnrollHMACSecret registers a credential with hmac-secret enabled and derives its initial 32-byte key.
// The user may need to touch the FIDO2 device during registration and derivation.
func EnrollHMACSecret(devicePath, rpID, label, pin string) (*EnrolledCredential, error) {
	if rpID == "" {
		rpID = DefaultRPID
	}
	if label == "" {
		label = "FIDO2 Security Key"
	}
	dev, desc, err := openTargetDevice(devicePath)
	if err != nil {
		return nil, err
	}
	defer dev.Close()

	ci := dev.Info()
	if ci == nil || !slices.Contains(ci.Extensions, webauthn.ExtensionIdentifierHMACSecret) {
		return nil, fmt.Errorf("device %q does not support CTAP2 hmac-secret", desc.Product)
	}

	clientDataHash := make([]byte, 32)
	userID := make([]byte, 16)
	salt := make([]byte, 32)
	if _, err := rand.Read(clientDataHash); err != nil {
		return nil, err
	}
	if _, err := rand.Read(userID); err != nil {
		return nil, err
	}
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	pinToken, err := acquireAuthToken(dev, ctap2.PermissionMakeCredential, rpID, pin, true)
	if err != nil {
		return nil, err
	}

	resp, err := dev.MakeCredential(
		pinToken,
		clientDataHash,
		webauthn.PublicKeyCredentialRpEntity{ID: rpID, Name: "Keynix"},
		webauthn.PublicKeyCredentialUserEntity{ID: userID, Name: "keynix-vault", DisplayName: label},
		[]webauthn.PublicKeyCredentialParameters{
			{Type: webauthn.PublicKeyCredentialTypePublicKey, Algorithm: key.Alg(-7)}, // ES256
			{Type: webauthn.PublicKeyCredentialTypePublicKey, Algorithm: key.Alg(-8)}, // EdDSA
		},
		nil,
		&webauthn.CreateAuthenticationExtensionsClientInputs{
			CreateHMACSecretInputs: &webauthn.CreateHMACSecretInputs{HMACCreateSecret: true},
		},
		map[ctap2.Option]bool{
			ctap2.OptionResidentKeys: false,
		},
		0,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("FIDO2 registration failed: %w", err)
	}
	if resp.AuthData == nil || resp.AuthData.AttestedCredentialData == nil {
		return nil, errors.New("FIDO2 device did not return attested credential ID")
	}
	if resp.ExtensionOutputs == nil || resp.ExtensionOutputs.CreateHMACSecretOutputs == nil || !resp.ExtensionOutputs.HMACCreateSecret {
		return nil, errors.New("FIDO2 device refused hmac-secret extension")
	}

	credID := resp.AuthData.AttestedCredentialData.CredentialID
	secret, err := deriveFromOpenedDevice(dev, rpID, credID, salt, pin)
	if err != nil {
		return nil, fmt.Errorf("deriving initial hmac-secret failed: %w", err)
	}
	return &EnrolledCredential{
		RPID:         rpID,
		Label:        desc.Product,
		CredentialID: credID,
		Salt:         salt,
		Secret:       secret,
	}, nil
}

// DeriveHMACSecret probes plugged-in FIDO2 devices matching credID and derives the 32-byte hmac-secret output.
func DeriveHMACSecret(devicePath, rpID string, credID, salt []byte, pin string) ([]byte, error) {
	if rpID == "" {
		rpID = DefaultRPID
	}
	if len(credID) == 0 || len(salt) != 32 {
		return nil, errors.New("invalid FIDO2 credential ID or 32-byte salt")
	}
	if devicePath != "" {
		dev, _, err := openTargetDevice(devicePath)
		if err != nil {
			return nil, err
		}
		defer dev.Close()
		return deriveFromOpenedDevice(dev, rpID, credID, salt, pin)
	}

	descs, err := fido2.Enumerate()
	if err != nil {
		return nil, err
	}
	if len(descs) == 0 {
		return nil, errors.New("no FIDO2 USB security key detected")
	}
	var lastErr error
	for _, d := range descs {
		dev, oErr := fido2.Open(d)
		if oErr != nil {
			lastErr = oErr
			continue
		}
		sec, gErr := deriveFromOpenedDevice(dev, rpID, credID, salt, pin)
		_ = dev.Close()
		if gErr == nil {
			return sec, nil
		}
		lastErr = gErr
	}
	if lastErr == nil {
		lastErr = errors.New("matching FIDO2 security key not found")
	}
	return nil, lastErr
}

func deriveFromOpenedDevice(dev *fido2.Device, rpID string, credID, salt []byte, pin string) ([]byte, error) {
	pinToken, err := acquireAuthToken(dev, ctap2.PermissionGetAssertion, rpID, pin, false)
	if err != nil {
		return nil, err
	}
	clientDataHash := make([]byte, 32)
	if _, err := rand.Read(clientDataHash); err != nil {
		return nil, err
	}
	allowList := []webauthn.PublicKeyCredentialDescriptor{
		{Type: webauthn.PublicKeyCredentialTypePublicKey, ID: credID},
	}
	ext := &webauthn.GetAuthenticationExtensionsClientInputs{
		GetHMACSecretInputs: &webauthn.GetHMACSecretInputs{
			HMACGetSecret: webauthn.HMACGetSecretInput{Salt1: salt},
		},
	}
	for resp, err := range dev.GetAssertion(pinToken, rpID, clientDataHash, allowList, ext, nil) {
		if err != nil {
			return nil, err
		}
		if resp != nil && resp.ExtensionOutputs != nil && resp.ExtensionOutputs.GetHMACSecretOutputs != nil && len(resp.ExtensionOutputs.HMACGetSecret.Output1) == 32 {
			return resp.ExtensionOutputs.HMACGetSecret.Output1, nil
		}
	}
	return nil, errors.New("FIDO2 device did not return hmac-secret output")
}

func openTargetDevice(devicePath string) (*fido2.Device, fido2.DeviceDescriptor, error) {
	descs, err := fido2.Enumerate()
	if err != nil {
		return nil, fido2.DeviceDescriptor{}, err
	}
	if len(descs) == 0 {
		return nil, fido2.DeviceDescriptor{}, errors.New("no FIDO2 USB security key detected — plug in your YubiKey/Nitrokey")
	}
	if devicePath == "" {
		dev, err := fido2.Open(descs[0])
		return dev, descs[0], err
	}
	for _, d := range descs {
		if d.Path == devicePath {
			dev, err := fido2.Open(d)
			return dev, d, err
		}
	}
	return nil, fido2.DeviceDescriptor{}, fmt.Errorf("FIDO2 device %q not found", devicePath)
}

// CombineMasterAndHardwareKey mixes an Argon2id password key with a 32-byte FIDO2 hmac-secret via HKDF-SHA256.
func CombineMasterAndHardwareKey(argonKey, hwSecret []byte) ([]byte, error) {
	if len(argonKey) != 32 || len(hwSecret) != 32 {
		return nil, errors.New("both password key and hardware secret must be 32 bytes")
	}
	ikm := append(append([]byte(nil), argonKey...), hwSecret...)
	defer clear(ikm)
	r := hkdf.New(sha256.New, ikm, []byte("keynix-vault-2fa-v2"), []byte("aes256gcm-dek-wrap"))
	out := make([]byte, 32)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GenerateRecoveryKey creates a 160-bit random backup key formatted as KNX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.
func GenerateRecoveryKey() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	clear(raw)
	var groups []string
	groups = append(groups, "KNX")
	for i := 0; i < len(enc); i += 4 {
		end := i + 4
		if end > len(enc) {
			end = len(enc)
		}
		groups = append(groups, enc[i:end])
	}
	return strings.Join(groups, "-"), nil
}

// NormalizeRecoveryKey canonicalizes user-entered recovery codes (case-insensitive, hyphens/spaces optional).
func NormalizeRecoveryKey(input string) (string, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(input))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if !strings.HasPrefix(cleaned, "KNX") || len(cleaned) != 35 {
		return "", errors.New("invalid Keynix recovery key format (expected KNX-XXXX-...)")
	}
	return cleaned, nil
}
