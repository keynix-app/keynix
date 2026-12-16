package hwkey

import (
	"bytes"
	"os"
	"testing"
)

func TestCombineMasterAndHardwareKeyAndRecoveryFormat(t *testing.T) {
	pwKey := bytes.Repeat([]byte{0x11}, 32)
	hwA := bytes.Repeat([]byte{0x22}, 32)
	hwB := bytes.Repeat([]byte{0x33}, 32)

	k1, err := CombineMasterAndHardwareKey(pwKey, hwA)
	if err != nil {
		t.Fatalf("CombineMasterAndHardwareKey failed: %v", err)
	}
	k2, err := CombineMasterAndHardwareKey(pwKey, hwA)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("expected deterministic HKDF output")
	}
	k3, err := CombineMasterAndHardwareKey(pwKey, hwB)
	if err != nil || bytes.Equal(k1, k3) {
		t.Fatalf("different hardware secret must produce distinct KEK")
	}

	rec, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey failed: %v", err)
	}
	norm, err := NormalizeRecoveryKey("  " + rec + " ")
	if err != nil {
		t.Fatalf("NormalizeRecoveryKey(%q) failed: %v", rec, err)
	}
	if len(norm) != 35 {
		t.Fatalf("expected normalized len 35, got %d", len(norm))
	}

	if _, err := CombineMasterAndHardwareKey([]byte("short"), hwA); err == nil {
		t.Fatalf("expected error on invalid argonKey length")
	}
	if _, err := CombineMasterAndHardwareKey(pwKey, []byte("short")); err == nil {
		t.Fatalf("expected error on invalid hwSecret length")
	}
	if _, err := NormalizeRecoveryKey("BAD-1234"); err == nil {
		t.Fatalf("expected error on invalid recovery key format")
	}
	lowerNoHyphens := "  " + rec[0:3] + " " + rec[4:] + " "
	norm2, err := NormalizeRecoveryKey(lowerNoHyphens)
	if err != nil || norm2 != norm {
		t.Fatalf("expected NormalizeRecoveryKey to handle spaces cleanly, err=%v got=%q want=%q", err, norm2, norm)
	}

	d1 := DeviceInfo{Product: "YubiKey 5C NFC", Manufacturer: "Yubico"}
	if got := d1.DisplayName(); got != "Yubico YubiKey 5C NFC" {
		t.Fatalf("unexpected DisplayName: %q", got)
	}
	d2 := DeviceInfo{Product: "Yubico Security Key", Manufacturer: "Yubico"}
	if got := d2.DisplayName(); got != "Yubico Security Key" {
		t.Fatalf("expected manufacturer not duplicated: %q", got)
	}
	d3 := DeviceInfo{}
	if got := d3.DisplayName(); got != "FIDO2 Security Key" {
		t.Fatalf("unexpected default DisplayName: %q", got)
	}
}

func TestHardwareFIDO2EnumerateAndOptionalRoundTrip(t *testing.T) {
	if os.Getenv("KEYNIX_TEST_FIDO2") != "1" && os.Getenv("KEYNIX_TEST_FIDO2_ROUNDTRIP") != "1" {
		t.Skip("set KEYNIX_TEST_FIDO2=1 (or KEYNIX_TEST_FIDO2_ROUNDTRIP=1 with KEYNIX_TEST_FIDO2_PIN) to run live USB FIDO2 tests")
	}

	devs, err := EnumerateDevices()
	if err != nil {
		t.Fatalf("EnumerateDevices failed: %v", err)
	}
	if len(devs) == 0 {
		t.Fatalf("no USB FIDO2 devices detected")
	}
	for _, d := range devs {
		t.Logf("Detected FIDO2 device: path=%s name=%q vid=0x%04x pid=0x%04x hmacSecret=%v hasPIN=%v supportsUV=%v",
			d.Path, d.DisplayName(), d.VendorID, d.ProductID, d.SupportsHMACSecret, d.HasPIN, d.SupportsUV)
	}

	if os.Getenv("KEYNIX_TEST_FIDO2_ROUNDTRIP") != "1" {
		return
	}
	var target DeviceInfo
	found := false
	for _, d := range devs {
		if d.SupportsHMACSecret {
			target = d
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no detected FIDO2 device supports hmac-secret")
	}

	pin := os.Getenv("KEYNIX_TEST_FIDO2_PIN")
	t.Logf("Enrolling non-resident hmac-secret credential on %s (%s) — touch key when it blinks...", target.DisplayName(), target.Path)
	enrolled, err := EnrollHMACSecret(target.Path, DefaultRPID, "Keynix Live Test", pin)
	if err != nil {
		t.Fatalf("EnrollHMACSecret failed: %v", err)
	}
	if len(enrolled.CredentialID) == 0 || len(enrolled.Salt) != 32 || len(enrolled.Secret) != 32 {
		t.Fatalf("unexpected enrolled lengths: cred=%d salt=%d secret=%d", len(enrolled.CredentialID), len(enrolled.Salt), len(enrolled.Secret))
	}

	t.Logf("Deriving hmac-secret from %s — touch key again if prompted...", target.DisplayName())
	derived, err := DeriveHMACSecret(target.Path, DefaultRPID, enrolled.CredentialID, enrolled.Salt, pin)
	if err != nil {
		t.Fatalf("DeriveHMACSecret failed: %v", err)
	}
	if !bytes.Equal(enrolled.Secret, derived) {
		t.Fatalf("hmac-secret mismatch between enroll and derive")
	}
	t.Logf("PASS: FIDO2 hmac-secret enroll + derive verified (%d-byte deterministic secret)", len(derived))
}
