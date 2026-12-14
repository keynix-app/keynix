package hwkey

import (
	"bytes"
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
}
