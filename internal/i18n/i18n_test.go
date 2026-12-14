package i18n

import (
	"errors"
	"fmt"
	"testing"
)

func TestNormalizeAndDetect(t *testing.T) {
	if Normalize("vi_VN.UTF-8") != "vi" || Normalize("en-US") != "en" || Normalize("fr") != "en" {
		t.Fatal("Normalize mismatch")
	}
	t.Setenv("KEYNIX_LANG", "vi")
	if Detect() != "vi" {
		t.Fatal("KEYNIX_LANG should win")
	}
}

func TestLocalizeError(t *testing.T) {
	wrapped := fmt.Errorf("FIDO2 registration failed: %w", errors.New("FIDO2 PIN required by this device"))
	if got := LocalizeError(wrapped, "vi"); got != "FIDO2 registration failed: Thiết bị này yêu cầu PIN FIDO2" {
		t.Fatalf("got %q", got)
	}
	if got := LocalizeError(errors.New("master password must be at least 10 characters"), "vi"); got != "Master Password phải có ít nhất 10 ký tự" {
		t.Fatalf("got %q", got)
	}
	if got := LocalizeError(errors.New("vault is locked"), "en"); got != "vault is locked" {
		t.Fatalf("en should pass through, got %q", got)
	}
}
