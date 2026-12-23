package version

import (
	"strings"
	"testing"
)

func TestVersionEmbedded(t *testing.T) {
	if Version == "" {
		t.Fatal("Version is empty; expected embedded VERSION fallback or -ldflags override")
	}
	if strings.ContainsAny(Version, " \t\r\n") {
		t.Fatalf("Version contains whitespace: %q", Version)
	}
	if !strings.HasPrefix(String(), Version) {
		t.Fatalf("String() = %q does not start with Version %q", String(), Version)
	}
}
