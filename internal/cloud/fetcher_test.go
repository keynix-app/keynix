package cloud

import (
	"net"
	"strings"
	"testing"
)

func TestNormalizeShareLink(t *testing.T) {
	gd, err := NormalizeShareLink("https://drive.google.com/file/d/1AbCdEfGhIj/view?usp=sharing")
	if err != nil {
		t.Fatalf("google drive normalize failed: %v", err)
	}
	if gd.Provider != "google-drive" || gd.FileID != "1AbCdEfGhIj" || !strings.Contains(gd.DownloadURL, "confirm=t") {
		t.Fatalf("unexpected google drive norm: %+v", gd)
	}

	db, err := NormalizeShareLink("https://www.dropbox.com/scl/fi/123/secret.pgp?rlkey=abc&dl=0")
	if err != nil {
		t.Fatalf("dropbox normalize failed: %v", err)
	}
	if db.Provider != "dropbox" || !strings.Contains(db.DownloadURL, "dl=1") {
		t.Fatalf("unexpected dropbox norm: %+v", db)
	}

	gh, err := NormalizeShareLink("https://github.com/org/repo/blob/main/pub.asc")
	if err != nil {
		t.Fatalf("github normalize failed: %v", err)
	}
	if gh.DownloadURL != "https://raw.githubusercontent.com/org/repo/main/pub.asc" {
		t.Fatalf("unexpected github norm: %+v", gh)
	}
}

func TestSSRFPrivateIPGuard(t *testing.T) {
	for _, ipStr := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254", "::1"} {
		if !IsPrivateIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected %s to be treated as private IP", ipStr)
		}
	}
	if IsPrivateIP(net.ParseIP("8.8.8.8")) {
		t.Fatalf("expected 8.8.8.8 to be public")
	}
	if _, err := AssertSafeRemoteURL("http://127.0.0.1:8080/secret"); err == nil {
		t.Fatalf("expected localhost IP URL to be rejected")
	}
}
