package cloud

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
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
	for _, blocked := range []string{
		"http://localhost./secret",
		"https://sub.localhost/secret",
		"https://printer.local/secret",
		"https://metadata.internal/secret",
		"http://100.64.0.1/secret",
	} {
		if _, err := AssertSafeRemoteURL(blocked); err == nil {
			t.Fatalf("expected %s to be blocked", blocked)
		}
	}

	client := safeHTTPClient()
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1/internal", nil)
	req.Header.Set("Authorization", "Bearer secret")
	if err := client.CheckRedirect(req, []*http.Request{req}); err == nil {
		t.Fatalf("expected redirect to loopback to be blocked")
	}
	tooMany, _ := http.NewRequest(http.MethodGet, "https://8.8.8.8/next", nil)
	if err := client.CheckRedirect(tooMany, make([]*http.Request, 5)); err == nil {
		t.Fatalf("expected >5 redirects to be rejected")
	}
}

func TestShredLocalFileRejectsSymlinks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	target := filepath.Join(home, "important.txt")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ShredLocalFile(link); err == nil {
		t.Fatalf("expected ShredLocalFile to reject symlinks")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "keep me" {
		t.Fatalf("symlink target was modified or removed: err=%v data=%q", err, string(data))
	}
}
