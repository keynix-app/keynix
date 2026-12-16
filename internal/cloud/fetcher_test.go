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

	od1, err := NormalizeShareLink("https://1drv.ms/u/s!AbCdEf123")
	if err != nil || od1.Provider != "onedrive" {
		t.Fatalf("unexpected 1drv.ms norm: err=%v %+v", err, od1)
	}
	od2, err := NormalizeShareLink("https://contoso.sharepoint.com/:u:/s/finance/secret")
	if err != nil || od2.Provider != "onedrive" {
		t.Fatalf("unexpected sharepoint norm: err=%v %+v", err, od2)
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

func TestBrowseLocalWithRootsSharedMountAndPartnerKeys(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	nfsShare := filepath.Join(t.TempDir(), "nfs-finance-ro")
	teamKeys := filepath.Join(nfsShare, "_TEAM_KEYS")
	if err := os.MkdirAll(teamKeys, 0o755); err != nil {
		t.Fatal(err)
	}
	pubBlock := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: Test\n-----END PGP PUBLIC KEY BLOCK-----\n"
	if err := os.WriteFile(filepath.Join(nfsShare, "alice.pub.asc"), []byte(pubBlock), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(teamKeys, "bob.asc"), []byte(pubBlock), 0o644); err != nil {
		t.Fatal(err)
	}
	// Detached signature .sig.asc should NOT be flagged as partner key
	if err := os.WriteFile(filepath.Join(teamKeys, "doc.sig.asc"), []byte("-----BEGIN PGP SIGNATURE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	outsideDir := t.TempDir()
	escapeLink := filepath.Join(nfsShare, "escape")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatal(err)
	}

	// Without allowlist, browsing nfsShare must fail.
	if _, err := BrowseLocalWithRoots(nfsShare, nil); err == nil {
		t.Fatalf("expected BrowseLocalWithRoots without allowlist to reject external mount")
	}

	// With allowlist, browsing nfsShare succeeds, clamps parent at root, and detects partner keys.
	res, err := BrowseLocalWithRoots(nfsShare, []string{nfsShare})
	if err != nil {
		t.Fatalf("BrowseLocalWithRoots failed: %v", err)
	}
	if !res.IsSharedMount || res.MountRoot != nfsShare || res.ParentPath != "" {
		t.Fatalf("unexpected shared mount metadata: %+v", res)
	}
	if len(res.PartnerKeys) != 2 {
		t.Fatalf("expected 2 partner keys, got %d: %+v", len(res.PartnerKeys), res.PartnerKeys)
	}
	for _, it := range res.Items {
		if it.Name == "escape" {
			t.Fatalf("expected symlink %q to be excluded from BrowseLocalWithRoots items", it.Name)
		}
	}
	if _, err := BrowseLocalWithRoots(escapeLink, []string{nfsShare}); err == nil {
		t.Fatalf("expected symlink escaping shared mount root to be blocked")
	}

	fp1, err := ComputeDirFingerprint(nfsShare, []string{nfsShare})
	if err != nil || fp1 == "" {
		t.Fatalf("ComputeDirFingerprint failed: fp=%q err=%v", fp1, err)
	}
	if err := os.WriteFile(filepath.Join(nfsShare, "new-doc.txt.pgp"), []byte("new-cipher"), 0o644); err != nil {
		t.Fatal(err)
	}
	fp2, err := ComputeDirFingerprint(nfsShare, []string{nfsShare})
	if err != nil || fp2 == fp1 {
		t.Fatalf("expected fingerprint to change after adding file: fp1=%q fp2=%q err=%v", fp1, fp2, err)
	}
	if _, err := ComputeDirFingerprint(nfsShare, nil); err == nil {
		t.Fatalf("expected ComputeDirFingerprint without allowlist to reject external mount")
	}
}
