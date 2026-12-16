package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mockCustomBackend struct{}

func (m *mockCustomBackend) Descriptor() BackendDescriptor {
	return BackendDescriptor{ID: "mock-s3", DisplayName: "Mock S3", AuthKind: "token", Order: 99}
}
func (m *mockCustomBackend) List(context.Context, BackendAuth, string, string) ([]CloudFileEntry, error) {
	return nil, nil
}
func (m *mockCustomBackend) Download(context.Context, BackendAuth, CloudFileEntry) ([]byte, error) {
	return nil, nil
}
func (m *mockCustomBackend) Upload(context.Context, BackendAuth, string, []byte, string, string) (string, error) {
	return "ok", nil
}
func (m *mockCustomBackend) Share(context.Context, BackendAuth, CloudFileEntry) (string, error) {
	return "https://example.invalid/ok", nil
}

func TestStorageBackendRegistry(t *testing.T) {
	list := ListBackends()
	if len(list) < 2 {
		t.Fatalf("expected built-in google & dropbox backends, got %d", len(list))
	}
	if _, ok := GetBackend("google"); !ok {
		t.Fatalf("expected google backend registered")
	}
	if b, ok := GetBackend("google-drive"); !ok || b.Descriptor().ID != "google" {
		t.Fatalf("expected google-drive legacy alias to resolve to google backend")
	}
	if _, ok := GetBackend("dropbox"); !ok {
		t.Fatalf("expected dropbox backend registered")
	}

	RegisterBackend(&mockCustomBackend{})
	defer func() {
		backendsMu.Lock()
		delete(backends, "mock-s3")
		backendsMu.Unlock()
	}()
	if b, ok := GetBackend("mock-s3"); !ok || b.Descriptor().DisplayName != "Mock S3" {
		t.Fatalf("expected dynamically registered backend to be retrievable")
	}

	norm, u, err := buildOAuthAuthURL("google", "cid-1", "http://127.0.0.1:9999/cb", "st", "ch")
	if err != nil || norm != "google" || !strings.Contains(u, "accounts.google.com") {
		t.Fatalf("expected google OAuth URL, got norm=%q err=%v url=%q", norm, err, u)
	}
	norm2, _, err := buildOAuthAuthURL("google-drive", "cid-1", "http://127.0.0.1:9999/cb", "st", "ch")
	if err != nil || norm2 != "google" {
		t.Fatalf("expected google-drive alias to normalize to google, got %q err=%v", norm2, err)
	}
	if _, _, err := buildOAuthAuthURL("unknown", "cid-1", "http://127.0.0.1:9999/cb", "st", "ch"); err == nil {
		t.Fatalf("expected unsupported provider error")
	}
}

func TestOAuthDriveFileScopeAndTokenRefresh(t *testing.T) {
	_, fullURL, err := buildOAuthAuthURLWithScope("google", "cid-1", "http://127.0.0.1:9999/cb", "st", "ch", "")
	if err != nil || !strings.Contains(fullURL, "auth%2Fdrive") || strings.Contains(fullURL, "drive.file") {
		t.Fatalf("expected default drive scope, got err=%v url=%q", err, fullURL)
	}
	_, minURL, err := buildOAuthAuthURLWithScope("google", "cid-1", "http://127.0.0.1:9999/cb", "st", "ch", "drive.file")
	if err != nil || !strings.Contains(minURL, "drive.file") {
		t.Fatalf("expected drive.file scope, got err=%v url=%q", err, minURL)
	}
	_, roURL, err := buildOAuthAuthURLWithScope("google", "cid-1", "http://127.0.0.1:9999/cb", "st", "ch", "drive.readonly")
	if err != nil || !strings.Contains(roURL, "drive.readonly") {
		t.Fatalf("expected drive.readonly scope, got err=%v url=%q", err, roURL)
	}
	odProv, odURL, err := buildOAuthAuthURLWithScope("onedrive", "ms-cid", "http://127.0.0.1:9999/cb", "st", "ch", "Files.Read.All")
	if err != nil || odProv != "onedrive" || !strings.Contains(odURL, "Files.Read.All") {
		t.Fatalf("expected onedrive Files.Read.All scope, got prov=%q err=%v url=%q", odProv, err, odURL)
	}

	var gotGrant, gotRefresh string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		gotGrant = r.FormValue("grant_type")
		gotRefresh = r.FormValue("refresh_token")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "new-access-tok",
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	}))
	defer srv.Close()

	origURL := googleTokenURL
	googleTokenURL = srv.URL
	defer func() { googleTokenURL = origURL }()

	var persisted BackendAuth
	auth := BackendAuth{
		Provider:     "google",
		AccessToken:  "old-tok",
		RefreshToken: "keep-refresh",
		ClientID:     "cid-1",
		ExpiresAt:    time.Now().Unix() - 10,
	}
	fresh, err := EnsureValidAuth(context.Background(), auth, func(updated BackendAuth) {
		persisted = updated
	})
	if err != nil {
		t.Fatalf("EnsureValidAuth failed: %v", err)
	}
	if gotGrant != "refresh_token" || gotRefresh != "keep-refresh" {
		t.Fatalf("unexpected OAuth form: grant=%q refresh=%q", gotGrant, gotRefresh)
	}
	if fresh.AccessToken != "new-access-tok" || fresh.RefreshToken != "keep-refresh" {
		t.Fatalf("expected refreshed access token and preserved refresh token, got %+v", fresh)
	}
	if persisted.AccessToken != "new-access-tok" || persisted.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("expected persisted auth with new expiry, got %+v", persisted)
	}
}
