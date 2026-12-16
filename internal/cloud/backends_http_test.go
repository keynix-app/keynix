package cloud

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func jsonResponse(status int, body any) *http.Response {
	var raw string
	switch v := body.(type) {
	case string:
		raw = v
	default:
		b, _ := json.Marshal(v)
		raw = string(b)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(raw)),
	}
}

func withMockCloudTransport(t *testing.T, fn roundTripFunc) {
	t.Helper()
	prev := cloudHTTPTransport
	cloudHTTPTransport = fn
	t.Cleanup(func() {
		cloudHTTPTransport = prev
	})
}

func TestGoogleAndDropboxBackendsMockHTTP(t *testing.T) {
	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer tok-123" && r.URL.Host != "keys.openpgp.org" {
			return jsonResponse(http.StatusUnauthorized, map[string]any{"error": map[string]string{"message": "missing bearer"}}), nil
		}
		switch {
		case r.URL.Host == "www.googleapis.com" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/drive/v3/files"):
			return jsonResponse(http.StatusOK, map[string]any{
				"files": []map[string]any{
					{"id": "gd1", "name": "secret.pgp", "mimeType": "application/octet-stream", "size": "42", "webViewLink": "https://drive.google.com/file/d/gd1/view"},
				},
			}), nil
		case r.URL.Host == "www.googleapis.com" && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/files/gd1"):
			return jsonResponse(http.StatusOK, "ciphertext-gd"), nil
		case r.URL.Host == "www.googleapis.com" && r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/upload/drive/v3/files"):
			return jsonResponse(http.StatusOK, map[string]string{"id": "gd-new"}), nil
		case r.URL.Host == "www.googleapis.com" && r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/upload/drive/v3/files/gd1"):
			return jsonResponse(http.StatusOK, map[string]string{"id": "gd1"}), nil
		case r.URL.Host == "www.googleapis.com" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/permissions"):
			return jsonResponse(http.StatusOK, map[string]string{"id": "perm1"}), nil

		case r.URL.Host == "api.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/files/list_folder"):
			return jsonResponse(http.StatusOK, map[string]any{
				"entries": []map[string]any{
					{".tag": "file", "id": "db1", "name": "note.asc", "path_display": "/note.asc", "size": 12},
				},
			}), nil
		case r.URL.Host == "content.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/files/download"):
			return jsonResponse(http.StatusOK, "ciphertext-db"), nil
		case r.URL.Host == "content.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/files/upload"):
			return jsonResponse(http.StatusOK, map[string]string{"path_display": "/uploaded.pgp"}), nil
		case r.URL.Host == "api.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/sharing/create_shared_link_with_settings"):
			return jsonResponse(http.StatusConflict, map[string]string{"error_summary": "shared_link_already_exists"}), nil
		case r.URL.Host == "api.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/sharing/list_shared_links"):
			return jsonResponse(http.StatusOK, map[string]any{
				"links": []map[string]string{{"url": "https://www.dropbox.com/s/abc/note.asc?dl=0"}},
			}), nil

		case r.URL.Host == "keys.openpgp.org" && strings.HasPrefix(r.URL.Path, "/vks/v1/by-email/"):
			return jsonResponse(http.StatusOK, "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmock\n-----END PGP PUBLIC KEY BLOCK-----"), nil
		case r.URL.Host == "keys.openpgp.org" && r.URL.Path == "/vks/v1/upload":
			return jsonResponse(http.StatusOK, map[string]any{"key_fpr": "ABCDEF"}), nil
		default:
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "unexpected mock endpoint"}), nil
		}
	})

	ctx := context.Background()
	auth := BackendAuth{AccessToken: "tok-123"}

	gd, ok := GetBackend("google")
	if !ok {
		t.Fatal("missing google backend")
	}
	files, err := gd.List(ctx, auth, "", "")
	if err != nil || len(files) != 1 || files[0].ID != "gd1" {
		t.Fatalf("Google List failed: err=%v files=%+v", err, files)
	}
	raw, err := gd.Download(ctx, auth, files[0])
	if err != nil || string(raw) != "ciphertext-gd" {
		t.Fatalf("Google Download failed: err=%v raw=%q", err, string(raw))
	}
	if upID, err := gd.Upload(ctx, auth, "out.pgp", []byte("enc"), "", ""); err != nil || upID != "gd-new" {
		t.Fatalf("Google Upload create failed: err=%v upID=%q", err, upID)
	}
	if upID, err := gd.Upload(ctx, auth, "secret.pgp", []byte("enc2"), "", "gd1"); err != nil || upID != "gd1" {
		t.Fatalf("Google Upload patch failed: err=%v upID=%q", err, upID)
	}
	if shareURL, err := gd.Share(ctx, auth, files[0]); err != nil || !strings.Contains(shareURL, "gd1") {
		t.Fatalf("Google Share failed: err=%v url=%q", err, shareURL)
	}
	if _, err := gd.List(ctx, BackendAuth{AccessToken: "bad"}, "", ""); err == nil {
		t.Fatalf("expected error on 401 unauthorized")
	}

	db, ok := GetBackend("dropbox")
	if !ok {
		t.Fatal("missing dropbox backend")
	}
	dbFiles, err := db.List(ctx, auth, "/", "")
	if err != nil || len(dbFiles) != 1 || dbFiles[0].Path != "/note.asc" {
		t.Fatalf("Dropbox List failed: err=%v files=%+v", err, dbFiles)
	}
	dbRaw, err := db.Download(ctx, auth, dbFiles[0])
	if err != nil || string(dbRaw) != "ciphertext-db" {
		t.Fatalf("Dropbox Download failed: err=%v raw=%q", err, string(dbRaw))
	}
	if upPath, err := db.Upload(ctx, auth, "uploaded.pgp", []byte("enc3"), "", ""); err != nil || upPath != "/uploaded.pgp" {
		t.Fatalf("Dropbox Upload failed: err=%v path=%q", err, upPath)
	}
	if dbShare, err := db.Share(ctx, auth, dbFiles[0]); err != nil || !strings.Contains(dbShare, "dropbox.com") {
		t.Fatalf("Dropbox Share fallback failed: err=%v url=%q", err, dbShare)
	}

	keyText, err := LookupKeyserver(ctx, "alice@example.com")
	if err != nil || !strings.Contains(keyText, "PGP PUBLIC KEY") {
		t.Fatalf("LookupKeyserver failed: err=%v text=%q", err, keyText)
	}
	upRes, err := UploadKeyserver(ctx, keyText)
	if err != nil || upRes["key_fpr"] != "ABCDEF" {
		t.Fatalf("UploadKeyserver failed: err=%v res=%+v", err, upRes)
	}
}

func TestCloudDownloadSizeCapAndShareFailure(t *testing.T) {
	prevCap := maxCloudDownloadBytes
	maxCloudDownloadBytes = 16
	t.Cleanup(func() { maxCloudDownloadBytes = prevCap })

	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "www.googleapis.com" && strings.Contains(r.URL.Path, "/files/big"):
			return jsonResponse(http.StatusOK, strings.Repeat("A", 32)), nil
		case r.URL.Host == "content.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/files/download"):
			return jsonResponse(http.StatusOK, strings.Repeat("B", 32)), nil
		case r.URL.Host == "www.googleapis.com" && strings.HasSuffix(r.URL.Path, "/permissions"):
			return jsonResponse(http.StatusForbidden, map[string]any{"error": map[string]string{"message": "insufficientFilePermissions"}}), nil
		default:
			return jsonResponse(http.StatusNotFound, "not found"), nil
		}
	})

	ctx := context.Background()
	if _, err := DownloadGoogleDriveFile(ctx, "tok", "big"); err == nil {
		t.Fatalf("expected error when Google Drive download exceeds maxCloudDownloadBytes")
	}
	if _, err := DownloadDropboxFile(ctx, "tok", "/big.pgp"); err == nil {
		t.Fatalf("expected error when Dropbox download exceeds maxCloudDownloadBytes")
	}
	if _, err := ShareGoogleDriveFile(ctx, "tok", "gd1"); err == nil || !strings.Contains(err.Error(), "insufficientFilePermissions") {
		t.Fatalf("expected ShareGoogleDriveFile to return API error on 403, got %v", err)
	}
}

func TestStreamingUploadGoogleAndDropbox(t *testing.T) {
	var gdBody, dbBody string
	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		switch {
		case r.URL.Host == "www.googleapis.com" && r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/upload/drive/v3/files"):
			gdBody = string(raw)
			return jsonResponse(http.StatusOK, map[string]string{"id": "gd-stream-1"}), nil
		case r.URL.Host == "content.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/files/upload"):
			dbBody = string(raw)
			return jsonResponse(http.StatusOK, map[string]string{"path_display": "/streamed.pgp"}), nil
		default:
			return jsonResponse(http.StatusNotFound, "not found"), nil
		}
	})

	ctx := context.Background()
	auth := BackendAuth{AccessToken: "tok-stream"}

	gd, _ := GetBackend("google")
	gdStream, ok := gd.(StreamingStorageBackend)
	if !ok {
		t.Fatal("expected google backend to implement StreamingStorageBackend")
	}
	id, err := gdStream.UploadStream(ctx, auth, "streamed.pgp", strings.NewReader("stream-gd-payload"), -1, "", "")
	if err != nil || id != "gd-stream-1" || !strings.Contains(gdBody, "stream-gd-payload") {
		t.Fatalf("Google UploadStream failed: id=%q err=%v body=%q", id, err, gdBody)
	}

	db, _ := GetBackend("dropbox")
	dbStream, ok := db.(StreamingStorageBackend)
	if !ok {
		t.Fatal("expected dropbox backend to implement StreamingStorageBackend")
	}
	p, err := dbStream.UploadStream(ctx, auth, "streamed.pgp", strings.NewReader("stream-db-payload"), int64(len("stream-db-payload")), "", "")
	if err != nil || p != "/streamed.pgp" || dbBody != "stream-db-payload" {
		t.Fatalf("Dropbox UploadStream failed: path=%q err=%v body=%q", p, err, dbBody)
	}

	// DownloadStream coverage
	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "www.googleapis.com" && strings.Contains(r.URL.Path, "/files/gd-s"):
			return jsonResponse(http.StatusOK, "streamed-gd-down"), nil
		case r.URL.Host == "content.dropboxapi.com" && strings.HasSuffix(r.URL.Path, "/files/download"):
			return jsonResponse(http.StatusOK, "streamed-db-down"), nil
		default:
			return jsonResponse(http.StatusNotFound, "not found"), nil
		}
	})
	rc1, err := gdStream.DownloadStream(ctx, auth, CloudFileEntry{ID: "gd-s"})
	if err != nil {
		t.Fatalf("Google DownloadStream failed: %v", err)
	}
	got1, err := io.ReadAll(rc1)
	_ = rc1.Close()
	if err != nil || string(got1) != "streamed-gd-down" {
		t.Fatalf("Google DownloadStream body mismatch: err=%v got=%q", err, string(got1))
	}
	rc2, err := dbStream.DownloadStream(ctx, auth, CloudFileEntry{Path: "/db-s.pgp"})
	if err != nil {
		t.Fatalf("Dropbox DownloadStream failed: %v", err)
	}
	got2, err := io.ReadAll(rc2)
	_ = rc2.Close()
	if err != nil || string(got2) != "streamed-db-down" {
		t.Fatalf("Dropbox DownloadStream body mismatch: err=%v got=%q", err, string(got2))
	}
}

func TestCloudTransientRetryBehavior(t *testing.T) {
	prevDelay := cloudRetryBaseDelay
	cloudRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { cloudRetryBaseDelay = prevDelay })

	var getAttempts, postAttempts int
	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/vks/v1/by-email/"):
			getAttempts++
			if getAttempts < 3 {
				return jsonResponse(http.StatusServiceUnavailable, "try again"), nil
			}
			return jsonResponse(http.StatusOK, "-----BEGIN PGP PUBLIC KEY BLOCK-----\nok\n-----END PGP PUBLIC KEY BLOCK-----"), nil
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/files/list_folder"):
			postAttempts++
			return jsonResponse(http.StatusServiceUnavailable, "no post retry"), nil
		default:
			return jsonResponse(http.StatusForbidden, "no retry on 403"), nil
		}
	})

	ctx := context.Background()
	keyText, err := LookupKeyserver(ctx, "retry@example.com")
	if err != nil || getAttempts != 3 || !strings.Contains(keyText, "PGP PUBLIC KEY") {
		t.Fatalf("expected 3 GET attempts to succeed, attempts=%d err=%v", getAttempts, err)
	}
	if _, err := ListDropboxFiles(ctx, "tok", "/"); err == nil || postAttempts != 1 {
		t.Fatalf("expected POST not to retry, attempts=%d err=%v", postAttempts, err)
	}
}

func TestGoogleDriveTwoSidedMockHTTP(t *testing.T) {
	var seenSharedQuery, seenPermEmail, seenRevoked bool
	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/drive/v3/files"):
			q := r.URL.Query().Get("q")
			if strings.Contains(q, "sharedWithMe = true") {
				seenSharedQuery = true
			}
			return jsonResponse(http.StatusOK, map[string]any{
				"files": []map[string]any{
					{
						"id":           "shared-1",
						"name":         "budget.pdf.pgp",
						"size":         "1024",
						"shared":       true,
						"capabilities": map[string]bool{"canEdit": false},
					},
				},
			}), nil
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files/shared-1" && r.URL.Query().Get("alt") != "media":
			return jsonResponse(http.StatusOK, map[string]any{
				"id":           "shared-1",
				"name":         "budget.pdf.pgp",
				"size":         "1024",
				"shared":       true,
				"capabilities": map[string]bool{"canEdit": false},
			}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files":
			return jsonResponse(http.StatusOK, map[string]string{"id": "folder-99"}), nil
		case r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files/shared-1/permissions":
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), "bob@example.com") {
				seenPermEmail = true
			}
			return jsonResponse(http.StatusOK, map[string]string{"id": "perm-bob"}), nil
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files/shared-1/permissions":
			return jsonResponse(http.StatusOK, map[string]any{
				"permissions": []map[string]string{
					{"id": "perm-bob", "type": "user", "role": "reader", "emailAddress": "bob@example.com"},
				},
			}), nil
		case r.Method == http.MethodDelete && r.URL.Path == "/drive/v3/files/shared-1/permissions/perm-bob":
			seenRevoked = true
			return jsonResponse(http.StatusNoContent, ""), nil
		default:
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "unexpected"}), nil
		}
	})

	ctx := context.Background()
	files, err := ListGoogleDriveFiles(ctx, "tok", "sharedWithMe", "")
	if err != nil || !seenSharedQuery || len(files) != 1 || files[0].CanEdit == nil || *files[0].CanEdit {
		t.Fatalf("expected sharedWithMe RO entry, err=%v files=%+v", err, files)
	}
	meta, err := GetGoogleDriveFileMeta(ctx, "tok", "shared-1")
	if err != nil || meta.Name != "budget.pdf.pgp" || meta.CanEdit == nil || *meta.CanEdit {
		t.Fatalf("unexpected GetGoogleDriveFileMeta: err=%v meta=%+v", err, meta)
	}
	fid, err := CreateGoogleDriveFolder(ctx, "tok", "Stealth Drop", "root")
	if err != nil || fid != "folder-99" {
		t.Fatalf("CreateGoogleDriveFolder failed: fid=%q err=%v", fid, err)
	}
	if _, err := ShareGoogleDriveFileWithUser(ctx, "tok", "shared-1", "bob@example.com", "reader"); err != nil || !seenPermEmail {
		t.Fatalf("ShareGoogleDriveFileWithUser failed: err=%v seen=%v", err, seenPermEmail)
	}
	perms, err := ListGoogleDrivePermissions(ctx, "tok", "shared-1")
	if err != nil || len(perms) != 1 || perms[0].ID != "perm-bob" {
		t.Fatalf("ListGoogleDrivePermissions failed: err=%v perms=%+v", err, perms)
	}
	if err := RevokeGoogleDrivePermission(ctx, "tok", "shared-1", "perm-bob"); err != nil || !seenRevoked {
		t.Fatalf("RevokeGoogleDrivePermission failed: err=%v revoked=%v", err, seenRevoked)
	}
}

func TestOneDriveBackendMockHTTP(t *testing.T) {
	prevSimpleMax := oneDriveSimpleUploadMaxSize
	prevChunk := oneDriveUploadChunkSize
	oneDriveSimpleUploadMaxSize = 10
	oneDriveUploadChunkSize = 8
	t.Cleanup(func() {
		oneDriveSimpleUploadMaxSize = prevSimpleMax
		oneDriveUploadChunkSize = prevChunk
	})

	chunkCount := 0
	var revoked, orgFallback bool
	withMockCloudTransport(t, func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/me/drive/sharedWithMe":
			return jsonResponse(http.StatusOK, map[string]any{
				"value": []map[string]any{
					{
						"id":   "local-alias",
						"name": "report.pdf.pgp",
						"remoteItem": map[string]any{
							"id":   "od-item-1",
							"name": "report.pdf.pgp",
							"size": 512,
							"parentReference": map[string]string{
								"driveId": "drv-99",
							},
						},
					},
				},
			}), nil
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1.0/shares/u!"):
			return jsonResponse(http.StatusOK, map[string]any{"id": "share-item-1", "name": "shared.pgp", "size": 256}), nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/drives/drv-99/items/od-item-1/content":
			return jsonResponse(http.StatusOK, "onedrive-ciphertext"), nil
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/small.pgp:/content"):
			return jsonResponse(http.StatusOK, map[string]any{"id": "od-small-id"}), nil
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/large.pgp:/createUploadSession"):
			return jsonResponse(http.StatusOK, map[string]string{"uploadUrl": "https://upload.example.invalid/session-1"}), nil
		case r.Method == http.MethodPut && r.URL.Host == "upload.example.invalid":
			chunkCount++
			if chunkCount == 2 {
				return jsonResponse(http.StatusCreated, map[string]any{"id": "od-chunked-id"}), nil
			}
			return jsonResponse(http.StatusAccepted, "{}"), nil
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/createLink"):
			raw, _ := io.ReadAll(r.Body)
			if strings.Contains(string(raw), `"anonymous"`) {
				return jsonResponse(http.StatusForbidden, map[string]any{"error": map[string]string{"message": "anonymous disabled"}}), nil
			}
			orgFallback = true
			return jsonResponse(http.StatusOK, map[string]any{"link": map[string]string{"webUrl": "https://onedrive.live.com/org-link"}}), nil
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/invite"):
			return jsonResponse(http.StatusOK, map[string]any{"value": []map[string]any{{"link": map[string]string{"webUrl": "https://1drv.ms/invited"}}}}), nil
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/permissions"):
			return jsonResponse(http.StatusOK, map[string]any{
				"value": []map[string]any{{"id": "od-perm-1", "roles": []string{"read"}, "grantedToV2": map[string]any{"user": map[string]string{"email": "bob@contoso.com"}}}},
			}), nil
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/permissions/od-perm-1"):
			revoked = true
			return jsonResponse(http.StatusNoContent, ""), nil
		default:
			return jsonResponse(http.StatusNotFound, map[string]string{"error": "unexpected"}), nil
		}
	})

	ctx := context.Background()
	od, ok := GetBackend("onedrive")
	if !ok {
		t.Fatal("missing onedrive backend")
	}
	auth := BackendAuth{AccessToken: "od-tok"}

	shared, err := od.List(ctx, auth, "sharedWithMe", "")
	if err != nil || len(shared) != 1 || shared[0].ID != "drv-99:od-item-1" || !shared[0].Shared {
		t.Fatalf("OneDrive sharedWithMe failed: err=%v list=%+v", err, shared)
	}
	dl, err := od.Download(ctx, auth, shared[0])
	if err != nil || string(dl) != "onedrive-ciphertext" {
		t.Fatalf("OneDrive Download failed: err=%v dl=%q", err, string(dl))
	}
	if _, err := GetOneDriveSharedItem(ctx, "od-tok", "https://1drv.ms/u/s!abc"); err != nil {
		t.Fatalf("GetOneDriveSharedItem failed: %v", err)
	}
	upSmall, err := od.Upload(ctx, auth, "small.pgp", []byte("tiny"), "", "")
	if err != nil || upSmall != "od-small-id" {
		t.Fatalf("OneDrive simple upload failed: id=%q err=%v", upSmall, err)
	}
	upLarge, err := od.Upload(ctx, auth, "large.pgp", []byte("0123456789ABCDEF"), "", "")
	if err != nil || upLarge != "od-chunked-id" || chunkCount != 2 {
		t.Fatalf("OneDrive chunked upload failed: id=%q chunks=%d err=%v", upLarge, chunkCount, err)
	}
	shareURL, err := od.Share(ctx, auth, shared[0])
	if err != nil || !orgFallback || !strings.Contains(shareURL, "org-link") {
		t.Fatalf("OneDrive Share fallback failed: err=%v org=%v url=%q", err, orgFallback, shareURL)
	}
	if _, err := InviteOneDriveUser(ctx, "od-tok", shared[0].ID, "bob@contoso.com", "reader"); err != nil {
		t.Fatalf("InviteOneDriveUser failed: %v", err)
	}
	perms, err := ListOneDrivePermissions(ctx, "od-tok", shared[0].ID)
	if err != nil || len(perms) != 1 || perms[0].ID != "od-perm-1" {
		t.Fatalf("ListOneDrivePermissions failed: err=%v perms=%+v", err, perms)
	}
	if err := RevokeOneDrivePermission(ctx, "od-tok", shared[0].ID, "od-perm-1"); err != nil || !revoked {
		t.Fatalf("RevokeOneDrivePermission failed: err=%v revoked=%v", err, revoked)
	}
}
