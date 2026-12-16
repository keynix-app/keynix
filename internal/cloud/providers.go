package cloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
)

type CloudFileEntry struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Path         string `json:"path,omitempty"`
	Size         int64  `json:"size,omitempty"`
	MimeType     string `json:"mimeType,omitempty"`
	ModifiedTime string `json:"modifiedTime,omitempty"`
	IsFolder     bool   `json:"isFolder"`
	WebViewLink  string `json:"webViewLink,omitempty"`
	Provider     string `json:"provider"`
}

type OAuthTokenResult struct {
	Provider     string
	AccessToken  string
	RefreshToken string
	ExpiresAt    int64
}

func randomURLSafe(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func OpenBrowserURL(target string) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return
	}
	safeTarget := u.String()
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", safeTarget).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", safeTarget).Start()
	default:
		_ = exec.Command("xdg-open", safeTarget).Start()
	}
}

var (
	googleTokenURL        = "https://oauth2.googleapis.com/token"
	dropboxTokenURL       = "https://api.dropboxapi.com/oauth2/token"
	cloudHTTPTransport    http.RoundTripper
	maxCloudDownloadBytes int64 = MaxFetchBytes
	cloudRetryBaseDelay         = 150 * time.Millisecond
)

type boundedReadCloser struct {
	rc       io.ReadCloser
	maxBytes int64
	read     int64
}

func (b *boundedReadCloser) Read(p []byte) (int, error) {
	if b.read >= b.maxBytes {
		var probe [1]byte
		n, err := b.rc.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("file exceeds maximum size limit (%d MB)", b.maxBytes/1024/1024)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	remain := b.maxBytes - b.read
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := b.rc.Read(p)
	b.read += int64(n)
	return n, err
}

func (b *boundedReadCloser) Close() error {
	return b.rc.Close()
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum size limit (%d MB)", maxBytes/1024/1024)
	}
	return data, nil
}

func decodeBoundedJSON(r io.Reader, dst any) error {
	return json.NewDecoder(io.LimitReader(r, 4<<20)).Decode(dst)
}

func escapeDriveQueryLiteral(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `'`, `\'`)
}

type retryableRoundTripper struct {
	base http.RoundTripper
}

func isTransientStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func (rt retryableRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	if (req.Method != http.MethodGet && req.Method != http.MethodHead) || (req.Body != nil && req.GetBody == nil) {
		return base.RoundTrip(req)
	}
	const maxRetries = 2
	for attempt := 0; ; attempt++ {
		if attempt > 0 && req.GetBody != nil {
			body, bErr := req.GetBody()
			if bErr != nil {
				return nil, bErr
			}
			req.Body = body
		}
		resp, err := base.RoundTrip(req)
		if attempt >= maxRetries {
			return resp, err
		}
		shouldRetry := err != nil || (resp != nil && isTransientStatus(resp.StatusCode))
		if !shouldRetry {
			return resp, err
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		delay := cloudRetryBaseDelay * time.Duration(1<<attempt)
		timer := time.NewTimer(delay)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		case <-timer.C:
		}
	}
}

func newCloudHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: retryableRoundTripper{base: cloudHTTPTransport},
	}
}

func buildOAuthAuthURL(provider, clientID, redirectURI, state, challenge string) (normProvider, authURL string, err error) {
	return buildOAuthAuthURLWithScope(provider, clientID, redirectURI, state, challenge, "")
}

func buildOAuthAuthURLWithScope(provider, clientID, redirectURI, state, challenge, scopeMode string) (normProvider, authURL string, err error) {
	switch provider {
	case "google", "google-drive":
		scope := "https://www.googleapis.com/auth/drive"
		if scopeMode == "drive.file" {
			scope = "https://www.googleapis.com/auth/drive.file"
		}
		u, _ := url.Parse("https://accounts.google.com/o/oauth2/v2/auth")
		q := u.Query()
		q.Set("client_id", strings.TrimSpace(clientID))
		q.Set("redirect_uri", redirectURI)
		q.Set("response_type", "code")
		q.Set("scope", scope)
		q.Set("state", state)
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
		q.Set("access_type", "offline")
		q.Set("prompt", "consent")
		u.RawQuery = q.Encode()
		return "google", u.String(), nil
	case "dropbox":
		u, _ := url.Parse("https://www.dropbox.com/oauth2/authorize")
		q := u.Query()
		q.Set("client_id", strings.TrimSpace(clientID))
		q.Set("redirect_uri", redirectURI)
		q.Set("response_type", "code")
		q.Set("state", state)
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
		q.Set("token_access_type", "offline")
		u.RawQuery = q.Encode()
		return "dropbox", u.String(), nil
	default:
		return "", "", errors.New("unsupported OAuth provider")
	}
}

// StartEphemeralOAuth opens a temporary 127.0.0.1:<ephemeral> callback server for RFC 8252 PKCE login,
// opens the provider's consent page in the browser, exchanges the code, and immediately closes the listener.
func StartEphemeralOAuth(
	provider string,
	clientID string,
	clientSecret string,
	onSuccess func(OAuthTokenResult),
) (authURL string, err error) {
	return StartEphemeralOAuthWithScope(provider, clientID, clientSecret, "", onSuccess)
}

// StartEphemeralOAuthWithScope is StartEphemeralOAuth with an optional provider scope mode (e.g. "drive.file").
func StartEphemeralOAuthWithScope(
	provider string,
	clientID string,
	clientSecret string,
	scopeMode string,
	onSuccess func(OAuthTokenResult),
) (authURL string, err error) {
	if strings.TrimSpace(clientID) == "" {
		return "", errors.New("OAuth Client ID / App Key is required")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/oauth/callback", port)
	state := randomURLSafe(24)
	verifier := randomURLSafe(48)
	challenge := pkceChallenge(verifier)

	provider, authURL, err = buildOAuthAuthURLWithScope(provider, clientID, redirectURI, state, challenge, scopeMode)
	if err != nil {
		_ = ln.Close()
		return "", err
	}

	mux := http.NewServeMux()
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	shutdownLater := func() {
		go func() {
			time.Sleep(400 * time.Millisecond)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()
	}

	mux.HandleFunc("/oauth/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			shutdownLater()
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code: "+q.Get("error"), http.StatusBadRequest)
			shutdownLater()
			return
		}

		res, exchErr := exchangeOAuthCode(r.Context(), provider, strings.TrimSpace(clientID), strings.TrimSpace(clientSecret), code, verifier, redirectURI)
		if exchErr != nil {
			http.Error(w, "Token exchange failed: "+exchErr.Error(), http.StatusBadRequest)
			shutdownLater()
			return
		}

		onSuccess(res)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:sans-serif;padding:2rem;text-align:center;">
<h2>Connected to Keynix</h2>
<p>The access token is stored in your encrypted Keynix vault. You can close this tab.</p>
</body></html>`))
		shutdownLater()
	})

	go func() {
		_ = srv.Serve(ln)
	}()

	// Auto-timeout after 3 minutes so temporary loopback port never lingers
	go func() {
		time.Sleep(3 * time.Minute)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	OpenBrowserURL(authURL)
	return authURL, nil
}

func exchangeOAuthCode(
	ctx context.Context,
	provider, clientID, clientSecret, code, verifier, redirectURI string,
) (OAuthTokenResult, error) {
	form := url.Values{}
	form.Set("code", code)
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", verifier)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	return postOAuthTokenForm(ctx, provider, form)
}

// RefreshOAuthToken exchanges a stored refresh_token for a new short-lived access token.
func RefreshOAuthToken(ctx context.Context, provider, clientID, clientSecret, refreshToken string) (OAuthTokenResult, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return OAuthTokenResult{}, errors.New("missing refresh token")
	}
	if strings.TrimSpace(clientID) == "" {
		return OAuthTokenResult{}, errors.New("OAuth Client ID / App Key is required")
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", strings.TrimSpace(clientID))
	form.Set("refresh_token", strings.TrimSpace(refreshToken))
	if strings.TrimSpace(clientSecret) != "" {
		form.Set("client_secret", strings.TrimSpace(clientSecret))
	}
	return postOAuthTokenForm(ctx, provider, form)
}

// EnsureValidAuth returns auth as-is when its access token is valid, or refreshes it
// via RefreshOAuthToken when expired (within a 60s window) and invokes persist if non-nil.
func EnsureValidAuth(ctx context.Context, auth BackendAuth, persist func(BackendAuth)) (BackendAuth, error) {
	if auth.AccessToken == "" {
		return auth, nil
	}
	if auth.ExpiresAt == 0 || time.Now().Unix() < auth.ExpiresAt-60 {
		return auth, nil
	}
	if auth.RefreshToken == "" || auth.ClientID == "" {
		return auth, errors.New("OAuth access token expired — please reconnect")
	}
	res, err := RefreshOAuthToken(ctx, auth.Provider, auth.ClientID, "", auth.RefreshToken)
	if err != nil {
		return auth, err
	}
	auth.AccessToken = res.AccessToken
	auth.ExpiresAt = res.ExpiresAt
	if res.RefreshToken != "" {
		auth.RefreshToken = res.RefreshToken
	}
	if persist != nil {
		persist(auth)
	}
	return auth, nil
}

func postOAuthTokenForm(ctx context.Context, provider string, form url.Values) (OAuthTokenResult, error) {
	tokenURL := googleTokenURL
	if provider == "google-drive" {
		provider = "google"
	}
	if provider == "dropbox" {
		tokenURL = dropboxTokenURL
	} else if provider != "google" {
		return OAuthTokenResult{}, errors.New("unsupported OAuth provider")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthTokenResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := newCloudHTTPClient(20 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return OAuthTokenResult{}, err
	}
	defer resp.Body.Close()

	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || body.AccessToken == "" {
		if body.Error != "" || body.ErrorDesc != "" {
			return OAuthTokenResult{}, fmt.Errorf("%s %s", body.Error, body.ErrorDesc)
		}
		return OAuthTokenResult{}, fmt.Errorf("OAuth token endpoint returned HTTP %d", resp.StatusCode)
	}

	var exp int64
	if body.ExpiresIn > 0 {
		exp = time.Now().Unix() + body.ExpiresIn
	}
	return OAuthTokenResult{
		Provider:     provider,
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		ExpiresAt:    exp,
	}, nil
}

// ---------- Google Drive v3 Client ----------

func ListGoogleDriveFiles(ctx context.Context, token, folderID, search string) ([]CloudFileEntry, error) {
	if token == "" {
		return nil, errors.New("Google Drive is not connected")
	}
	if folderID == "" {
		folderID = "root"
	}
	qParts := []string{"trashed = false"}
	if strings.TrimSpace(search) != "" {
		esc := escapeDriveQueryLiteral(strings.TrimSpace(search))
		qParts = append(qParts, fmt.Sprintf("name contains '%s'", esc))
	} else {
		qParts = append(qParts, fmt.Sprintf("'%s' in parents", escapeDriveQueryLiteral(folderID)))
	}

	u, _ := url.Parse("https://www.googleapis.com/drive/v3/files")
	q := u.Query()
	q.Set("q", strings.Join(qParts, " and "))
	q.Set("pageSize", "100")
	q.Set("fields", "files(id, name, mimeType, size, modifiedTime, webViewLink)")
	q.Set("orderBy", "folder,modifiedTime desc")
	u.RawQuery = q.Encode()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var payload struct {
		Files []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			MimeType     string `json:"mimeType"`
			Size         string `json:"size"`
			ModifiedTime string `json:"modifiedTime"`
			WebViewLink  string `json:"webViewLink"`
		} `json:"files"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = decodeBoundedJSON(resp.Body, &payload)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if payload.Error != nil && payload.Error.Message != "" {
			return nil, errors.New(payload.Error.Message)
		}
		return nil, fmt.Errorf("Google Drive API error (%d)", resp.StatusCode)
	}

	out := make([]CloudFileEntry, 0, len(payload.Files))
	for _, f := range payload.Files {
		var sz int64
		if f.Size != "" {
			_, _ = fmt.Sscan(f.Size, &sz)
		}
		out = append(out, CloudFileEntry{
			ID:           f.ID,
			Name:         f.Name,
			MimeType:     f.MimeType,
			Size:         sz,
			ModifiedTime: f.ModifiedTime,
			IsFolder:     f.MimeType == "application/vnd.google-apps.folder",
			WebViewLink:  f.WebViewLink,
			Provider:     "google",
		})
	}
	return out, nil
}

func DownloadGoogleDriveFile(ctx context.Context, token, fileID string) ([]byte, error) {
	rc, err := DownloadGoogleDriveStream(ctx, token, fileID)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// DownloadGoogleDriveStream returns a bounded streaming reader for a Google Drive file.
func DownloadGoogleDriveStream(ctx context.Context, token, fileID string) (io.ReadCloser, error) {
	endpoint := fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s?alt=media", url.PathEscape(fileID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(60 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("Google Drive download failed (%d)", resp.StatusCode)
	}
	return &boundedReadCloser{rc: resp.Body, maxBytes: maxCloudDownloadBytes}, nil
}

func UploadGoogleDriveFile(ctx context.Context, token, filename string, data []byte, parentFolderID, existingFileID string) (string, error) {
	return UploadGoogleDriveStream(ctx, token, filename, bytes.NewReader(data), parentFolderID, existingFileID)
}

// UploadGoogleDriveStream uploads encrypted data to Google Drive via a multipart io.Pipe
// without buffering the entire payload in memory.
func UploadGoogleDriveStream(ctx context.Context, token, filename string, r io.Reader, parentFolderID, existingFileID string) (string, error) {
	meta := map[string]any{"name": filename, "mimeType": "application/pgp-encrypted"}
	if existingFileID == "" && parentFolderID != "" {
		meta["parents"] = []string{parentFolderID}
	}
	metaBytes, _ := json.Marshal(meta)

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	boundary := mw.Boundary()

	go func() {
		hMeta := make(textproto.MIMEHeader)
		hMeta.Set("Content-Type", "application/json; charset=UTF-8")
		partMeta, err := mw.CreatePart(hMeta)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := partMeta.Write(metaBytes); err != nil {
			_ = pw.CloseWithError(err)
			return
		}

		hData := make(textproto.MIMEHeader)
		hData.Set("Content-Type", "application/pgp-encrypted")
		partData, err := mw.CreatePart(hData)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(partData, r); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.Close()
	}()

	method := http.MethodPost
	endpoint := "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,name,webViewLink"
	if existingFileID != "" {
		method = http.MethodPatch
		endpoint = fmt.Sprintf("https://www.googleapis.com/upload/drive/v3/files/%s?uploadType=multipart&fields=id,name,webViewLink", url.PathEscape(existingFileID))
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, pr)
	if err != nil {
		_ = pr.Close()
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "multipart/related; boundary="+boundary)
	resp, err := newCloudHTTPClient(120 * time.Second).Do(req)
	_ = pr.Close()
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		ID    string `json:"id"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = decodeBoundedJSON(resp.Body, &out)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if out.Error != nil && out.Error.Message != "" {
			return "", errors.New(out.Error.Message)
		}
		return "", fmt.Errorf("Google Drive upload failed (%d)", resp.StatusCode)
	}
	return out.ID, nil
}

func ShareGoogleDriveFile(ctx context.Context, token, fileID string) (string, error) {
	permBody, _ := json.Marshal(map[string]string{"role": "reader", "type": "anyone"})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("https://www.googleapis.com/drive/v3/files/%s/permissions", url.PathEscape(fileID)),
		bytes.NewReader(permBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = decodeBoundedJSON(resp.Body, &errBody)
		if errBody.Error != nil && errBody.Error.Message != "" {
			return "", errors.New(errBody.Error.Message)
		}
		return "", fmt.Errorf("Google Drive share failed (%d)", resp.StatusCode)
	}
	return fmt.Sprintf("https://drive.google.com/file/d/%s/view?usp=sharing", fileID), nil
}

// ---------- Dropbox v2 Client ----------

func ListDropboxFiles(ctx context.Context, token, folderPath string) ([]CloudFileEntry, error) {
	if token == "" {
		return nil, errors.New("Dropbox is not connected")
	}
	if folderPath == "/" {
		folderPath = ""
	}
	reqBody, _ := json.Marshal(map[string]any{"path": folderPath, "limit": 100})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.dropboxapi.com/2/files/list_folder", bytes.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var payload struct {
		Entries []struct {
			Tag            string `json:".tag"`
			ID             string `json:"id"`
			Name           string `json:"name"`
			PathDisplay    string `json:"path_display"`
			PathLower      string `json:"path_lower"`
			Size           int64  `json:"size"`
			ServerModified string `json:"server_modified"`
		} `json:"entries"`
		ErrorSummary string `json:"error_summary"`
	}
	_ = decodeBoundedJSON(resp.Body, &payload)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if payload.ErrorSummary != "" {
			return nil, errors.New(payload.ErrorSummary)
		}
		return nil, fmt.Errorf("Dropbox API error (%d)", resp.StatusCode)
	}
	out := make([]CloudFileEntry, 0, len(payload.Entries))
	for _, e := range payload.Entries {
		p := e.PathDisplay
		if p == "" {
			p = e.PathLower
		}
		out = append(out, CloudFileEntry{
			ID:           e.ID,
			Name:         e.Name,
			Path:         p,
			Size:         e.Size,
			ModifiedTime: e.ServerModified,
			IsFolder:     e.Tag == "folder",
			Provider:     "dropbox",
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsFolder != out[j].IsFolder {
			return out[i].IsFolder
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func DownloadDropboxFile(ctx context.Context, token, filePath string) ([]byte, error) {
	rc, err := DownloadDropboxStream(ctx, token, filePath)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// DownloadDropboxStream returns a bounded streaming reader for a Dropbox file.
func DownloadDropboxStream(ctx context.Context, token, filePath string) (io.ReadCloser, error) {
	arg, _ := json.Marshal(map[string]string{"path": filePath})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://content.dropboxapi.com/2/files/download", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Dropbox-API-Arg", string(arg))
	resp, err := newCloudHTTPClient(60 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("Dropbox download failed (%d)", resp.StatusCode)
	}
	return &boundedReadCloser{rc: resp.Body, maxBytes: maxCloudDownloadBytes}, nil
}

func UploadDropboxFile(ctx context.Context, token, targetPath string, data []byte) (string, error) {
	return UploadDropboxStream(ctx, token, targetPath, bytes.NewReader(data), int64(len(data)))
}

// UploadDropboxStream streams upload bytes directly to Dropbox without buffering in RAM.
func UploadDropboxStream(ctx context.Context, token, targetPath string, r io.Reader, size int64) (string, error) {
	if !strings.HasPrefix(targetPath, "/") {
		targetPath = "/" + targetPath
	}
	arg, _ := json.Marshal(map[string]any{
		"path":       targetPath,
		"mode":       "overwrite",
		"autorename": false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://content.dropboxapi.com/2/files/upload", r)
	if err != nil {
		return "", err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Dropbox-API-Arg", string(arg))
	resp, err := newCloudHTTPClient(120 * time.Second).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		PathDisplay  string `json:"path_display"`
		ErrorSummary string `json:"error_summary"`
	}
	_ = decodeBoundedJSON(resp.Body, &out)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if out.ErrorSummary != "" {
			return "", errors.New(out.ErrorSummary)
		}
		return "", fmt.Errorf("Dropbox upload failed (%d)", resp.StatusCode)
	}
	return out.PathDisplay, nil
}

func ShareDropboxFile(ctx context.Context, token, filePath string) (string, error) {
	body, _ := json.Marshal(map[string]string{"path": filePath})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.dropboxapi.com/2/sharing/create_shared_link_with_settings", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		URL string `json:"url"`
	}
	_ = decodeBoundedJSON(resp.Body, &out)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && out.URL != "" {
		return out.URL, nil
	}
	// Fallback: list existing shared link
	req2, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.dropboxapi.com/2/sharing/list_shared_links",
		strings.NewReader(fmt.Sprintf(`{"path":%q,"direct_only":true}`, filePath)))
	req2.Header.Set("Authorization", "Bearer "+token)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := newCloudHTTPClient(20 * time.Second).Do(req2)
	if err != nil {
		return "", err
	}
	defer resp2.Body.Close()
	var listOut struct {
		Links []struct {
			URL string `json:"url"`
		} `json:"links"`
	}
	_ = decodeBoundedJSON(resp2.Body, &listOut)
	if len(listOut.Links) > 0 {
		return listOut.Links[0].URL, nil
	}
	return "", errors.New("could not create Dropbox share link")
}
