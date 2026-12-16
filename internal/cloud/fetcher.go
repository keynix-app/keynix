package cloud

import (
	"github.com/keynix-app/keynix/internal/fsutil"

	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const MaxFetchBytes = 50 * 1024 * 1024 // 50 MB

type NormalizedLink struct {
	Provider    string `json:"provider"`
	FileID      string `json:"fileId,omitempty"`
	DownloadURL string `json:"downloadUrl"`
}

type FetchResult struct {
	Provider    string `json:"provider"`
	Filename    string `json:"filename"`
	MimeType    string `json:"mimeType"`
	Size        int    `json:"size"`
	Base64      string `json:"base64"`
	Bytes       []byte `json:"-"`
	ResolvedURL string `json:"resolvedUrl"`
}

type LocalEntry struct {
	Name         string `json:"name"`
	Path         string `json:"path"`
	IsDirectory  bool   `json:"isDirectory"`
	Size         int64  `json:"size"`
	ModifiedTime string `json:"modifiedTime"`
}

var (
	driveFileIDRe  = regexp.MustCompile(`/file/d/([a-zA-Z0-9_-]+)`)
	driveConfirmRe = regexp.MustCompile(`confirm=([0-9A-Za-z_-]+)`)
	driveUUIDRe    = regexp.MustCompile(`name="uuid"\s+value="([^"]+)"`)
	githubBlobRe   = regexp.MustCompile(`^/([^/]+)/([^/]+)/blob/(.+)$`)
)

func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 CGNAT
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

func AssertSafeRemoteURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("only http and https protocols are allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, errors.New("localhost URLs are blocked for security")
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsPrivateIP(ip) {
			return nil, errors.New("private network IP addresses are blocked")
		}
		return u, nil
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("could not resolve host")
	}
	for _, ip := range ips {
		if IsPrivateIP(ip) {
			return nil, errors.New("host resolves to a blocked private IP address")
		}
	}
	return u, nil
}

func NormalizeShareLink(rawURL string) (NormalizedLink, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return NormalizedLink{}, errors.New("invalid URL format")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return NormalizedLink{}, errors.New("only http and https URLs are supported")
	}
	host := strings.ToLower(u.Hostname())

	if host == "drive.google.com" || host == "drive.usercontent.google.com" {
		fileID := u.Query().Get("id")
		if m := driveFileIDRe.FindStringSubmatch(u.Path); len(m) == 2 {
			fileID = m[1]
		}
		if fileID != "" {
			return NormalizedLink{
				Provider:    "google-drive",
				FileID:      fileID,
				DownloadURL: fmt.Sprintf("https://drive.usercontent.google.com/download?id=%s&export=download&confirm=t", url.QueryEscape(fileID)),
			}, nil
		}
	}

	if host == "www.dropbox.com" || host == "dropbox.com" || host == "dl.dropboxusercontent.com" {
		q := u.Query()
		q.Set("dl", "1")
		u.RawQuery = q.Encode()
		return NormalizedLink{
			Provider:    "dropbox",
			DownloadURL: u.String(),
		}, nil
	}

	if host == "github.com" {
		if m := githubBlobRe.FindStringSubmatch(u.Path); len(m) == 4 {
			return NormalizedLink{
				Provider:    "github",
				DownloadURL: fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", m[1], m[2], m[3]),
			}, nil
		}
	}

	if host == "gist.github.com" && !strings.HasSuffix(u.Path, "/raw") {
		trimmedPath := strings.TrimSuffix(u.Path, "/")
		return NormalizedLink{
			Provider:    "github",
			DownloadURL: fmt.Sprintf("%s://%s%s/raw", u.Scheme, u.Host, trimmedPath),
		}, nil
	}

	return NormalizedLink{
		Provider:    "direct",
		DownloadURL: u.String(),
	}, nil
}

func safeHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("DNS lookup failed")
			}
			for _, ip := range ips {
				if IsPrivateIP(ip) {
					return nil, errors.New("private network IP addresses are blocked")
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
	}
	return &http.Client{
		Timeout:   45 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if _, err := AssertSafeRemoteURL(req.URL.String()); err != nil {
				return err
			}
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			return nil
		},
	}
}

func FetchRemoteLink(ctx context.Context, rawURL string) (FetchResult, error) {
	norm, err := NormalizeShareLink(rawURL)
	if err != nil {
		return FetchResult{}, err
	}
	if _, err := AssertSafeRemoteURL(norm.DownloadURL); err != nil {
		return FetchResult{}, err
	}

	client := safeHTTPClient()
	doGet := func(target string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", "Keynix")
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return resp, nil, fmt.Errorf("remote server returned HTTP %d %s", resp.StatusCode, resp.Status)
		}
		limited := io.LimitReader(resp.Body, MaxFetchBytes+1)
		data, err := io.ReadAll(limited)
		if err != nil {
			return resp, nil, err
		}
		if len(data) > MaxFetchBytes {
			return resp, nil, fmt.Errorf("file exceeds maximum size limit (%d MB)", MaxFetchBytes/1024/1024)
		}
		return resp, data, nil
	}

	resp, data, err := doGet(norm.DownloadURL)
	if err != nil {
		return FetchResult{}, err
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}

	// Google Drive large-file confirmation HTML fallback
	if norm.Provider == "google-drive" && strings.Contains(ct, "text/html") && norm.FileID != "" {
		html := string(data)
		cm := driveConfirmRe.FindStringSubmatch(html)
		um := driveUUIDRe.FindStringSubmatch(html)
		if len(cm) == 2 || len(um) == 2 {
			cu, _ := url.Parse("https://drive.usercontent.google.com/download")
			q := cu.Query()
			q.Set("id", norm.FileID)
			q.Set("export", "download")
			if len(cm) == 2 {
				q.Set("confirm", cm[1])
			} else {
				q.Set("confirm", "t")
			}
			if len(um) == 2 {
				q.Set("uuid", um[1])
			}
			cu.RawQuery = q.Encode()
			resp2, data2, err2 := doGet(cu.String())
			if err2 == nil {
				resp = resp2
				data = data2
				ct = resp.Header.Get("Content-Type")
			}
		}
		if strings.Contains(ct, "text/html") {
			return FetchResult{}, errors.New("received an HTML page from Google Drive instead of the file — ensure link sharing is set to 'Anyone with the link'")
		}
	}

	filename := parseDispositionFilename(resp.Header.Get("Content-Disposition"))
	if filename == "" {
		if segs := strings.Split(strings.Trim(resp.Request.URL.Path, "/"), "/"); len(segs) > 0 {
			last := segs[len(segs)-1]
			if last != "" && last != "download" {
				filename, _ = url.PathUnescape(last)
			}
		}
	}
	filename = fsutil.SanitizeFilename(filename, fmt.Sprintf("fetched-%s.pgp", norm.Provider))

	return FetchResult{
		Provider:    norm.Provider,
		Filename:    filename,
		MimeType:    ct,
		Size:        len(data),
		Base64:      base64.StdEncoding.EncodeToString(data),
		Bytes:       data,
		ResolvedURL: resp.Request.URL.String(),
	}, nil
}

func parseDispositionFilename(disp string) string {
	if disp == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(disp)
	if err == nil && params["filename"] != "" {
		return params["filename"]
	}
	return ""
}

func LookupKeyserver(ctx context.Context, query string) (string, error) {
	q := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(query, "0x"), "0X"))
	q = strings.ReplaceAll(q, " ", "")
	var endpoint string
	switch {
	case strings.Contains(q, "@"):
		endpoint = "https://keys.openpgp.org/vks/v1/by-email/" + url.PathEscape(q)
	case isHexLen(q, 32, 40):
		endpoint = "https://keys.openpgp.org/vks/v1/by-fingerprint/" + url.PathEscape(strings.ToUpper(q))
	case isHexLen(q, 16, 16):
		endpoint = "https://keys.openpgp.org/vks/v1/by-keyid/" + url.PathEscape(strings.ToUpper(q))
	default:
		return "", errors.New("enter a valid email, 16-char Key ID, or 40-char Fingerprint")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/pgp-keys")
	client := newCloudHTTPClient(20 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", errors.New("no key found on keys.openpgp.org for this query")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("keyserver error: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

func UploadKeyserver(ctx context.Context, keytext string) (map[string]any, error) {
	payload, _ := json.Marshal(map[string]string{"keytext": keytext})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://keys.openpgp.org/vks/v1/upload", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := newCloudHTTPClient(20 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1*1024*1024)).Decode(&out)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if msg, ok := out["error"].(string); ok && msg != "" {
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("upload failed: HTTP %d", resp.StatusCode)
	}
	return out, nil
}

func isHexLen(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// Safe Local Filesystem Helpers (restricted to User Home Directory)

func ResolveSafeLocalPath(targetPath string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	homeAbs, err := filepath.Abs(home)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(targetPath) == "" {
		return homeAbs, nil
	}
	resolved, err := filepath.Abs(targetPath)
	if err != nil {
		return "", err
	}
	if resolved != homeAbs && !strings.HasPrefix(resolved, homeAbs+string(filepath.Separator)) {
		return "", errors.New("for safety, local companion access is restricted to your home directory")
	}
	return resolved, nil
}

func BrowseLocal(dirPath string) (currentPath, parentPath string, items []LocalEntry, err error) {
	resolved, err := ResolveSafeLocalPath(dirPath)
	if err != nil {
		return "", "", nil, err
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		return "", "", nil, err
	}
	items = make([]LocalEntry, 0, len(entries))
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		items = append(items, LocalEntry{
			Name:         ent.Name(),
			Path:         filepath.Join(resolved, ent.Name()),
			IsDirectory:  ent.IsDir(),
			Size:         info.Size(),
			ModifiedTime: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].IsDirectory != items[j].IsDirectory {
			return items[i].IsDirectory
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
	if len(items) > 500 {
		items = items[:500]
	}
	return resolved, filepath.Dir(resolved), items, nil
}

func ShredLocalFile(filePath string) error {
	resolved, err := ResolveSafeLocalPath(filePath)
	if err != nil {
		return err
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("symbolic links cannot be shredded")
	}
	if !info.Mode().IsRegular() {
		return errors.New("target is not a regular file")
	}
	f, err := os.OpenFile(resolved, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	size := info.Size()
	if size > 0 {
		chunkSize := int64(1024 * 1024)
		if size < chunkSize {
			chunkSize = size
		}
		randBuf := make([]byte, chunkSize)
		_, _ = rand.Read(randBuf)
		for pos := int64(0); pos < size; pos += chunkSize {
			n := chunkSize
			if size-pos < n {
				n = size - pos
			}
			_, _ = f.WriteAt(randBuf[:n], pos)
		}
		_ = f.Sync()
		zeroBuf := make([]byte, chunkSize)
		for pos := int64(0); pos < size; pos += chunkSize {
			n := chunkSize
			if size-pos < n {
				n = size - pos
			}
			_, _ = f.WriteAt(zeroBuf[:n], pos)
		}
		_ = f.Sync()
	}
	_ = f.Close()
	return os.Remove(resolved)
}
