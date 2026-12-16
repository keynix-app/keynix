package cloud

import (
	"context"
	"errors"
	"io"
	"sort"
	"sync"
)

// BackendDescriptor describes a pluggable remote storage backend (Google Drive, Dropbox, S3, WebDAV, etc.).
type BackendDescriptor struct {
	ID              string `json:"id"`
	DisplayName     string `json:"displayName"`
	AuthKind        string `json:"authKind"` // oauth2-pkce | token | credentials
	ClientIDLabel   string `json:"clientIdLabel,omitempty"`
	SupportsOAuth   bool   `json:"supportsOAuth"`
	DefaultEndpoint string `json:"defaultEndpoint,omitempty"`
	Order           int    `json:"order"`
}

// BackendAuth stores credentials for any registered storage backend inside the encrypted vault.
type BackendAuth struct {
	Provider     string            `json:"provider"`
	Endpoint     string            `json:"endpoint,omitempty"`
	ClientID     string            `json:"clientId,omitempty"`
	AccessToken  string            `json:"accessToken,omitempty"`
	RefreshToken string            `json:"refreshToken,omitempty"`
	ExpiresAt    int64             `json:"expiresAt,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

// StorageBackend defines the uniform contract every cloud/remote storage provider implements.
// Adding a new backend (OneDrive, S3/R2, WebDAV/Nextcloud, SFTP) requires only implementing this interface
// and calling RegisterBackend(...) at init time; UI, Vault, Inspector, and Encrypt Back auto-adapt.
type StorageBackend interface {
	Descriptor() BackendDescriptor
	List(ctx context.Context, auth BackendAuth, folderOrPath, query string) ([]CloudFileEntry, error)
	Download(ctx context.Context, auth BackendAuth, entry CloudFileEntry) ([]byte, error)
	Upload(ctx context.Context, auth BackendAuth, filename string, data []byte, targetFolder, existingID string) (string, error)
	Share(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (string, error)
}

// StreamingStorageBackend is an optional extension of StorageBackend that streams uploads
// and downloads directly without buffering the entire payload in memory.
type StreamingStorageBackend interface {
	StorageBackend
	UploadStream(ctx context.Context, auth BackendAuth, filename string, r io.Reader, size int64, targetFolder, existingID string) (string, error)
	DownloadStream(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (io.ReadCloser, error)
}

var (
	backendsMu sync.RWMutex
	backends   = map[string]StorageBackend{}
)

func init() {
	RegisterBackend(&googleDriveBackend{})
	RegisterBackend(&dropboxBackend{})
	RegisterBackend(&oneDriveBackend{})
}

// RegisterBackend registers or replaces a storage backend by its Descriptor().ID.
func RegisterBackend(b StorageBackend) {
	if b == nil {
		return
	}
	id := b.Descriptor().ID
	if id == "" {
		return
	}
	backendsMu.Lock()
	defer backendsMu.Unlock()
	backends[id] = b
}

// GetBackend returns a registered storage backend by ID (supporting legacy "google-drive" alias for "google").
func GetBackend(id string) (StorageBackend, bool) {
	if id == "google-drive" {
		id = "google"
	} else if id == "one-drive" {
		id = "onedrive"
	}
	backendsMu.RLock()
	defer backendsMu.RUnlock()
	b, ok := backends[id]
	return b, ok
}

// ListBackends returns all registered storage backends in deterministic UI display order.
func ListBackends() []StorageBackend {
	backendsMu.RLock()
	defer backendsMu.RUnlock()
	out := make([]StorageBackend, 0, len(backends))
	for _, b := range backends {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := out[i].Descriptor(), out[j].Descriptor()
		if di.Order != dj.Order {
			return di.Order < dj.Order
		}
		return di.DisplayName < dj.DisplayName
	})
	return out
}

// Built-in Google Drive StorageBackend

type googleDriveBackend struct{}

func (g *googleDriveBackend) Descriptor() BackendDescriptor {
	return BackendDescriptor{
		ID:            "google",
		DisplayName:   "Google Drive",
		AuthKind:      "oauth2-pkce",
		ClientIDLabel: "Google OAuth Client ID",
		SupportsOAuth: true,
		Order:         1,
	}
}

func (g *googleDriveBackend) List(ctx context.Context, auth BackendAuth, folderOrPath, query string) ([]CloudFileEntry, error) {
	if auth.AccessToken == "" {
		return nil, errors.New("missing Google Drive access token")
	}
	return ListGoogleDriveFiles(ctx, auth.AccessToken, folderOrPath, query)
}

func (g *googleDriveBackend) Download(ctx context.Context, auth BackendAuth, entry CloudFileEntry) ([]byte, error) {
	return DownloadGoogleDriveFile(ctx, auth.AccessToken, entry.ID)
}

func (g *googleDriveBackend) DownloadStream(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (io.ReadCloser, error) {
	return DownloadGoogleDriveStream(ctx, auth.AccessToken, entry.ID)
}

func (g *googleDriveBackend) Upload(ctx context.Context, auth BackendAuth, filename string, data []byte, targetFolder, existingID string) (string, error) {
	return UploadGoogleDriveFile(ctx, auth.AccessToken, filename, data, targetFolder, existingID)
}

func (g *googleDriveBackend) UploadStream(ctx context.Context, auth BackendAuth, filename string, r io.Reader, _ int64, targetFolder, existingID string) (string, error) {
	return UploadGoogleDriveStream(ctx, auth.AccessToken, filename, r, targetFolder, existingID)
}

func (g *googleDriveBackend) Share(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (string, error) {
	return ShareGoogleDriveFile(ctx, auth.AccessToken, entry.ID)
}

// Built-in Dropbox StorageBackend

type dropboxBackend struct{}

func (d *dropboxBackend) Descriptor() BackendDescriptor {
	return BackendDescriptor{
		ID:            "dropbox",
		DisplayName:   "Dropbox",
		AuthKind:      "oauth2-pkce",
		ClientIDLabel: "Dropbox App Key",
		SupportsOAuth: true,
		Order:         2,
	}
}

func (d *dropboxBackend) List(ctx context.Context, auth BackendAuth, folderOrPath, query string) ([]CloudFileEntry, error) {
	if auth.AccessToken == "" {
		return nil, errors.New("missing Dropbox access token")
	}
	return ListDropboxFiles(ctx, auth.AccessToken, folderOrPath)
}

func (d *dropboxBackend) Download(ctx context.Context, auth BackendAuth, entry CloudFileEntry) ([]byte, error) {
	return DownloadDropboxFile(ctx, auth.AccessToken, entry.Path)
}

func (d *dropboxBackend) DownloadStream(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (io.ReadCloser, error) {
	return DownloadDropboxStream(ctx, auth.AccessToken, entry.Path)
}

func (d *dropboxBackend) Upload(ctx context.Context, auth BackendAuth, filename string, data []byte, targetFolder, existingID string) (string, error) {
	targetPath := "/" + filename
	if targetFolder != "" && targetFolder != "/" {
		targetPath = targetFolder + "/" + filename
	}
	return UploadDropboxFile(ctx, auth.AccessToken, targetPath, data)
}

func (d *dropboxBackend) UploadStream(ctx context.Context, auth BackendAuth, filename string, r io.Reader, size int64, targetFolder, _ string) (string, error) {
	targetPath := "/" + filename
	if targetFolder != "" && targetFolder != "/" {
		targetPath = targetFolder + "/" + filename
	}
	return UploadDropboxStream(ctx, auth.AccessToken, targetPath, r, size)
}

func (d *dropboxBackend) Share(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (string, error) {
	return ShareDropboxFile(ctx, auth.AccessToken, entry.Path)
}

// Built-in OneDrive / SharePoint StorageBackend (Microsoft Graph)

type oneDriveBackend struct{}

func (o *oneDriveBackend) Descriptor() BackendDescriptor {
	return BackendDescriptor{
		ID:            "onedrive",
		DisplayName:   "OneDrive",
		AuthKind:      "oauth2-pkce",
		ClientIDLabel: "Microsoft App (Client) ID",
		SupportsOAuth: true,
		Order:         3,
	}
}

func (o *oneDriveBackend) List(ctx context.Context, auth BackendAuth, folderOrPath, query string) ([]CloudFileEntry, error) {
	if auth.AccessToken == "" {
		return nil, errors.New("missing OneDrive access token")
	}
	return ListOneDriveFiles(ctx, auth.AccessToken, folderOrPath, query)
}

func (o *oneDriveBackend) Download(ctx context.Context, auth BackendAuth, entry CloudFileEntry) ([]byte, error) {
	return DownloadOneDriveFile(ctx, auth.AccessToken, entry.ID)
}

func (o *oneDriveBackend) DownloadStream(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (io.ReadCloser, error) {
	return DownloadOneDriveStream(ctx, auth.AccessToken, entry.ID)
}

func (o *oneDriveBackend) Upload(ctx context.Context, auth BackendAuth, filename string, data []byte, targetFolder, existingID string) (string, error) {
	return UploadOneDriveFile(ctx, auth.AccessToken, filename, data, targetFolder, existingID)
}

func (o *oneDriveBackend) UploadStream(ctx context.Context, auth BackendAuth, filename string, r io.Reader, size int64, targetFolder, existingID string) (string, error) {
	return UploadOneDriveStream(ctx, auth.AccessToken, filename, r, size, targetFolder, existingID)
}

func (o *oneDriveBackend) Share(ctx context.Context, auth BackendAuth, entry CloudFileEntry) (string, error) {
	return ShareOneDriveFile(ctx, auth.AccessToken, entry.ID)
}
