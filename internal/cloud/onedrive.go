package cloud

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	graphBaseURL                = "https://graph.microsoft.com/v1.0"
	oneDriveSimpleUploadMaxSize = int64(4 * 1024 * 1024)
	oneDriveUploadChunkSize     = int64(5 * 1024 * 1024)
)

func splitOneDriveRef(ref string) (driveID, itemID string) {
	if idx := strings.IndexByte(ref, ':'); idx > 0 && idx < len(ref)-1 {
		return ref[:idx], ref[idx+1:]
	}
	return "", ref
}

func oneDriveItemBaseURL(ref string) string {
	driveID, itemID := splitOneDriveRef(ref)
	if driveID != "" {
		return fmt.Sprintf("%s/drives/%s/items/%s", graphBaseURL, url.PathEscape(driveID), url.PathEscape(itemID))
	}
	return fmt.Sprintf("%s/me/drive/items/%s", graphBaseURL, url.PathEscape(itemID))
}

type graphDriveItem struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	Size                 int64  `json:"size"`
	LastModifiedDateTime string `json:"lastModifiedDateTime"`
	WebURL               string `json:"webUrl"`
	Folder               *struct {
		ChildCount int `json:"childCount"`
	} `json:"folder"`
	File *struct {
		MimeType string `json:"mimeType"`
	} `json:"file"`
	ParentReference *struct {
		DriveID string `json:"driveId"`
		Path    string `json:"path"`
	} `json:"parentReference"`
	Shared *struct {
		Scope string `json:"scope"`
	} `json:"shared"`
	RemoteItem *struct {
		ID                   string `json:"id"`
		Name                 string `json:"name"`
		Size                 int64  `json:"size"`
		LastModifiedDateTime string `json:"lastModifiedDateTime"`
		WebURL               string `json:"webUrl"`
		Folder               *struct {
			ChildCount int `json:"childCount"`
		} `json:"folder"`
		File *struct {
			MimeType string `json:"mimeType"`
		} `json:"file"`
		ParentReference *struct {
			DriveID string `json:"driveId"`
			Path    string `json:"path"`
		} `json:"parentReference"`
		Shared *struct {
			Scope string `json:"scope"`
		} `json:"shared"`
	} `json:"remoteItem"`
}

func toOneDriveCloudEntry(it graphDriveItem) CloudFileEntry {
	id := it.ID
	name := it.Name
	size := it.Size
	mod := it.LastModifiedDateTime
	webURL := it.WebURL
	isFolder := it.Folder != nil
	mimeType := ""
	if it.File != nil {
		mimeType = it.File.MimeType
	}
	isShared := it.Shared != nil
	driveID := ""
	if it.ParentReference != nil {
		driveID = it.ParentReference.DriveID
	}

	if it.RemoteItem != nil {
		isShared = true
		if it.RemoteItem.ID != "" {
			id = it.RemoteItem.ID
		}
		if it.RemoteItem.Name != "" {
			name = it.RemoteItem.Name
		}
		if it.RemoteItem.Size > 0 {
			size = it.RemoteItem.Size
		}
		if it.RemoteItem.LastModifiedDateTime != "" {
			mod = it.RemoteItem.LastModifiedDateTime
		}
		if it.RemoteItem.WebURL != "" {
			webURL = it.RemoteItem.WebURL
		}
		if it.RemoteItem.Folder != nil {
			isFolder = true
		}
		if it.RemoteItem.File != nil && it.RemoteItem.File.MimeType != "" {
			mimeType = it.RemoteItem.File.MimeType
		}
		if it.RemoteItem.ParentReference != nil && it.RemoteItem.ParentReference.DriveID != "" {
			driveID = it.RemoteItem.ParentReference.DriveID
		}
	}

	refID := id
	if driveID != "" && id != "" && !strings.Contains(id, ":") {
		refID = driveID + ":" + id
	}
	return CloudFileEntry{
		ID:           refID,
		Name:         name,
		Path:         refID,
		Size:         size,
		MimeType:     mimeType,
		ModifiedTime: mod,
		IsFolder:     isFolder,
		WebViewLink:  webURL,
		Provider:     "onedrive",
		Shared:       isShared,
	}
}

func parseGraphError(resp *http.Response, fallback string) error {
	var body struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = decodeBoundedJSON(resp.Body, &body)
	if body.Error != nil && body.Error.Message != "" {
		return errors.New(body.Error.Message)
	}
	return fmt.Errorf("%s (%d)", fallback, resp.StatusCode)
}

func ListOneDriveFiles(ctx context.Context, token, folderOrRef, search string) ([]CloudFileEntry, error) {
	if token == "" {
		return nil, errors.New("not connected to OneDrive")
	}
	var endpoint string
	switch {
	case strings.TrimSpace(search) != "":
		esc := strings.ReplaceAll(strings.TrimSpace(search), `'`, `''`)
		endpoint = fmt.Sprintf("%s/me/drive/root/search(q='%s')?$top=100", graphBaseURL, url.QueryEscape(esc))
	case folderOrRef == "sharedWithMe":
		endpoint = fmt.Sprintf("%s/me/drive/sharedWithMe?$top=100", graphBaseURL)
	case folderOrRef == "" || folderOrRef == "/" || folderOrRef == "root":
		endpoint = fmt.Sprintf("%s/me/drive/root/children?$top=100", graphBaseURL)
	default:
		endpoint = oneDriveItemBaseURL(folderOrRef) + "/children?$top=100"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseGraphError(resp, "failed to list OneDrive files")
	}

	var payload struct {
		Value []graphDriveItem `json:"value"`
	}
	if err := decodeBoundedJSON(resp.Body, &payload); err != nil {
		return nil, err
	}
	out := make([]CloudFileEntry, 0, len(payload.Value))
	for _, it := range payload.Value {
		out = append(out, toOneDriveCloudEntry(it))
	}
	return out, nil
}

// GetOneDriveSharedItem resolves an OneDrive or SharePoint sharing URL via MS Graph /shares/u!.../driveItem.
func GetOneDriveSharedItem(ctx context.Context, token, shareURL string) (CloudFileEntry, error) {
	if token == "" {
		return CloudFileEntry{}, errors.New("not connected to OneDrive")
	}
	encoded := base64.RawURLEncoding.EncodeToString([]byte(strings.TrimSpace(shareURL)))
	endpoint := fmt.Sprintf("%s/shares/u!%s/driveItem", graphBaseURL, encoded)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return CloudFileEntry{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return CloudFileEntry{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CloudFileEntry{}, parseGraphError(resp, "failed to resolve OneDrive share link")
	}
	var item graphDriveItem
	if err := decodeBoundedJSON(resp.Body, &item); err != nil {
		return CloudFileEntry{}, err
	}
	return toOneDriveCloudEntry(item), nil
}

func DownloadOneDriveFile(ctx context.Context, token, itemRef string) ([]byte, error) {
	rc, err := DownloadOneDriveStream(ctx, token, itemRef)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func DownloadOneDriveStream(ctx context.Context, token, itemRef string) (io.ReadCloser, error) {
	return DownloadOneDriveStreamWithLimit(ctx, token, itemRef, maxCloudDownloadBytes)
}

func DownloadOneDriveStreamWithLimit(ctx context.Context, token, itemRef string, maxBytes int64) (io.ReadCloser, error) {
	if maxBytes <= 0 {
		maxBytes = maxCloudDownloadBytes
	}
	if token == "" {
		return nil, errors.New("not connected to OneDrive")
	}
	endpoint := oneDriveItemBaseURL(itemRef) + "/content"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(120 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("failed to download from OneDrive (%d)", resp.StatusCode)
	}
	return &boundedReadCloser{rc: resp.Body, maxBytes: maxBytes}, nil
}

func CreateOneDriveFolder(ctx context.Context, token, name, parentRef string) (string, error) {
	if token == "" {
		return "", errors.New("not connected to OneDrive")
	}
	endpoint := fmt.Sprintf("%s/me/drive/root/children", graphBaseURL)
	if parentRef != "" && parentRef != "/" && parentRef != "root" && parentRef != "sharedWithMe" {
		endpoint = oneDriveItemBaseURL(parentRef) + "/children"
	}
	body, _ := json.Marshal(map[string]any{
		"name":                              name,
		"folder":                            map[string]any{},
		"@microsoft.graph.conflictBehavior": "rename",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", parseGraphError(resp, "failed to create OneDrive folder")
	}
	var it graphDriveItem
	if err := decodeBoundedJSON(resp.Body, &it); err != nil {
		return "", err
	}
	return toOneDriveCloudEntry(it).ID, nil
}

func oneDriveUploadTargetURL(filename, parentRef, existingRef, suffix string) string {
	escName := url.PathEscape(filename)
	if existingRef != "" {
		return oneDriveItemBaseURL(existingRef) + suffix
	}
	if parentRef == "" || parentRef == "/" || parentRef == "root" || parentRef == "sharedWithMe" {
		return fmt.Sprintf("%s/me/drive/root:/%s:%s", graphBaseURL, escName, suffix)
	}
	driveID, itemID := splitOneDriveRef(parentRef)
	if driveID != "" {
		return fmt.Sprintf("%s/drives/%s/items/%s:/%s:%s", graphBaseURL, url.PathEscape(driveID), url.PathEscape(itemID), escName, suffix)
	}
	return fmt.Sprintf("%s/me/drive/items/%s:/%s:%s", graphBaseURL, url.PathEscape(itemID), escName, suffix)
}

func UploadOneDriveFile(ctx context.Context, token, filename string, data []byte, parentRef, existingRef string) (string, error) {
	return UploadOneDriveStream(ctx, token, filename, bytes.NewReader(data), int64(len(data)), parentRef, existingRef)
}

// UploadOneDriveStream uses simple PUT for <= 4 MB payloads and MS Graph upload sessions
// (5 MB chunks) for larger payloads up to Keynix's 512 MB cap.
func UploadOneDriveStream(ctx context.Context, token, filename string, r io.Reader, size int64, parentRef, existingRef string) (string, error) {
	if token == "" {
		return "", errors.New("not connected to OneDrive")
	}
	if size < 0 {
		buf, err := io.ReadAll(io.LimitReader(r, MaxFetchBytes+1))
		if err != nil {
			return "", err
		}
		if int64(len(buf)) > MaxFetchBytes {
			return "", fmt.Errorf("upload exceeds %d MB without explicit stream size", MaxFetchBytes/1024/1024)
		}
		r = bytes.NewReader(buf)
		size = int64(len(buf))
	}

	if size <= oneDriveSimpleUploadMaxSize {
		endpoint := oneDriveUploadTargetURL(filename, parentRef, existingRef, "/content")
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, r)
		if err != nil {
			return "", err
		}
		req.ContentLength = size
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := newCloudHTTPClient(120 * time.Second).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", parseGraphError(resp, "failed to upload to OneDrive")
		}
		var it graphDriveItem
		if err := decodeBoundedJSON(resp.Body, &it); err != nil {
			return "", err
		}
		return toOneDriveCloudEntry(it).ID, nil
	}

	// Chunked upload session for payloads > 4 MB
	sessionEndpoint := oneDriveUploadTargetURL(filename, parentRef, existingRef, "/createUploadSession")
	sessionBody, _ := json.Marshal(map[string]any{
		"item": map[string]string{"@microsoft.graph.conflictBehavior": "replace"},
	})
	sReq, err := http.NewRequestWithContext(ctx, http.MethodPost, sessionEndpoint, bytes.NewReader(sessionBody))
	if err != nil {
		return "", err
	}
	sReq.Header.Set("Authorization", "Bearer "+token)
	sReq.Header.Set("Content-Type", "application/json")
	sResp, err := newCloudHTTPClient(20 * time.Second).Do(sReq)
	if err != nil {
		return "", err
	}
	defer sResp.Body.Close()
	if sResp.StatusCode < 200 || sResp.StatusCode >= 300 {
		return "", parseGraphError(sResp, "failed to create OneDrive upload session")
	}
	var sess struct {
		UploadURL string `json:"uploadUrl"`
	}
	if err := decodeBoundedJSON(sResp.Body, &sess); err != nil || sess.UploadURL == "" {
		return "", errors.New("invalid OneDrive upload session response")
	}

	chunkSize := oneDriveUploadChunkSize
	if chunkSize <= 0 {
		chunkSize = 5 * 1024 * 1024
	}
	buf := make([]byte, chunkSize)
	var offset int64
	var finalItem graphDriveItem
	client := newCloudHTTPClient(120 * time.Second)
	for offset < size {
		toRead := chunkSize
		if size-offset < toRead {
			toRead = size - offset
		}
		n, rErr := io.ReadFull(r, buf[:toRead])
		if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
			return "", rErr
		}
		if n == 0 {
			break
		}
		end := offset + int64(n) - 1
		cReq, err := http.NewRequestWithContext(ctx, http.MethodPut, sess.UploadURL, bytes.NewReader(buf[:n]))
		if err != nil {
			return "", err
		}
		cReq.ContentLength = int64(n)
		cReq.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, end, size))
		cResp, err := client.Do(cReq)
		if err != nil {
			return "", err
		}
		if cResp.StatusCode < 200 || cResp.StatusCode >= 300 {
			err := parseGraphError(cResp, "OneDrive chunk upload failed")
			_ = cResp.Body.Close()
			return "", err
		}
		if cResp.StatusCode == http.StatusOK || cResp.StatusCode == http.StatusCreated {
			_ = decodeBoundedJSON(cResp.Body, &finalItem)
		}
		_ = cResp.Body.Close()
		offset += int64(n)
	}
	return toOneDriveCloudEntry(finalItem).ID, nil
}

func ShareOneDriveFile(ctx context.Context, token, itemRef string) (string, error) {
	if token == "" {
		return "", errors.New("not connected to OneDrive")
	}
	endpoint := oneDriveItemBaseURL(itemRef) + "/createLink"
	for _, scope := range []string{"anonymous", "organization"} {
		body, _ := json.Marshal(map[string]string{"type": "view", "scope": scope})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
		if err != nil {
			return "", err
		}
		var out struct {
			Link struct {
				WebURL string `json:"webUrl"`
			} `json:"link"`
		}
		ok := resp.StatusCode >= 200 && resp.StatusCode < 300
		if ok {
			_ = decodeBoundedJSON(resp.Body, &out)
			_ = resp.Body.Close()
			if out.Link.WebURL != "" {
				return out.Link.WebURL, nil
			}
		} else {
			err := parseGraphError(resp, "failed to create OneDrive share link")
			_ = resp.Body.Close()
			if scope == "organization" {
				return "", err
			}
		}
	}
	return "", errors.New("could not create OneDrive share link")
}

// InviteOneDriveUser shares an OneDrive item directly with a recipient email ("read" or "write").
func InviteOneDriveUser(ctx context.Context, token, itemRef, emailAddress, role string) (string, error) {
	if token == "" {
		return "", errors.New("not connected to OneDrive")
	}
	emailAddress = strings.TrimSpace(emailAddress)
	if emailAddress == "" || !strings.Contains(emailAddress, "@") {
		return "", errors.New("valid recipient email address is required")
	}
	if role != "write" && role != "writer" {
		role = "read"
	} else {
		role = "write"
	}
	endpoint := oneDriveItemBaseURL(itemRef) + "/invite"
	body, _ := json.Marshal(map[string]any{
		"recipients":     []map[string]string{{"email": emailAddress}},
		"requireSignIn":  true,
		"sendInvitation": true,
		"roles":          []string{role},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", parseGraphError(resp, "failed to invite OneDrive user")
	}
	var out struct {
		Value []struct {
			Link struct {
				WebURL string `json:"webUrl"`
			} `json:"link"`
		} `json:"value"`
	}
	_ = decodeBoundedJSON(resp.Body, &out)
	if len(out.Value) > 0 && out.Value[0].Link.WebURL != "" {
		return out.Value[0].Link.WebURL, nil
	}
	return emailAddress, nil
}

func ListOneDrivePermissions(ctx context.Context, token, itemRef string) ([]DrivePermission, error) {
	if token == "" {
		return nil, errors.New("not connected to OneDrive")
	}
	endpoint := oneDriveItemBaseURL(itemRef) + "/permissions"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseGraphError(resp, "failed to list OneDrive permissions")
	}
	var payload struct {
		Value []struct {
			ID        string   `json:"id"`
			Roles     []string `json:"roles"`
			GrantedTo *struct {
				User *struct {
					DisplayName string `json:"displayName"`
					Email       string `json:"email"`
				} `json:"user"`
			} `json:"grantedTo"`
			GrantedToV2 *struct {
				User *struct {
					DisplayName string `json:"displayName"`
					Email       string `json:"email"`
				} `json:"user"`
			} `json:"grantedToV2"`
			Link *struct {
				Scope string `json:"scope"`
				Type  string `json:"type"`
			} `json:"link"`
		} `json:"value"`
	}
	if err := decodeBoundedJSON(resp.Body, &payload); err != nil {
		return nil, err
	}
	out := make([]DrivePermission, 0, len(payload.Value))
	for _, p := range payload.Value {
		role := "read"
		if len(p.Roles) > 0 {
			role = strings.Join(p.Roles, ",")
		}
		dp := DrivePermission{ID: p.ID, Role: role, Type: "user"}
		if p.GrantedToV2 != nil && p.GrantedToV2.User != nil {
			dp.DisplayName = p.GrantedToV2.User.DisplayName
			dp.EmailAddress = p.GrantedToV2.User.Email
		} else if p.GrantedTo != nil && p.GrantedTo.User != nil {
			dp.DisplayName = p.GrantedTo.User.DisplayName
			dp.EmailAddress = p.GrantedTo.User.Email
		}
		if p.Link != nil {
			dp.Type = p.Link.Scope
			if dp.DisplayName == "" {
				dp.DisplayName = "link (" + p.Link.Scope + ")"
			}
		}
		out = append(out, dp)
	}
	return out, nil
}

func RevokeOneDrivePermission(ctx context.Context, token, itemRef, permissionID string) error {
	if token == "" {
		return errors.New("not connected to OneDrive")
	}
	if strings.TrimSpace(permissionID) == "" {
		return errors.New("permission ID is required")
	}
	endpoint := fmt.Sprintf("%s/permissions/%s", oneDriveItemBaseURL(itemRef), url.PathEscape(permissionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := newCloudHTTPClient(20 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseGraphError(resp, "failed to revoke OneDrive permission")
	}
	return nil
}
