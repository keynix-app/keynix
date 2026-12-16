package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/fsutil"
	"github.com/keynix-app/keynix/internal/pgp"
)

const StealthIndexFilename = "_keynix_index.pgp"

// StealthIndex describes a zero-knowledge-filename encrypted folder or batch share.
// All filenames, checksums, and access hints reside strictly inside the signed PGP index.
type StealthIndex struct {
	Version    int                 `json:"version"`
	Title      string              `json:"title,omitempty"`
	CreatedAt  string              `json:"createdAt"`
	AccessHint string              `json:"accessHint,omitempty"` // "read-only" | "collaborative"
	Entries    []StealthIndexEntry `json:"entries"`
}

// StealthIndexEntry maps an opaque <uuid>.knx blob back to its sanitized name & SHA-256.
type StealthIndexEntry struct {
	BlobName        string `json:"blobName"`
	OriginalName    string `json:"originalName"`
	Size            int64  `json:"size"`
	PlaintextSHA256 string `json:"plaintextSha256"`
	CloudFileID     string `json:"cloudFileId,omitempty"`
}

// StealthShareRequest configures creating a Stealth Share locally or on a cloud backend.
type StealthShareRequest struct {
	Paths               []string
	Title               string
	AccessHint          string
	OutDir              string // required for local/NFS RW output
	CloudBackend        cloud.StorageBackend
	CloudAuth           cloud.BackendAuth
	CloudFolderID       string // optional parent folder on cloud
	CreateCloudSubdir   string // optional subfolder name to create on Google Drive
	Recipients          []pgp.StoredKey
	SymmetricPassphrase string
	SigningKey          *pgp.StoredKey
	SigningPassphrase   string
	UseArmor            bool
	Compress            bool
	RecordHistory       bool
}

// StealthShareResult reports where the encrypted blobs and index were written.
type StealthShareResult struct {
	OutDir        string
	CloudFolderID string
	IndexPath     string
	IndexFileID   string
	EntryCount    int
}

// StealthIndexResult returns the decrypted index along with sender signature outcome.
type StealthIndexResult struct {
	Index   StealthIndex
	Outcome pgp.DecryptOutcome
}

// ExtractStealthRequest configures decrypting and verifying a single StealthIndexEntry.
type ExtractStealthRequest struct {
	Entry                StealthIndexEntry
	SourceDir            string // used when CloudBackend == nil
	CloudBackend         cloud.StorageBackend
	CloudAuth            cloud.BackendAuth
	CloudEntry           cloud.CloudFileEntry
	OutDir               string
	PassphrasesByKeyID   map[string]string
	SymmetricPassphrase  string
	RequireTrustedSigner bool
	ForceOverwrite       bool
}

// ExtractStealthResult describes a verified, decrypted stealth file output.
type ExtractStealthResult struct {
	OutputPath   string
	BytesWritten int64
	SHA256       string
	Outcome      pgp.DecryptOutcome
}

func randomBlobName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b) + ".knx", nil
}

// sanitizeStealthRelativePath reduces a relative archive/stealth path into safe
// POSIX-style path segments without traversal or leading slashes.
func sanitizeStealthRelativePath(rel string) string {
	rel = strings.ReplaceAll(rel, "\\", "/")
	var cleanParts []string
	for _, seg := range strings.Split(rel, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		cleanParts = append(cleanParts, fsutil.SanitizeFilename(seg, "file"))
	}
	if len(cleanParts) == 0 {
		return "keynix-file"
	}
	return strings.Join(cleanParts, "/")
}

type stealthInputItem struct {
	absPath string
	relName string
	size    int64
}

func collectStealthInputs(paths []string) ([]stealthInputItem, error) {
	if len(paths) == 0 {
		return nil, errors.New("select at least one file or folder")
	}
	var out []stealthInputItem
	var totalBytes int64
	for _, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symbolic links are not allowed in stealth shares: %s", filepath.Base(p))
		}
		if info.IsDir() {
			rootName := fsutil.SanitizeFilename(filepath.Base(p), "folder")
			err := filepath.WalkDir(p, func(cur string, d os.DirEntry, wErr error) error {
				if wErr != nil {
					return wErr
				}
				if d.Type()&os.ModeSymlink != 0 {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				fi, iErr := d.Info()
				if iErr != nil {
					return iErr
				}
				totalBytes += fi.Size()
				if totalBytes > pgp.MaxDecryptedSize {
					return errors.New("total stealth share size exceeds 512 MB limit")
				}
				rel, _ := filepath.Rel(p, cur)
				out = append(out, stealthInputItem{
					absPath: cur,
					relName: sanitizeStealthRelativePath(filepath.ToSlash(filepath.Join(rootName, rel))),
					size:    fi.Size(),
				})
				if len(out) > 500 {
					return errors.New("too many files in stealth share (max 500)")
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		} else {
			if !info.Mode().IsRegular() {
				return nil, errors.New("target is not a regular file")
			}
			totalBytes += info.Size()
			if totalBytes > pgp.MaxDecryptedSize {
				return nil, errors.New("total stealth share size exceeds 512 MB limit")
			}
			out = append(out, stealthInputItem{
				absPath: p,
				relName: fsutil.SanitizeFilename(filepath.Base(p), "file"),
				size:    info.Size(),
			})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no files found to package")
	}
	return out, nil
}

// CreateStealthShare encrypts every target into a random <uuid>.knx blob without leaking
// real filenames in filenames or PGP literal headers, then writes/uploads signed _keynix_index.pgp.
func (s *Service) CreateStealthShare(ctx context.Context, req StealthShareRequest) (StealthShareResult, error) {
	items, err := collectStealthInputs(req.Paths)
	if err != nil {
		return StealthShareResult{}, err
	}
	if req.CloudBackend == nil {
		if strings.TrimSpace(req.OutDir) == "" {
			return StealthShareResult{}, errors.New("output folder is required for local stealth share")
		}
		if err := os.MkdirAll(req.OutDir, 0o700); err != nil {
			return StealthShareResult{}, err
		}
		if !fsutil.IsDirWritable(req.OutDir) {
			return StealthShareResult{}, fmt.Errorf("destination %q is read-only or not writable", req.OutDir)
		}
	}

	targetFolderID := req.CloudFolderID
	if req.CloudBackend != nil && strings.TrimSpace(req.CreateCloudSubdir) != "" {
		subdirName := strings.TrimSpace(req.CreateCloudSubdir)
		switch req.CloudBackend.Descriptor().ID {
		case "google":
			folderID, cErr := cloud.CreateGoogleDriveFolder(ctx, req.CloudAuth.AccessToken, subdirName, targetFolderID)
			if cErr != nil {
				return StealthShareResult{}, cErr
			}
			targetFolderID = folderID
		case "onedrive":
			folderID, cErr := cloud.CreateOneDriveFolder(ctx, req.CloudAuth.AccessToken, subdirName, targetFolderID)
			if cErr != nil {
				return StealthShareResult{}, cErr
			}
			targetFolderID = folderID
		}
	}

	entries := make([]StealthIndexEntry, 0, len(items))
	var createdLocal []string
	cleanupLocal := func() {
		for _, p := range createdLocal {
			_ = os.Remove(p)
		}
	}

	for _, it := range items {
		blobName, bErr := randomBlobName()
		if bErr != nil {
			cleanupLocal()
			return StealthShareResult{}, bErr
		}
		inFile, oErr := os.Open(it.absPath)
		if oErr != nil {
			cleanupLocal()
			return StealthShareResult{}, oErr
		}

		hasher := sha256.New()
		tee := io.TeeReader(inFile, hasher)

		encOpts := pgp.EncryptStreamOptions{
			Filename:            "blob.bin", // omit real filename from PGP literal packet header
			Recipients:          req.Recipients,
			SymmetricPassphrase: req.SymmetricPassphrase,
			SigningKey:          req.SigningKey,
			SigningPassphrase:   req.SigningPassphrase,
			UseArmor:            false, // binary ciphertext keeps .knx opaque and compact
			Compress:            req.Compress,
		}

		var cloudFileID string
		if req.CloudBackend != nil {
			// Encrypt to a local temp file first so UploadStream gets exact size without RAM buffering.
			tmpBlob, tErr := os.CreateTemp("", "keynix-knx-*.tmp")
			if tErr != nil {
				_ = inFile.Close()
				return StealthShareResult{}, tErr
			}
			tmpPath := tmpBlob.Name()
			if eErr := s.Crypto.EncryptStream(tmpBlob, tee, encOpts); eErr != nil {
				_ = tmpBlob.Close()
				_ = os.Remove(tmpPath)
				_ = inFile.Close()
				return StealthShareResult{}, eErr
			}
			_ = tmpBlob.Close()
			_ = inFile.Close()

			st, stErr := os.Stat(tmpPath)
			if stErr != nil {
				_ = os.Remove(tmpPath)
				return StealthShareResult{}, stErr
			}
			rf, rErr := os.Open(tmpPath)
			if rErr != nil {
				_ = os.Remove(tmpPath)
				return StealthShareResult{}, rErr
			}
			var upErr error
			if sb, ok := req.CloudBackend.(cloud.StreamingStorageBackend); ok {
				cloudFileID, upErr = sb.UploadStream(ctx, req.CloudAuth, blobName, rf, st.Size(), targetFolderID, "")
			} else {
				data, rdErr := io.ReadAll(rf)
				if rdErr != nil {
					upErr = rdErr
				} else {
					cloudFileID, upErr = req.CloudBackend.Upload(ctx, req.CloudAuth, blobName, data, targetFolderID, "")
				}
			}
			_ = rf.Close()
			_ = os.Remove(tmpPath)
			if upErr != nil {
				return StealthShareResult{}, upErr
			}
		} else {
			destBlob := filepath.Join(req.OutDir, blobName)
			writtenPath, wErr := fsutil.WriteStreamNew(req.OutDir, blobName, 0o644, func(w io.Writer) error {
				return s.Crypto.EncryptStream(w, tee, encOpts)
			})
			_ = inFile.Close()
			if wErr != nil {
				cleanupLocal()
				return StealthShareResult{}, wErr
			}
			if writtenPath != destBlob {
				blobName = filepath.Base(writtenPath)
			}
			createdLocal = append(createdLocal, writtenPath)
		}

		entries = append(entries, StealthIndexEntry{
			BlobName:        blobName,
			OriginalName:    it.relName,
			Size:            it.size,
			PlaintextSHA256: hex.EncodeToString(hasher.Sum(nil)),
			CloudFileID:     cloudFileID,
		})
	}

	idx := StealthIndex{
		Version:    1,
		Title:      strings.TrimSpace(req.Title),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		AccessHint: req.AccessHint,
		Entries:    entries,
	}
	if idx.AccessHint == "" {
		idx.AccessHint = "read-only"
	}
	idxJSON, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		cleanupLocal()
		return StealthShareResult{}, err
	}

	idxCipher, err := s.Crypto.EncryptBytesWithProgress(
		idxJSON,
		StealthIndexFilename,
		req.Recipients,
		req.SymmetricPassphrase,
		req.SigningKey,
		req.SigningPassphrase,
		req.UseArmor,
		true,
		nil,
	)
	if err != nil {
		cleanupLocal()
		return StealthShareResult{}, err
	}

	res := StealthShareResult{
		OutDir:        req.OutDir,
		CloudFolderID: targetFolderID,
		EntryCount:    len(entries),
	}
	if req.CloudBackend != nil {
		var idxID string
		var upErr error
		if sb, ok := req.CloudBackend.(cloud.StreamingStorageBackend); ok {
			idxID, upErr = sb.UploadStream(ctx, req.CloudAuth, StealthIndexFilename, bytes.NewReader(idxCipher), int64(len(idxCipher)), targetFolderID, "")
		} else {
			idxID, upErr = req.CloudBackend.Upload(ctx, req.CloudAuth, StealthIndexFilename, idxCipher, targetFolderID, "")
		}
		if upErr != nil {
			return StealthShareResult{}, upErr
		}
		res.IndexFileID = idxID
	} else {
		idxPath, wErr := fsutil.WriteNewFile(req.OutDir, StealthIndexFilename, idxCipher, 0o644)
		if wErr != nil {
			cleanupLocal()
			return StealthShareResult{}, wErr
		}
		res.IndexPath = idxPath
	}

	if req.RecordHistory && s.Store != nil {
		target := req.OutDir
		if res.CloudFolderID != "" {
			target = req.CloudBackend.Descriptor().ID + ":" + res.CloudFolderID
		}
		s.Store.AddHistory("stealth-share", fmt.Sprintf("%d file(s)", len(entries)), "success", target)
	}
	return res, nil
}

// OpenStealthIndex decrypts _keynix_index.pgp, verifies signer policy if configured, and
// sanitizes every OriginalName before returning it to the UI/CLI.
func (s *Service) OpenStealthIndex(rawIndex []byte, passMap map[string]string, symPass string, requireTrustedSigner bool) (StealthIndexResult, error) {
	snap, err := s.Store.Snapshot()
	if err != nil {
		return StealthIndexResult{}, err
	}
	out, err := s.Crypto.DecryptBytes(rawIndex, snap.Keyring, passMap, symPass)
	if err != nil {
		return StealthIndexResult{}, err
	}
	if err := checkStrictSignerPolicy(requireTrustedSigner || snap.Settings.RequireTrustedSigner, out); err != nil {
		return StealthIndexResult{}, err
	}
	var idx StealthIndex
	if err := json.Unmarshal(out.Data, &idx); err != nil {
		return StealthIndexResult{}, fmt.Errorf("invalid stealth index format: %w", err)
	}
	if len(idx.Entries) == 0 {
		return StealthIndexResult{}, errors.New("stealth index contains no entries")
	}
	for i := range idx.Entries {
		idx.Entries[i].BlobName = fsutil.SanitizeFilename(idx.Entries[i].BlobName, "")
		idx.Entries[i].OriginalName = sanitizeStealthRelativePath(idx.Entries[i].OriginalName)
	}
	return StealthIndexResult{Index: idx, Outcome: out}, nil
}

// ExtractStealthEntry decrypts one blob from a local/NFS dir or Cloud backend,
// enforces strict signer policy if configured, verifies PlaintextSHA256, and writes safely to OutDir.
func (s *Service) ExtractStealthEntry(ctx context.Context, req ExtractStealthRequest) (ExtractStealthResult, error) {
	if strings.TrimSpace(req.OutDir) == "" {
		return ExtractStealthResult{}, errors.New("output folder is required")
	}
	if err := os.MkdirAll(req.OutDir, 0o700); err != nil {
		return ExtractStealthResult{}, err
	}
	if !fsutil.IsDirWritable(req.OutDir) {
		return ExtractStealthResult{}, fmt.Errorf("output folder %q is not writable", req.OutDir)
	}
	snap, err := s.Store.Snapshot()
	if err != nil {
		return ExtractStealthResult{}, err
	}

	var srcReader io.ReadCloser
	if req.CloudBackend != nil {
		if req.CloudBackend.Descriptor().ID == "google" && req.CloudEntry.ID != "" {
			srcReader, err = cloud.DownloadGoogleDriveStreamWithLimit(ctx, req.CloudAuth.AccessToken, req.CloudEntry.ID, pgp.MaxDecryptedSize)
		} else if req.CloudBackend.Descriptor().ID == "onedrive" && req.CloudEntry.ID != "" {
			srcReader, err = cloud.DownloadOneDriveStreamWithLimit(ctx, req.CloudAuth.AccessToken, req.CloudEntry.ID, pgp.MaxDecryptedSize)
		} else if sb, ok := req.CloudBackend.(cloud.StreamingStorageBackend); ok {
			srcReader, err = sb.DownloadStream(ctx, req.CloudAuth, req.CloudEntry)
		} else {
			data, dlErr := req.CloudBackend.Download(ctx, req.CloudAuth, req.CloudEntry)
			if dlErr != nil {
				return ExtractStealthResult{}, dlErr
			}
			srcReader = io.NopCloser(bytes.NewReader(data))
		}
		if err != nil {
			return ExtractStealthResult{}, err
		}
	} else {
		blobName := fsutil.SanitizeFilename(req.Entry.BlobName, "")
		blobPath := filepath.Join(req.SourceDir, blobName)
		if _, err := CheckRegularFileLimited(blobPath, pgp.MaxDecryptedSize); err != nil {
			return ExtractStealthResult{}, err
		}
		f, oErr := os.Open(blobPath)
		if oErr != nil {
			return ExtractStealthResult{}, oErr
		}
		srcReader = f
	}
	defer srcReader.Close()

	relTarget := sanitizeStealthRelativePath(req.Entry.OriginalName)
	subRelDir := filepath.Dir(filepath.FromSlash(relTarget))
	finalDir := req.OutDir
	if subRelDir != "." && subRelDir != "" {
		finalDir = filepath.Join(req.OutDir, subRelDir)
		if mkErr := os.MkdirAll(finalDir, 0o700); mkErr != nil {
			return ExtractStealthResult{}, mkErr
		}
	}
	baseName := filepath.Base(filepath.FromSlash(relTarget))

	tmp, err := os.CreateTemp(finalDir, ".keynix-stealth-*.tmp")
	if err != nil {
		return ExtractStealthResult{}, err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return ExtractStealthResult{}, err
	}

	hasher := sha256.New()
	cw := &countingWriter{w: tmp}
	outcome, err := s.Crypto.DecryptStream(io.MultiWriter(cw, hasher), srcReader, pgp.DecryptStreamOptions{
		Keyring:             snap.Keyring,
		PassphrasesByKeyID:  req.PassphrasesByKeyID,
		SymmetricPassphrase: req.SymmetricPassphrase,
		MaxOutputBytes:      pgp.MaxDecryptedSize,
	})
	if err != nil {
		return ExtractStealthResult{}, err
	}
	if err := checkStrictSignerPolicy(req.RequireTrustedSigner || snap.Settings.RequireTrustedSigner, outcome); err != nil {
		return ExtractStealthResult{}, err
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if req.Entry.PlaintextSHA256 != "" && !strings.EqualFold(actualSHA, req.Entry.PlaintextSHA256) {
		return ExtractStealthResult{}, fmt.Errorf("integrity mismatch for %s: SHA-256 does not match signed stealth index", relTarget)
	}
	if err := tmp.Sync(); err != nil {
		return ExtractStealthResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return ExtractStealthResult{}, err
	}

	finalPath, err := commitTempFile(tmpName, "", finalDir, baseName, 0o600, req.ForceOverwrite)
	if err != nil {
		return ExtractStealthResult{}, err
	}
	cleanupTmp = false
	return ExtractStealthResult{
		OutputPath:   finalPath,
		BytesWritten: cw.n,
		SHA256:       actualSHA,
		Outcome:      outcome,
	}, nil
}
