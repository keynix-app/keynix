// Package app implements Keynix's shared application use-cases (file encryption,
// decryption, recipient resolution, and key import) for both desktop UI and CLI.
package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/keynix-app/keynix/internal/vault"
)

const MaxKeyImportBytes = 10 << 20 // 10 MB

// AmbiguousRecipientError reports that a recipient selector matched multiple keys.
type AmbiguousRecipientError struct {
	Query string
}

func (e AmbiguousRecipientError) Error() string {
	return fmt.Sprintf("%q matches several keys — use the Key ID", e.Query)
}

// ProgressPhase describes the current stage of an application operation.
type ProgressPhase string

const (
	PhaseScan    ProgressPhase = "scan"
	PhaseZip     ProgressPhase = "zip"
	PhaseEncrypt ProgressPhase = "encrypt"
	PhaseUpload  ProgressPhase = "upload"
	PhaseSave    ProgressPhase = "save"
	PhaseDone    ProgressPhase = "done"
)

// ProgressEvent reports incremental progress to presentation layers (GUI/CLI).
type ProgressEvent struct {
	Phase  ProgressPhase
	Detail string
	Ratio  float64
	Done   int64
	Total  int64
}

// Service coordinates vault state, cryptography providers, cloud backends, and safe filesystem I/O.
type Service struct {
	Store  *vault.Store
	Crypto pgp.Provider
}

// NewService creates an application Service using pgp.DefaultProvider when crypto is nil.
func NewService(store *vault.Store, crypto pgp.Provider) *Service {
	if crypto == nil {
		crypto = pgp.DefaultProvider()
	}
	return &Service{
		Store:  store,
		Crypto: crypto,
	}
}

// ResolveRecipients matches each comma-separated token in query against Key ID,
// fingerprint, or email and rejects unknown or ambiguous matches.
func ResolveRecipients(keyring []pgp.StoredKey, query string) ([]pgp.StoredKey, error) {
	var out []pgp.StoredKey
	seen := map[string]bool{}
	for _, raw := range strings.Split(query, ",") {
		t := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "0x"))
		if t == "" {
			continue
		}
		var hits []pgp.StoredKey
		for _, k := range keyring {
			if strings.ToLower(k.ID) == t || strings.ToLower(k.Fingerprint) == t || strings.ToLower(k.Email) == t {
				hits = append(hits, k)
			}
		}
		switch len(hits) {
		case 0:
			return nil, fmt.Errorf("recipient not found: %s", raw)
		case 1:
			if !seen[hits[0].ID] {
				seen[hits[0].ID] = true
				out = append(out, hits[0])
			}
		default:
			return nil, AmbiguousRecipientError{Query: raw}
		}
	}
	return out, nil
}

// CheckRegularFileLimited validates via Lstat that path points directly to a regular
// file (not a symlink or special device) within maxBytes.
func CheckRegularFileLimited(path string, maxBytes int64) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("target is not a regular file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum size limit (%d MB)", maxBytes/(1024*1024))
	}
	return info, nil
}

// ReadRegularFileLimited safely validates and reads a bounded regular file.
func ReadRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	if _, err := CheckRegularFileLimited(path, maxBytes); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// ImportKeysFromBytes parses OpenPGP keys from memory and stores them in the vault.
func (s *Service) ImportKeysFromBytes(data []byte, source string) ([]pgp.StoredKey, error) {
	parsed, err := pgp.ParseKeys(data, source)
	if err != nil {
		return nil, err
	}
	if err := s.Store.UpsertKeys(parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

// ImportKeysFromFile parses and upserts OpenPGP keys from a bounded regular file into the vault.
func (s *Service) ImportKeysFromFile(path, source string, maxBytes int64) ([]pgp.StoredKey, error) {
	if maxBytes <= 0 {
		maxBytes = MaxKeyImportBytes
	}
	data, err := ReadRegularFileLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	return s.ImportKeysFromBytes(data, source)
}

// DownloadCloudFile downloads a cloud entry using StreamingStorageBackend.DownloadStream when
// supported, enforcing cloud.MaxFetchBytes, and falling back to backend.Download otherwise.
func (s *Service) DownloadCloudFile(ctx context.Context, backend cloud.StorageBackend, auth cloud.BackendAuth, entry cloud.CloudFileEntry) ([]byte, error) {
	if backend == nil {
		return nil, errors.New("missing storage backend")
	}
	if sb, ok := backend.(cloud.StreamingStorageBackend); ok {
		rc, err := sb.DownloadStream(ctx, auth, entry)
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, cloud.MaxFetchBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > cloud.MaxFetchBytes {
			return nil, fmt.Errorf("download exceeds maximum size (%d MB)", cloud.MaxFetchBytes/(1024*1024))
		}
		return data, nil
	}
	return backend.Download(ctx, auth, entry)
}

// DownloadCloudFileToTemp streams a cloud file (supporting Google Drive large files up to pgp.MaxDecryptedSize)
// into a private 0600 temporary file on disk so files > 50 MB can be decrypted without buffering in RAM.
func (s *Service) DownloadCloudFileToTemp(ctx context.Context, backend cloud.StorageBackend, auth cloud.BackendAuth, entry cloud.CloudFileEntry) (string, int64, error) {
	if backend == nil {
		return "", 0, errors.New("missing storage backend")
	}
	var rc io.ReadCloser
	var err error
	if backend.Descriptor().ID == "google" && entry.ID != "" {
		rc, err = cloud.DownloadGoogleDriveStreamWithLimit(ctx, auth.AccessToken, entry.ID, pgp.MaxDecryptedSize)
	} else if backend.Descriptor().ID == "onedrive" && entry.ID != "" {
		rc, err = cloud.DownloadOneDriveStreamWithLimit(ctx, auth.AccessToken, entry.ID, pgp.MaxDecryptedSize)
	} else if sb, ok := backend.(cloud.StreamingStorageBackend); ok {
		rc, err = sb.DownloadStream(ctx, auth, entry)
	} else {
		data, dlErr := backend.Download(ctx, auth, entry)
		if dlErr != nil {
			return "", 0, dlErr
		}
		rc = io.NopCloser(bytes.NewReader(data))
	}
	if err != nil {
		return "", 0, err
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "keynix-cloud-*.tmp")
	if err != nil {
		return "", 0, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", 0, err
	}
	cw := &countingWriter{w: tmp}
	n, err := io.Copy(cw, io.LimitReader(rc, pgp.MaxDecryptedSize+1))
	if err != nil {
		return "", 0, err
	}
	if n > pgp.MaxDecryptedSize {
		return "", 0, pgp.ErrMessageTooLarge
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	cleanup = false
	return tmpPath, n, nil
}

// SignCleartext signs text with an OpenPGP cleartext signature via the configured crypto provider.
func (s *Service) SignCleartext(text string, signer pgp.StoredKey, pass string, recordHistory bool) (string, error) {
	signed, err := s.Crypto.SignCleartext(text, signer, pass)
	if err != nil {
		return "", err
	}
	if recordHistory && s.Store != nil {
		s.Store.AddHistory("sign", "Notepad", "success", signer.ID)
	}
	return signed, nil
}

// VerifyCleartext verifies an OpenPGP clearsigned message against the current vault keyring.
func (s *Service) VerifyCleartext(signedText string, recordHistory bool) (string, []pgp.SignatureInfo, error) {
	snap, err := s.Store.Snapshot()
	if err != nil {
		return "", nil, err
	}
	plain, sigs, err := s.Crypto.VerifyCleartext(signedText, snap.Keyring)
	if err != nil {
		return "", nil, err
	}
	if recordHistory && s.Store != nil {
		s.Store.AddHistory("verify", "Notepad", "success", "")
	}
	return plain, sigs, nil
}

// EncryptText encrypts UTF-8 text (armored) using the configured crypto provider.
func (s *Service) EncryptText(plainText string, recs []pgp.StoredKey, symPass string, signer *pgp.StoredKey, signPass string, recordHistory bool) ([]byte, error) {
	out, err := s.Crypto.EncryptBytesWithProgress([]byte(plainText), "notepad.txt", recs, symPass, signer, signPass, true, true, nil)
	if err != nil {
		return nil, err
	}
	if recordHistory && s.Store != nil {
		s.Store.AddHistory("encrypt-text", "Notepad", "success", "")
	}
	return out, nil
}

func checkStrictSignerPolicy(require bool, outcome pgp.DecryptOutcome) error {
	if !require {
		return nil
	}
	v := pgp.EvaluateSignatures(outcome.Signatures)
	if v.HasValidKnownSigner() {
		return nil
	}
	switch v.Level {
	case pgp.SigTrustUnsigned:
		return errors.New("strict signer policy enabled: encrypted payload has no OpenPGP signature")
	case pgp.SigTrustInvalid:
		return fmt.Errorf("strict signer policy enabled: invalid signature (%s)", v.ErrorDetail)
	case pgp.SigTrustUnknownSigner:
		return fmt.Errorf("strict signer policy enabled: signer key %s is not in your keyring", v.PrimaryKeyID)
	case pgp.SigTrustUntrustedKey:
		return fmt.Errorf("strict signer policy enabled: signer key %s is revoked, expired, or marked untrusted", v.PrimaryKeyID)
	default:
		return errors.New("strict signer policy enabled: signature could not be trusted")
	}
}

// ExportPublicKeyToDir writes a public key (.pub.asc) without overwriting
// existing files into a writable directory for air-gapped / shared-folder exchange.
func ExportPublicKeyToDir(key pgp.StoredKey, outDir string) (string, error) {
	if strings.TrimSpace(key.PublicKeyArmored) == "" {
		return "", errors.New("selected key has no public key block")
	}
	if !fsutil.IsDirWritable(outDir) {
		return "", fmt.Errorf("destination directory %q is read-only or not writable", outDir)
	}
	base := key.Alias
	if base == "" {
		base = key.PrimaryUserID
	}
	if base == "" {
		base = key.ID
	}
	shortID := key.ID
	if len(shortID) > 8 {
		shortID = shortID[len(shortID)-8:]
	}
	name := fsutil.SanitizeFilename(base, "key") + "_" + strings.ToUpper(shortID) + ".pub.asc"
	return fsutil.WriteNewFile(outDir, name, []byte(key.PublicKeyArmored), 0o644)
}

// DecryptBytes decrypts an armored or binary PGP payload in memory and optionally logs audit history.
func (s *Service) DecryptBytes(raw []byte, passMap map[string]string, symPass string, historyAction, historyTarget, historyDetail string) (pgp.DecryptOutcome, error) {
	snap, err := s.Store.Snapshot()
	if err != nil {
		return pgp.DecryptOutcome{}, err
	}
	out, err := s.Crypto.DecryptBytes(raw, snap.Keyring, passMap, symPass)
	if err != nil {
		return pgp.DecryptOutcome{}, err
	}
	if pErr := checkStrictSignerPolicy(snap.Settings.RequireTrustedSigner, out); pErr != nil {
		if historyAction != "" && s.Store != nil {
			s.Store.AddHistory(historyAction, historyTarget, "error", pErr.Error())
		}
		return pgp.DecryptOutcome{}, pErr
	}
	if historyAction != "" && s.Store != nil {
		s.Store.AddHistory(historyAction, historyTarget, "success", historyDetail)
	}
	return out, nil
}

// ErrEncryptBackConflict is returned when the source file changed since it was decrypted.
var ErrEncryptBackConflict = errors.New("conflict: source file changed since last decrypt — review before overwriting")

// EncryptBackRequest configures re-encrypting edited plaintext back to a monitored source.
type EncryptBackRequest struct {
	Target                 vault.MonitoredItem
	PlainBytes             []byte
	Recipients             []pgp.StoredKey
	Symmetric              string
	UseArmor               bool
	Compress               bool
	CloudBackend           cloud.StorageBackend
	CloudAuth              cloud.BackendAuth
	ForceOverwriteConflict bool
}

// EncryptBackResult describes the outcome of EncryptBackMonitored.
type EncryptBackResult struct {
	NeedsCustomSave bool
	CipherBytes     []byte
	RemoteSHA256    string
}

func computeCurrentSourceSHA256(ctx context.Context, req EncryptBackRequest) (string, bool) {
	if req.Target.SourceType == "local-file" {
		f, err := os.Open(req.Target.SourceName)
		if err != nil {
			return "", false
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, io.LimitReader(f, pgp.MaxDecryptedSize+1)); err != nil {
			return "", false
		}
		return hex.EncodeToString(h.Sum(nil)), true
	}
	if req.CloudBackend != nil {
		entry := cloud.CloudFileEntry{
			ID:       req.Target.CloudFileID,
			Name:     req.Target.SourceName,
			Path:     req.Target.CloudPath,
			Provider: req.Target.SourceType,
		}
		var rc io.ReadCloser
		var err error
		if req.CloudBackend.Descriptor().ID == "google" && entry.ID != "" {
			rc, err = cloud.DownloadGoogleDriveStreamWithLimit(ctx, req.CloudAuth.AccessToken, entry.ID, pgp.MaxDecryptedSize)
		} else if req.CloudBackend.Descriptor().ID == "onedrive" && entry.ID != "" {
			rc, err = cloud.DownloadOneDriveStreamWithLimit(ctx, req.CloudAuth.AccessToken, entry.ID, pgp.MaxDecryptedSize)
		} else if sb, ok := req.CloudBackend.(cloud.StreamingStorageBackend); ok {
			rc, err = sb.DownloadStream(ctx, req.CloudAuth, entry)
		} else {
			data, dlErr := req.CloudBackend.Download(ctx, req.CloudAuth, entry)
			if dlErr != nil {
				return "", false
			}
			return pgp.ComputeSHA256(data), true
		}
		if err != nil {
			return "", false
		}
		defer rc.Close()
		h := sha256.New()
		if _, err := io.Copy(h, io.LimitReader(rc, pgp.MaxDecryptedSize+1)); err != nil {
			return "", false
		}
		return hex.EncodeToString(h.Sum(nil)), true
	}
	return "", false
}

// EncryptBackMonitored re-encrypts monitored plaintext, checks for optimistic source conflicts,
// writes back to local or cloud storage, and updates vault state + history on persistence.
func (s *Service) EncryptBackMonitored(ctx context.Context, req EncryptBackRequest) (EncryptBackResult, error) {
	if req.Target.ReadOnly {
		return EncryptBackResult{}, errors.New("read-only share cannot be encrypted back to source; save a local copy or encrypt a new file instead")
	}
	if !req.ForceOverwriteConflict && strings.TrimSpace(req.Target.EncryptedSHA256) != "" {
		if curSHA, ok := computeCurrentSourceSHA256(ctx, req); ok && !strings.EqualFold(curSHA, req.Target.EncryptedSHA256) {
			return EncryptBackResult{RemoteSHA256: curSHA}, ErrEncryptBackConflict
		}
	}
	enc, err := s.Crypto.EncryptBytesWithProgress(
		req.PlainBytes,
		req.Target.DecryptedName,
		req.Recipients,
		req.Symmetric,
		nil,
		"",
		req.UseArmor,
		req.Compress,
		nil,
	)
	if err != nil {
		return EncryptBackResult{}, err
	}
	switch {
	case req.Target.SourceType == "local-file":
		if wErr := fsutil.WriteFileAtomic(req.Target.SourceName, enc, 0o600); wErr != nil {
			return EncryptBackResult{}, wErr
		}
	case req.CloudBackend != nil:
		if sb, ok := req.CloudBackend.(cloud.StreamingStorageBackend); ok {
			if _, wErr := sb.UploadStream(ctx, req.CloudAuth, req.Target.SourceName, bytes.NewReader(enc), int64(len(enc)), req.Target.CloudPath, req.Target.CloudFileID); wErr != nil {
				return EncryptBackResult{}, wErr
			}
		} else {
			if _, wErr := req.CloudBackend.Upload(ctx, req.CloudAuth, req.Target.SourceName, enc, req.Target.CloudPath, req.Target.CloudFileID); wErr != nil {
				return EncryptBackResult{}, wErr
			}
		}
	default:
		return EncryptBackResult{NeedsCustomSave: true, CipherBytes: enc}, nil
	}

	newCipherSHA := pgp.ComputeSHA256(enc)
	if err := s.commitMonitoredEncryptBackWithSHA(req.Target.ID, req.Target.SourceName, req.Target.SourceType, req.PlainBytes, newCipherSHA); err != nil {
		return EncryptBackResult{}, err
	}
	return EncryptBackResult{}, nil
}

// CommitMonitoredEncryptBack marks a monitored item clean with updated content and records history.
func (s *Service) CommitMonitoredEncryptBack(targetID, sourceName, sourceType string, plainBytes []byte) error {
	return s.commitMonitoredEncryptBackWithSHA(targetID, sourceName, sourceType, plainBytes, "")
}

func (s *Service) commitMonitoredEncryptBackWithSHA(targetID, sourceName, sourceType string, plainBytes []byte, newCipherSHA string) error {
	if err := s.Store.Update(func(d *vault.VaultData) error {
		for i := range d.Monitored {
			if d.Monitored[i].ID == targetID {
				d.Monitored[i].ContentBytesBase64 = base64.StdEncoding.EncodeToString(plainBytes)
				d.Monitored[i].DecryptedSHA256 = pgp.ComputeSHA256(plainBytes)
				if newCipherSHA != "" {
					d.Monitored[i].EncryptedSHA256 = newCipherSHA
				}
				d.Monitored[i].IsDirty = false
				d.Monitored[i].LastModifiedAt = time.Now().UTC().Format(time.RFC3339)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	s.Store.AddHistory("encrypt-back", sourceName, "success", sourceType)
	return nil
}

// EncryptFilesRequest configures encrypting a file, folder, or multi-file batch.
type EncryptFilesRequest struct {
	Paths               []string
	IsFolder            bool
	ArchiveName         string // optional explicit archive filename (without .pgp/.asc)
	OutDir              string // used when OutPath == "" and CloudBackend == nil
	OutPath             string // optional explicit file path (CLI --out)
	ForceOverwrite      bool   // applies only to explicit OutPath
	Recipients          []pgp.StoredKey
	SymmetricPassphrase string
	SigningKey          *pgp.StoredKey
	SigningPassphrase   string
	UseArmor            bool
	Compress            bool
	CloudBackend        cloud.StorageBackend
	CloudAuth           cloud.BackendAuth
	HistoryTarget       string
	RecordHistory       bool
	OnProgress          func(ProgressEvent)
}

// EncryptFilesResult describes the completed encryption destination.
type EncryptFilesResult struct {
	OutputPath   string
	OutputName   string
	BytesWritten int64
}

// EncryptFiles streams one file or zips+streams multiple files/folders through the crypto provider.
func (s *Service) EncryptFiles(ctx context.Context, req EncryptFilesRequest) (EncryptFilesResult, error) {
	if len(req.Paths) == 0 {
		return EncryptFilesResult{}, errors.New("no input paths specified")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	emit := func(ev ProgressEvent) {
		if req.OnProgress != nil {
			req.OnProgress(ev)
		}
	}

	ext := ".pgp"
	if req.UseArmor {
		ext = ".asc"
	}

	var targetName string
	var totalBytes int64
	isArchive := req.IsFolder || len(req.Paths) > 1
	type walkedFile struct {
		abs string
		rel string
	}
	var archiveFiles []walkedFile

	if isArchive {
		if strings.TrimSpace(req.ArchiveName) != "" {
			targetName = fsutil.SanitizeFilename(req.ArchiveName, "bundle.zip")
		} else if len(req.Paths) > 1 && !req.IsFolder {
			targetName = fmt.Sprintf("%s-%d-items.zip", fsutil.SanitizeFilename(filepath.Base(filepath.Dir(req.Paths[0])), "keynix"), len(req.Paths))
		} else {
			targetName = fsutil.SanitizeFilename(filepath.Base(req.Paths[0]), "bundle") + ".zip"
		}
		emit(ProgressEvent{Phase: PhaseScan, Detail: filepath.Base(req.Paths[0]), Ratio: 0.02})
		baseDir := filepath.Dir(req.Paths[0])
		for _, p := range req.Paths {
			walkErr := filepath.Walk(p, func(wp string, info os.FileInfo, wErr error) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if wErr != nil || info == nil || info.IsDir() || !info.Mode().IsRegular() {
					return nil
				}
				totalBytes += info.Size()
				if totalBytes > pgp.MaxDecryptedSize {
					return errors.New("total input exceeds the 512 MB limit")
				}
				rel, err := filepath.Rel(baseDir, wp)
				if err != nil {
					rel = filepath.Base(wp)
				}
				archiveFiles = append(archiveFiles, walkedFile{abs: wp, rel: rel})
				return nil
			})
			if walkErr != nil {
				return EncryptFilesResult{}, walkErr
			}
		}
		if len(archiveFiles) == 0 {
			return EncryptFilesResult{}, errors.New("folder contains no regular files to encrypt")
		}
	} else {
		info, err := CheckRegularFileLimited(req.Paths[0], pgp.MaxDecryptedSize)
		if err != nil {
			if info != nil && info.Size() > pgp.MaxDecryptedSize {
				return EncryptFilesResult{}, errors.New("total input exceeds the 512 MB limit")
			}
			return EncryptFilesResult{}, err
		}
		totalBytes = info.Size()
		targetName = fsutil.SanitizeFilename(filepath.Base(req.Paths[0]), "output")
	}

	outName := targetName + ext
	outDir := strings.TrimSpace(req.OutDir)
	if outDir == "" {
		outDir = filepath.Dir(req.Paths[0])
	}

	streamCiphertext := func(dst io.Writer) error {
		cw := &countingWriter{w: dst}
		if !isArchive {
			f, err := os.Open(req.Paths[0])
			if err != nil {
				return err
			}
			defer f.Close()
			emit(ProgressEvent{Phase: PhaseEncrypt, Detail: outName, Ratio: 0.10})
			err = s.Crypto.EncryptStream(cw, f, pgp.EncryptStreamOptions{
				Filename:            targetName,
				TotalSize:           totalBytes,
				MaxInputBytes:       pgp.MaxDecryptedSize,
				Recipients:          req.Recipients,
				SymmetricPassphrase: req.SymmetricPassphrase,
				SigningKey:          req.SigningKey,
				SigningPassphrase:   req.SigningPassphrase,
				UseArmor:            req.UseArmor,
				Compress:            req.Compress,
				OnProgress: func(written, total int64) {
					frac := 1.0
					if total > 0 {
						frac = float64(written) / float64(total)
					}
					emit(ProgressEvent{
						Phase:  PhaseEncrypt,
						Detail: outName,
						Ratio:  0.10 + 0.80*frac,
						Done:   written,
						Total:  total,
					})
				},
			})
			return err
		}

		// Stream zip creation directly into EncryptStream via an io.Pipe so multi-file/folder
		// archives do not require holding the entire zip archive in memory.
		pr, pw := io.Pipe()
		zipErrCh := make(chan error, 1)
		entries := make([]pgp.ZipStreamEntry, 0, len(archiveFiles))
		for _, af := range archiveFiles {
			absPath := af.abs
			entries = append(entries, pgp.ZipStreamEntry{
				Path: af.rel,
				Open: func() (io.ReadCloser, error) {
					if _, err := CheckRegularFileLimited(absPath, pgp.MaxDecryptedSize); err != nil {
						return nil, err
					}
					return os.Open(absPath)
				},
			})
		}
		go func() {
			err := pgp.PackZipStreamWithProgress(pw, entries, func(done, total int, current string) {
				frac := 1.0
				if total > 0 {
					frac = float64(done) / float64(total)
				}
				emit(ProgressEvent{
					Phase:  PhaseZip,
					Detail: current,
					Ratio:  0.04 + 0.26*frac,
					Done:   int64(done),
					Total:  int64(total),
				})
			})
			_ = pw.CloseWithError(err)
			zipErrCh <- err
		}()

		encErr := s.Crypto.EncryptStream(cw, pr, pgp.EncryptStreamOptions{
			Filename:            targetName,
			TotalSize:           totalBytes,
			MaxInputBytes:       pgp.MaxDecryptedSize,
			Recipients:          req.Recipients,
			SymmetricPassphrase: req.SymmetricPassphrase,
			SigningKey:          req.SigningKey,
			SigningPassphrase:   req.SigningPassphrase,
			UseArmor:            req.UseArmor,
			Compress:            req.Compress,
			OnProgress: func(written, total int64) {
				frac := 1.0
				if total > 0 {
					frac = float64(written) / float64(total)
					if frac > 1 {
						frac = 1
					}
				}
				emit(ProgressEvent{
					Phase:  PhaseEncrypt,
					Detail: outName,
					Ratio:  0.30 + 0.60*frac,
					Done:   written,
					Total:  total,
				})
			},
		})
		_ = pr.Close()
		zipErr := <-zipErrCh
		if zipErr != nil {
			return zipErr
		}
		return encErr
	}

	var result EncryptFilesResult
	result.OutputName = outName

	if req.CloudBackend != nil {
		emit(ProgressEvent{Phase: PhaseUpload, Detail: outName, Ratio: 0.94})
		if sb, ok := req.CloudBackend.(cloud.StreamingStorageBackend); ok {
			pr, pw := io.Pipe()
			cw := &countingWriter{w: pw}
			encErrCh := make(chan error, 1)
			go func() {
				err := streamCiphertext(cw)
				_ = pw.CloseWithError(err)
				encErrCh <- err
			}()
			_, upErr := sb.UploadStream(ctx, req.CloudAuth, outName, pr, -1, "", "")
			_ = pr.Close()
			encErr := <-encErrCh
			if encErr != nil {
				return EncryptFilesResult{}, encErr
			}
			if upErr != nil {
				return EncryptFilesResult{}, upErr
			}
			result.OutputPath = outName
			result.BytesWritten = cw.n
		} else {
			var buf bytes.Buffer
			if err := streamCiphertext(&buf); err != nil {
				return EncryptFilesResult{}, err
			}
			if _, err := req.CloudBackend.Upload(ctx, req.CloudAuth, outName, buf.Bytes(), "", ""); err != nil {
				return EncryptFilesResult{}, err
			}
			result.OutputPath = outName
			result.BytesWritten = int64(buf.Len())
		}
	} else {
		emit(ProgressEvent{Phase: PhaseSave, Detail: outName, Ratio: 0.95})
		var writtenCount int64
		writeWithCount := func(w io.Writer) error {
			cw := &countingWriter{w: w}
			if err := streamCiphertext(cw); err != nil {
				return err
			}
			writtenCount = cw.n
			return nil
		}
		dest, err := WriteOutputStream(req.OutPath, outDir, outName, 0o600, req.ForceOverwrite, writeWithCount)
		if err != nil {
			return EncryptFilesResult{}, err
		}
		result.OutputPath = dest
		result.BytesWritten = writtenCount
	}

	if req.RecordHistory && s.Store != nil {
		target := req.HistoryTarget
		if target == "" {
			target = req.OutPath
		}
		s.Store.AddHistory("encrypt", outName, "success", target)
	}
	emit(ProgressEvent{Phase: PhaseDone, Detail: outName, Ratio: 1.0, Done: result.BytesWritten, Total: result.BytesWritten})
	return result, nil
}

// DecryptFileRequest configures streaming local file decryption.
type DecryptFileRequest struct {
	InPath               string
	OutPath              string
	FallbackOutDir       string // used when OutPath == "" and source dir is read-only
	DefaultOutName       string // optional fallback decrypted filename when InPath is a temp file
	ForceOverwrite       bool
	UseSenderFilename    bool
	PassphrasesByKeyID   map[string]string
	SymmetricPassphrase  string
	RequireTrustedSigner bool
	MaxOutputBytes       int64 // <= 0 uses pgp.MaxDecryptedSize
	CaptureBytesLimit    int64 // > 0 captures OutputData when output <= limit
	RecordHistory        bool
}

// DecryptFileResult contains the written path, byte count, and PGP verification metadata.
type DecryptFileResult struct {
	OutputPath        string
	BytesWritten      int64
	OutputData        []byte
	Outcome           pgp.DecryptOutcome
	SourceReadOnly    bool
	RedirectedToInbox bool
}

// DecryptFile validates the encrypted regular file, streams decryption directly to a collision-free
// or explicit atomic output file, and records optional history.
func (s *Service) DecryptFile(req DecryptFileRequest) (DecryptFileResult, error) {
	if req.InPath == "" {
		return DecryptFileResult{}, errors.New("--in is required")
	}
	maxIn := req.MaxOutputBytes
	if maxIn <= 0 {
		maxIn = pgp.MaxDecryptedSize
	}
	if _, err := CheckRegularFileLimited(req.InPath, maxIn); err != nil {
		return DecryptFileResult{}, err
	}
	snap, err := s.Store.Snapshot()
	if err != nil {
		return DecryptFileResult{}, err
	}
	f, err := os.Open(req.InPath)
	if err != nil {
		return DecryptFileResult{}, err
	}
	defer f.Close()

	// Write decrypted output to a secure temp file in target directory first so we learn
	// the literal-data filename before committing the final collision-free name.
	sourceDir := filepath.Dir(req.InPath)
	targetDir := sourceDir
	sourceRO := false
	redirected := false
	if req.OutPath != "" {
		targetDir = filepath.Dir(req.OutPath)
		sourceRO = !fsutil.IsDirWritable(sourceDir)
	} else if !fsutil.IsDirWritable(targetDir) {
		sourceRO = true
		fallback := strings.TrimSpace(req.FallbackOutDir)
		if fallback == "" {
			fallback = strings.TrimSpace(snap.Settings.LocalInboxDir)
		}
		if fallback == "" {
			var dErr error
			fallback, dErr = fsutil.DefaultInboxDir()
			if dErr != nil {
				return DecryptFileResult{}, dErr
			}
		}
		if mkErr := os.MkdirAll(fallback, 0o700); mkErr != nil {
			return DecryptFileResult{}, fmt.Errorf("source folder is read-only and failed to create local inbox %q: %w", fallback, mkErr)
		}
		if !fsutil.IsDirWritable(fallback) {
			return DecryptFileResult{}, fmt.Errorf("source folder is read-only and local inbox %q is not writable", fallback)
		}
		targetDir = fallback
		redirected = true
	}

	tmp, err := os.CreateTemp(targetDir, ".keynix-dec-*.tmp")
	if err != nil {
		return DecryptFileResult{}, err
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
		return DecryptFileResult{}, err
	}

	cw := &countingWriter{w: tmp}
	var capBuf bytes.Buffer
	dst := io.Writer(cw)
	capped := false
	if req.CaptureBytesLimit > 0 {
		dst = &cappedTeeWriter{
			primary: cw,
			capBuf:  &capBuf,
			limit:   req.CaptureBytesLimit,
			clipped: &capped,
		}
	}

	outcome, err := s.Crypto.DecryptStream(dst, f, pgp.DecryptStreamOptions{
		Keyring:             snap.Keyring,
		PassphrasesByKeyID:  req.PassphrasesByKeyID,
		SymmetricPassphrase: req.SymmetricPassphrase,
		MaxOutputBytes:      maxIn,
	})
	if err != nil {
		return DecryptFileResult{}, err
	}
	strictSigner := req.RequireTrustedSigner || snap.Settings.RequireTrustedSigner
	if pErr := checkStrictSignerPolicy(strictSigner, outcome); pErr != nil {
		if req.RecordHistory && s.Store != nil {
			s.Store.AddHistory("decrypt", filepath.Base(req.InPath), "error", pErr.Error())
		}
		return DecryptFileResult{}, pErr
	}
	if err := tmp.Sync(); err != nil {
		return DecryptFileResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return DecryptFileResult{}, err
	}

	defaultName := pgp.StripPgpExtension(filepath.Base(req.InPath))
	if strings.TrimSpace(req.DefaultOutName) != "" {
		defaultName = req.DefaultOutName
	}
	if req.UseSenderFilename && outcome.OriginalFilename != "" {
		defaultName = outcome.OriginalFilename
	}

	finalPath, err := commitTempFile(tmpName, req.OutPath, targetDir, defaultName, 0o600, req.ForceOverwrite)
	if err != nil {
		return DecryptFileResult{}, err
	}
	cleanupTmp = false

	if req.CaptureBytesLimit > 0 && !capped {
		outcome.Data = capBuf.Bytes()
		outcome.Plaintext = capBuf.String()
	}

	if req.RecordHistory && s.Store != nil {
		s.Store.AddHistory("decrypt", filepath.Base(req.InPath), "success", filepath.Base(finalPath))
	}
	return DecryptFileResult{
		OutputPath:        finalPath,
		BytesWritten:      cw.n,
		OutputData:        outcome.Data,
		Outcome:           outcome,
		SourceReadOnly:    sourceRO,
		RedirectedToInbox: redirected,
	}, nil
}

// SignFileRequest configures streaming detached signature generation.
type SignFileRequest struct {
	InPath         string
	OutPath        string
	ForceOverwrite bool
	Signer         pgp.StoredKey
	Passphrase     string
	RecordHistory  bool
}

// SignFile streams InPath directly through SignDetachedStream and writes a collision-free
// or explicit atomic .sig.asc output file.
func (s *Service) SignFile(req SignFileRequest) (string, error) {
	if req.InPath == "" {
		return "", errors.New("--in is required")
	}
	if _, err := CheckRegularFileLimited(req.InPath, pgp.MaxDecryptedSize); err != nil {
		return "", err
	}
	src, err := os.Open(req.InPath)
	if err != nil {
		return "", err
	}
	defer src.Close()

	defaultDir := filepath.Dir(req.InPath)
	defaultName := filepath.Base(req.InPath) + ".sig.asc"
	dest, err := WriteOutputStream(req.OutPath, defaultDir, defaultName, 0o644, req.ForceOverwrite, func(w io.Writer) error {
		return s.Crypto.SignDetachedStream(w, src, req.Signer, req.Passphrase)
	})
	if err != nil {
		return "", err
	}
	if req.RecordHistory && s.Store != nil {
		s.Store.AddHistory("sign-detached", filepath.Base(req.InPath), "success", req.Signer.ID)
	}
	return dest, nil
}

// VerifyFile streams InPath against a bounded regular signature file and verifies it.
func (s *Service) VerifyFile(inPath, sigPath string) ([]pgp.SignatureInfo, error) {
	if inPath == "" || sigPath == "" {
		return nil, errors.New("--in and --sig are required")
	}
	if _, err := CheckRegularFileLimited(inPath, pgp.MaxDecryptedSize); err != nil {
		return nil, err
	}
	sigBytes, err := ReadRegularFileLimited(sigPath, 1<<20)
	if err != nil {
		return nil, err
	}
	snap, err := s.Store.Snapshot()
	if err != nil {
		return nil, err
	}
	src, err := os.Open(inPath)
	if err != nil {
		return nil, err
	}
	defer src.Close()
	return s.Crypto.VerifyDetachedStream(src, sigBytes, snap.Keyring)
}

// WriteOutputStream writes streamed output either to explicit outPath (atomically when force=true,
// or O_EXCL when force=false) or to a collision-free file in defaultDir.
func WriteOutputStream(outPath, defaultDir, defaultName string, perm os.FileMode, force bool, writeFn func(io.Writer) error) (string, error) {
	if outPath == "" {
		return fsutil.WriteStreamNew(defaultDir, defaultName, perm, writeFn)
	}
	if force {
		if err := fsutil.WriteStreamAtomic(outPath, perm, writeFn); err != nil {
			return "", err
		}
		return outPath, nil
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return "", err
	}
	if err := writeFn(f); err != nil {
		_ = f.Close()
		_ = os.Remove(outPath)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(outPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(outPath)
		return "", err
	}
	return outPath, nil
}

func copyTempToExclusiveFile(tmpPath, dstPath string, perm os.FileMode) error {
	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	src, sErr := os.Open(tmpPath)
	if sErr != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return sErr
	}
	_, cErr := io.Copy(f, src)
	_ = src.Close()
	if cErr != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return cErr
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

func commitTempFile(tmpPath, outPath, defaultDir, defaultName string, perm os.FileMode, force bool) (string, error) {
	if err := os.Chmod(tmpPath, perm); err != nil {
		return "", err
	}
	if outPath != "" {
		if force {
			if err := os.Rename(tmpPath, outPath); err != nil {
				return "", err
			}
			syncDir(filepath.Dir(outPath))
			return outPath, nil
		}
		if err := os.Link(tmpPath, outPath); err == nil {
			_ = os.Remove(tmpPath)
			syncDir(filepath.Dir(outPath))
			return outPath, nil
		} else if errors.Is(err, os.ErrExist) {
			return "", os.ErrExist
		}
		if err := copyTempToExclusiveFile(tmpPath, outPath, perm); err != nil {
			return "", err
		}
		_ = os.Remove(tmpPath)
		syncDir(filepath.Dir(outPath))
		return outPath, nil
	}

	safeName := fsutil.SanitizeFilename(defaultName, "")
	ext := filepath.Ext(safeName)
	base := strings.TrimSuffix(safeName, ext)
	for i := 0; i < 1000; i++ {
		candidate := safeName
		if i > 0 {
			candidate = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		p := filepath.Join(defaultDir, candidate)
		if err := os.Link(tmpPath, p); err == nil {
			_ = os.Remove(tmpPath)
			syncDir(defaultDir)
			return p, nil
		} else if errors.Is(err, os.ErrExist) {
			continue
		}
		if err := copyTempToExclusiveFile(tmpPath, p, perm); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		_ = os.Remove(tmpPath)
		syncDir(defaultDir)
		return p, nil
	}
	return "", errors.New("too many files with the same name")
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type cappedTeeWriter struct {
	primary io.Writer
	capBuf  *bytes.Buffer
	limit   int64
	clipped *bool
}

func (t *cappedTeeWriter) Write(p []byte) (int, error) {
	n, err := t.primary.Write(p)
	if !*t.clipped {
		if int64(t.capBuf.Len()+n) <= t.limit {
			_, _ = t.capBuf.Write(p[:n])
		} else {
			t.capBuf.Reset()
			*t.clipped = true
		}
	}
	return n, err
}
