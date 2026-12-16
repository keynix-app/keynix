package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func TestServiceEncryptDecryptFolderAndKeyImport(t *testing.T) {
	dir := t.TempDir()
	store, err := vault.NewStore(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("Strong!Master#Passphrase2026"); err != nil {
		t.Fatal(err)
	}

	sk, err := pgp.GenerateKeyPair("App Layer", "app@example.com", "key-secret", "ecc", 365)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		t.Fatal(err)
	}

	svc := NewService(store, nil)
	snap, err := store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	recs, err := ResolveRecipients(snap.Keyring, "app@example.com")
	if err != nil || len(recs) != 1 {
		t.Fatalf("ResolveRecipients failed: recs=%v err=%v", recs, err)
	}

	// Single file encrypt + stream decrypt
	plainFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(plainFile, []byte("streaming payload content"), 0o600); err != nil {
		t.Fatal(err)
	}
	encRes, err := svc.EncryptFiles(context.Background(), EncryptFilesRequest{
		Paths:         []string{plainFile},
		Recipients:    recs,
		UseArmor:      true,
		Compress:      true,
		RecordHistory: true,
	})
	if err != nil {
		t.Fatalf("EncryptFiles single file failed: %v", err)
	}
	if encRes.BytesWritten == 0 {
		t.Fatalf("expected non-zero encrypted byte count")
	}

	decRes, err := svc.DecryptFile(DecryptFileRequest{
		InPath:             encRes.OutputPath,
		PassphrasesByKeyID: map[string]string{sk.ID: "key-secret"},
		CaptureBytesLimit:  1024,
		RecordHistory:      true,
	})
	if err != nil {
		t.Fatalf("DecryptFile failed: %v", err)
	}
	if string(decRes.OutputData) != "streaming payload content" {
		t.Fatalf("unexpected decrypted payload: %q", string(decRes.OutputData))
	}
	if decRes.Outcome.DecryptedSize != int64(len("streaming payload content")) {
		t.Fatalf("unexpected DecryptedSize=%d", decRes.Outcome.DecryptedSize)
	}

	// Folder zip+encrypt streaming
	folder := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(filepath.Join(folder, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(folder, "a.txt"), []byte("alpha"), 0o600)
	_ = os.WriteFile(filepath.Join(folder, "sub", "b.txt"), []byte("beta"), 0o600)

	var sawDone bool
	folderRes, err := svc.EncryptFiles(context.Background(), EncryptFilesRequest{
		Paths:      []string{folder},
		IsFolder:   true,
		Recipients: recs,
		Compress:   true,
		OnProgress: func(ev ProgressEvent) {
			if ev.Phase == PhaseDone {
				sawDone = true
			}
		},
	})
	if err != nil {
		t.Fatalf("EncryptFiles folder failed: %v", err)
	}
	if !sawDone || folderRes.BytesWritten == 0 {
		t.Fatalf("expected PhaseDone event and encrypted archive, got %+v sawDone=%v", folderRes, sawDone)
	}

	// Key import rejects directories
	if _, err := svc.ImportKeysFromFile(folder, "file", MaxKeyImportBytes); err == nil {
		t.Fatalf("expected ImportKeysFromFile to reject directory")
	}

	// Symlink rejection in EncryptFiles, DecryptFile, and ImportKeysFromFile
	symLink := filepath.Join(dir, "secret-link.txt")
	if err := os.Symlink(plainFile, symLink); err == nil {
		if _, err := svc.EncryptFiles(context.Background(), EncryptFilesRequest{
			Paths:      []string{symLink},
			Recipients: recs,
		}); err == nil {
			t.Fatalf("expected EncryptFiles to reject symlink")
		}
		if _, err := svc.DecryptFile(DecryptFileRequest{InPath: symLink}); err == nil {
			t.Fatalf("expected DecryptFile to reject symlink")
		}
		if _, err := svc.ImportKeysFromFile(symLink, "file", MaxKeyImportBytes); err == nil {
			t.Fatalf("expected ImportKeysFromFile to reject symlink")
		}
	}

	// Collision-free auto naming & explicit --out / force semantics in DecryptFile
	explicitOut := filepath.Join(dir, "explicit-dec.txt")
	if _, err := svc.DecryptFile(DecryptFileRequest{
		InPath:             encRes.OutputPath,
		OutPath:            explicitOut,
		PassphrasesByKeyID: map[string]string{sk.ID: "key-secret"},
	}); err != nil {
		t.Fatalf("explicit DecryptFile failed: %v", err)
	}
	if _, err := svc.DecryptFile(DecryptFileRequest{
		InPath:             encRes.OutputPath,
		OutPath:            explicitOut,
		PassphrasesByKeyID: map[string]string{sk.ID: "key-secret"},
	}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected os.ErrExist when ForceOverwrite=false, got %v", err)
	}
	if _, err := svc.DecryptFile(DecryptFileRequest{
		InPath:             encRes.OutputPath,
		OutPath:            explicitOut,
		ForceOverwrite:     true,
		PassphrasesByKeyID: map[string]string{sk.ID: "key-secret"},
	}); err != nil {
		t.Fatalf("expected ForceOverwrite=true to overwrite, got %v", err)
	}

	// Auto-named decrypt without overwriting existing secret.txt and secret (1).txt -> secret (2).txt
	decAuto2, err := svc.DecryptFile(DecryptFileRequest{
		InPath:             encRes.OutputPath,
		PassphrasesByKeyID: map[string]string{sk.ID: "key-secret"},
	})
	if err != nil {
		t.Fatalf("second auto DecryptFile failed: %v", err)
	}
	if !strings.Contains(filepath.Base(decAuto2.OutputPath), "(2)") {
		t.Fatalf("expected collision-free suffix (2), got %s", decAuto2.OutputPath)
	}

	// Streaming detached SignFile and VerifyFile
	sigPath, err := svc.SignFile(SignFileRequest{
		InPath:        plainFile,
		Signer:        sk,
		Passphrase:    "key-secret",
		RecordHistory: true,
	})
	if err != nil {
		t.Fatalf("SignFile failed: %v", err)
	}
	sigs, err := svc.VerifyFile(plainFile, sigPath)
	if err != nil || len(sigs) != 1 || sigs[0].Valid == nil || !*sigs[0].Valid {
		t.Fatalf("VerifyFile expected valid signature, err=%v sigs=%+v", err, sigs)
	}

	// Cloud EncryptFiles with buffered StorageBackend and StreamingStorageBackend
	bufCloud := &mockBufferedCloud{}
	cloudRes1, err := svc.EncryptFiles(context.Background(), EncryptFilesRequest{
		Paths:        []string{plainFile},
		Recipients:   recs,
		CloudBackend: bufCloud,
		CloudAuth:    cloud.BackendAuth{AccessToken: "tok"},
	})
	if err != nil || cloudRes1.BytesWritten == 0 || len(bufCloud.uploaded) == 0 {
		t.Fatalf("buffered cloud EncryptFiles failed: err=%v res=%+v", err, cloudRes1)
	}

	streamCloud := &mockStreamingCloud{}
	cloudRes2, err := svc.EncryptFiles(context.Background(), EncryptFilesRequest{
		Paths:        []string{plainFile},
		Recipients:   recs,
		CloudBackend: streamCloud,
		CloudAuth:    cloud.BackendAuth{AccessToken: "tok"},
	})
	if err != nil || cloudRes2.BytesWritten == 0 || streamCloud.streamed.Len() == 0 {
		t.Fatalf("streaming cloud EncryptFiles failed: err=%v res=%+v", err, cloudRes2)
	}

	dlBytes, err := svc.DownloadCloudFile(context.Background(), streamCloud, cloud.BackendAuth{AccessToken: "tok"}, cloud.CloudFileEntry{ID: "stream-id"})
	if err != nil || len(dlBytes) == 0 {
		t.Fatalf("DownloadCloudFile failed: err=%v len=%d", err, len(dlBytes))
	}

	signedTxt, err := svc.SignCleartext("app-cleartext", sk, "key-secret", true)
	if err != nil {
		t.Fatalf("SignCleartext failed: %v", err)
	}
	verifiedTxt, vSigs, err := svc.VerifyCleartext(signedTxt, true)
	if err != nil || !strings.Contains(verifiedTxt, "app-cleartext") || len(vSigs) != 1 {
		t.Fatalf("VerifyCleartext failed: err=%v text=%q sigs=%+v", err, verifiedTxt, vSigs)
	}

	encTxt, err := svc.EncryptText("notepad secret", recs, "", &sk, "key-secret", true)
	if err != nil {
		t.Fatalf("EncryptText failed: %v", err)
	}
	decOut, err := svc.DecryptBytes(encTxt, map[string]string{sk.ID: "key-secret"}, "", "decrypt-text", "Notepad", "")
	if err != nil || decOut.Plaintext != "notepad secret" {
		t.Fatalf("DecryptBytes failed: err=%v out=%+v", err, decOut)
	}

	monFile := filepath.Join(t.TempDir(), "monitored.txt.pgp")
	if err := os.WriteFile(monFile, encTxt, 0o600); err != nil {
		t.Fatal(err)
	}
	if uErr := store.Update(func(d *vault.VaultData) error {
		d.Monitored = append(d.Monitored, vault.MonitoredItem{
			ID:            "mon-1",
			SourceName:    monFile,
			DecryptedName: "monitored.txt",
			SourceType:    "local-file",
			IsDirty:       true,
		})
		return nil
	}); uErr != nil {
		t.Fatal(uErr)
	}
	backRes, err := svc.EncryptBackMonitored(context.Background(), EncryptBackRequest{
		Target: vault.MonitoredItem{
			ID:            "mon-1",
			SourceName:    monFile,
			DecryptedName: "monitored.txt",
			SourceType:    "local-file",
		},
		PlainBytes: []byte("updated monitored"),
		Recipients: recs,
		UseArmor:   true,
	})
	if err != nil || backRes.NeedsCustomSave {
		t.Fatalf("EncryptBackMonitored local failed: err=%v res=%+v", err, backRes)
	}
}

type mockBufferedCloud struct {
	uploaded []byte
}

func (m *mockBufferedCloud) Descriptor() cloud.BackendDescriptor {
	return cloud.BackendDescriptor{ID: "mock-buf", DisplayName: "Mock Buf"}
}
func (m *mockBufferedCloud) List(context.Context, cloud.BackendAuth, string, string) ([]cloud.CloudFileEntry, error) {
	return nil, nil
}
func (m *mockBufferedCloud) Download(context.Context, cloud.BackendAuth, cloud.CloudFileEntry) ([]byte, error) {
	return nil, nil
}
func (m *mockBufferedCloud) Upload(_ context.Context, _ cloud.BackendAuth, _ string, data []byte, _, _ string) (string, error) {
	m.uploaded = append([]byte(nil), data...)
	return "buf-id", nil
}
func (m *mockBufferedCloud) Share(context.Context, cloud.BackendAuth, cloud.CloudFileEntry) (string, error) {
	return "", nil
}

type mockStreamingCloud struct {
	mockBufferedCloud
	streamed bytes.Buffer
}

func (m *mockStreamingCloud) UploadStream(_ context.Context, _ cloud.BackendAuth, _ string, r io.Reader, _ int64, _, _ string) (string, error) {
	if _, err := io.Copy(&m.streamed, r); err != nil {
		return "", err
	}
	return "stream-id", nil
}

func (m *mockStreamingCloud) DownloadStream(context.Context, cloud.BackendAuth, cloud.CloudFileEntry) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.streamed.Bytes())), nil
}
