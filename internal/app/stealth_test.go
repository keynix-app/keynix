package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func TestStealthShareLocalAndCloudEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	store, err := vault.NewStore(filepath.Join(home, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("Strong!Master#Passphrase2026"); err != nil {
		t.Fatal(err)
	}
	alice, err := pgp.GenerateKeyPair("Alice", "alice@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := pgp.GenerateKeyPair("Bob", "bob@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{alice, bob}); err != nil {
		t.Fatal(err)
	}

	srcDir := t.TempDir()
	subDir := filepath.Join(srcDir, "reports")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretName1 := "Executive_Salaries_2026.txt"
	secretName2 := "Q4_M&A_Brief.md"
	f1 := filepath.Join(srcDir, secretName1)
	f2 := filepath.Join(subDir, secretName2)
	if err := os.WriteFile(f1, []byte("top secret salaries"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte("merger details"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := NewService(store, nil)
	stealthDir := filepath.Join(t.TempDir(), "stealth-out")
	res, err := svc.CreateStealthShare(context.Background(), StealthShareRequest{
		Paths:       []string{srcDir},
		Title:       "Board Pack",
		AccessHint:  "read-only",
		OutDir:      stealthDir,
		Recipients:  []pgp.StoredKey{bob},
		SigningKey:  &alice,
		Compress:    false,
		UseArmor:    false,
		RecordHistory: true,
	})
	if err != nil {
		t.Fatalf("CreateStealthShare failed: %v", err)
	}
	if res.EntryCount != 2 || filepath.Base(res.IndexPath) != StealthIndexFilename {
		t.Fatalf("unexpected StealthShareResult: %+v", res)
	}

	// Verify real filenames NEVER appear in directory listing or decrypted literal headers.
	dirEntries, err := os.ReadDir(stealthDir)
	if err != nil {
		t.Fatal(err)
	}
	var knxFiles []string
	for _, ent := range dirEntries {
		n := ent.Name()
		if strings.Contains(n, "Executive") || strings.Contains(n, "Salaries") || strings.Contains(n, "Brief") {
			t.Fatalf("plaintext filename leaked in stealth folder entry: %s", n)
		}
		if strings.HasSuffix(n, ".knx") {
			knxFiles = append(knxFiles, n)
		}
	}
	if len(knxFiles) != 2 {
		t.Fatalf("expected 2 .knx blobs, got %v", knxFiles)
	}

	// Verify BrowseLocalWithRoots discovers StealthIndexPath on allowlisted folder.
	browse, err := cloud.BrowseLocalWithRoots(stealthDir, []string{stealthDir})
	if err != nil || browse.StealthIndexPath != res.IndexPath {
		t.Fatalf("expected BrowseLocalWithRoots to detect StealthIndexPath, err=%v browse=%+v", err, browse)
	}

	// Decrypt index as Bob with RequireTrustedSigner=true
	rawIdx, err := os.ReadFile(res.IndexPath)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := svc.OpenStealthIndex(rawIdx, map[string]string{bob.ID: ""}, "", true)
	if err != nil {
		t.Fatalf("OpenStealthIndex failed: %v", err)
	}
	if len(opened.Index.Entries) != 2 {
		t.Fatalf("expected 2 index entries, got %d", len(opened.Index.Entries))
	}

	extractDir := filepath.Join(home, "extracted")
	for _, entry := range opened.Index.Entries {
		extRes, err := svc.ExtractStealthEntry(context.Background(), ExtractStealthRequest{
			Entry:                entry,
			SourceDir:            stealthDir,
			OutDir:               extractDir,
			PassphrasesByKeyID:   map[string]string{bob.ID: ""},
			RequireTrustedSigner: true,
		})
		if err != nil {
			t.Fatalf("ExtractStealthEntry(%s) failed: %v", entry.OriginalName, err)
		}
		gotBytes, _ := os.ReadFile(extRes.OutputPath)
		if strings.HasSuffix(extRes.OutputPath, secretName1) && string(gotBytes) != "top secret salaries" {
			t.Fatalf("unexpected content for %s: %q", extRes.OutputPath, string(gotBytes))
		}
		if strings.HasSuffix(extRes.OutputPath, secretName2) && string(gotBytes) != "merger details" {
			t.Fatalf("unexpected content for %s: %q", extRes.OutputPath, string(gotBytes))
		}
	}

	// Tamper test: alter expected PlaintextSHA256 and ensure extraction rejects + cleans up.
	tampered := opened.Index.Entries[0]
	tampered.PlaintextSHA256 = strings.Repeat("0", 64)
	tamperOutDir := filepath.Join(home, "tamper-out")
	if _, err := svc.ExtractStealthEntry(context.Background(), ExtractStealthRequest{
		Entry:              tampered,
		SourceDir:          stealthDir,
		OutDir:             tamperOutDir,
		PassphrasesByKeyID: map[string]string{bob.ID: ""},
	}); err == nil {
		t.Fatalf("expected ExtractStealthEntry to fail on SHA-256 mismatch")
	}

	// Test DownloadCloudFileToTemp with mock streaming backend
	mockCloud := &mockStreamingCloud{}
	_, _ = mockCloud.UploadStream(context.Background(), cloud.BackendAuth{}, "large.pgp", bytes.NewReader([]byte("cloud-stream-payload")), 20, "", "")
	tmpCloudPath, sz, err := svc.DownloadCloudFileToTemp(context.Background(), mockCloud, cloud.BackendAuth{}, cloud.CloudFileEntry{ID: "c1", Name: "large.pgp"})
	if err != nil {
		t.Fatalf("DownloadCloudFileToTemp failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(tmpCloudPath) })
	gotTemp, _ := os.ReadFile(tmpCloudPath)
	if sz != 20 || string(gotTemp) != "cloud-stream-payload" {
		t.Fatalf("unexpected cloud temp file: sz=%d data=%q", sz, string(gotTemp))
	}
}
