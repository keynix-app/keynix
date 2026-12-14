package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSanitizeFilenameBlocksTraversal(t *testing.T) {
	cases := map[string]string{
		"../../.bashrc":                  "bashrc",
		"../.config/autostart/x.desktop": "x.desktop",
		`..\..\Windows\evil.exe`:         "evil.exe",
		"/etc/passwd":                    "passwd",
		"..":                             "fallback.txt",
		".":                              "fallback.txt",
		"":                               "fallback.txt",
		"report\x00.pdf":                 "report.pdf",
		"a:b?.txt":                       "a_b_.txt",
		"báo cáo.pdf":                    "báo cáo.pdf",
	}
	for in, want := range cases {
		if got := SanitizeFilename(in, "fallback.txt"); got != want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteNewFileNeverOverwritesOrEscapes(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(filepath.Dir(dir), "escaped.txt")
	defer os.Remove(outside)

	p1, err := WriteNewFile(dir, "../escaped.txt", []byte("one"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p1) != dir {
		t.Fatalf("file escaped target dir: %s", p1)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("file was written outside the target dir")
	}
	p2, err := WriteNewFile(dir, "escaped.txt", []byte("two"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 || filepath.Base(p2) != "escaped (1).txt" {
		t.Fatalf("expected a new name, got %s and %s", p1, p2)
	}
	if b, _ := os.ReadFile(p1); string(b) != "one" {
		t.Fatal("first file was overwritten")
	}
	if fi, _ := os.Stat(p2); fi.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected mode %v", fi.Mode().Perm())
	}
}

func TestWriteFileAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault.enc")
	if err := WriteFileAtomic(p, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	if string(b) != "v2" || fi.Mode().Perm() != 0o600 {
		t.Fatalf("got %q mode %v", b, fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %d entries", len(entries))
	}
}
