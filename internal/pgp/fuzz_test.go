package pgp

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzParseKeysAndInspect(f *testing.F) {
	f.Add([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\ninvalid\n-----END PGP PUBLIC KEY BLOCK-----"))
	f.Add([]byte("-----BEGIN PGP MESSAGE-----\n\ninvalid\n-----END PGP MESSAGE-----"))
	f.Add([]byte{0x99, 0x01, 0x0d, 0x04})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = ParseKeys(data, "fuzz")
		_, _, _ = InspectEncryptedRecipients(data)
		_ = DetectPgpArtifact(data, "fuzz.pgp")
	})
}

func FuzzDecryptStreamBounded(f *testing.F) {
	f.Add([]byte("-----BEGIN PGP MESSAGE-----\n\nbad\n-----END PGP MESSAGE-----"))
	f.Add([]byte{0x85, 0x01, 0x0c, 0x03})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		var out bytes.Buffer
		_, _ = DecryptStream(&out, bytes.NewReader(data), DecryptStreamOptions{
			SymmetricPassphrase: "fuzz",
			MaxOutputBytes:      256 * 1024,
		})
	})
}

func FuzzSanitizeZipEntryPath(f *testing.F) {
	f.Add("../../etc/passwd")
	f.Add(`..\..\..\windows\system32\cmd.exe`)
	f.Add("/abs/path/\x00file.txt")
	f.Fuzz(func(t *testing.T, p string) {
		safe := sanitizeZipEntryPath(p)
		if strings.HasPrefix(safe, "/") || strings.ContainsRune(safe, '\x00') {
			t.Fatalf("unsafe sanitized zip path %q from %q", safe, p)
		}
		for _, seg := range strings.Split(safe, "/") {
			if seg == ".." || seg == "." {
				t.Fatalf("unsafe dot segment %q in sanitized zip path %q (from %q)", seg, safe, p)
			}
		}
	})
}
