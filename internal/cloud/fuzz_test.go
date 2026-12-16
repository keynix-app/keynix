package cloud

import "testing"

func FuzzNormalizeShareLink(f *testing.F) {
	seeds := []string{
		"",
		"https://drive.google.com/file/d/1AbCdEf/view?usp=sharing",
		"https://www.dropbox.com/s/xyz/report.pgp?dl=0",
		"https://github.com/org/repo/blob/main/key.asc",
		"http://127.0.0.1:8080/secret",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"https://[::1]/local",
		"https://user@evil.internal./file\r\nX-Injected: 1",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = NormalizeShareLink(raw)
		_ = parseDispositionFilename(raw)
	})
}
