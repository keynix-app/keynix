package pgp

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestKeyGenInspectCertifyAndCrypto(t *testing.T) {
	alice, err := GenerateKeyPair("Alice Go", "alice@go.dev", "pass-123", "ecc", 365)
	if err != nil {
		t.Fatalf("GenerateKeyPair ecc failed: %v", err)
	}
	if alice.Kind != "keypair" || len(alice.ID) != 16 || len(alice.Fingerprint) != 40 {
		t.Fatalf("unexpected key metadata: %+v", alice)
	}

	// Change passphrase
	rekeyed, err := ChangePassphrase(alice, "pass-123", "pass-456")
	if err != nil {
		t.Fatalf("ChangePassphrase failed: %v", err)
	}

	// Subkey inspection
	details, err := InspectKeyDetails(rekeyed)
	if err != nil {
		t.Fatalf("InspectKeyDetails failed: %v", err)
	}
	if len(details.Subkeys) < 2 {
		t.Fatalf("expected primary + at least 1 subkey, got %d", len(details.Subkeys))
	}

	// Encrypt + sign
	plain := []byte("Hello from Go OpenPGP binary!")
	enc, err := EncryptBytes(plain, "msg.txt", []StoredKey{rekeyed}, "", &rekeyed, "pass-456", true, true)
	if err != nil {
		t.Fatalf("EncryptBytes failed: %v", err)
	}

	// Decrypt + verify
	dec, err := DecryptBytes(enc, []StoredKey{rekeyed}, map[string]string{rekeyed.ID: "pass-456"}, "")
	if err != nil {
		t.Fatalf("DecryptBytes failed: %v", err)
	}
	if !bytes.Equal(dec.Data, plain) {
		t.Fatalf("plaintext mismatch: got %q, want %q", dec.Data, plain)
	}
	if len(dec.Signatures) != 1 || dec.Signatures[0].Valid == nil || !*dec.Signatures[0].Valid {
		t.Fatalf("expected valid embedded signature, got %+v", dec.Signatures)
	}

	// Certify Bob's public key
	bob, err := GenerateKeyPair("Bob", "bob@go.dev", "", "rsa2048", 0)
	if err != nil {
		t.Fatalf("GenerateKeyPair bob failed: %v", err)
	}
	bobPubList, err := ParseKeys([]byte(bob.PublicKeyArmored), "file")
	if err != nil || len(bobPubList) != 1 {
		t.Fatalf("ParseKeys failed: %v", err)
	}
	certified, err := CertifyPublicKey(bobPubList[0], rekeyed, "pass-456")
	if err != nil {
		t.Fatalf("CertifyPublicKey failed: %v", err)
	}
	certDetails, err := InspectKeyDetails(certified)
	if err != nil {
		t.Fatalf("InspectKeyDetails certified failed: %v", err)
	}
	foundCertifier := false
	for _, c := range certDetails.Certifications {
		for _, id := range c.CertifierKeyIDs {
			if id == rekeyed.ID {
				foundCertifier = true
			}
		}
	}
	if !foundCertifier {
		t.Fatalf("expected Alice (%s) in Bob's certifiers: %+v", rekeyed.ID, certDetails.Certifications)
	}
}

func TestSymmetricAndDetachedSignatures(t *testing.T) {
	payload := []byte("Symmetric secret payload")
	enc, err := EncryptBytes(payload, "sym.txt", nil, "sym-pass-99", nil, "", false, true)
	if err != nil {
		t.Fatalf("SymmetricallyEncrypt failed: %v", err)
	}
	dec, err := DecryptBytes(enc, nil, nil, "sym-pass-99")
	if err != nil {
		t.Fatalf("DecryptBytes symmetric failed: %v", err)
	}
	if !dec.IsSymmetric || !bytes.Equal(dec.Data, payload) {
		t.Fatalf("symmetric decrypt mismatch: %+v", dec)
	}

	signer, err := GenerateKeyPair("Signer", "signer@go.dev", "sig-pass", "ecc", 0)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	clearsigned, err := SignCleartext("Approved release v2", signer, "sig-pass")
	if err != nil {
		t.Fatalf("SignCleartext failed: %v", err)
	}
	_, sigs, err := VerifyCleartext(clearsigned, []StoredKey{signer})
	if err != nil || len(sigs) == 0 || sigs[0].Valid == nil || !*sigs[0].Valid {
		t.Fatalf("VerifyCleartext failed: err=%v sigs=%+v", err, sigs)
	}

	detached, err := SignDetached(payload, signer, "sig-pass")
	if err != nil {
		t.Fatalf("SignDetached failed: %v", err)
	}
	dSigs, err := VerifyDetached(payload, []byte(detached), []StoredKey{signer})
	if err != nil || len(dSigs) == 0 || dSigs[0].Valid == nil || !*dSigs[0].Valid {
		t.Fatalf("VerifyDetached failed: err=%v sigs=%+v", err, dSigs)
	}

	tampered, _ := VerifyDetached([]byte("tampered"), []byte(detached), []StoredKey{signer})
	if len(tampered) > 0 && tampered[0].Valid != nil && *tampered[0].Valid {
		t.Fatalf("expected tampered verification to fail")
	}
}

func TestDecryptSanitizesSenderFilename(t *testing.T) {
	enc, err := EncryptBytes([]byte("payload"), "../../.config/autostart/evil.desktop", nil, "sym-pass-1", nil, "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecryptBytes(enc, nil, nil, "sym-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	if dec.OriginalFilename != "evil.desktop" {
		t.Fatalf("unsafe original filename leaked: %q", dec.OriginalFilename)
	}
}

func TestDecryptRejectsDecompressionBomb(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates > 512 MB of zeros")
	}
	big := make([]byte, MaxDecryptedSize+1024)
	enc, err := EncryptBytes(big, "zeros.bin", nil, "sym-pass-1", nil, "", false, true)
	big = nil
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) > 5<<20 {
		t.Fatalf("expected a highly compressed message, got %d bytes", len(enc))
	}
	if _, err := DecryptBytes(enc, nil, nil, "sym-pass-1"); err == nil {
		t.Fatal("expected size-limit error for decompression bomb")
	}
}

func TestEncryptAndPackZipWithProgress(t *testing.T) {
	payload := make([]byte, 150*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	var calls []int64
	enc, err := EncryptBytesWithProgress(payload, "chunked.bin", nil, "sym-progress", nil, "", false, false, func(written, total int64) {
		if total != int64(len(payload)) {
			t.Fatalf("unexpected total %d", total)
		}
		calls = append(calls, written)
	})
	if err != nil {
		t.Fatalf("EncryptBytesWithProgress failed: %v", err)
	}
	if len(calls) < 3 {
		t.Fatalf("expected >= 3 chunked progress updates, got %d", len(calls))
	}
	if calls[len(calls)-1] != int64(len(payload)) {
		t.Fatalf("expected final written=%d, got %d", len(payload), calls[len(calls)-1])
	}
	dec, err := DecryptBytes(enc, nil, nil, "sym-progress")
	if err != nil || string(dec.Data) != string(payload) {
		t.Fatalf("round-trip mismatch: err=%v len=%d", err, len(dec.Data))
	}

	entries := []ZipStreamEntry{
		{Path: "a.txt", Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("alpha")), nil }},
		{Path: "b.txt", Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("beta")), nil }},
	}
	var zipDone []int
	var zb bytes.Buffer
	err = PackZipStreamWithProgress(&zb, entries, func(done, total int, _ string) {
		if total != 2 {
			t.Fatalf("unexpected zip total %d", total)
		}
		zipDone = append(zipDone, done)
	})
	if err != nil || zb.Len() == 0 {
		t.Fatalf("PackZipStreamWithProgress failed: err=%v len=%d", err, zb.Len())
	}
	if len(zipDone) != 2 || zipDone[0] != 1 || zipDone[1] != 2 {
		t.Fatalf("unexpected zip progress calls: %v", zipDone)
	}
}

func TestPackZipFilesSanitizesZipSlipPaths(t *testing.T) {
	var zb bytes.Buffer
	err := PackZipStreamWithProgress(&zb, []ZipStreamEntry{
		{Path: "../../etc/passwd", Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("x")), nil }},
		{Path: "/abs/secret.txt", Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("y")), nil }},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zb.Bytes()), int64(zb.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "..") {
			t.Fatalf("unsafe zip entry path persisted: %q", f.Name)
		}
	}
}

func TestRevocationCertificateGenerateAndApply(t *testing.T) {
	kp, err := GenerateKeyPair("Revoke Test", "revoke@example.com", "secret-pass", "ecc", 365)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	pubOnly := StoredKey{
		ID:              kp.ID,
		Fingerprint:     kp.Fingerprint,
		Kind:            "public",
		UserIDs:         kp.UserIDs,
		PublicKeyArmored: kp.PublicKeyArmored,
	}

	revokedSelf, revCert, err := GenerateRevocationCertificate(kp, "secret-pass", packet.KeyCompromised, "rotated in test")
	if err != nil {
		t.Fatalf("GenerateRevocationCertificate failed: %v", err)
	}
	if !revokedSelf.Revoked {
		t.Fatalf("expected revokedSelf.Revoked = true")
	}
	if !strings.Contains(revCert, "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("expected armored revocation certificate block")
	}
	if revokedSelf.PrivateKeyArmored != kp.PrivateKeyArmored {
		t.Fatalf("encrypted PrivateKeyArmored must remain unchanged after revocation")
	}

	revokedPub, err := ApplyRevocationCertificate(pubOnly, []byte(revCert))
	if err != nil {
		t.Fatalf("ApplyRevocationCertificate failed: %v", err)
	}
	if !revokedPub.Revoked {
		t.Fatalf("expected revokedPub.Revoked = true after applying revocation certificate")
	}

	parsed, err := ParseKeys([]byte(revokedPub.PublicKeyArmored), "test")
	if err != nil || len(parsed) != 1 || !parsed[0].Revoked {
		t.Fatalf("expected ParseKeys to detect revocation, err=%v parsed=%+v", err, parsed)
	}
}

func TestStreamEncryptDecryptAndProvider(t *testing.T) {
	prov := DefaultProvider()
	if prov.Name() != "openpgp" {
		t.Fatalf("unexpected provider name %q", prov.Name())
	}
	kp, err := GenerateKeyPair("Stream User", "stream@example.com", "stream-pass", "ecc", 365)
	if err != nil {
		t.Fatal(err)
	}

	payload := strings.Repeat("Streaming OpenPGP verification block! ", 4000)
	var cipherBuf bytes.Buffer
	var lastWritten int64
	err = prov.EncryptStream(&cipherBuf, strings.NewReader(payload), EncryptStreamOptions{
		Filename:          "report.txt",
		TotalSize:         int64(len(payload)),
		Recipients:        []StoredKey{kp},
		SigningKey:        &kp,
		SigningPassphrase: "stream-pass",
		UseArmor:          true,
		Compress:          true,
		OnProgress: func(written, total int64) {
			lastWritten = written
		},
	})
	if err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}
	if lastWritten != int64(len(payload)) {
		t.Fatalf("expected progress total %d, got %d", len(payload), lastWritten)
	}

	var plainBuf bytes.Buffer
	out, err := prov.DecryptStream(&plainBuf, bytes.NewReader(cipherBuf.Bytes()), DecryptStreamOptions{
		Keyring:            []StoredKey{kp},
		PassphrasesByKeyID: map[string]string{kp.ID: "stream-pass"},
	})
	if err != nil {
		t.Fatalf("DecryptStream failed: %v", err)
	}
	if plainBuf.String() != payload {
		t.Fatalf("stream decrypted content mismatch")
	}
	if out.DecryptedSize != int64(len(payload)) || len(out.Signatures) != 1 || out.Signatures[0].Valid == nil || !*out.Signatures[0].Valid {
		t.Fatalf("unexpected stream metadata/signature: %+v", out)
	}

	// Enforce MaxOutputBytes limit while streaming
	var truncated bytes.Buffer
	if _, err := prov.DecryptStream(&truncated, bytes.NewReader(cipherBuf.Bytes()), DecryptStreamOptions{
		Keyring:            []StoredKey{kp},
		PassphrasesByKeyID: map[string]string{kp.ID: "stream-pass"},
		MaxOutputBytes:     128,
	}); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge for 128-byte cap, got %v", err)
	}

	// PackZipStreamWithProgress
	var zipBuf bytes.Buffer
	err = PackZipStreamWithProgress(&zipBuf, []ZipStreamEntry{
		{Path: "../evil/hello.txt", Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("hi")), nil }},
	}, nil)
	if err != nil {
		t.Fatalf("PackZipStreamWithProgress failed: %v", err)
	}
}

func TestEncryptRejectsRevokedExpiredAndNeverTrustKeys(t *testing.T) {
	kp, err := GenerateKeyPair("Recipient Check", "check@example.com", "pass", "ecc", 365)
	if err != nil {
		t.Fatal(err)
	}

	// Revoked key
	revoked, _, err := GenerateRevocationCertificate(kp, "pass", packet.KeyCompromised, "test")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := EncryptStream(&out, strings.NewReader("hello"), EncryptStreamOptions{Recipients: []StoredKey{revoked}}); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked recipient rejection, got %v", err)
	}

	// Expired key
	past := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	expired := kp
	expired.ExpiresAt = &past
	if err := EncryptStream(&out, strings.NewReader("hello"), EncryptStreamOptions{Recipients: []StoredKey{expired}}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired recipient rejection, got %v", err)
	}

	// OwnerTrust == "never"
	never := kp
	never.OwnerTrust = "never"
	if err := EncryptStream(&out, strings.NewReader("hello"), EncryptStreamOptions{Recipients: []StoredKey{never}}); err == nil || !strings.Contains(err.Error(), "untrusted") {
		t.Fatalf("expected never-trust recipient rejection, got %v", err)
	}

	// Explicit override still works when requested
	if err := EncryptStream(&out, strings.NewReader("hello"), EncryptStreamOptions{
		Recipients:               []StoredKey{never},
		AllowUntrustedRecipients: true,
	}); err != nil {
		t.Fatalf("expected AllowUntrustedRecipients override to succeed, got %v", err)
	}

	// Streaming detached sign/verify
	prov := DefaultProvider()
	var sigBuf bytes.Buffer
	if err := prov.SignDetachedStream(&sigBuf, strings.NewReader("stream-sign-body"), kp, "pass"); err != nil {
		t.Fatalf("SignDetachedStream failed: %v", err)
	}
	sigs, err := prov.VerifyDetachedStream(strings.NewReader("stream-sign-body"), sigBuf.Bytes(), []StoredKey{kp})
	if err != nil || len(sigs) != 1 || sigs[0].Valid == nil || !*sigs[0].Valid {
		t.Fatalf("VerifyDetachedStream expected valid signature, err=%v sigs=%+v", err, sigs)
	}
}

func BenchmarkEncryptAndDecryptStream1MB(b *testing.B) {
	kp, err := GenerateKeyPair("Bench User", "bench@example.com", "", "ecc", 0)
	if err != nil {
		b.Fatal(err)
	}
	payload := bytes.Repeat([]byte("A"), 1<<20)
	var enc bytes.Buffer
	if err := EncryptStream(&enc, bytes.NewReader(payload), EncryptStreamOptions{Recipients: []StoredKey{kp}}); err != nil {
		b.Fatal(err)
	}
	cipherBytes := enc.Bytes()

	b.Run("Encrypt1MB", func(b *testing.B) {
		b.SetBytes(int64(len(payload)))
		var out bytes.Buffer
		for i := 0; i < b.N; i++ {
			out.Reset()
			if err := EncryptStream(&out, bytes.NewReader(payload), EncryptStreamOptions{Recipients: []StoredKey{kp}}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Decrypt1MB", func(b *testing.B) {
		b.SetBytes(int64(len(payload)))
		var out bytes.Buffer
		for i := 0; i < b.N; i++ {
			out.Reset()
			if _, err := DecryptStream(&out, bytes.NewReader(cipherBytes), DecryptStreamOptions{Keyring: []StoredKey{kp}}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestEvaluateSignaturesAndEnrichment(t *testing.T) {
	if got := EvaluateSignatures(nil); got.Level != SigTrustUnsigned || got.HasValidKnownSigner() {
		t.Fatalf("expected unsigned verdict, got %+v", got)
	}
	tr := true
	fa := false
	if got := EvaluateSignatures([]SignatureInfo{{KeyID: "1234", Valid: &fa, Error: "bad sig"}}); got.Level != SigTrustInvalid || got.HasValidKnownSigner() {
		t.Fatalf("expected invalid verdict, got %+v", got)
	}
	if got := EvaluateSignatures([]SignatureInfo{{KeyID: "1234", Valid: nil}}); got.Level != SigTrustUnknownSigner || got.HasValidKnownSigner() {
		t.Fatalf("expected unknown signer verdict, got %+v", got)
	}
	if got := EvaluateSignatures([]SignatureInfo{{KeyID: "1234", Valid: &tr, OwnerTrust: "unknown"}}); got.Level != SigTrustVerifiedImported || !got.HasValidKnownSigner() {
		t.Fatalf("expected verified-imported verdict, got %+v", got)
	}
	if got := EvaluateSignatures([]SignatureInfo{{KeyID: "1234", Valid: &tr, OwnerTrust: "full"}}); got.Level != SigTrustVerifiedTrusted || !got.HasValidKnownSigner() {
		t.Fatalf("expected verified-trusted verdict, got %+v", got)
	}
	for _, bad := range []SignatureInfo{
		{KeyID: "1234", Valid: &tr, Revoked: true},
		{KeyID: "1234", Valid: &tr, Expired: true},
		{KeyID: "1234", Valid: &tr, OwnerTrust: "never"},
	} {
		if got := EvaluateSignatures([]SignatureInfo{bad}); got.Level != SigTrustUntrustedKey || got.HasValidKnownSigner() {
			t.Fatalf("expected untrusted-key for %+v, got %+v", bad, got)
		}
	}
}
