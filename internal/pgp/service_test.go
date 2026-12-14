package pgp

import (
	"bytes"
	"testing"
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
