package main

import (
	"testing"

	"github.com/keynix-app/keynix/internal/pgp"
)

func TestResolveRecipientsIsExact(t *testing.T) {
	ring := []pgp.StoredKey{
		{ID: "AAAAAAAAAAAAAAAA", Fingerprint: "1111", Email: "bob@example.com", PrimaryUserID: "Bob <bob@example.com>"},
		{ID: "BBBBBBBBBBBBBBBB", Fingerprint: "2222", Email: "bobby@example.com", PrimaryUserID: "Bobby <bobby@example.com>"},
		{ID: "CCCCCCCCCCCCCCCC", Fingerprint: "3333", Email: "bob@example.com", PrimaryUserID: "Bob (old) <bob@example.com>"},
	}
	if _, err := resolveRecipients(ring, "bob"); err == nil {
		t.Fatal("substring 'bob' must not match")
	}
	if _, err := resolveRecipients(ring, "bob@example.com"); err == nil {
		t.Fatal("ambiguous e-mail must be an error")
	}
	got, err := resolveRecipients(ring, "bobby@example.com, 0xaaaaaaaaaaaaaaaa, BBBBBBBBBBBBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "BBBBBBBBBBBBBBBB" || got[1].ID != "AAAAAAAAAAAAAAAA" {
		t.Fatalf("unexpected recipients: %+v", got)
	}
}
