package fyneui

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func TestThreePaneDesktopNavigationAndInspector(t *testing.T) {
	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	if err := store.Setup("test-master-password-123"); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	sk, err := pgp.GenerateKeyPair("Alice Demo", "alice@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if err := store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		t.Fatalf("UpsertKeys failed: %v", err)
	}

	a := test.NewApp()
	defer a.Quit()
	st := &KeynixTheme{ForcedVariant: "light"}
	a.Settings().SetTheme(st)
	w := a.NewWindow("Test Shell")

	ui := &AppUI{
		fyneApp:        a,
		win:            w,
		store:          store,
		appTheme:       st,
		fallbackLang:   "en",
		statusLabel:    widget.NewLabel("ready"),
		activeNav:      "home",
		viewMode:       "grid",
		categoryFilter: "all",
		inspectorOpen:  true,
	}

	ui.showMainWorkspace()
	for _, nav := range []string{"local", "home", "google", "dropbox", "monitored", "notepad", "keyring"} {
		ui.switchNav(nav)
		if ui.activeNav != nav {
			t.Fatalf("expected activeNav=%s, got %s", nav, ui.activeNav)
		}
	}

	ui.selectKeyInspector(sk)
	if ui.selectedItem == nil || ui.selectedItem.Kind != "key" {
		t.Fatalf("expected key inspector selection")
	}

	ui.setSelectedItem(&InspectorItem{
		Kind:  "local",
		Title: "secret.txt.pgp",
		Local: &cloud.LocalEntry{Name: "secret.txt.pgp", Path: "/tmp/secret.txt.pgp", Size: 2048},
	})
	if ui.selectedItem.Kind != "local" {
		t.Fatalf("expected local inspector selection")
	}
}

func TestKeyTrustTagAndDescription(t *testing.T) {
	if got := effectiveOwnerTrust(pgp.StoredKey{Kind: "keypair"}); got != "ultimate" {
		t.Fatalf("expected keypair default trust ultimate, got %q", got)
	}
	if got := effectiveOwnerTrust(pgp.StoredKey{Kind: "public"}); got != "unknown" {
		t.Fatalf("expected public key default trust unknown, got %q", got)
	}
	for _, level := range keyTrustOrder {
		viInfo := keyTrustDetails(level, true)
		enInfo := keyTrustDetails(level, false)
		if viInfo.Label == "" || viInfo.Desc == "" || enInfo.Label == "" || enInfo.Desc == "" {
			t.Fatalf("expected non-empty label and description for %q", level)
		}
	}

	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	sk, err := pgp.GenerateKeyPair("Bob Demo", "bob@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	pubOnly, err := pgp.ParseKeys([]byte(sk.PublicKeyArmored), "import")
	if err != nil || len(pubOnly) == 0 {
		t.Fatal(err)
	}
	if err := ui.store.UpsertKeys(pubOnly); err != nil {
		t.Fatal(err)
	}
	ui.refreshAll()
	ui.selectKeyInspector(pubOnly[0])

	var trustSelect *widget.Select
	foundDesc := false
	for _, o := range test.LaidOutObjects(ui.inspectorHost) {
		switch x := o.(type) {
		case *widget.Select:
			trustSelect = x
		case *widget.RichText:
			if strings.Contains(x.String(), "out-of-band") {
				foundDesc = true
			}
		}
	}
	if trustSelect == nil {
		t.Fatalf("expected trust selector inside key inspector")
	}
	if !foundDesc {
		t.Fatalf("expected unknown trust description inside key inspector")
	}

	trustSelect.SetSelected("Full (full)")
	snap, err := ui.store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Keyring) == 0 || snap.Keyring[0].OwnerTrust != "full" {
		t.Fatalf("expected vault OwnerTrust updated to full, got %+v", snap.Keyring)
	}
	if ui.selectedItem.Key.OwnerTrust != "full" {
		t.Fatalf("expected selected key OwnerTrust synced to full, got %q", ui.selectedItem.Key.OwnerTrust)
	}
}

func TestKeyAliasAndTagsOrganizeAndFilter(t *testing.T) {
	tags := normalizeKeyTags("Đối tác ABC, Nội bộ, đối tác abc, , VIP ")
	if len(tags) != 3 || tags[0] != "Đối tác ABC" || tags[1] != "Nội bộ" || tags[2] != "VIP" {
		t.Fatalf("unexpected normalized tags: %#v", tags)
	}

	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	sk1, err := pgp.GenerateKeyPair("Partner One", "p1@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := pgp.GenerateKeyPair("Partner Two", "p2@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	pub1, err := pgp.ParseKeys([]byte(sk1.PublicKeyArmored), "import")
	if err != nil {
		t.Fatal(err)
	}
	if err := ui.store.UpsertKeys([]pgp.StoredKey{pub1[0], sk2}); err != nil {
		t.Fatal(err)
	}
	ui.refreshAll()
	ui.switchNav("keyring")
	ui.selectKeyInspector(pub1[0])

	var aliasEntry, tagsEntry *widget.Entry
	var saveBtn *widget.Button
	for _, o := range test.LaidOutObjects(ui.inspectorHost) {
		switch x := o.(type) {
		case *widget.Entry:
			if strings.Contains(x.PlaceHolder, "Custom display name") {
				aliasEntry = x
			} else if strings.Contains(x.PlaceHolder, "Comma-separated tags") {
				tagsEntry = x
			}
		case *widget.Button:
			if x.Text == "Save Name & Tags" {
				saveBtn = x
			}
		}
	}
	if aliasEntry == nil || tagsEntry == nil || saveBtn == nil {
		t.Fatalf("expected alias entry, tags entry, and save button in key inspector")
	}

	aliasEntry.SetText("Đối tác ABC")
	tagsEntry.SetText("Đối tác, ABC")
	test.Tap(saveBtn)

	snap, err := ui.store.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var saved pgp.StoredKey
	for _, k := range snap.Keyring {
		if k.ID == pub1[0].ID {
			saved = k
		}
	}
	if keyDisplayName(saved) != "Đối tác ABC" {
		t.Fatalf("expected display name 'Đối tác ABC', got %q", keyDisplayName(saved))
	}
	if len(saved.Tags) != 2 || saved.Tags[0] != "Đối tác" || saved.Tags[1] != "ABC" {
		t.Fatalf("expected saved tags [Đối tác, ABC], got %#v", saved.Tags)
	}

	// Verify Keyring tag filter & sort controls pick up the new tags.
	var tagFilter, sortSelect *widget.Select
	var keyringTable *widget.Table
	for _, o := range test.LaidOutObjects(ui.keyringView) {
		switch x := o.(type) {
		case *widget.Select:
			for _, opt := range x.Options {
				if opt == "All tags" {
					tagFilter = x
				}
				if opt == "Sort: Tag" {
					sortSelect = x
				}
			}
		case *widget.Table:
			keyringTable = x
		}
	}
	if tagFilter == nil || sortSelect == nil || keyringTable == nil {
		t.Fatalf("expected tag filter, sort selector, and keyring table")
	}

	sortSelect.SetSelected("Sort: Tag")
	firstCell := keyringTable.CreateCell()
	keyringTable.UpdateCell(widget.TableCellID{Row: 0, Col: 0}, firstCell)
	var firstName string
	for _, o := range test.LaidOutObjects(firstCell) {
		if l, ok := o.(*widget.Label); ok {
			firstName = l.Text
		}
	}
	if firstName != "Đối tác ABC" {
		t.Fatalf("expected tagged key 'Đối tác ABC' sorted first, got %q", firstName)
	}

	tagFilter.SetSelected("ABC")
	rows, _ := keyringTable.Length()
	if rows != 1 {
		t.Fatalf("expected 1 key when filtering by tag ABC, got %d", rows)
	}

	// Upgrading public key -> keypair via UpsertKeys preserves Alias & Tags.
	if err := ui.store.UpsertKeys([]pgp.StoredKey{sk1}); err != nil {
		t.Fatal(err)
	}
	snap2, _ := ui.store.Snapshot()
	for _, k := range snap2.Keyring {
		if k.ID == sk1.ID {
			if k.Kind != "keypair" || k.Alias != "Đối tác ABC" || len(k.Tags) != 2 {
				t.Fatalf("expected UpsertKeys upgrade to preserve alias & tags, got %+v", k)
			}
		}
	}
}

func TestSwitchNavClosesMismatchedInspector(t *testing.T) {
	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	sk, err := pgp.GenerateKeyPair("Nav Test", "nav@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Select key while on local, then switch to keyring (matching nav): stays open.
	ui.selectKeyInspector(sk)
	ui.switchNav("keyring")
	if !ui.inspectorOpen || ui.selectedItem == nil || ui.selectedItem.Kind != "key" {
		t.Fatalf("expected matching key inspector to remain open on keyring tab")
	}

	// Switch to a different tab (local / notepad): mismatched inspector closes cleanly.
	ui.switchNav("local")
	if ui.inspectorOpen || ui.selectedItem != nil {
		t.Fatalf("expected mismatched key inspector to close on local tab, open=%v item=%v", ui.inspectorOpen, ui.selectedItem)
	}

	// Open local item inspector, then switch to notepad: closes cleanly.
	ui.setSelectedItem(&InspectorItem{
		Kind:  "local",
		Title: "notes.txt",
		Local: &cloud.LocalEntry{Name: "notes.txt", Path: "/tmp/notes.txt"},
	})
	if !ui.inspectorOpen {
		t.Fatalf("expected local inspector open")
	}
	ui.switchNav("notepad")
	if ui.inspectorOpen || ui.selectedItem != nil {
		t.Fatalf("expected local inspector to close on notepad tab")
	}
}
