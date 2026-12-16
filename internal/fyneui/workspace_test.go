package fyneui

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/hwkey"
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

func TestRecipientOptionLabelsAndHistoryActions(t *testing.T) {
	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	rev := pgp.StoredKey{ID: "1111222233334444", Name: "Rev", Revoked: true}
	exp := pgp.StoredKey{ID: "5555666677778888", Name: "Exp", ExpiresAt: &past}
	nev := pgp.StoredKey{ID: "9999AAAABBBBCCCC", Name: "Nev", OwnerTrust: "never"}

	if got := recipientOptionLabel(rev, false); !strings.Contains(got, "Revoked") {
		t.Fatalf("expected Revoked warning label, got %q", got)
	}
	if got := recipientOptionLabel(exp, false); !strings.Contains(got, "Expired") {
		t.Fatalf("expected Expired warning label, got %q", got)
	}
	if got := recipientOptionLabel(nev, false); !strings.Contains(got, "Untrusted") {
		t.Fatalf("expected Untrusted warning label, got %q", got)
	}
	for _, code := range []string{"2fa-enable", "2fa-disable", "password-change", "recover", "key-revoke-cert"} {
		if ui.historyAction(code) == code {
			t.Fatalf("expected translated history label for %q", code)
		}
	}
}

func TestSettingsAndNotepadUIIntegration(t *testing.T) {
	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	sk, err := pgp.GenerateKeyPair("Notepad User", "notepad@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ui.store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		t.Fatal(err)
	}
	ui.refreshAll()

	// Notepad setNotepadContent + auto-verify cleartext signature
	signed, err := pgp.SignCleartext("hello notepad world", sk, "")
	if err != nil {
		t.Fatal(err)
	}
	ui.switchNav("notepad")
	ui.setNotepadContent(signed, true)

	var editor *widget.Entry
	walkCanvasObjects(ui.notepadView, func(o fyne.CanvasObject) {
		if e, ok := o.(*widget.Entry); ok && e.MultiLine {
			editor = e
		}
	})
	if editor == nil || !strings.Contains(editor.Text, "hello notepad world") {
		t.Fatalf("expected notepad to verify cleartext message, got editor=%v", editor)
	}

	// Settings dialog opens cleanly as an overlay sheet
	ui.showSettingsDialog()
	if ui.win.Canvas().Overlays().Top() == nil {
		t.Fatalf("expected settings sheet overlay")
	}
	ui.win.Canvas().Overlays().Top().Hide()

	// Monitored item draft save + stop monitoring
	enc, err := pgp.EncryptBytes([]byte("initial monitored text"), "doc.txt", []pgp.StoredKey{sk}, "", nil, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	decOut, err := pgp.DecryptBytes(enc, []pgp.StoredKey{sk}, map[string]string{sk.ID: ""}, "")
	if err != nil {
		t.Fatal(err)
	}
	monID := ui.addMonitoredItem("doc.txt.pgp", "doc.txt", "local-file", "", "", "", "", enc, decOut)
	ui.refreshAll()
	ui.switchNav("monitored")
	ui.openMonitorEditor(monID)

	var monEditor *widget.Entry
	var saveDraftBtn, removeBtn *widget.Button
	walkCanvasObjects(ui.monitoredView, func(o fyne.CanvasObject) {
		switch x := o.(type) {
		case *widget.Entry:
			if x.MultiLine {
				monEditor = x
			}
		case *widget.Button:
			if x.Text == "Save Draft to Vault" {
				saveDraftBtn = x
			} else if x.Text == "Stop Monitoring" {
				removeBtn = x
			}
		}
	})
	if monEditor == nil || saveDraftBtn == nil || removeBtn == nil {
		t.Fatalf("expected monitored editor, Save Draft, and Stop Monitoring buttons")
	}
	monEditor.SetText("edited monitored text")
	test.Tap(saveDraftBtn)
	snap, _ := ui.store.Snapshot()
	if len(snap.Monitored) != 1 || !snap.Monitored[0].IsDirty {
		t.Fatalf("expected monitored item marked dirty after save draft, got %+v", snap.Monitored)
	}
	test.Tap(removeBtn)
	snapAfterRemove, _ := ui.store.Snapshot()
	if len(snapAfterRemove.Monitored) != 0 {
		t.Fatalf("expected monitored item removed after Stop Monitoring")
	}

	// Quick search, history clear, import dialog, and create-key dialog
	ui.store.AddHistory("encrypt", "doc.txt.pgp", "success", "test")
	ui.showQuickSearchDialog()
	if ui.win.Canvas().Overlays().Top() == nil {
		t.Fatalf("expected quick search sheet")
	}
	ui.win.Canvas().Overlays().Top().Hide()

	ui.showHistoryDialog()
	topHist := ui.win.Canvas().Overlays().Top()
	if topHist == nil {
		t.Fatalf("expected history sheet")
	}
	for _, o := range test.LaidOutObjects(topHist) {
		if b, ok := o.(*widget.Button); ok && b.Text == "Clear History" {
			test.Tap(b)
		}
	}
	snapHist, _ := ui.store.Snapshot()
	if len(snapHist.History) != 0 {
		t.Fatalf("expected history cleared, got %d items", len(snapHist.History))
	}
	topHist.Hide()

	ui.showImportKeyDialog()
	if ui.win.Canvas().Overlays().Top() == nil {
		t.Fatalf("expected import key sheet")
	}
	ui.win.Canvas().Overlays().Top().Hide()

	ui.showCreateKeyDialog()
	if ui.win.Canvas().Overlays().Top() == nil {
		t.Fatalf("expected create key sheet")
	}
	ui.win.Canvas().Overlays().Top().Hide()
}

func TestSettingsChangeMasterPasswordAndRecoveryUnlock(t *testing.T) {
	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	// Test Settings -> Change Master Password
	ui.showSettingsDialog()
	top := ui.win.Canvas().Overlays().Top()
	if top == nil {
		t.Fatalf("expected settings overlay")
	}
	var pwEntries []*widget.Entry
	var changePwBtn *widget.Button
	walkCanvasObjects(top, func(o fyne.CanvasObject) {
		switch x := o.(type) {
		case *widget.Entry:
			if x.Password {
				pwEntries = append(pwEntries, x)
			}
		case *widget.Button:
			if x.Text == "Change Master Password" {
				changePwBtn = x
			}
		}
	})
	if len(pwEntries) < 3 || changePwBtn == nil {
		t.Fatalf("expected >=3 password entries and Change Master Password button, got %d / %v", len(pwEntries), changePwBtn)
	}
	pwEntries[0].SetText("test-master-password-123")
	pwEntries[1].SetText("Rotated!Master#Password2026")
	pwEntries[2].SetText("Rotated!Master#Password2026")
	test.Tap(changePwBtn)
	top.Hide()

	ui.store.Lock()
	if err := ui.store.Unlock("Rotated!Master#Password2026"); err != nil {
		t.Fatalf("expected new master password to unlock vault: %v", err)
	}

	// Enable 2FA and test ShowRecoveryUnlockDialog flow
	enrolled := &hwkey.EnrolledCredential{
		RPID:         hwkey.DefaultRPID,
		Label:        "Mock Recovery Token",
		CredentialID: []byte("cred-ui-rec"),
		Salt:         bytes.Repeat([]byte{0x44}, 32),
		Secret:       bytes.Repeat([]byte{0x55}, 32),
	}
	recKey, err := ui.store.EnableHardware2FA("Rotated!Master#Password2026", enrolled)
	if err != nil {
		t.Fatal(err)
	}
	ui.lockNow()

	ui.showRecoveryUnlockDialog()
	recTop := ui.win.Canvas().Overlays().Top()
	if recTop == nil {
		t.Fatalf("expected recovery unlock overlay")
	}
	var codeEntry *widget.Entry
	var recPwEntries []*widget.Entry
	var recoverBtn *widget.Button
	for _, o := range test.LaidOutObjects(recTop) {
		switch x := o.(type) {
		case *widget.Entry:
			if x.Password {
				recPwEntries = append(recPwEntries, x)
			} else if codeEntry == nil {
				codeEntry = x
			}
		case *widget.Button:
			if x.Text == "Recover & Set New Password" {
				recoverBtn = x
			}
		}
	}
	if codeEntry == nil || len(recPwEntries) < 2 || recoverBtn == nil {
		t.Fatalf("expected recovery form widgets, got code=%v pw=%d btn=%v", codeEntry, len(recPwEntries), recoverBtn)
	}
	codeEntry.SetText(recKey)
	recPwEntries[0].SetText("Recovered!Master#Pass2026")
	recPwEntries[1].SetText("Recovered!Master#Pass2026")
	test.Tap(recoverBtn)

	_, unlocked := ui.store.Status()
	hwOn, _, _ := ui.store.RequiresHardwareKey()
	if !unlocked || hwOn {
		t.Fatalf("expected vault unlocked and FIDO2 cleared after recovery, unlocked=%v hwOn=%v", unlocked, hwOn)
	}
}

func TestRevokeKeyDialogAndMonitoredEncryptBack(t *testing.T) {
	ui, home, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	sk, err := pgp.GenerateKeyPair("Revoke & Back", "revback@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ui.store.UpsertKeys([]pgp.StoredKey{sk}); err != nil {
		t.Fatal(err)
	}
	ui.refreshAll()

	// Monitored Encrypt Back to a local file
	targetPath := filepath.Join(home, "back.txt.pgp")
	enc, err := pgp.EncryptBytes([]byte("before edit"), "back.txt", []pgp.StoredKey{sk}, "", nil, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetPath, enc, 0o600); err != nil {
		t.Fatal(err)
	}
	decOut, err := pgp.DecryptBytes(enc, []pgp.StoredKey{sk}, map[string]string{sk.ID: ""}, "")
	if err != nil {
		t.Fatal(err)
	}
	monID := ui.addMonitoredItem(targetPath, "back.txt", "local-file", "", "", "", "", enc, decOut)
	ui.refreshAll()
	ui.switchNav("monitored")
	ui.openMonitorEditor(monID)

	var monEditor *widget.Entry
	var saveDraftBtn, encBackBtn *widget.Button
	walkCanvasObjects(ui.monitoredView, func(o fyne.CanvasObject) {
		switch x := o.(type) {
		case *widget.Entry:
			if x.MultiLine {
				monEditor = x
			}
		case *widget.Button:
			switch x.Text {
			case "Save Draft to Vault":
				saveDraftBtn = x
			case "Encrypt Back to Source":
				encBackBtn = x
			}
		}
	})
	if monEditor == nil || saveDraftBtn == nil || encBackBtn == nil {
		t.Fatalf("expected monitored editor, Save Draft, and Encrypt Back buttons")
	}
	monEditor.SetText("after encrypt back edit")
	test.Tap(saveDraftBtn)
	test.Tap(encBackBtn)

	confirmOverlay := ui.win.Canvas().Overlays().Top()
	if confirmOverlay == nil {
		t.Fatalf("expected Encrypt Back confirmation dialog")
	}
	for _, o := range test.LaidOutObjects(confirmOverlay) {
		if b, ok := o.(*widget.Button); ok && (b.Text == "Yes" || b.Importance == widget.HighImportance) {
			test.Tap(b)
			break
		}
	}
	snapBack, _ := ui.store.Snapshot()
	if len(snapBack.Monitored) != 1 || snapBack.Monitored[0].IsDirty {
		t.Fatalf("expected monitored item clean after Encrypt Back, got %+v", snapBack.Monitored)
	}
	updatedDisk, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	reDec, err := pgp.DecryptBytes(updatedDisk, []pgp.StoredKey{sk}, map[string]string{sk.ID: ""}, "")
	if err != nil || reDec.Plaintext != "after encrypt back edit" {
		t.Fatalf("expected updated ciphertext on disk, err=%v plaintext=%q", err, reDec.Plaintext)
	}

	// Revoke Key Dialog immediate revocation
	ui.showRevokeKeyDialog(sk)
	revOverlay := ui.win.Canvas().Overlays().Top()
	if revOverlay == nil {
		t.Fatalf("expected revocation certificate overlay")
	}
	var genBtn *widget.Button
	for _, o := range test.LaidOutObjects(revOverlay) {
		switch x := o.(type) {
		case *widget.Check:
			x.SetChecked(true)
		case *widget.Button:
			if x.Text == "Generate & Save" {
				genBtn = x
			}
		}
	}
	if genBtn == nil {
		t.Fatalf("expected Generate & Save button in revoke dialog")
	}
	test.Tap(genBtn)
	if topSave := ui.win.Canvas().Overlays().Top(); topSave != nil {
		topSave.Hide()
	}

	snapRev, _ := ui.store.Snapshot()
	if len(snapRev.Keyring) != 1 || !snapRev.Keyring[0].Revoked {
		t.Fatalf("expected key marked revoked in vault keyring, got %+v", snapRev.Keyring)
	}
}
