package fyneui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

// TestKeyScanAsksAgainAfterNotNow: choosing "Not now" (without "Don't ask on startup")
// must not stop the prompt from showing at the next unlock or app start.
func TestKeyScanAsksAgainAfterNotNow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("GNUPGHOME", filepath.Join(home, ".gnupg-empty")) // keep the real keyring out
	t.Setenv("PATH", "")                                       // and any gpg binary
	k, err := pgp.GenerateKeyPair("Found Key", "found@example.com", "", "ecc", 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(home, "Documents"), 0o755)
	if err := os.WriteFile(filepath.Join(home, "Documents", "found.asc"), []byte(k.PublicKeyArmored), 0o644); err != nil {
		t.Fatal(err)
	}

	vaultDir := t.TempDir()
	pw := "flow-master-password-1"
	store, err := vault.NewStore(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup(pw); err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(d *vault.VaultData) error {
		d.Settings.Language = "en"
		d.Settings.DisableUpdateCheck = true // no network in tests
		return nil
	})

	a := test.NewApp()
	defer a.Quit()

	scanDone := make(chan struct{}, 8)
	var openedUIs []*AppUI
	t.Cleanup(func() {
		for _, u := range openedUIs {
			u.stopLocalWatcher()
		}
	})
	openSession := func(s *vault.Store) *AppUI {
		w := a.NewWindow("Keynix")
		w.Resize(fyne.NewSize(1280, 800))
		th := &KeynixTheme{ForcedVariant: "light"}
		ui := &AppUI{fyneApp: a, win: w, store: s, appTheme: th, fallbackLang: "en",
			statusLabel: widget.NewLabel(""), activeNav: "keyring", viewMode: "list",
			categoryFilter: "all", inspectorOpen: true,
			onKeyScanDone: func() { scanDone <- struct{}{} }}
		openedUIs = append(openedUIs, ui)
		ui.showMainWorkspace()
		return ui
	}
	waitForButton := func(ui *AppUI, label string) *widget.Button {
		select {
		case <-scanDone:
		case <-time.After(10 * time.Second):
			return nil
		}
		if top := ui.win.Canvas().Overlays().Top(); top != nil {
			for _, o := range test.LaidOutObjects(top) {
				if b, ok := o.(*widget.Button); ok && b.Text == label {
					return b
				}
			}
		}
		return nil
	}

	// 1st start: prompt appears, user picks "Not now".
	ui := openSession(store)
	later := waitForButton(ui, "Not now")
	if later == nil {
		t.Fatal("first start: key scan prompt did not appear")
	}
	test.Tap(later)

	// Lock and unlock in the same run.
	ui.lockNow()
	if err := store.Unlock(pw); err != nil {
		t.Fatal(err)
	}
	ui.showMainWorkspace()
	if waitForButton(ui, "Not now") == nil {
		t.Fatal("after lock/unlock: key scan prompt did not appear again")
	}

	// Next app start: a fresh store reading the same vault file.
	store2, err := vault.NewStore(vaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store2.Unlock(pw); err != nil {
		t.Fatal(err)
	}
	if waitForButton(openSession(store2), "Not now") == nil {
		t.Fatal("next start: key scan prompt did not appear again")
	}
}
