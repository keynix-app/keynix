package fyneui

import (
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
