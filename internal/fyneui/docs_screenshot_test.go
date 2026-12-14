package fyneui

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/keyscan"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

// TestDocScreenshots renders the main screens with demo data for the website and
// README. It only runs when KEYNIX_DOCS_SHOTS is set to an output folder:
//
//	KEYNIX_DOCS_SHOTS=$PWD/docs/assets/screens go test -tags wayland -run TestDocScreenshots ./internal/fyneui/
func TestDocScreenshots(t *testing.T) {
	out := os.Getenv("KEYNIX_DOCS_SHOTS")
	if out == "" {
		t.Skip("set KEYNIX_DOCS_SHOTS to render documentation screenshots")
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}

	// A throwaway home folder with a few demo files for the file explorer.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for name, body := range map[string]string{
		"Documents/contract-2026.pdf.pgp": "-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----\n",
		"Documents/budget.xlsx":           "demo",
		"Documents/notes.txt":             "demo",
		"Documents/alice.asc":             "",
		"Downloads/report.docx.gpg":       "demo",
	} {
		p := filepath.Join(home, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(body), 0o644)
	}

	pw := "demo-master-password-123"
	people := [][2]string{
		{"Alice Nguyen", "alice@example.com"},
		{"Bob Tran", "bob@example.org"},
		{"Carol Le", "carol@example.net"},
		{"Release Signing", "release@keynix.example"},
		{"Dave Pham", "dave@example.com"},
	}
	var keys []pgp.StoredKey
	for i, p := range people {
		k, err := pgp.GenerateKeyPair(p[0], p[1], "", "ecc", 0)
		if err != nil {
			t.Fatal(err)
		}
		if i >= 2 { // the rest are contacts: public keys only
			pub, err := pgp.ParseKeys([]byte(k.PublicKeyArmored), "import")
			if err != nil {
				t.Fatal(err)
			}
			k = pub[0]
		}
		keys = append(keys, k)
	}
	_ = os.WriteFile(filepath.Join(home, "Documents", "alice.asc"), []byte(keys[0].PublicKeyArmored), 0o644)

	type shot struct {
		name, lang, variant, nav string
		after                    func(ui *AppUI)
	}
	shots := []shot{
		{"keyring-en-light", "en", "light", "keyring", func(ui *AppUI) { ui.selectKeyInspector(keys[0]) }},
		{"keyring-vi-dark", "vi", "dark", "keyring", func(ui *AppUI) { ui.selectKeyInspector(keys[1]) }},
		{"home-en-light", "en", "light", "home", nil},
		{"local-en-light", "en", "light", "local", nil},
		{"notepad-en-light", "en", "light", "notepad", nil},
		{"settings-en-light", "en", "light", "keyring", func(ui *AppUI) { ui.showSettingsDialog() }},
		{"keyscan-en-light", "en", "light", "keyring", func(ui *AppUI) {
			ui.showKeyScanDialog(keyscan.Result{Keys: []keyscan.Found{
				{Key: keys[2], Origin: keyscan.OriginGnuPG, Path: "/usr/bin/gpg", GnuPGSecret: true},
				{Key: keys[3], Origin: keyscan.OriginFile, Path: filepath.Join(home, "Downloads", "release.asc")},
				{Key: keys[4], Origin: keyscan.OriginFile, Path: filepath.Join(home, "Documents", "dave.pub")},
			}}, false)
		}},
	}

	for _, sh := range shots {
		t.Run(sh.name, func(t *testing.T) {
			store, err := vault.NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Setup(pw); err != nil {
				t.Fatal(err)
			}
			lang := sh.lang
			variant := sh.variant
			_ = store.Update(func(d *vault.VaultData) error {
				d.Settings.Language, d.Settings.Theme = lang, variant
				return nil
			})
			if err := store.UpsertKeys(keys[:2]); err != nil {
				t.Fatal(err)
			}
			if sh.name != "keyscan-en-light" {
				if err := store.UpsertKeys(keys[2:]); err != nil {
					t.Fatal(err)
				}
			}

			a := test.NewApp()
			defer a.Quit()
			th := &KeynixTheme{ForcedVariant: sh.variant}
			a.Settings().SetTheme(th)
			w := a.NewWindow("Keynix")
			w.Resize(fyne.NewSize(1280, 800))
			ui := &AppUI{
				fyneApp: a, win: w, store: store, appTheme: th,
				fallbackLang: sh.lang, curLang: sh.lang,
				statusLabel: widget.NewLabel(""),
				activeNav:   sh.nav, viewMode: "list", categoryFilter: "all", inspectorOpen: true,
				bgStarted: true, // no real key scan or network update check in screenshots
			}
			ui.showMainWorkspace()
			ui.switchNav(sh.nav)
			if sh.after != nil {
				sh.after(ui)
			}
			f, err := os.Create(filepath.Join(out, sh.name+".png"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := png.Encode(f, w.Canvas().Capture()); err != nil {
				t.Fatal(err)
			}
		})
	}
}
