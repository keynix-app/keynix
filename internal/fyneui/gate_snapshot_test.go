package fyneui

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/vault"
)

// TestVaultGateSnapshots renders the unlock screen in each state to PNG files so the
// layout can be reviewed. It only runs when KEYNIX_SNAPSHOT_DIR is set.
func TestVaultGateSnapshots(t *testing.T) {
	out := os.Getenv("KEYNIX_SNAPSHOT_DIR")
	if out == "" {
		t.Skip("set KEYNIX_SNAPSHOT_DIR to render unlock-screen snapshots")
	}
	type state struct {
		name, lang, variant string
		setup               func(s *vault.Store)
	}
	pw := "test-master-password-123"
	states := []state{
		{"create-en-light", "en", "light", func(*vault.Store) {}},
		{"create-key-vi-light", "vi", "light", func(*vault.Store) {}},
		{"unlock-vi-light", "vi", "light", func(s *vault.Store) { _ = s.Setup(pw); s.Lock() }},
		{"unlock-en-dark", "en", "dark", func(s *vault.Store) { _ = s.Setup(pw); s.Lock() }},
		{"fido2-vi-light", "vi", "light", func(s *vault.Store) {
			_ = s.Setup(pw)
			_, _ = s.EnableHardware2FA(pw, &hwkey.EnrolledCredential{
				RPID: hwkey.DefaultRPID, Label: "YubiKey 5C NFC", CredentialID: []byte("cred"),
				Salt: bytes.Repeat([]byte{1}, 32), Secret: bytes.Repeat([]byte{2}, 32),
			})
			s.Lock()
		}},
	}
	for _, st := range states {
		t.Run(st.name, func(t *testing.T) {
			store, err := vault.NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			st.setup(store)
			a := test.NewApp()
			defer a.Quit()
			th := &KeynixTheme{ForcedVariant: st.variant}
			a.Settings().SetTheme(th)
			w := a.NewWindow("Keynix")
			w.Resize(fyne.NewSize(1100, 720))
			ui := &AppUI{fyneApp: a, win: w, store: store, appTheme: th, fallbackLang: st.lang, statusLabel: widget.NewLabel("")}
			ui.showVaultGate()
			if st.name == "create-key-vi-light" {
				for _, o := range test.LaidOutObjects(w.Content()) {
					if c, ok := o.(*widget.Check); ok {
						c.SetChecked(true)
					}
				}
			}
			img := w.Canvas().Capture()
			f, err := os.Create(filepath.Join(out, "gate-"+st.name+".png"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := png.Encode(f, img); err != nil {
				t.Fatal(err)
			}
		})
	}
}
