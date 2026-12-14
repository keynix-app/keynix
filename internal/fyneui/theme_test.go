package fyneui

import (
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
)

func TestKeynixThemeAndEmbeddedFonts(t *testing.T) {
	st := &KeynixTheme{ForcedVariant: "dark"}
	if st.Font(fyne.TextStyle{}).Name() != "Carlito-Regular.ttf" {
		t.Fatalf("expected Carlito-Regular.ttf, got %s", st.Font(fyne.TextStyle{}).Name())
	}
	if st.Font(fyne.TextStyle{Bold: true}).Name() != "Carlito-Bold.ttf" {
		t.Fatalf("expected Carlito-Bold.ttf")
	}
	if st.Font(fyne.TextStyle{Monospace: true}).Name() != "DejaVuSansMono.ttf" {
		t.Fatalf("expected DejaVuSansMono.ttf")
	}
	bg := st.Color(theme.ColorNameBackground, theme.VariantLight)
	r, g, b, _ := bg.RGBA()
	if r == 0 && g == 0 && b == 0 {
		t.Fatalf("dark background must not be pure #000000")
	}
	primary := st.Color(theme.ColorNamePrimary, theme.VariantLight)
	if primary != ColorAccentDark {
		t.Fatalf("expected calm accent in dark mode")
	}

	lightSt := &KeynixTheme{ForcedVariant: "light"}
	if lightSt.Color(theme.ColorNamePrimary, theme.VariantLight) != ColorAccentLight {
		t.Fatalf("expected calm accent in light mode")
	}
	if len(AppIconResource().Content()) < 100 {
		t.Fatalf("expected embedded app icon png resource")
	}

	a := test.NewApp()
	defer a.Quit()
	a.Settings().SetTheme(st)
}
