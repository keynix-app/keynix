package fyneui

import (
	_ "embed"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

//go:embed fonts/Carlito-Regular.ttf
var fontRegularBytes []byte

//go:embed fonts/Carlito-Bold.ttf
var fontBoldBytes []byte

//go:embed fonts/DejaVuSansMono.ttf
var fontMonoBytes []byte

//go:embed assets/icon.png
var appIconBytes []byte

//go:embed assets/key.svg
var keyIconBytes []byte

//go:embed assets/globe.svg
var globeIconBytes []byte

var (
	resRegular = fyne.NewStaticResource("Carlito-Regular.ttf", fontRegularBytes)
	resBold    = fyne.NewStaticResource("Carlito-Bold.ttf", fontBoldBytes)
	resMono    = fyne.NewStaticResource("DejaVuSansMono.ttf", fontMonoBytes)
	resAppIcon = fyne.NewStaticResource("icon.png", appIconBytes)
	// Monochrome SVG icons recoloured to the theme foreground.
	resKeyIcon   = theme.NewThemedResource(fyne.NewStaticResource("key.svg", keyIconBytes))
	resGlobeIcon = theme.NewThemedResource(fyne.NewStaticResource("globe.svg", globeIconBytes))
)

// AppIconResource returns the embedded PNG logo used for window/taskbar icons.
func AppIconResource() fyne.Resource {
	return resAppIcon
}

// Monochromatic neutral surfaces + crimson accent.
var (
	// Crimson accent (restrained: brand badge, active indicator, primary CTA)
	ColorAccentLight = color.NRGBA{R: 217, G: 39, B: 46, A: 255}   // #D9272E
	ColorAccentDark  = color.NRGBA{R: 229, G: 75, B: 80, A: 255}   // #E54B50
	ColorTintLight   = color.NRGBA{R: 252, G: 236, B: 237, A: 255} // #FCEDED
	ColorTintDark    = color.NRGBA{R: 50, G: 31, B: 33, A: 255}    // #321F21

	// Clean light theme surfaces (#FFFFFF canvas, #F5F6F8 sidebar, #E4E6EB hairline borders)
	ColorLightCanvas  = color.NRGBA{R: 255, G: 255, B: 255, A: 255} // #FFFFFF
	ColorLightSidebar = color.NRGBA{R: 245, G: 246, B: 248, A: 255} // #F5F6F8
	ColorLightCard    = color.NRGBA{R: 250, G: 251, B: 252, A: 255} // #FAFBFC
	ColorLightSubtle  = color.NRGBA{R: 238, G: 240, B: 244, A: 255} // #EEF0F4
	ColorLightBorder  = color.NRGBA{R: 226, G: 228, B: 233, A: 255} // #E2E4E9
	ColorLightText    = color.NRGBA{R: 30, G: 32, B: 37, A: 255}    // #1E2025
	ColorLightMuted   = color.NRGBA{R: 110, G: 115, B: 125, A: 255} // #6E737D

	// Dark theme surfaces (deep charcoal tonal elevation, never #000000)
	ColorDarkCanvas  = color.NRGBA{R: 20, G: 21, B: 24, A: 255}    // #141518
	ColorDarkSidebar = color.NRGBA{R: 26, G: 27, B: 31, A: 255}    // #1A1B1F
	ColorDarkCard    = color.NRGBA{R: 32, G: 33, B: 38, A: 255}    // #202126
	ColorDarkSubtle  = color.NRGBA{R: 42, G: 44, B: 50, A: 255}    // #2A2C32
	ColorDarkBorder  = color.NRGBA{R: 52, G: 54, B: 62, A: 255}    // #34363E
	ColorDarkText    = color.NRGBA{R: 236, G: 238, B: 242, A: 255} // #ECEEF2
	ColorDarkMuted   = color.NRGBA{R: 142, G: 146, B: 155, A: 255} // #8E929B

	// Neutral & muted semantic tones
	ColorCatDocs      = color.NRGBA{R: 46, G: 139, B: 87, A: 255}
	ColorCatDocsTint  = color.NRGBA{R: 46, G: 139, B: 87, A: 22}
	ColorCatMedia     = color.NRGBA{R: 72, G: 118, B: 168, A: 255}
	ColorCatMediaTint = color.NRGBA{R: 72, G: 118, B: 168, A: 22}
	ColorCatEnc       = color.NRGBA{R: 217, G: 39, B: 46, A: 255}
	ColorCatEncTint   = color.NRGBA{R: 217, G: 39, B: 46, A: 20}
	ColorCatKey       = color.NRGBA{R: 168, G: 120, B: 50, A: 255}
	ColorCatKeyTint   = color.NRGBA{R: 168, G: 120, B: 50, A: 22}

	ColorSwatchAmber = color.NRGBA{R: 244, G: 235, B: 216, A: 255}
	ColorSwatchCoral = color.NRGBA{R: 247, G: 226, B: 226, A: 255}
	ColorSwatchMint  = color.NRGBA{R: 221, G: 240, B: 229, A: 255}
	ColorSwatchLilac = color.NRGBA{R: 235, G: 237, B: 242, A: 255}
	ColorSwatchSky   = color.NRGBA{R: 225, G: 235, B: 246, A: 255}
)

type KeynixTheme struct {
	ForcedVariant string // "system" | "light" | "dark"
}

func (t *KeynixTheme) effectiveVariant(v fyne.ThemeVariant) fyne.ThemeVariant {
	switch t.ForcedVariant {
	case "light":
		return theme.VariantLight
	case "dark":
		return theme.VariantDark
	default:
		return v
	}
}

func (t *KeynixTheme) isDark(v fyne.ThemeVariant) bool {
	return t.effectiveVariant(v) == theme.VariantDark
}

func (t *KeynixTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	v := t.effectiveVariant(variant)
	switch name {
	case theme.ColorNamePrimary:
		if v == theme.VariantDark {
			return ColorAccentDark
		}
		return ColorAccentLight
	case theme.ColorNameFocus:
		return color.NRGBA{R: 217, G: 39, B: 46, A: 75}
	case theme.ColorNameSelection:
		if v == theme.VariantDark {
			return ColorTintDark
		}
		return ColorTintLight
	case theme.ColorNameBackground:
		if v == theme.VariantDark {
			return ColorDarkCanvas
		}
		return ColorLightCanvas
	case theme.ColorNameInputBackground, theme.ColorNameOverlayBackground, theme.ColorNameMenuBackground:
		if v == theme.VariantDark {
			return ColorDarkCard
		}
		return ColorLightCard
	case theme.ColorNameHeaderBackground:
		if t.isDark(v) {
			return ColorDarkSubtle
		}
		return ColorLightSubtle
	case theme.ColorNameButton:
		if v == theme.VariantDark {
			return ColorDarkSubtle
		}
		return ColorLightSubtle
	case theme.ColorNameSeparator, theme.ColorNameInputBorder:
		if v == theme.VariantDark {
			return ColorDarkBorder
		}
		return ColorLightBorder
	case theme.ColorNameForeground:
		if v == theme.VariantDark {
			return ColorDarkText
		}
		return ColorLightText
	case theme.ColorNamePlaceHolder:
		if v == theme.VariantDark {
			return ColorDarkMuted
		}
		return ColorLightMuted
	case theme.ColorNameSuccess:
		if v == theme.VariantDark {
			return color.NRGBA{R: 88, G: 192, B: 138, A: 255}
		}
		return ColorCatDocs
	case theme.ColorNameWarning:
		if v == theme.VariantDark {
			return color.NRGBA{R: 222, G: 174, B: 92, A: 255}
		}
		return ColorCatKey
	case theme.ColorNameError:
		if v == theme.VariantDark {
			return color.NRGBA{R: 229, G: 96, B: 96, A: 255}
		}
		return ColorAccentLight
	}
	return theme.DefaultTheme().Color(name, v)
}

func (t *KeynixTheme) Font(style fyne.TextStyle) fyne.Resource {
	if style.Monospace {
		return resMono
	}
	if style.Bold {
		return resBold
	}
	return resRegular
}

func (t *KeynixTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return theme.DefaultTheme().Icon(name)
}

func (t *KeynixTheme) Size(name fyne.ThemeSizeName) float32 {
	switch name {
	case theme.SizeNameText:
		return 13.5
	case theme.SizeNameHeadingText:
		return 18.5
	case theme.SizeNameSubHeadingText:
		return 15
	case theme.SizeNamePadding:
		return 6
	case theme.SizeNameInnerPadding:
		return 8
	case theme.SizeNameInputRadius, theme.SizeNameSelectionRadius:
		return 6
	}
	return theme.DefaultTheme().Size(name)
}
