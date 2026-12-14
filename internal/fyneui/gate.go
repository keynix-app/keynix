package fyneui

import (
	"fmt"
	"image/color"
	"unicode/utf8"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/i18n"
	"github.com/keynix-app/keynix/internal/vault"
)

const (
	gateCardWidth float32 = 380
	gateGap       float32 = 20 // between the brand block and the fields
)

// gateMessage is an inline message line that takes no space while empty.
type gateMessage struct {
	box   *fyne.Container
	icon  *widget.Icon
	label *widget.Label
	busy  *widget.ProgressBarInfinite
}

func newGateMessage() *gateMessage {
	m := &gateMessage{
		icon:  widget.NewIcon(theme.ErrorIcon()),
		label: widget.NewLabel(""),
		busy:  widget.NewProgressBarInfinite(),
	}
	m.label.Wrapping = fyne.TextWrapWord
	m.box = container.NewVBox(container.NewBorder(nil, nil, container.NewCenter(m.icon), nil, m.label), m.busy)
	m.clear()
	return m
}

func (m *gateMessage) clear() {
	m.busy.Stop()
	m.box.Hide()
}

func (m *gateMessage) show(icon fyne.Resource, imp widget.Importance, text string, busy bool) {
	m.icon.SetResource(icon)
	m.label.Importance = imp
	m.label.SetText(text)
	if busy {
		m.busy.Show()
		m.busy.Start()
	} else {
		m.busy.Stop()
		m.busy.Hide()
	}
	m.box.Show()
}

func (m *gateMessage) errorText(text string) {
	m.show(theme.ErrorIcon(), widget.DangerImportance, text, false)
}

// vSpace is a fixed vertical gap.
func vSpace(h float32) fyne.CanvasObject {
	r := canvas.NewRectangle(color.Transparent)
	r.SetMinSize(fyne.NewSize(0, h))
	return r
}

// gateLangSelect is a compact language switcher for the unlock screen.
func (ui *AppUI) gateLangSelect() fyne.CanvasObject {
	var names []string
	for _, code := range i18n.Supported {
		names = append(names, i18n.DisplayName(code))
	}
	sel := widget.NewSelect(names, nil)
	sel.SetSelected(i18n.DisplayName(ui.lang()))
	sel.OnChanged = func(name string) {
		for _, code := range i18n.Supported {
			if i18n.DisplayName(code) == name && code != ui.lang() {
				ui.fallbackLang = code
				ui.curLang = ""
				ui.gateLangPicked = true
				ui.showVaultGate()
				return
			}
		}
	}
	return container.NewHBox(widget.NewIcon(resGlobeIcon), sel)
}

func (ui *AppUI) showVaultGate() {
	initialized, unlocked := ui.store.Status()
	if unlocked {
		ui.showMainWorkspace()
		return
	}
	hwEnabled, _, hasRecovery := ui.store.RequiresHardwareKey()

	msg := newGateMessage()

	pass1 := widget.NewPasswordEntry()
	pass2 := widget.NewPasswordEntry()
	pinEntry := widget.NewPasswordEntry()
	// Create screen: optionally protect the new vault with a FIDO2 key from the start.
	useKey := widget.NewCheck(ui.tr("Thêm Security Key (FIDO2)", "Add a Security Key (FIDO2)"), nil)

	btnText := ui.tr("Mở khóa", "Unlock")
	btnIcon := theme.LoginIcon()
	if !initialized {
		btnText = ui.tr("Tạo vault", "Create vault")
		btnIcon = theme.ConfirmIcon()
	} else if hwEnabled {
		btnText = ui.tr("Mở khóa & chạm Security Key", "Unlock & touch Security Key")
		btnIcon = theme.ConfirmIcon()
	}

	var submitBtn *widget.Button
	setBusy := func(busy bool) {
		if busy {
			submitBtn.Disable()
			pass1.Disable()
			pass2.Disable()
			pinEntry.Disable()
			useKey.Disable()
		} else {
			submitBtn.Enable()
			pass1.Enable()
			pass2.Enable()
			pinEntry.Enable()
			useKey.Enable()
		}
	}

	submit := func() {
		msg.clear()
		if !initialized {
			if utf8.RuneCountInString(pass1.Text) < vault.MinPasswordLen {
				msg.errorText(fmt.Sprintf(ui.tr("Mật khẩu chính phải có ít nhất %d ký tự.", "The Master Password must be at least %d characters."), vault.MinPasswordLen))
				ui.win.Canvas().Focus(pass1)
				return
			}
			if pass1.Text != pass2.Text {
				msg.errorText(ui.tr("Hai mật khẩu không khớp.", "The passwords do not match."))
				ui.win.Canvas().Focus(pass2)
				return
			}
			if useKey.Checked {
				ui.createVaultWithKey(pass1.Text, pinEntry.Text, msg, setBusy)
				return
			}
			if err := ui.createVault(pass1.Text); err != nil {
				msg.errorText(i18n.LocalizeError(err, ui.lang()))
				return
			}
			ui.showMainWorkspace()
			return
		}
		if pass1.Text == "" {
			msg.errorText(ui.tr("Nhập mật khẩu chính.", "Enter your Master Password."))
			ui.win.Canvas().Focus(pass1)
			return
		}
		if hwEnabled {
			pw, pin := pass1.Text, pinEntry.Text
			msg.show(theme.InfoIcon(), widget.MediumImportance,
				ui.tr("Chạm vào Security Key khi đèn nháy…", "Touch your Security Key when it blinks…"), true)
			setBusy(true)
			go func() {
				err := ui.store.UnlockWithHardware(pw, pin, "")
				fyne.Do(func() {
					setBusy(false)
					if err != nil {
						msg.errorText(i18n.LocalizeError(err, ui.lang()))
						return
					}
					ui.showMainWorkspace()
				})
			}()
			return
		}
		if err := ui.store.Unlock(pass1.Text); err != nil {
			msg.errorText(ui.tr("Sai mật khẩu chính.", "Incorrect Master Password."))
			pass1.SetText("")
			ui.win.Canvas().Focus(pass1)
			return
		}
		ui.showMainWorkspace()
	}
	pass1.OnSubmitted = func(string) { submit() }
	pass2.OnSubmitted = func(string) { submit() }
	pinEntry.OnSubmitted = func(string) { submit() }

	submitBtn = widget.NewButtonWithIcon(btnText, btnIcon, submit)
	submitBtn.Importance = widget.HighImportance
	btnSizer := canvas.NewRectangle(color.Transparent)
	btnSizer.SetMinSize(fyne.NewSize(0, 42))

	// Minimal layout: logo + name, the fields (placeholders instead of captions), one
	// primary button, and a small row for language / recovery. No secondary text.
	pinEntry.SetPlaceHolder(ui.tr("PIN Security Key (nếu có)", "Security Key PIN (if set)"))
	var fields []fyne.CanvasObject
	if !initialized {
		pass1.SetPlaceHolder(fmt.Sprintf(ui.tr("Mật khẩu chính (tối thiểu %d ký tự)", "Master Password (%d+ characters)"), vault.MinPasswordLen))
		pass2.SetPlaceHolder(ui.tr("Nhập lại mật khẩu", "Confirm password"))
		pinEntry.Hide()
		useKey.OnChanged = func(on bool) {
			if on {
				pinEntry.Show()
				submitBtn.SetText(ui.tr("Tạo vault & chạm Security Key", "Create vault & touch Security Key"))
			} else {
				pinEntry.Hide()
				submitBtn.SetText(btnText)
			}
			ui.win.Content().Refresh() // re-layout for the shown/hidden PIN field
		}
		fields = append(fields, pass1, pass2, useKey, pinEntry)
	} else {
		pass1.SetPlaceHolder(ui.tr("Mật khẩu chính", "Master Password"))
		fields = append(fields, pass1)
		if hwEnabled {
			fields = append(fields, pinEntry)
		}
	}

	logo := canvas.NewImageFromResource(resAppIcon)
	logo.FillMode = canvas.ImageFillContain
	logo.SetMinSize(fyne.NewSize(64, 64))
	name := ui.makeHeading("Keynix", 22)
	name.Alignment = fyne.TextAlignCenter

	links := []fyne.CanvasObject{layout.NewSpacer(), ui.gateLangSelect()}
	if initialized && hasRecovery {
		recBtn := widget.NewButton(ui.tr("Mất Security Key?", "Lost your Security Key?"), ui.showRecoveryUnlockDialog)
		recBtn.Importance = widget.LowImportance
		links = append(links, recBtn)
	}
	links = append(links, layout.NewSpacer())

	content := container.NewVBox(
		container.NewCenter(logo),
		name,
		vSpace(gateGap),
		container.NewVBox(fields...),
		msg.box,
		vSpace(4),
		container.NewStack(btnSizer, submitBtn),
		vSpace(4),
		container.NewHBox(links...),
	)

	_, cardBg, _, borderCol, _, _ := ui.paletteColors()
	cardBgRect := canvas.NewRectangle(cardBg)
	cardBgRect.CornerRadius = 14
	cardBgRect.StrokeColor = borderCol
	cardBgRect.StrokeWidth = 1
	widthSizer := canvas.NewRectangle(color.Transparent)
	widthSizer.SetMinSize(fyne.NewSize(gateCardWidth, 0))
	inset := container.New(layout.NewCustomPaddedLayout(28, 16, 28, 28), content)
	card := container.NewStack(widthSizer, cardBgRect, inset)

	pageBg := canvas.NewRectangle(ColorLightSidebar)
	if ui.currentIsDark() {
		pageBg.FillColor = ColorDarkCanvas
	}
	ui.win.SetContent(container.NewStack(pageBg, container.NewCenter(card)))
	ui.win.Canvas().Focus(pass1)
}

// createVault creates a password-only vault and keeps the language chosen on screen.
func (ui *AppUI) createVault(password string) error {
	if err := ui.store.Setup(password); err != nil {
		return err
	}
	chosen := ui.lang()
	return ui.store.Update(func(d *vault.VaultData) error {
		d.Settings.Language = chosen
		return nil
	})
}

// createVaultWithKey enrolls a FIDO2 key first and only then creates the vault, so a
// missing key or a cancelled touch leaves nothing half-made. The Recovery Key is shown
// before entering the workspace.
func (ui *AppUI) createVaultWithKey(password, pin string, msg *gateMessage, setBusy func(bool)) {
	devs, err := hwkey.EnumerateDevices()
	devPath := ""
	for _, d := range devs {
		if d.SupportsHMACSecret {
			devPath = d.Path
			break
		}
	}
	if err != nil || devPath == "" {
		msg.errorText(ui.tr(
			"Không tìm thấy Security Key hỗ trợ FIDO2 hmac-secret. Cắm khóa vào rồi thử lại, hoặc bỏ chọn để chỉ dùng mật khẩu.",
			"No FIDO2 Security Key with hmac-secret found. Plug one in and try again, or untick the option to use a password only."))
		return
	}
	msg.show(theme.InfoIcon(), widget.MediumImportance,
		ui.tr("Chạm vào Security Key khi đèn nháy…", "Touch your Security Key when it blinks…"), true)
	setBusy(true)
	go func() {
		enrolled, eErr := hwkey.EnrollHMACSecret(devPath, hwkey.DefaultRPID, "Keynix Vault", pin)
		fyne.Do(func() {
			if eErr != nil {
				setBusy(false)
				msg.errorText(i18n.LocalizeError(eErr, ui.lang()))
				return
			}
			if err := ui.createVault(password); err != nil {
				setBusy(false)
				msg.errorText(i18n.LocalizeError(err, ui.lang()))
				return
			}
			code, err := ui.store.EnableHardware2FA(password, enrolled)
			if err != nil {
				// The vault exists with the password; 2FA can be added later in Settings.
				ui.showMainWorkspace()
				ui.showErr(err)
				return
			}
			ui.showRecoveryKeySheet(code, ui.showMainWorkspace)
		})
	}()
}
