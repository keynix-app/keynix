package fyneui

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

// Spacing scale used across the app (multiples of 4):
//
//	sheetPadX/Y — inside a dialog, from its edge to the content
//	sheetGap    — between the title, the body and the button row
const (
	sheetPadX  = 24
	sheetPadY  = 20
	sheetGap   = 16
	sheetTitle = 17

	// paneInset is the gap between a main-window pane's edge and its content.
	paneInset = 12
)

// sheet is Keynix's dialog frame. Fyne's built-in dialog places the title flush with
// the top-left corner while the content is inset by 16px, so the two never line up;
// a sheet uses one inset for title, body and buttons, and right-aligns the buttons.
// It satisfies dialog.Dialog so callers can treat it like any Fyne dialog.
type sheet struct {
	pop      *widget.PopUp
	dismiss  *widget.Button
	primary  *widget.Button
	onClosed func()
	closed   bool
	canvas   fyne.Canvas
	prevKey  func(*fyne.KeyEvent)
}

var _ dialog.Dialog = (*sheet)(nil)

// newSheet builds a dialog. buttons are shown right-aligned after the dismiss button;
// pass dismiss "" for no dismiss button.
func (ui *AppUI) newSheet(title string, body fyne.CanvasObject, dismiss string, buttons ...*widget.Button) *sheet {
	s := &sheet{}
	head := canvas.NewText(title, theme.Color(theme.ColorNameForeground))
	head.TextStyle = fyne.TextStyle{Bold: true}
	head.TextSize = sheetTitle

	var row []fyne.CanvasObject
	row = append(row, layout.NewSpacer())
	if dismiss != "" {
		s.dismiss = widget.NewButton(dismiss, s.Dismiss)
		row = append(row, s.dismiss)
	}
	for _, b := range buttons {
		row = append(row, b)
	}

	var footer fyne.CanvasObject
	if len(row) > 1 {
		footer = container.NewVBox(vSpace(sheetGap-theme.Padding()), container.NewHBox(row...))
	}
	top := container.NewVBox(head, vSpace(sheetGap-theme.Padding()*2))
	frame := container.NewBorder(top, footer, nil, nil, body)
	padded := container.New(layout.NewCustomPaddedLayout(sheetPadY, sheetPadY, sheetPadX, sheetPadX), frame)
	s.canvas = ui.win.Canvas()
	s.pop = widget.NewModalPopUp(padded, s.canvas)
	return s
}

// newConfirmSheet mirrors dialog.NewCustomConfirm: the confirm button is the primary
// action; cb gets true for confirm and false for dismiss.
func (ui *AppUI) newConfirmSheet(title, confirm, dismiss string, body fyne.CanvasObject, cb func(bool)) *sheet {
	var s *sheet
	ok := widget.NewButton(confirm, func() {
		s.closed = true
		s.Hide()
		if cb != nil {
			cb(true)
		}
	})
	ok.Importance = widget.HighImportance
	s = ui.newSheet(title, body, dismiss, ok)
	s.primary = ok
	if s.dismiss != nil {
		s.dismiss.OnTapped = func() {
			s.Dismiss()
			if cb != nil {
				cb(false)
			}
		}
	}
	return s
}

// confirmDanger prompts the user with localized Confirm/Cancel controls before
// running a destructive or irreversible action.
func (ui *AppUI) confirmDanger(title, message, confirmLabel string, onConfirm func()) {
	msg := widget.NewLabel(message)
	msg.Wrapping = fyne.TextWrapWord
	d := ui.newConfirmSheet(title, confirmLabel, ui.tr("Hủy", "Cancel"), msg, func(ok bool) {
		if ok && onConfirm != nil {
			onConfirm()
		}
	})
	d.Resize(fyne.NewSize(460, 195))
	d.Show()
}

// newFormSheet mirrors dialog.NewForm: the confirm button is enabled only while every
// item validates.
func (ui *AppUI) newFormSheet(title, confirm, dismiss string, items []*widget.FormItem, cb func(bool)) *sheet {
	form := widget.NewForm(items...)
	s := ui.newConfirmSheet(title, confirm, dismiss, form, cb)
	ok := s.primary
	form.SetOnValidationChanged(func(err error) {
		if err != nil {
			ok.Disable()
		} else {
			ok.Enable()
		}
	})
	if form.Validate() != nil {
		ok.Disable()
	}
	return s
}

// Show opens the sheet; Escape closes it the same way as its dismiss button.
func (s *sheet) Show() {
	s.closed = false
	s.prevKey = s.canvas.OnTypedKey()
	s.canvas.SetOnTypedKey(func(ev *fyne.KeyEvent) {
		if ev.Name == fyne.KeyEscape {
			if s.dismiss != nil {
				s.dismiss.OnTapped()
			} else {
				s.Dismiss()
			}
			return
		}
		if s.prevKey != nil {
			s.prevKey(ev)
		}
	})
	s.pop.Show()
}

func (s *sheet) Hide() {
	if s.canvas != nil {
		s.canvas.SetOnTypedKey(s.prevKey)
	}
	s.pop.Hide()
	if s.onClosed != nil {
		s.onClosed()
	}
}

func (s *sheet) Dismiss()                  { s.Hide() }
func (s *sheet) Refresh()                  { s.pop.Refresh() }
func (s *sheet) Resize(size fyne.Size)     { s.pop.Resize(size) }
func (s *sheet) MinSize() fyne.Size        { return s.pop.MinSize() }
func (s *sheet) SetOnClosed(closed func()) { s.onClosed = closed }
func (s *sheet) SetDismissText(label string) {
	if s.dismiss != nil {
		s.dismiss.SetText(label)
	}
}

// section is a titled group inside a dialog or panel: a small muted heading above
// its content, used instead of long undivided forms.
func (ui *AppUI) section(title string, content fyne.CanvasObject) fyne.CanvasObject {
	h := canvas.NewText(title, theme.Color(theme.ColorNameForeground))
	h.TextStyle = fyne.TextStyle{Bold: true}
	h.TextSize = 14
	return container.NewVBox(h, content)
}

// showRecoveryKeySheet shows a newly created Recovery Key once. It can only be closed
// with "I saved it" (not Escape), so the code is not dismissed by accident.
func (ui *AppUI) showRecoveryKeySheet(code string, onDone func()) {
	codeView := widget.NewLabelWithStyle(code, fyne.TextAlignLeading, fyne.TextStyle{Monospace: true, Bold: true})
	codeView.Selectable = true
	copyBtn := widget.NewButtonWithIcon(ui.tr("Sao chép", "Copy"), theme.ContentCopyIcon(), func() {
		ui.copySensitive(code)
	})
	note := widget.NewLabel(ui.tr(
		"Dùng mã này để mở vault nếu QUÊN MẬT KHẨU CHÍNH hoặc mất Security Key. Mã chỉ hiện một lần duy nhất — tuyệt đối KHÔNG lưu chung thư mục với vault.enc hay đưa lên Cloud chưa mã hóa.",
		"Use this one-time code to unlock the vault if you forget your Master Password or lose your Security Key. Shown once only — never store it unencrypted near vault.enc or on public cloud.",
	))
	note.Wrapping = fyne.TextWrapWord

	var s *sheet
	done := widget.NewButtonWithIcon(ui.tr("Tôi đã lưu", "I saved it"), theme.ConfirmIcon(), func() {
		s.Hide()
		if onDone != nil {
			onDone()
		}
	})
	done.Importance = widget.HighImportance
	s = ui.newSheet(ui.tr("Lưu Mã khôi phục", "Save your Recovery Key"),
		container.NewVBox(note, ui.makeCard(container.NewBorder(nil, nil, nil, copyBtn, codeView), nil)), "", done)
	s.Resize(fyne.NewSize(560, s.MinSize().Height))
	s.Show()
	s.canvas.SetOnTypedKey(s.prevKey) // Escape must not close it
}
