package fyneui

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/pgp"
)

func (ui *AppUI) buildNotepadTab() fyne.CanvasObject {
	editor := widget.NewMultiLineEntry()
	editor.SetMinRowsVisible(13)
	editor.OnChanged = func(string) { ui.store.Touch() }
	editor.SetPlaceHolder(ui.tr(
		"Nhập văn bản để mã hóa/ký, hoặc dán khối -----BEGIN PGP MESSAGE----- / SIGNED MESSAGE----- để giải mã/xác minh...",
		"Type plaintext to encrypt/sign, or paste -----BEGIN PGP MESSAGE----- / SIGNED MESSAGE----- to decrypt/verify...",
	))

	banner := widget.NewLabel("")
	banner.Wrapping = fyne.TextWrapWord

	signCheck := widget.NewCheck(ui.tr("Ký bằng", "Sign as"), nil)
	signerSelect := widget.NewSelect(nil, nil)
	encryptCheck := widget.NewCheck(ui.tr("Mã hóa", "Encrypt"), nil)
	encryptCheck.SetChecked(true)
	encryptForMeCheck := widget.NewCheck(ui.tr("Mã hóa kèm cho tôi", "Encrypt for me"), nil)
	encryptForMeCheck.SetChecked(true)
	symCheck := widget.NewCheck(ui.tr("Mật khẩu đối xứng", "Symmetric passphrase"), nil)
	symPassEntry := widget.NewPasswordEntry()
	symPassEntry.SetPlaceHolder(ui.tr("Nhập mật khẩu đối xứng...", "Symmetric passphrase..."))
	symPassEntry.Hide()

	var keyIDByLabel = map[string]string{}
	recipientChecks := widget.NewCheckGroup(nil, nil)

	refreshKeys := func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			return
		}
		keyIDByLabel = map[string]string{}
		var recOpts, signOpts []string
		vi := ui.lang() == "vi"
		for _, k := range snap.Keyring {
			recLbl := recipientOptionLabel(k, vi)
			keyIDByLabel[recLbl] = k.ID
			recOpts = append(recOpts, recLbl)
			if k.Kind == "keypair" {
				signLbl := keyLabelWithID(k)
				keyIDByLabel[signLbl] = k.ID
				signOpts = append(signOpts, signLbl)
			}
		}
		recipientChecks.Options = recOpts
		recipientChecks.Refresh()
		signerSelect.Options = signOpts
		if signerSelect.Selected == "" && len(signOpts) > 0 {
			signerSelect.SetSelected(signOpts[0])
		}
	}
	ui.refreshFns = append(ui.refreshFns, refreshKeys)

	symCheck.OnChanged = func(on bool) {
		if on {
			symPassEntry.Show()
		} else {
			symPassEntry.Hide()
		}
	}

	runDecryptVerify := func() {
		raw := strings.TrimSpace(editor.Text)
		if raw == "" {
			return
		}
		appSvc := app.NewService(ui.store, nil)
		if strings.Contains(raw, "-----BEGIN PGP SIGNED MESSAGE-----") {
			plain, sigs, err := appSvc.VerifyCleartext(raw, true)
			if err != nil {
				ui.showErr(err)
				return
			}
			editor.SetText(plain)
			var msgs []string
			for _, s := range sigs {
				valid := s.Valid != nil && *s.Valid
				msgs = append(msgs, ui.sigStatus(valid, s.SignerName, s.KeyID, s.Error))
			}
			banner.SetText(strings.Join(msgs, " • "))
			ui.refreshAll()
			return
		}

		ui.resolveDecryptPassphrases([]byte(raw), func(passMap map[string]string, symPass string) {
			out, err := appSvc.DecryptBytes([]byte(raw), passMap, symPass, "decrypt-text", "Notepad", "")
			if err != nil {
				ui.showErr(err)
				return
			}
			editor.SetText(out.Plaintext)
			status := fmt.Sprintf(ui.tr("Đã giải mã (%s)", "Decrypted (%s)"), out.UsedKeyID)
			if out.IsSymmetric {
				status = ui.tr("Đã giải mã (đối xứng)", "Decrypted (symmetric)")
			}
			if len(out.Signatures) > 0 {
				s := out.Signatures[0]
				status += " | " + ui.sigStatus(s.Valid != nil && *s.Valid, s.SignerName, s.KeyID, s.Error)
			}
			banner.SetText(status)
			ui.refreshAll()
		})
	}

	ui.setNotepadContent = func(txt string, autoDecrypt bool) {
		editor.SetText(txt)
		if autoDecrypt {
			runDecryptVerify()
		}
	}

	runEncryptSign := func() {
		txt := editor.Text
		if txt == "" {
			return
		}
		snap, err := ui.store.Snapshot()
		if err != nil {
			ui.showErr(err)
			return
		}
		var signer *pgp.StoredKey
		if signCheck.Checked {
			if sid, ok := keyIDByLabel[signerSelect.Selected]; ok {
				for i := range snap.Keyring {
					if snap.Keyring[i].ID == sid {
						signer = &snap.Keyring[i]
						break
					}
				}
			}
			if signer == nil {
				ui.showErr(errors.New(ui.tr("Chưa có Key Pair để ký", "No private key selected to sign")))
				return
			}
		}

		doIt := func(signPass string) {
			appSvc := app.NewService(ui.store, nil)
			if !encryptCheck.Checked && signer != nil {
				signed, err := appSvc.SignCleartext(txt, *signer, signPass, true)
				if err != nil {
					ui.showErr(err)
					return
				}
				editor.SetText(signed)
				banner.SetText(ui.tr("Đã ký văn bản (Clearsign).", "Signed text (Clearsign)."))
				ui.refreshAll()
				return
			}

			var recs []pgp.StoredKey
			sym := ""
			if symCheck.Checked {
				sym = symPassEntry.Text
				if sym == "" {
					ui.showErr(errors.New(ui.tr("Nhập mật khẩu đối xứng", "Enter symmetric passphrase")))
					return
				}
			} else {
				wanted := map[string]bool{}
				for _, lbl := range recipientChecks.Selected {
					wanted[keyIDByLabel[lbl]] = true
				}
				if encryptForMeCheck.Checked {
					if signer != nil && pgp.ValidateRecipientKey(*signer, time.Now()) == nil {
						wanted[signer.ID] = true
					} else {
						for _, k := range snap.Keyring {
							if k.Kind == "keypair" && pgp.ValidateRecipientKey(k, time.Now()) == nil {
								wanted[k.ID] = true
								break
							}
						}
					}
				}
				for _, k := range snap.Keyring {
					if wanted[k.ID] {
						if vErr := pgp.ValidateRecipientKey(k, time.Now()); vErr != nil {
							ui.showErr(vErr)
							return
						}
						recs = append(recs, k)
					}
				}
			}

			out, err := appSvc.EncryptText(txt, recs, sym, signer, signPass, true)
			if err != nil {
				ui.showErr(err)
				return
			}
			editor.SetText(string(out))
			banner.SetText(ui.tr("Đã mã hóa Notepad thành công.", "Notepad encrypted successfully."))
			ui.refreshAll()
		}

		if signer != nil {
			ui.resolveSignPassphrase(*signer, doIt)
		} else {
			doIt("")
		}
	}

	pasteBtn := widget.NewButtonWithIcon(ui.tr("Dán Clipboard", "Paste"), theme.ContentPasteIcon(), func() {
		editor.SetText(ui.fyneApp.Clipboard().Content())
	})
	copyBtn := widget.NewButtonWithIcon(ui.tr("Sao chép", "Copy"), theme.ContentCopyIcon(), func() {
		if strings.Contains(editor.Text, "-----BEGIN PGP MESSAGE-----") {
			ui.fyneApp.Clipboard().SetContent(editor.Text)
			ui.notify(ui.tr("Đã sao chép văn bản mã hóa.", "Copied encrypted block."))
		} else {
			ui.copySensitive(editor.Text)
		}
	})
	matchEmailBtn := widget.NewButton(ui.tr("Chọn từ Email Clipboard", "Match Emails from Clipboard"), func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			return
		}
		matched, missing := pgp.MatchEmailsFromText(snap.Keyring, ui.fyneApp.Clipboard().Content())
		idSet := map[string]bool{}
		for _, id := range matched {
			idSet[id] = true
		}
		var nextSel []string
		vi := ui.lang() == "vi"
		now := time.Now()
		for _, k := range snap.Keyring {
			if idSet[k.ID] && pgp.ValidateRecipientKey(k, now) == nil {
				nextSel = append(nextSel, recipientOptionLabel(k, vi))
			}
		}
		recipientChecks.SetSelected(nextSel)
		ui.notify(fmt.Sprintf(ui.tr("Khớp %d, thiếu %d (%s)", "Matched %d, missing %d (%s)"), len(matched), len(missing), strings.Join(missing, ", ")))
	})
	clearBtn := widget.NewButtonWithIcon(ui.tr("Xóa", "Clear"), theme.DeleteIcon(), func() {
		editor.SetText("")
		banner.SetText("")
	})

	primaryBtn := widget.NewButtonWithIcon(ui.tr("Mã hóa / Ký Notepad", "Sign / Encrypt Notepad"), theme.ConfirmIcon(), runEncryptSign)
	primaryBtn.Importance = widget.HighImportance
	decryptBtn := widget.NewButtonWithIcon(ui.tr("Giải mã / Xác minh Notepad", "Decrypt / Verify Notepad"), theme.VisibilityIcon(), runDecryptVerify)

	recScroll := container.NewVScroll(recipientChecks)
	recScroll.SetMinSize(fyne.NewSize(0, 100))

	content := container.NewVBox(
		container.NewHBox(pasteBtn, copyBtn, matchEmailBtn, clearBtn),
		banner,
		editor,
		container.NewHBox(signCheck, signerSelect, encryptCheck, encryptForMeCheck, symCheck),
		symPassEntry,
		recScroll,
		container.NewHBox(primaryBtn, decryptBtn),
	)

	return container.NewVScroll(container.NewPadded(content))
}
