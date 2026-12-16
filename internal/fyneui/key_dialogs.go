package fyneui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func (ui *AppUI) showCreateKeyDialog() {
	nameEntry := widget.NewEntry()
	emailEntry := widget.NewEntry()
	algoSelect := widget.NewSelect([]string{"ecc", "rsa4096", "rsa2048"}, nil)
	algoSelect.SetSelected("ecc")
	daysEntry := widget.NewEntry()
	daysEntry.SetText("0")
	pass1 := widget.NewPasswordEntry()
	pass2 := widget.NewPasswordEntry()

	d := ui.newFormSheet(
		ui.tr("Tạo cặp khóa OpenPGP mới", "Create OpenPGP Key Pair"),
		ui.tr("Tạo khóa", "Create"),
		ui.tr("Hủy", "Cancel"),
		[]*widget.FormItem{
			widget.NewFormItem(ui.tr("Họ tên", "Full Name"), nameEntry),
			widget.NewFormItem(ui.tr("Email", "Email"), emailEntry),
			widget.NewFormItem(ui.tr("Thuật toán", "Algorithm"), algoSelect),
			widget.NewFormItem(ui.tr("Hạn (ngày, 0=vô hạn)", "Expiration (days)"), daysEntry),
			widget.NewFormItem(ui.tr("Mật khẩu khóa", "Passphrase"), pass1),
			widget.NewFormItem(ui.tr("Nhập lại mật khẩu", "Confirm"), pass2),
		},
		func(ok bool) {
			if !ok {
				return
			}
			if pass1.Text != pass2.Text {
				ui.showErr(errors.New(ui.tr("Mật khẩu xác nhận không khớp", "Passphrases do not match")))
				return
			}
			var days int
			_, _ = fmt.Sscan(daysEntry.Text, &days)
			sk, err := pgp.GenerateKeyPair(nameEntry.Text, emailEntry.Text, pass1.Text, algoSelect.Selected, days)
			if err != nil {
				ui.showErr(err)
				return
			}
			_ = ui.store.UpsertKeys([]pgp.StoredKey{sk})
			ui.store.AddHistory("key-create", sk.PrimaryUserID, "success", sk.Algorithm)
			ui.refreshAll()
			ui.notify(fmt.Sprintf(ui.tr("Đã tạo khóa %s", "Created key %s"), sk.ID))
		})
	d.Resize(fyne.NewSize(500, 390))
	d.Show()
}

func (ui *AppUI) showImportKeyDialog() {
	armoredEntry := widget.NewMultiLineEntry()
	armoredEntry.SetMinRowsVisible(8)
	armoredEntry.SetPlaceHolder("-----BEGIN PGP PUBLIC KEY BLOCK----- ...")

	fromFileBtn := widget.NewButtonWithIcon(ui.tr("Chọn file (.asc/.pgp)", "Choose Key File"), theme.FileIcon(), func() {
		dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			defer rc.Close()
			data, rErr := io.ReadAll(io.LimitReader(rc, app.MaxKeyImportBytes+1))
			if rErr != nil {
				ui.showErr(rErr)
				return
			}
			if int64(len(data)) > app.MaxKeyImportBytes {
				ui.showErr(fmt.Errorf("file exceeds maximum size limit (%d MB)", app.MaxKeyImportBytes/(1024*1024)))
				return
			}
			parsed, pErr := pgp.ParseKeys(data, "file")
			if pErr != nil {
				ui.showErr(pErr)
				return
			}
			_ = ui.store.UpsertKeys(parsed)
			ui.store.AddHistory("key-import", rc.URI().Name(), "success", fmt.Sprintf("%d key(s)", len(parsed)))
			ui.refreshAll()
			ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa.", "Imported %d key(s)."), len(parsed)))
		}, ui.win)
	})

	fromClipBtn := widget.NewButton(ui.tr("Dán Clipboard", "Paste Clipboard"), func() {
		armoredEntry.SetText(ui.fyneApp.Clipboard().Content())
	})

	content := container.NewBorder(container.NewHBox(fromFileBtn, fromClipBtn), nil, nil, nil, armoredEntry)
	d := ui.newConfirmSheet(ui.tr("Nhập khóa PGP", "Import PGP Key"), ui.tr("Nhập", "Import"), ui.tr("Hủy", "Cancel"), content, func(ok bool) {
		if !ok || strings.TrimSpace(armoredEntry.Text) == "" {
			return
		}
		parsed, err := pgp.ParseKeys([]byte(armoredEntry.Text), "clipboard")
		if err != nil {
			ui.showErr(err)
			return
		}
		_ = ui.store.UpsertKeys(parsed)
		ui.store.AddHistory("key-import", "clipboard", "success", fmt.Sprintf("%d key(s)", len(parsed)))
		ui.refreshAll()
		ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa.", "Imported %d key(s)."), len(parsed)))
	})
	d.Resize(fyne.NewSize(580, 380))
	d.Show()
}

func (ui *AppUI) showKeyserverDialog() {
	qEntry := widget.NewEntry()
	qEntry.SetPlaceHolder(ui.tr("alice@example.com hoặc ID 16/40 ký tự", "alice@example.com or 16/40-char ID"))
	resEntry := widget.NewMultiLineEntry()
	resEntry.SetMinRowsVisible(8)

	var searchBtn *widget.Button
	searchBtn = widget.NewButtonWithIcon(ui.tr("Tìm trên keys.openpgp.org", "Search keys.openpgp.org"), theme.SearchIcon(), func() {
		query := qEntry.Text
		searchBtn.Disable()
		ui.notify(ui.tr("Đang tìm khóa trên keys.openpgp.org...", "Searching keys.openpgp.org..."))
		go func() {
			armored, err := cloud.LookupKeyserver(context.Background(), query)
			fyne.Do(func() {
				searchBtn.Enable()
				if err != nil {
					ui.showErr(err)
					return
				}
				resEntry.SetText(armored)
			})
		}()
	})
	searchBtn.Importance = widget.HighImportance

	content := container.NewBorder(container.NewBorder(nil, nil, nil, searchBtn, qEntry), nil, nil, nil, resEntry)
	d := ui.newConfirmSheet("keys.openpgp.org", ui.tr("Nhập khóa này", "Import Found Key"), ui.tr("Đóng", "Close"), content, func(ok bool) {
		if !ok || strings.TrimSpace(resEntry.Text) == "" {
			return
		}
		parsed, err := pgp.ParseKeys([]byte(resEntry.Text), "keyserver")
		if err != nil {
			ui.showErr(err)
			return
		}
		_ = ui.store.UpsertKeys(parsed)
		ui.refreshAll()
	})
	d.Resize(fyne.NewSize(600, 420))
	d.Show()
}

func (ui *AppUI) showKeyInspectorDialog(k pgp.StoredKey) {
	details, _ := pgp.InspectKeyDetails(k)

	copyFprBtn := widget.NewButtonWithIcon(ui.tr("Sao chép Fingerprint", "Copy Fingerprint"), theme.ContentCopyIcon(), func() {
		ui.fyneApp.Clipboard().SetContent(k.Fingerprint)
		ui.notify(ui.tr("Đã sao chép Fingerprint", "Copied fingerprint"))
	})

	overview := container.NewVBox(
		widget.NewLabelWithStyle(keyDisplayName(k), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewLabel(fmt.Sprintf("User ID: %s", k.PrimaryUserID)),
		widget.NewLabel(fmt.Sprintf("Key ID: %s  |  %s  |  %s", k.ID, k.Algorithm, keyValidityLabel(k, ui.lang() == "vi"))),
		widget.NewLabel("Fingerprint: "+k.Fingerprint),
		copyFprBtn,
		ui.buildKeyIdentityAndTagsEditor(k),
		ui.buildKeyTrustEditor(k),
	)

	if k.Kind == "keypair" {
		expPrivBtn := widget.NewButtonWithIcon(ui.tr("Sao lưu Private Key (Cẩn mật)", "Export Private Backup"), theme.WarningIcon(), func() {
			dialog.ShowConfirm(ui.tr("Cảnh báo bảo mật", "Security Warning"), ui.tr("Private Key cho phép giải mã toàn bộ dữ liệu của bạn. Tiếp tục lưu ra file?", "Private Key grants full decryption power. Save backup file?"), func(ok bool) {
				if !ok {
					return
				}
				dialog.ShowFileSave(func(wc fyne.URIWriteCloser, err error) {
					if err != nil || wc == nil {
						return
					}
					_, _ = wc.Write([]byte(k.PrivateKeyArmored))
					_ = wc.Close()
					_ = ui.store.Update(func(d *vault.VaultData) error {
						for i := range d.Keyring {
							if d.Keyring[i].ID == k.ID {
								d.Keyring[i].ExportedPrivateBackup = true
							}
						}
						return nil
					})
					ui.refreshAll()
				}, ui.win)
			}, ui.win)
		})
		chgPassBtn := widget.NewButton(ui.tr("Đổi mật khẩu khóa", "Change Passphrase"), func() {
			oldP := widget.NewPasswordEntry()
			newP1 := widget.NewPasswordEntry()
			newP2 := widget.NewPasswordEntry()
			ui.newFormSheet(ui.tr("Đổi mật khẩu khóa", "Change Passphrase"), ui.tr("Lưu", "Save"), ui.tr("Hủy", "Cancel"), []*widget.FormItem{
				widget.NewFormItem(ui.tr("Mật khẩu cũ", "Old Passphrase"), oldP),
				widget.NewFormItem(ui.tr("Mật khẩu mới", "New Passphrase"), newP1),
				widget.NewFormItem(ui.tr("Nhập lại", "Confirm"), newP2),
			}, func(ok bool) {
				if !ok {
					return
				}
				if newP1.Text != newP2.Text {
					ui.showErr(errors.New(ui.tr("Mật khẩu xác nhận không khớp", "Passphrases do not match")))
					return
				}
				upd, err := pgp.ChangePassphrase(k, oldP.Text, newP1.Text)
				if err != nil {
					ui.showErr(err)
					return
				}
				if uErr := ui.store.Update(func(d *vault.VaultData) error {
					for i := range d.Keyring {
						if d.Keyring[i].ID == k.ID {
							d.Keyring[i] = upd
						}
					}
					return nil
				}); uErr != nil {
					ui.showErr(uErr)
					return
				}
				ui.store.ClearPassphraseCache()
				ui.refreshAll()
				ui.notify(ui.tr("Đã đổi passphrase của khóa.", "Key passphrase changed."))
			}).Show()
		})
		revBtn := widget.NewButtonWithIcon(ui.tr("Chứng chỉ thu hồi...", "Revocation Cert..."), theme.WarningIcon(), func() {
			ui.showRevokeKeyDialog(k)
		})
		if k.Revoked {
			revBtn.Disable()
		}
		overview.Add(container.NewHBox(expPrivBtn, chgPassBtn, revBtn))
	}
	if !k.Revoked {
		applyRevBtn := widget.NewButton(ui.tr("Áp dụng chứng chỉ thu hồi (.asc)...", "Apply Revocation Cert (.asc)..."), func() {
			dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
				if err != nil || rc == nil {
					return
				}
				defer rc.Close()
				raw, rErr := io.ReadAll(io.LimitReader(rc, 2<<20))
				if rErr != nil {
					ui.showErr(rErr)
					return
				}
				revoked, aErr := pgp.ApplyRevocationCertificate(k, raw)
				if aErr != nil {
					ui.showErr(aErr)
					return
				}
				if uErr := ui.store.Update(func(d *vault.VaultData) error {
					for i := range d.Keyring {
						if d.Keyring[i].ID == k.ID {
							d.Keyring[i] = revoked
						}
					}
					return nil
				}); uErr != nil {
					ui.showErr(uErr)
					return
				}
				if ui.selectedItem != nil && ui.selectedItem.Kind == "key" && ui.selectedItem.Key != nil && ui.selectedItem.Key.ID == k.ID {
					ui.selectedItem.Key = &revoked
				}
				ui.refreshAll()
				ui.notify(fmt.Sprintf(ui.tr("Đã đánh dấu thu hồi khóa %s.", "Marked key %s as revoked."), k.ID))
			}, ui.win)
		})
		applyRevBtn.Importance = widget.LowImportance
		overview.Add(applyRevBtn)
	}

	// Subkeys tab
	subBox := container.NewVBox()
	for _, sk := range details.Subkeys {
		role := ui.tr("Khóa con", "Subkey")
		if sk.IsPrimary {
			role = ui.tr("Khóa chính", "Primary")
		}
		subBox.Add(widget.NewLabel(fmt.Sprintf("[%s] %s  |  [%s]  |  %s", role, sk.KeyID, strings.Join(sk.Capabilities, "]["), sk.Algorithm)))
	}

	// Certifications tab
	certBox := container.NewVBox()
	for _, c := range details.Certifications {
		certBox.Add(widget.NewLabel(fmt.Sprintf(ui.tr("UID: %s\nChứng thực bởi: %s", "UID: %s\nCertified by: %s"), c.UserID, strings.Join(c.CertifierKeyIDs, ", "))))
	}
	snap, _ := ui.store.Snapshot()
	var ownPairs []pgp.StoredKey
	var ownLabels []string
	for _, x := range snap.Keyring {
		if x.Kind == "keypair" {
			ownPairs = append(ownPairs, x)
			ownLabels = append(ownLabels, keyLabelWithID(x))
		}
	}
	if len(ownPairs) > 0 {
		certSel := widget.NewSelect(ownLabels, nil)
		certSel.SetSelected(ownLabels[0])
		certBtn := widget.NewButtonWithIcon(ui.tr("Chứng thực khóa (Sign Key)", "Certify / Sign Key"), theme.ConfirmIcon(), func() {
			idx := certSel.SelectedIndex()
			if idx < 0 || idx >= len(ownPairs) {
				return
			}
			signer := ownPairs[idx]
			ui.resolveSignPassphrase(signer, func(pass string) {
				certified, err := pgp.CertifyPublicKey(k, signer, pass)
				if err != nil {
					ui.showErr(err)
					return
				}
				if uErr := ui.store.Update(func(d *vault.VaultData) error {
					for i := range d.Keyring {
						if d.Keyring[i].ID == k.ID {
							d.Keyring[i] = certified
						}
					}
					return nil
				}); uErr != nil {
					ui.showErr(uErr)
					return
				}
				ui.refreshAll()
				ui.notify(fmt.Sprintf(ui.tr("Đã chứng thực khóa %s", "Certified key %s"), k.ID))
			})
		})
		certBtn.Importance = widget.HighImportance
		certBox.Add(widget.NewSeparator())
		certBox.Add(certSel)
		certBox.Add(certBtn)
	}

	// Armored tab
	armEntry := widget.NewMultiLineEntry()
	armEntry.SetText(k.PublicKeyArmored)
	armEntry.SetMinRowsVisible(10)
	var pubBtn *widget.Button
	pubBtn = widget.NewButton(ui.tr("Đăng lên keys.openpgp.org", "Publish to keys.openpgp.org"), func() {
		armored := k.PublicKeyArmored
		pubBtn.Disable()
		ui.notify(ui.tr("Đang đăng khóa lên keys.openpgp.org...", "Publishing key to keys.openpgp.org..."))
		go func() {
			_, err := cloud.UploadKeyserver(context.Background(), armored)
			fyne.Do(func() {
				pubBtn.Enable()
				if err != nil {
					ui.showErr(err)
					return
				}
				ui.notify(ui.tr("Đã đăng lên keys.openpgp.org.", "Published to keys.openpgp.org."))
			})
		}()
	})
	armBox := container.NewBorder(nil, pubBtn, nil, nil, armEntry)

	tabs := container.NewAppTabs(
		container.NewTabItem(ui.tr("Tổng quan & Trust", "Overview & Trust"), container.NewVScroll(overview)),
		container.NewTabItem(ui.tr("Khóa con (Subkeys)", "Subkeys"), container.NewVScroll(subBox)),
		container.NewTabItem(ui.tr("Chứng thực", "Certifications"), container.NewVScroll(certBox)),
		container.NewTabItem(ui.tr("Dạng Armored", "Armored"), armBox),
	)

	d := ui.newSheet(ui.tr("Chi tiết chứng chỉ", "Certificate Details"), tabs, ui.tr("Đóng", "Close"))
	d.Resize(fyne.NewSize(680, 480))
	d.Show()
}

func (ui *AppUI) showRevokeKeyDialog(k pgp.StoredKey) {
	reasonOpts := []choice{
		{"2", ui.tr("Khóa bị lộ (Compromised)", "Key Compromised")},
		{"1", ui.tr("Thay thế bằng khóa mới (Superseded)", "Key Superseded")},
		{"3", ui.tr("Ngừng sử dụng (Retired)", "Key Retired")},
		{"0", ui.tr("Không nêu lý do (No reason)", "No Reason Specified")},
	}
	reasonSel, reasonVal := newChoiceSelect(reasonOpts, "2")
	noteEntry := widget.NewEntry()
	noteEntry.SetPlaceHolder(ui.tr("Ghi chú lý do thu hồi (tùy chọn)...", "Optional revocation reason note..."))
	applyNowCheck := widget.NewCheck(ui.tr("Thu hồi khóa này ngay trong Kho Khóa (không chỉ lưu dự phòng)", "Revoke this key immediately in Keyring (not just backup)"), nil)

	body := container.NewVBox(
		ui.makeMutedWrap(ui.tr(
			"Tạo chứng chỉ thu hồi OpenPGP (.rev.asc) để dự phòng hoặc thu hồi khóa khi bị lộ/ngừng dùng.",
			"Generate an OpenPGP revocation certificate (.rev.asc) for safe backup or immediate key revocation.",
		)),
		widget.NewForm(
			widget.NewFormItem(ui.tr("Lý do", "Reason"), reasonSel),
			widget.NewFormItem(ui.tr("Ghi chú", "Note"), noteEntry),
		),
		applyNowCheck,
	)

	d := ui.newConfirmSheet(ui.tr("Chứng chỉ thu hồi khóa", "Key Revocation Certificate"), ui.tr("Tạo & Lưu .rev.asc", "Generate & Save"), ui.tr("Hủy", "Cancel"), body, func(ok bool) {
		if !ok {
			return
		}
		var code packet.ReasonForRevocation
		switch reasonVal() {
		case "1":
			code = packet.KeySuperseded
		case "2":
			code = packet.KeyCompromised
		case "3":
			code = packet.KeyRetired
		default:
			code = packet.NoReason
		}
		ui.resolveSignPassphrase(k, func(pass string) {
			revoked, certArmored, err := pgp.GenerateRevocationCertificate(k, pass, code, noteEntry.Text)
			if err != nil {
				ui.showErr(err)
				return
			}
			if applyNowCheck.Checked {
				if uErr := ui.store.Update(func(d *vault.VaultData) error {
					for i := range d.Keyring {
						if d.Keyring[i].ID == k.ID {
							d.Keyring[i] = revoked
						}
					}
					return nil
				}); uErr != nil {
					ui.showErr(uErr)
					return
				}
				if ui.selectedItem != nil && ui.selectedItem.Kind == "key" && ui.selectedItem.Key != nil && ui.selectedItem.Key.ID == k.ID {
					ui.selectedItem.Key = &revoked
				}
				ui.refreshAll()
			}
			saveDlg := dialog.NewFileSave(func(wc fyne.URIWriteCloser, wErr error) {
				if wErr != nil || wc == nil {
					return
				}
				_, _ = wc.Write([]byte(certArmored))
				_ = wc.Close()
				ui.store.AddHistory("key-revoke-cert", k.ID, "success", fmt.Sprintf("immediate=%v", applyNowCheck.Checked))
				ui.notify(fmt.Sprintf(ui.tr("Đã lưu chứng chỉ thu hồi cho %s.", "Saved revocation certificate for %s."), k.ID))
			}, ui.win)
			saveDlg.SetFileName(k.ID + ".rev.asc")
			saveDlg.Show()
		})
	})
	d.Resize(fyne.NewSize(520, 300))
	d.Show()
}
