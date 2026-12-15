package fyneui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func (ui *AppUI) buildKeyringTab() fyne.CanvasObject {
	var filtered []pgp.StoredKey
	selectedIdx := -1
	filterMode := "all"
	tagFilterVal := ""
	sortMode := "default"
	searchQuery := ""
	var updateSelectionActions func()

	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder(ui.tr("Tìm theo tên, tag, email, Key ID hoặc Fingerprint...", "Search name, tag, email, Key ID, or Fingerprint..."))

	filterRadio := widget.NewRadioGroup([]string{
		ui.tr("Tất cả", "All"),
		ui.tr("Cặp khóa", "Key Pair"),
		ui.tr("Đáng tin cậy", "Trusted"),
		ui.tr("Công khai", "Public"),
	}, nil)
	filterRadio.Horizontal = true
	filterRadio.SetSelected(filterRadio.Options[0])

	allTagsLabel := ui.tr("Tất cả tag", "All tags")
	tagFilter := widget.NewSelect([]string{allTagsLabel}, nil)
	tagFilter.SetSelected(allTagsLabel)

	sortOpts := []choice{
		{"default", ui.tr("Sắp xếp: Mặc định", "Sort: Default")},
		{"name", ui.tr("Sắp xếp: Tên (A-Z)", "Sort: Name (A-Z)")},
		{"tag", ui.tr("Sắp xếp: Tag", "Sort: Tag")},
		{"trust", ui.tr("Sắp xếp: Tin cậy", "Sort: Trust")},
	}
	sortSelect, sortValue := newChoiceSelect(sortOpts, sortMode)

	table := makeDataTable(
		[]tableColumn{
			{Header: ui.tr("Tên hiển thị", "Display Name"), Width: 225},
			{Header: ui.tr("Tag", "Tags"), Width: 130},
			{Header: ui.tr("Key ID & Thuật toán", "Key ID & Algo"), Width: 215},
			{Header: ui.tr("Hiệu lực", "Validity"), Width: 90},
			{Header: ui.tr("Tin cậy", "Trust"), Width: 115},
		},
		func() int { return len(filtered) },
		func(row, col int, ico *widget.Icon, lbl *widget.Label) {
			k := filtered[row]
			trust := effectiveOwnerTrust(k)
			if col == 0 {
				if k.Kind == "keypair" {
					ico.SetResource(theme.AccountIcon())
				} else {
					ico.SetResource(theme.ConfirmIcon())
				}
				ico.Show()
			} else {
				ico.Hide()
			}
			switch col {
			case 0:
				lbl.SetText(keyDisplayName(k))
			case 1:
				if len(k.Tags) == 0 {
					lbl.SetText("—")
				} else {
					lbl.SetText(strings.Join(k.Tags, ", "))
				}
			case 2:
				kindShort := ui.tr("Công khai", "Pub")
				if k.Kind == "keypair" {
					kindShort = ui.tr("Bí mật", "Sec")
				}
				lbl.SetText(fmt.Sprintf("%s  •  %s (%s)", k.ID, kindShort, strings.ToUpper(k.Algorithm)))
			case 3:
				lbl.SetText(keyValidityLabel(k, ui.lang() == "vi"))
			case 4:
				lbl.SetText(keyTrustDetails(trust, ui.lang() == "vi").Label)
			}
		},
		nil,
	)

	syncTagOptions := func(keyring []pgp.StoredKey) {
		tags := collectAllKeyTags(keyring)
		opts := append([]string{allTagsLabel}, tags...)
		prevOnChanged := tagFilter.OnChanged
		tagFilter.OnChanged = nil
		tagFilter.Options = opts
		found := false
		for _, t := range tags {
			if strings.EqualFold(t, tagFilterVal) {
				tagFilterVal = t
				tagFilter.SetSelected(t)
				found = true
				break
			}
		}
		if !found {
			tagFilterVal = ""
			tagFilter.SetSelected(allTagsLabel)
		}
		tagFilter.Refresh()
		tagFilter.OnChanged = prevOnChanged
	}

	applyFilter := func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			filtered = nil
			table.Refresh()
			return
		}
		syncTagOptions(snap.Keyring)

		q := strings.ToLower(strings.TrimSpace(searchQuery))
		if q == "" {
			q = strings.ToLower(strings.TrimSpace(ui.searchQuery))
		}
		filtered = nil
		for _, k := range snap.Keyring {
			trust := effectiveOwnerTrust(k)
			switch filterMode {
			case "keypair":
				if k.Kind != "keypair" {
					continue
				}
			case "public":
				if k.Kind != "public" {
					continue
				}
			case "trusted":
				if trust != "ultimate" && trust != "full" && trust != "marginal" {
					continue
				}
			}
			if tagFilterVal != "" && !keyHasTag(k, tagFilterVal) {
				continue
			}
			if q != "" &&
				!strings.Contains(strings.ToLower(k.Alias), q) &&
				!strings.Contains(strings.ToLower(k.PrimaryUserID), q) &&
				!strings.Contains(strings.ToLower(strings.Join(k.Tags, " ")), q) &&
				!strings.Contains(strings.ToLower(k.ID), q) &&
				!strings.Contains(strings.ToLower(k.Fingerprint), q) {
				continue
			}
			filtered = append(filtered, k)
		}

		switch sortMode {
		case "name":
			sort.SliceStable(filtered, func(i, j int) bool {
				return strings.ToLower(keyDisplayName(filtered[i])) < strings.ToLower(keyDisplayName(filtered[j]))
			})
		case "tag":
			sort.SliceStable(filtered, func(i, j int) bool {
				ti := strings.ToLower(strings.Join(filtered[i].Tags, ","))
				tj := strings.ToLower(strings.Join(filtered[j].Tags, ","))
				if (ti == "") != (tj == "") {
					return ti != "" // keys with tags appear before untagged keys
				}
				if ti != tj {
					return ti < tj
				}
				return strings.ToLower(keyDisplayName(filtered[i])) < strings.ToLower(keyDisplayName(filtered[j]))
			})
		case "trust":
			rank := map[string]int{"ultimate": 0, "full": 1, "marginal": 2, "unknown": 3, "never": 4}
			sort.SliceStable(filtered, func(i, j int) bool {
				ri, okI := rank[effectiveOwnerTrust(filtered[i])]
				if !okI {
					ri = 3
				}
				rj, okJ := rank[effectiveOwnerTrust(filtered[j])]
				if !okJ {
					rj = 3
				}
				if ri != rj {
					return ri < rj
				}
				return strings.ToLower(keyDisplayName(filtered[i])) < strings.ToLower(keyDisplayName(filtered[j]))
			})
		}

		if selectedIdx >= len(filtered) {
			selectedIdx = -1
		}
		table.Refresh()
		if updateSelectionActions != nil {
			updateSelectionActions()
		}
	}
	ui.refreshFns = append(ui.refreshFns, applyFilter)

	tagFilter.OnChanged = func(s string) {
		if s == allTagsLabel {
			tagFilterVal = ""
		} else {
			tagFilterVal = s
		}
		applyFilter()
	}
	sortSelect.OnChanged = func(string) {
		sortMode = sortValue()
		applyFilter()
	}

	searchEntry.OnChanged = func(s string) {
		searchQuery = s
		applyFilter()
	}
	filterRadio.OnChanged = func(sel string) {
		switch sel {
		case filterRadio.Options[1]:
			filterMode = "keypair"
		case filterRadio.Options[2]:
			filterMode = "trusted"
		case filterRadio.Options[3]:
			filterMode = "public"
		default:
			filterMode = "all"
		}
		applyFilter()
	}

	inspectSelected := func() {
		if selectedIdx < 0 || selectedIdx >= len(filtered) {
			return
		}
		ui.showKeyInspectorDialog(filtered[selectedIdx])
	}

	table.OnSelected = func(id widget.TableCellID) {
		if id.Row < 0 || id.Row >= len(filtered) {
			selectedIdx = -1
			if updateSelectionActions != nil {
				updateSelectionActions()
			}
			return
		}
		if selectedIdx == id.Row {
			// Second click opens Certificate Inspector
			inspectSelected()
		}
		selectedIdx = id.Row
		if updateSelectionActions != nil {
			updateSelectionActions()
		}
		ui.selectKeyInspector(filtered[selectedIdx])
	}

	// Toolbar actions
	newBtn := widget.NewButtonWithIcon(ui.tr("Tạo cặp khóa", "New Key Pair"), theme.ContentAddIcon(), func() {
		ui.showCreateKeyDialog()
	})
	newBtn.Importance = widget.HighImportance

	importBtn := widget.NewButtonWithIcon(ui.tr("Nhập khóa", "Import"), theme.UploadIcon(), func() {
		ui.showImportKeyDialog()
	})

	ksBtn := widget.NewButtonWithIcon(ui.tr("Máy chủ khóa", "Keyserver"), theme.SearchIcon(), func() {
		ui.showKeyserverDialog()
	})

	scanBtn := widget.NewButtonWithIcon(ui.tr("Quét máy", "Scan computer"), theme.SearchReplaceIcon(), func() {
		ui.notify(ui.tr("Đang quét khóa trên máy…", "Scanning this computer for keys…"))
		go ui.runKeyScan(true)
	})

	inspectBtn := widget.NewButtonWithIcon(ui.tr("Chi tiết khóa", "Key Details"), theme.InfoIcon(), inspectSelected)

	exportBtn := widget.NewButtonWithIcon(ui.tr("Xuất Public", "Export Public"), theme.DownloadIcon(), func() {
		if selectedIdx < 0 || selectedIdx >= len(filtered) {
			return
		}
		k := filtered[selectedIdx]
		dialog.ShowFileSave(func(wc fyne.URIWriteCloser, err error) {
			if err != nil || wc == nil {
				return
			}
			_, _ = wc.Write([]byte(k.PublicKeyArmored))
			_ = wc.Close()
			ui.notify(fmt.Sprintf(ui.tr("Đã xuất %s", "Exported %s"), k.ID))
		}, ui.win)
	})

	deleteBtn := widget.NewButtonWithIcon(ui.tr("Xóa", "Delete"), theme.DeleteIcon(), func() {
		if selectedIdx < 0 || selectedIdx >= len(filtered) {
			return
		}
		k := filtered[selectedIdx]
		dialog.ShowConfirm(ui.tr("Xác nhận xóa khóa", "Remove Key"), fmt.Sprintf("%s (%s)?", keyDisplayName(k), k.ID), func(ok bool) {
			if !ok {
				return
			}
			_ = ui.store.Update(func(d *vault.VaultData) error {
				var out []pgp.StoredKey
				for _, x := range d.Keyring {
					if x.ID != k.ID {
						out = append(out, x)
					}
				}
				d.Keyring = out
				return nil
			})
			selectedIdx = -1
			if ui.selectedItem != nil && ui.selectedItem.Kind == "key" && ui.selectedItem.Key != nil && ui.selectedItem.Key.ID == k.ID {
				ui.selectedItem = nil
				ui.inspectorOpen = false
				ui.layoutThreePane()
			}
			ui.refreshAll()
		}, ui.win)
	})
	deleteBtn.Importance = widget.LowImportance
	updateSelectionActions = func() {
		hasSel := selectedIdx >= 0 && selectedIdx < len(filtered)
		for _, b := range []*widget.Button{inspectBtn, exportBtn, deleteBtn} {
			if hasSel {
				b.Enable()
			} else {
				b.Disable()
			}
		}
	}
	updateSelectionActions()

	toolbar := container.NewHBox(newBtn, importBtn, ksBtn, scanBtn, widget.NewSeparator(), inspectBtn, exportBtn, deleteBtn)
	topControls := container.NewVBox(
		toolbar,
		container.NewBorder(nil, nil, filterRadio, container.NewHBox(tagFilter, sortSelect), searchEntry),
	)

	return container.NewBorder(container.NewVBox(topControls, widget.NewSeparator()), nil, nil, nil, table)
}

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
			data, _ := io.ReadAll(rc)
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
		armoredEntry.SetText(ui.win.Clipboard().Content())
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

	searchBtn := widget.NewButtonWithIcon(ui.tr("Tìm trên keys.openpgp.org", "Search keys.openpgp.org"), theme.SearchIcon(), func() {
		armored, err := cloud.LookupKeyserver(context.Background(), qEntry.Text)
		if err != nil {
			ui.showErr(err)
			return
		}
		resEntry.SetText(armored)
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
		ui.win.Clipboard().SetContent(k.Fingerprint)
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
				if !ok || newP1.Text != newP2.Text {
					return
				}
				upd, err := pgp.ChangePassphrase(k, oldP.Text, newP1.Text)
				if err != nil {
					ui.showErr(err)
					return
				}
				_ = ui.store.Update(func(d *vault.VaultData) error {
					for i := range d.Keyring {
						if d.Keyring[i].ID == k.ID {
							d.Keyring[i] = upd
						}
					}
					return nil
				})
				ui.store.ClearPassphraseCache()
				ui.refreshAll()
				ui.notify(ui.tr("Đã đổi passphrase của khóa.", "Key passphrase changed."))
			}).Show()
		})
		overview.Add(container.NewHBox(expPrivBtn, chgPassBtn))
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
				_ = ui.store.Update(func(d *vault.VaultData) error {
					for i := range d.Keyring {
						if d.Keyring[i].ID == k.ID {
							d.Keyring[i] = certified
						}
					}
					return nil
				})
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
	pubBtn := widget.NewButton(ui.tr("Đăng lên keys.openpgp.org", "Publish to keys.openpgp.org"), func() {
		if _, err := cloud.UploadKeyserver(context.Background(), k.PublicKeyArmored); err != nil {
			ui.showErr(err)
			return
		}
		ui.notify(ui.tr("Đã đăng lên keys.openpgp.org.", "Published to keys.openpgp.org."))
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
