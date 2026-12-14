package fyneui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/fsutil"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

type InspectorItem struct {
	Kind      string // local | cloud | monitored | key
	Title     string
	Subtitle  string
	Local     *cloud.LocalEntry
	Cloud     *cloud.CloudFileEntry
	Monitored *vault.MonitoredItem
	Key       *pgp.StoredKey
}

func (ui *AppUI) setSelectedItem(item *InspectorItem) {
	ui.selectedItem = item
	ui.inspectorOpen = true
	ui.layoutThreePane()
	ui.renderInspector()
}

func (ui *AppUI) selectKeyInspector(k pgp.StoredKey) {
	kc := k
	ui.setSelectedItem(&InspectorItem{
		Kind:     "key",
		Title:    kc.PrimaryUserID,
		Subtitle: kc.ID,
		Key:      &kc,
	})
}

func (ui *AppUI) addBatchPaths(paths []string) {
	seen := map[string]bool{}
	for _, p := range ui.batchQueue {
		seen[p] = true
	}
	for _, p := range paths {
		if p != "" && !seen[p] {
			ui.batchQueue = append(ui.batchQueue, p)
			seen[p] = true
		}
	}
	ui.selectedItem = nil
	ui.renderInspector()
}

func (ui *AppUI) renderInspector() {
	if ui.inspectorHost == nil {
		return
	}
	minW := canvas.NewRectangle(nil)
	minW.SetMinSize(fyne.NewSize(315, 0))

	header := container.NewBorder(
		nil, nil,
		ui.makeHeading(ui.tr("Chi tiết & Tác vụ", "Inspector & Actions"), 14),
		widget.NewButtonWithIcon("", theme.CancelIcon(), func() {
			ui.selectedItem = nil
			ui.renderInspector()
		}),
	)

	var body fyne.CanvasObject
	if ui.selectedItem == nil {
		body = ui.buildBatchQueueInspector()
	} else {
		switch ui.selectedItem.Kind {
		case "local":
			body = ui.buildLocalItemInspector(*ui.selectedItem.Local)
		case "cloud":
			body = ui.buildCloudItemInspector(*ui.selectedItem.Cloud)
		case "monitored":
			body = ui.buildMonitoredItemInspector(*ui.selectedItem.Monitored)
		case "key":
			body = ui.buildKeyItemInspector(*ui.selectedItem.Key)
		default:
			body = ui.buildBatchQueueInspector()
		}
	}

	wrapped := container.NewBorder(
		container.NewVBox(header, widget.NewSeparator()),
		nil, nil, nil,
		container.NewVScroll(body),
	)
	ui.inspectorHost.Objects = []fyne.CanvasObject{container.NewStack(minW, container.New(layout.NewCustomPaddedLayout(paneInset, paneInset, paneInset, paneInset), wrapped))}
	ui.inspectorHost.Refresh()
}

func (ui *AppUI) buildLocalItemInspector(entry cloud.LocalEntry) fyne.CanvasObject {
	badgeCol := ColorSwatchSky
	tag := ui.tr("TỆP", "FILE")
	if entry.IsDirectory {
		badgeCol = ColorSwatchAmber
		tag = ui.tr("THƯ MỤC", "FOLDER")
	} else if strings.HasSuffix(strings.ToLower(entry.Name), ".pgp") || strings.HasSuffix(strings.ToLower(entry.Name), ".gpg") || strings.HasSuffix(strings.ToLower(entry.Name), ".asc") {
		badgeCol = ColorSwatchLilac
		tag = "PGP"
	}

	pill := ui.makePillBadge(tag, badgeCol, ColorLightText)
	metaCard := ui.makeCard(container.NewVBox(
		container.NewHBox(pill, ui.makeHeading(truncateMiddle(entry.Name, 26), 14)),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Kích thước", "Size"), formatBytesHuman(entry.Size)), 12),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Cập nhật", "Modified"), entry.ModifiedTime), 12),
		ui.makeMutedText(truncateMiddle(entry.Path, 38), 11),
	), nil)

	var actions []fyne.CanvasObject
	if entry.IsDirectory {
		openBtn := makePrimaryCTA(ui.tr("Mở thư mục", "Open Folder"), theme.FolderOpenIcon(), func() {
			if ui.refreshLocal != nil {
				ui.refreshLocal(entry.Path)
			}
		})
		zipEncBtn := widget.NewButtonWithIcon(ui.tr("Nén ZIP & Mã hóa thư mục", "Zip & Encrypt Folder"), theme.DocumentSaveIcon(), func() {
			ui.showEncryptConfigDialog([]string{entry.Path}, true)
		})
		actions = append(actions, openBtn, zipEncBtn)
	} else {
		lower := strings.ToLower(entry.Name)
		isPgp := strings.HasSuffix(lower, ".pgp") || strings.HasSuffix(lower, ".gpg") || strings.HasSuffix(lower, ".asc")
		if isPgp {
			decBtn := makePrimaryCTA(ui.tr("Giải mã & Mở Workspace", "Decrypt & Open"), theme.ConfirmIcon(), func() {
				ui.decryptLocalFileToWorkspace(entry.Path)
			})
			actions = append(actions, decBtn)
		} else {
			encBtn := makePrimaryCTA(ui.tr("Mã hóa tệp này", "Encrypt File"), theme.DocumentSaveIcon(), func() {
				ui.showEncryptConfigDialog([]string{entry.Path}, false)
			})
			signBtn := widget.NewButtonWithIcon(ui.tr("Ký tách rời (.sig.asc)", "Detached Sign (.sig.asc)"), theme.DocumentCreateIcon(), func() {
				ui.signLocalFile(entry.Path)
			})
			actions = append(actions, encBtn, signBtn)
		}

		queueBtn := widget.NewButtonWithIcon(ui.tr("Thêm vào hàng đợi Batch", "Add to Batch Queue"), theme.ContentAddIcon(), func() {
			ui.addBatchPaths([]string{entry.Path})
		})
		shredBtn := widget.NewButtonWithIcon(ui.tr("Hủy vĩnh viễn (Shred 2-pass)", "Secure Shred (2-pass)"), theme.DeleteIcon(), func() {
			dialog.ShowConfirm(
				ui.tr("Xác nhận hủy file?", "Confirm Secure Shred?"),
				fmt.Sprintf(ui.tr("Ghi đè ngẫu nhiên + 0x00 và xóa vĩnh viễn:\n%s", "Overwrite & permanently delete:\n%s"), entry.Path),
				func(ok bool) {
					if !ok {
						return
					}
					if err := cloud.ShredLocalFile(entry.Path); err != nil {
						ui.showErr(err)
						return
					}
					ui.store.AddHistory("shred", entry.Name, "success", "2-pass")
					ui.selectedItem = nil
					if ui.refreshLocal != nil {
						ui.refreshLocal(filepath.Dir(entry.Path))
					}
					ui.refreshAll()
					ui.notify(fmt.Sprintf(ui.tr("Đã hủy file %s", "Shredded %s"), entry.Name))
				}, ui.win,
			)
		})
		shredBtn.Importance = widget.LowImportance
		actions = append(actions, queueBtn, shredBtn)
	}

	return container.NewVBox(metaCard, widget.NewSeparator(), container.NewVBox(actions...))
}

func (ui *AppUI) buildCloudItemInspector(cf cloud.CloudFileEntry) fyne.CanvasObject {
	badge := ui.makePillBadge(strings.ToUpper(cf.Provider), ColorSwatchSky, ColorLightText)
	card := ui.makeCard(container.NewVBox(
		container.NewHBox(badge, ui.makeHeading(truncateMiddle(cf.Name, 24), 14)),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Kích thước", "Size"), formatBytesHuman(cf.Size)), 12),
		ui.makeMutedText(fmt.Sprintf("MIME: %s", cf.MimeType), 11.5),
		ui.makeMutedText(fmt.Sprintf("ID: %s", truncateMiddle(cf.ID, 30)), 11),
	), nil)

	dlDecBtn := makePrimaryCTA(ui.tr("Tải & Giải mã (Theo dõi)", "Download & Decrypt"), theme.DownloadIcon(), func() {
		ui.downloadAndDecryptCloudFile(cf)
	})

	importBtn := widget.NewButtonWithIcon(ui.tr("Tải & Nhập khóa PGP", "Import Key from File"), theme.AccountIcon(), func() {
		ui.importKeyFromCloudFile(cf)
	})

	shareBtn := widget.NewButtonWithIcon(ui.tr("Tạo Link Chia sẻ Công khai", "Create Public Share Link"), theme.ContentCopyIcon(), func() {
		ui.shareCloudFile(cf)
	})

	return container.NewVBox(card, widget.NewSeparator(), dlDecBtn, importBtn, shareBtn)
}

func (ui *AppUI) buildMonitoredItemInspector(m vault.MonitoredItem) fyne.CanvasObject {
	statusTxt := ui.tr("Đã đồng bộ", "Synced")
	statusBg := ColorSwatchMint
	if m.IsDirty {
		statusTxt = ui.tr("Đã sửa", "Modified")
		statusBg = ColorSwatchCoral
	}
	card := ui.makeCard(container.NewVBox(
		container.NewHBox(ui.makePillBadge(statusTxt, statusBg, ColorLightText), ui.makeHeading(truncateMiddle(m.DecryptedName, 22), 14)),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Nguồn", "Source"), m.SourceName), 12),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Loại", "Type"), m.SourceType), 12),
		ui.makeMutedWrap(fmt.Sprintf("%s: %s", ui.tr("Người nhận", "Recipients"), strings.Join(m.RecipientLabels, ", "))),
	), nil)

	editBtn := makePrimaryCTA(ui.tr("Mở trình sửa Workspace", "Open in Editor"), theme.DocumentCreateIcon(), func() {
		ui.switchNav("monitored")
		if ui.openMonitorEditor != nil {
			ui.openMonitorEditor(m.ID)
		}
	})
	return container.NewVBox(card, widget.NewSeparator(), editBtn)
}

func (ui *AppUI) buildKeyItemInspector(k pgp.StoredKey) fyne.CanvasObject {
	vi := ui.lang() == "vi"
	val := keyValidityLabel(k, vi)
	kindTag := ui.tr("CÔNG KHAI", "PUBLIC")
	kindBg := ColorSwatchSky
	if k.Kind == "keypair" {
		kindTag = ui.tr("CẶP KHÓA", "KEY PAIR")
		kindBg = ColorSwatchLilac
	}
	card := ui.makeCard(container.NewVBox(
		container.NewHBox(ui.makePillBadge(kindTag, kindBg, ColorLightText), ui.makePillBadge(val, ColorSwatchMint, ColorLightText)),
		ui.makeHeading(truncateMiddle(k.Name, 28), 14),
		ui.makeMutedText(k.Email, 12),
		ui.makeMutedText("Key ID: "+k.ID, 11.5),
		ui.makeMutedText(ui.tr("Thuật toán: ", "Algo: ")+k.Algorithm, 11.5),
	), nil)

	inspectBtn := makePrimaryCTA(ui.tr("Mở Chi tiết & Subkeys", "Full Inspector & Subkeys"), theme.InfoIcon(), func() {
		ui.showKeyInspectorDialog(k)
	})
	copyPubBtn := widget.NewButtonWithIcon(ui.tr("Sao chép Public Key", "Copy Public Key"), theme.ContentCopyIcon(), func() {
		ui.win.Clipboard().SetContent(k.PublicKeyArmored)
		ui.notify(fmt.Sprintf(ui.tr("Đã sao chép Public Key %s", "Copied public key %s"), k.ID))
	})
	uploadBtn := widget.NewButtonWithIcon(ui.tr("Tải lên keys.openpgp.org", "Upload to Keyserver"), theme.UploadIcon(), func() {
		if _, err := cloud.UploadKeyserver(context.Background(), k.PublicKeyArmored); err != nil {
			ui.showErr(err)
			return
		}
		ui.notify(fmt.Sprintf(ui.tr("Đã tải %s lên keys.openpgp.org", "Uploaded %s to keys.openpgp.org"), k.ID))
	})
	return container.NewVBox(card, widget.NewSeparator(), inspectBtn, copyPubBtn, uploadBtn)
}

func (ui *AppUI) buildBatchQueueInspector() fyne.CanvasObject {
	headerCard := ui.makeCard(container.NewVBox(
		ui.makeHeading(ui.tr("Hàng đợi Xử lý Hàng loạt", "Batch Drop & Encrypt Queue"), 13.5),
		ui.makeMutedWrap(ui.tr("Kéo thả tệp vào cửa sổ hoặc chọn tệp.", "Drop files on the window or pick them.")),
	), nil)

	queueInfo := widget.NewLabel(fmt.Sprintf(ui.tr("Đang chọn: %d tệp", "Queued: %d file(s)"), len(ui.batchQueue)))
	var listItems []string
	for _, p := range ui.batchQueue {
		listItems = append(listItems, filepath.Base(p))
	}
	queuePreview := widget.NewLabel(strings.Join(listItems, "\n"))
	queuePreview.Wrapping = fyne.TextWrapWord

	pickFilesBtn := widget.NewButtonWithIcon(ui.tr("Chọn tệp...", "Pick Files..."), theme.FileIcon(), func() {
		dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			_ = rc.Close()
			ui.addBatchPaths([]string{rc.URI().Path()})
		}, ui.win)
	})
	pickFolderBtn := widget.NewButtonWithIcon(ui.tr("Chọn thư mục...", "Pick Folder..."), theme.FolderIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err != nil || lu == nil {
				return
			}
			ui.addBatchPaths([]string{lu.Path()})
		}, ui.win)
	})
	clearBtn := widget.NewButton(ui.tr("Xóa hàng đợi", "Clear Queue"), func() {
		ui.batchQueue = nil
		ui.renderInspector()
	})

	encBtn := makePrimaryCTA(ui.tr("Mã hóa hàng đợi...", "Encrypt Queued..."), theme.DocumentSaveIcon(), func() {
		if len(ui.batchQueue) == 0 {
			ui.showEncryptPickerDialog()
			return
		}
		isDir := false
		if fi, err := os.Stat(ui.batchQueue[0]); err == nil && fi.IsDir() {
			isDir = true
		}
		ui.showEncryptConfigDialog(ui.batchQueue, isDir)
	})

	decBtn := widget.NewButtonWithIcon(ui.tr("Giải mã hàng đợi", "Decrypt Queued"), theme.ConfirmIcon(), func() {
		if len(ui.batchQueue) == 0 {
			return
		}
		for _, p := range ui.batchQueue {
			ui.decryptLocalFileToWorkspace(p)
		}
	})

	return container.NewVBox(
		headerCard,
		container.NewHBox(pickFilesBtn, pickFolderBtn),
		queueInfo,
		queuePreview,
		clearBtn,
		widget.NewSeparator(),
		encBtn,
		decBtn,
	)
}

func (ui *AppUI) showEncryptPickerDialog() {
	if len(ui.batchQueue) > 0 {
		ui.showEncryptConfigDialog(ui.batchQueue, false)
		return
	}
	dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
		if err != nil || rc == nil {
			return
		}
		_ = rc.Close()
		ui.showEncryptConfigDialog([]string{rc.URI().Path()}, false)
	}, ui.win)
}

func (ui *AppUI) showEncryptConfigDialog(paths []string, isFolder bool) {
	if len(paths) == 0 {
		return
	}
	snap, err := ui.store.Snapshot()
	if err != nil {
		ui.showErr(err)
		return
	}

	methodRadio := widget.NewRadioGroup([]string{
		ui.tr("Public Key (Người nhận)", "Public Key (Recipients)"),
		ui.tr("Mật khẩu đối xứng (AES-256)", "Symmetric Passphrase"),
	}, nil)
	methodRadio.Horizontal = true
	methodRadio.SetSelected(methodRadio.Options[0])

	keyIDByLbl := map[string]string{}
	var recOpts []string
	signOpts := []string{ui.tr("Không ký số", "Do not sign")}
	for _, k := range snap.Keyring {
		lbl := fmt.Sprintf("%s (%s)", k.PrimaryUserID, k.ID)
		keyIDByLbl[lbl] = k.ID
		recOpts = append(recOpts, lbl)
		if k.Kind == "keypair" {
			signOpts = append(signOpts, lbl)
		}
	}
	recChecks := widget.NewCheckGroup(recOpts, nil)
	signerSelect := widget.NewSelect(signOpts, nil)
	signerSelect.SetSelected(signOpts[0])

	sym1 := widget.NewPasswordEntry()
	sym2 := widget.NewPasswordEntry()
	symBox := container.NewVBox(widget.NewLabel(ui.tr("Mật khẩu đối xứng", "Symmetric Passphrase")), sym1, sym2)
	symBox.Hide()

	methodRadio.OnChanged = func(s string) {
		if s == methodRadio.Options[1] {
			symBox.Show()
			recChecks.Hide()
		} else {
			symBox.Hide()
			recChecks.Show()
		}
	}

	armorCheck := widget.NewCheck("ASCII Armor (.asc)", nil)
	armorCheck.SetChecked(snap.Settings.DefaultArmorOutput)
	compCheck := widget.NewCheck(ui.tr("Nén dữ liệu (Zlib)", "Compress (Zlib)"), nil)
	compCheck.SetChecked(snap.Settings.DefaultCompress)

	localOpt := ui.tr("Lưu tại máy (cùng thư mục)", "Save Locally (Same Folder)")
	destOpts := []string{localOpt}
	destBackendByLabel := map[string]cloud.StorageBackend{}
	for _, b := range cloud.ListBackends() {
		d := b.Descriptor()
		destOpts = append(destOpts, d.DisplayName)
		destBackendByLabel[d.DisplayName] = b
	}
	destSelect := widget.NewSelect(destOpts, nil)
	destSelect.SetSelected(localOpt)

	body := container.NewVScroll(container.NewVBox(
		widget.NewLabel(fmt.Sprintf("%s: %s (%d)", ui.tr("Đầu vào", "Targets"), filepath.Base(paths[0]), len(paths))),
		methodRadio,
		recChecks,
		symBox,
		widget.NewForm(
			widget.NewFormItem(ui.tr("Ký bằng khóa", "Sign as"), signerSelect),
			widget.NewFormItem(ui.tr("Nơi lưu kết quả", "Destination"), destSelect),
		),
		container.NewHBox(armorCheck, compCheck),
	))

	d := ui.newConfirmSheet(ui.tr("Cấu hình Mã hóa OpenPGP", "OpenPGP Encryption Options"), ui.tr("Mã hóa ngay", "Encrypt Now"), ui.tr("Hủy", "Cancel"), body, func(ok bool) {
		if !ok {
			return
		}
		var recs []pgp.StoredKey
		symPass := ""
		if methodRadio.Selected == methodRadio.Options[1] {
			if sym1.Text == "" || sym1.Text != sym2.Text {
				ui.showErr(errors.New(ui.tr("Mật khẩu đối xứng trống hoặc không khớp", "Symmetric passphrase invalid")))
				return
			}
			symPass = sym1.Text
		} else {
			for _, lbl := range recChecks.Selected {
				id := keyIDByLbl[lbl]
				for _, k := range snap.Keyring {
					if k.ID == id {
						recs = append(recs, k)
					}
				}
			}
			if len(recs) == 0 {
				ui.showErr(errors.New(ui.tr("Vui lòng chọn ít nhất 1 người nhận", "Select at least one recipient")))
				return
			}
		}

		var signer *pgp.StoredKey
		if signerSelect.Selected != signOpts[0] {
			sid := keyIDByLbl[signerSelect.Selected]
			for i := range snap.Keyring {
				if snap.Keyring[i].ID == sid {
					signer = &snap.Keyring[i]
					break
				}
			}
		}

		execute := func(signPass string) {
			type job struct {
				name string
				data []byte
			}
			var jobs []job
			if isFolder || len(paths) > 1 {
				var entries []struct {
					Path string
					Data []byte
				}
				for _, p := range paths {
					_ = filepath.Walk(p, func(wp string, info os.FileInfo, wErr error) error {
						if wErr != nil || info == nil || info.IsDir() {
							return nil
						}
						b, rErr := os.ReadFile(wp)
						if rErr == nil {
							rel, _ := filepath.Rel(filepath.Dir(paths[0]), wp)
							entries = append(entries, struct {
								Path string
								Data []byte
							}{Path: rel, Data: b})
						}
						return nil
					})
				}
				zipBytes, zErr := pgp.PackZipFiles(entries)
				if zErr != nil {
					ui.showErr(zErr)
					return
				}
				jobs = append(jobs, job{name: filepath.Base(paths[0]) + ".zip", data: zipBytes})
			} else {
				b, rErr := os.ReadFile(paths[0])
				if rErr != nil {
					ui.showErr(rErr)
					return
				}
				jobs = append(jobs, job{name: filepath.Base(paths[0]), data: b})
			}

			ext := ".pgp"
			if armorCheck.Checked {
				ext = ".asc"
			}
			for _, j := range jobs {
				enc, encErr := pgp.EncryptBytes(j.data, j.name, recs, symPass, signer, signPass, armorCheck.Checked, compCheck.Checked)
				if encErr != nil {
					ui.showErr(encErr)
					return
				}
				outName := j.name + ext
				if backend, isCloud := destBackendByLabel[destSelect.Selected]; isCloud {
					dDesc := backend.Descriptor()
					auth := snap.CloudAuth.GetBackendAuth(dDesc.ID)
					if auth.AccessToken == "" && auth.Endpoint == "" {
						ui.showErr(fmt.Errorf(ui.tr("Chưa kết nối %s", "%s not connected"), dDesc.DisplayName))
						return
					}
					if _, err := backend.Upload(context.Background(), auth, outName, enc, "", ""); err != nil {
						ui.showErr(err)
						return
					}
					ui.notify(fmt.Sprintf(ui.tr("Đã mã hóa & tải lên %s: %s", "Encrypted & uploaded to %s: %s"), dDesc.DisplayName, outName))
				} else {
					outPath, err := fsutil.WriteNewFile(filepath.Dir(paths[0]), outName, enc, 0o600)
					if err != nil {
						ui.showErr(err)
						return
					}
					ui.notify(fmt.Sprintf(ui.tr("Đã mã hóa -> %s", "Encrypted -> %s"), outPath))
				}
				ui.store.AddHistory("encrypt", outName, "success", destSelect.Selected)
			}
			ui.batchQueue = nil
			ui.refreshAll()
		}

		if signer != nil {
			ui.resolveSignPassphrase(*signer, execute)
		} else {
			execute("")
		}
	})
	d.Resize(fyne.NewSize(560, 500))
	d.Show()
}

func (ui *AppUI) decryptLocalFileToWorkspace(filePath string) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		ui.showErr(err)
		return
	}
	art := pgp.DetectPgpArtifact(raw, filePath)
	if art == "pgp-public-key" || art == "pgp-private-key" {
		parsed, pErr := pgp.ParseKeys(raw, "file")
		if pErr != nil {
			ui.showErr(pErr)
			return
		}
		_ = ui.store.UpsertKeys(parsed)
		ui.refreshAll()
		ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ %s", "Imported %d key(s) from %s"), len(parsed), filepath.Base(filePath)))
		return
	}
	ui.resolveDecryptPassphrases(raw, func(passMap map[string]string, symPass string) {
		snap, _ := ui.store.Snapshot()
		out, decErr := pgp.DecryptBytes(raw, snap.Keyring, passMap, symPass)
		if decErr != nil {
			ui.showErr(decErr)
			return
		}
		// out.OriginalFilename is already reduced to a bare name by pgp.DecryptBytes;
		// WriteNewFile sanitizes again and never overwrites an existing file.
		outName := out.OriginalFilename
		if outName == "" {
			outName = pgp.StripPgpExtension(filepath.Base(filePath))
		}
		outPath, wErr := fsutil.WriteNewFile(filepath.Dir(filePath), outName, out.Data, 0o600)
		if wErr != nil {
			ui.showErr(wErr)
			return
		}
		outName = filepath.Base(outPath)
		id := ui.addMonitoredItem(filePath, outName, "local-file", "", "", "", "", raw, out)
		ui.store.AddHistory("decrypt", filepath.Base(filePath), "success", outName)
		ui.refreshAll()
		ui.switchNav("monitored")
		if ui.openMonitorEditor != nil {
			ui.openMonitorEditor(id)
		}
		ui.notify(fmt.Sprintf(ui.tr("Đã giải mã -> %s", "Decrypted -> %s"), outPath))
	})
}

func (ui *AppUI) signLocalFile(filePath string) {
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	var privs []pgp.StoredKey
	var opts []string
	byLbl := map[string]pgp.StoredKey{}
	for _, k := range snap.Keyring {
		if k.Kind == "keypair" {
			lbl := fmt.Sprintf("%s (%s)", k.PrimaryUserID, k.ID)
			opts = append(opts, lbl)
			privs = append(privs, k)
			byLbl[lbl] = k
		}
	}
	if len(privs) == 0 {
		dialog.ShowInformation(ui.tr("Thiếu khóa riêng", "No Private Key"), ui.tr("Vui lòng tạo hoặc nhập khóa riêng trước khi ký.", "Create or import a private key first."), ui.win)
		return
	}
	sel := widget.NewSelect(opts, nil)
	sel.SetSelected(opts[0])
	d := ui.newFormSheet(ui.tr("Chọn khóa ký tách rời", "Select Signing Key"), ui.tr("Ký .sig.asc", "Sign .sig.asc"), ui.tr("Hủy", "Cancel"), []*widget.FormItem{
		widget.NewFormItem(ui.tr("Khóa ký", "Signer"), sel),
	}, func(ok bool) {
		if !ok {
			return
		}
		signer := byLbl[sel.Selected]
		ui.resolveSignPassphrase(signer, func(pass string) {
			data, rErr := os.ReadFile(filePath)
			if rErr != nil {
				ui.showErr(rErr)
				return
			}
			sig, sErr := pgp.SignDetached(data, signer, pass)
			if sErr != nil {
				ui.showErr(sErr)
				return
			}
			sigPath, wErr := fsutil.WriteNewFile(filepath.Dir(filePath), filepath.Base(filePath)+".sig.asc", []byte(sig), 0o644)
			if wErr != nil {
				ui.showErr(wErr)
				return
			}
			ui.store.AddHistory("sign-detached", filepath.Base(filePath), "success", signer.ID)
			if ui.refreshLocal != nil {
				ui.refreshLocal(filepath.Dir(filePath))
			}
			ui.refreshAll()
			ui.notify(fmt.Sprintf(ui.tr("Đã tạo chữ ký tách rời %s", "Created detached signature %s"), sigPath))
		})
	})
	d.Resize(fyne.NewSize(460, 180))
	d.Show()
}

func (ui *AppUI) downloadAndDecryptCloudFile(cf cloud.CloudFileEntry) {
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	backend, ok := cloud.GetBackend(cf.Provider)
	if !ok {
		ui.showErr(fmt.Errorf(ui.tr("Không hỗ trợ kho lưu trữ: %s", "unknown storage backend: %s"), cf.Provider))
		return
	}
	dlBytes, err := backend.Download(context.Background(), snap.CloudAuth.GetBackendAuth(cf.Provider), cf)
	if err != nil {
		ui.showErr(err)
		return
	}
	art := pgp.DetectPgpArtifact(dlBytes, cf.Name)
	if art == "pgp-public-key" || art == "pgp-private-key" {
		parsed, pErr := pgp.ParseKeys(dlBytes, "cloud")
		if pErr != nil {
			ui.showErr(pErr)
			return
		}
		_ = ui.store.UpsertKeys(parsed)
		ui.refreshAll()
		ui.switchNav("keyring")
		ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ %s", "Imported %d key(s) from %s"), len(parsed), cf.Name))
		return
	}
	ui.resolveDecryptPassphrases(dlBytes, func(passMap map[string]string, symPass string) {
		out, decErr := pgp.DecryptBytes(dlBytes, snap.Keyring, passMap, symPass)
		if decErr != nil {
			ui.showErr(decErr)
			return
		}
		outName := out.OriginalFilename
		if outName == "" {
			outName = pgp.StripPgpExtension(cf.Name)
		}
		wsID := ui.addMonitoredItem(cf.Name, outName, cf.Provider, cf.Provider, cf.ID, cf.Path, "", dlBytes, out)
		ui.store.AddHistory("cloud-decrypt", cf.Name, "success", cf.Provider)
		ui.refreshAll()
		ui.switchNav("monitored")
		if ui.openMonitorEditor != nil {
			ui.openMonitorEditor(wsID)
		}
		ui.notify(ui.tr("Đã giải mã file cloud vào mục Đồng bộ", "Cloud file decrypted into Synced Items"))
	})
}

func (ui *AppUI) importKeyFromCloudFile(cf cloud.CloudFileEntry) {
	snap, _ := ui.store.Snapshot()
	backend, ok := cloud.GetBackend(cf.Provider)
	if !ok {
		ui.showErr(fmt.Errorf(ui.tr("Không hỗ trợ kho lưu trữ: %s", "unknown storage backend: %s"), cf.Provider))
		return
	}
	dlBytes, err := backend.Download(context.Background(), snap.CloudAuth.GetBackendAuth(cf.Provider), cf)
	if err != nil {
		ui.showErr(err)
		return
	}
	parsed, pErr := pgp.ParseKeys(dlBytes, "cloud")
	if pErr != nil {
		ui.showErr(pErr)
		return
	}
	_ = ui.store.UpsertKeys(parsed)
	ui.refreshAll()
	ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ %s", "Imported %d key(s) from %s"), len(parsed), cf.Name))
}

func (ui *AppUI) shareCloudFile(cf cloud.CloudFileEntry) {
	snap, _ := ui.store.Snapshot()
	backend, ok := cloud.GetBackend(cf.Provider)
	if !ok {
		ui.showErr(fmt.Errorf(ui.tr("Không hỗ trợ kho lưu trữ: %s", "unknown storage backend: %s"), cf.Provider))
		return
	}
	shareURL, err := backend.Share(context.Background(), snap.CloudAuth.GetBackendAuth(cf.Provider), cf)
	if err != nil {
		ui.showErr(err)
		return
	}
	ui.win.Clipboard().SetContent(shareURL)
	dialog.ShowInformation(ui.tr("Link chia sẻ đã sao chép", "Public Share Link Copied"), shareURL, ui.win)
}
