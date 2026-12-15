package fyneui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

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
		Title:    keyDisplayName(kc),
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
			ui.inspectorOpen = false
			ui.layoutThreePane()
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
	encrypted := isEncryptedFileExt(entry.Name, entry.IsDirectory)
	if entry.IsDirectory {
		badgeCol = ColorSwatchAmber
		tag = ui.tr("THƯ MỤC", "FOLDER")
	} else if encrypted {
		badgeCol = ColorSwatchLilac
		tag = "PGP"
	}

	pill := ui.makePillBadge(tag, badgeCol, ColorLightText)
	var badgeObj fyne.CanvasObject = pill
	if encrypted {
		badgeObj = container.NewHBox(widget.NewIcon(resLockIcon), pill)
	}
	metaCard := ui.makeCard(container.NewVBox(
		container.NewHBox(badgeObj, ui.makeHeading(truncateMiddle(entry.Name, 26), 14)),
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
	trustInfo := keyTrustDetails(effectiveOwnerTrust(k), vi)
	kindTag := ui.tr("CÔNG KHAI", "PUBLIC")
	kindBg := ColorSwatchSky
	if k.Kind == "keypair" {
		kindTag = ui.tr("CẶP KHÓA", "KEY PAIR")
		kindBg = ColorSwatchLilac
	}
	badges := []fyne.CanvasObject{
		ui.makePillBadge(kindTag, kindBg, ColorLightText),
		ui.makePillBadge(val, ColorSwatchMint, ColorLightText),
		ui.makePillBadge(trustInfo.Label, trustInfo.Badge, ColorLightText),
	}
	var tagRow fyne.CanvasObject = container.NewHBox()
	if len(k.Tags) > 0 {
		var tagPills []fyne.CanvasObject
		for _, t := range k.Tags {
			tagPills = append(tagPills, ui.makePillBadge("#"+t, ColorSwatchAmber, ColorLightText))
		}
		tagRow = container.NewGridWrap(fyne.NewSize(96, 24), tagPills...)
	}
	summaryItems := []fyne.CanvasObject{
		container.NewHBox(badges...),
		ui.makeHeading(truncateMiddle(keyDisplayName(k), 28), 14),
	}
	if strings.TrimSpace(k.Alias) != "" && strings.TrimSpace(k.PrimaryUserID) != "" {
		summaryItems = append(summaryItems, ui.makeMutedText("UID: "+k.PrimaryUserID, 11.5))
	}
	if k.Email != "" {
		summaryItems = append(summaryItems, ui.makeMutedText(k.Email, 12))
	}
	summaryItems = append(summaryItems,
		ui.makeMutedText("Key ID: "+k.ID, 11.5),
		ui.makeMutedText(ui.tr("Thuật toán: ", "Algo: ")+k.Algorithm, 11.5),
		tagRow,
	)
	card := ui.makeCard(container.NewVBox(summaryItems...), nil)

	identityCard := ui.buildKeyIdentityAndTagsEditor(k)
	trustCard := ui.buildKeyTrustEditor(k)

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
	return container.NewVBox(card, identityCard, trustCard, widget.NewSeparator(), inspectBtn, copyPubBtn, uploadBtn)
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

	encLabel := ui.tr("Chọn tệp để mã hóa...", "Pick File to Encrypt...")
	if len(ui.batchQueue) > 0 {
		encLabel = fmt.Sprintf(ui.tr("Mã hóa hàng đợi (%d)...", "Encrypt Queued (%d)..."), len(ui.batchQueue))
	}
	encBtn := makePrimaryCTA(encLabel, theme.DocumentSaveIcon(), func() {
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
		for _, p := range ui.batchQueue {
			ui.decryptLocalFileToWorkspace(p)
		}
	})

	if len(ui.batchQueue) == 0 {
		return container.NewVBox(
			headerCard,
			container.NewHBox(pickFilesBtn, pickFolderBtn),
			queueInfo,
			widget.NewSeparator(),
			encBtn,
		)
	}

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
		lbl := keyLabelWithID(k)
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

	localSameOpt := ui.tr("Lưu tại máy (cùng thư mục)", "Save Locally (Same Folder)")
	localCustomOpt := ui.tr("Lưu tại máy (chọn thư mục...)", "Save Locally (Choose Folder...)")
	destOpts := []string{localSameOpt, localCustomOpt}
	destBackendByLabel := map[string]cloud.StorageBackend{}
	for _, b := range cloud.ListBackends() {
		d := b.Descriptor()
		destOpts = append(destOpts, d.DisplayName)
		destBackendByLabel[d.DisplayName] = b
	}
	destSelect := widget.NewSelect(destOpts, nil)

	defaultDir := filepath.Dir(paths[0])
	customDirEntry := widget.NewEntry()
	customDirEntry.SetText(defaultDir)
	customDirEntry.SetPlaceHolder(ui.tr("Đường dẫn thư mục lưu...", "Output folder path..."))
	browseDirBtn := widget.NewButtonWithIcon(ui.tr("Chọn...", "Browse..."), theme.FolderOpenIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err != nil || lu == nil {
				return
			}
			customDirEntry.SetText(lu.Path())
		}, ui.win)
	})
	customDirBox := container.NewVBox(
		widget.NewLabel(ui.tr("Thư mục lưu kết quả", "Output Folder")),
		container.NewBorder(nil, nil, nil, browseDirBtn, customDirEntry),
	)
	customDirBox.Hide()

	destSelect.OnChanged = func(s string) {
		if s == localCustomOpt {
			customDirBox.Show()
		} else {
			customDirBox.Hide()
		}
	}
	destSelect.SetSelected(localSameOpt)

	body := container.NewVScroll(container.NewVBox(
		widget.NewLabel(fmt.Sprintf("%s: %s (%d)", ui.tr("Đầu vào", "Targets"), filepath.Base(paths[0]), len(paths))),
		methodRadio,
		recChecks,
		symBox,
		widget.NewForm(
			widget.NewFormItem(ui.tr("Ký bằng khóa", "Sign as"), signerSelect),
			widget.NewFormItem(ui.tr("Nơi lưu kết quả", "Destination"), destSelect),
		),
		customDirBox,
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

		cloudBackend, isCloud := destBackendByLabel[destSelect.Selected]
		var cloudAuth cloud.BackendAuth
		outDir := defaultDir
		if isCloud {
			dDesc := cloudBackend.Descriptor()
			cloudAuth = snap.CloudAuth.GetBackendAuth(dDesc.ID)
			if cloudAuth.AccessToken == "" && cloudAuth.Endpoint == "" {
				ui.showErr(fmt.Errorf(ui.tr("Chưa kết nối %s", "%s not connected"), dDesc.DisplayName))
				return
			}
		} else if destSelect.Selected == localCustomOpt {
			outDir = strings.TrimSpace(customDirEntry.Text)
			fi, statErr := os.Stat(outDir)
			if statErr != nil || !fi.IsDir() {
				ui.showErr(errors.New(ui.tr("Thư mục lưu không hợp lệ", "Invalid output folder")))
				return
			}
		}

		execute := func(signPass string) {
			ui.runEncryptJob(encryptJobRequest{
				paths:        append([]string(nil), paths...),
				isFolder:     isFolder,
				recs:         recs,
				symPass:      symPass,
				signer:       signer,
				signPass:     signPass,
				useArmor:     armorCheck.Checked,
				compress:     compCheck.Checked,
				destLabel:    destSelect.Selected,
				outDir:       outDir,
				cloudBackend: cloudBackend,
				cloudAuth:    cloudAuth,
			})
		}

		if signer != nil {
			ui.resolveSignPassphrase(*signer, execute)
		} else {
			execute("")
		}
	})
	d.Resize(fyne.NewSize(560, 520))
	d.Show()
}

type encryptJobRequest struct {
	paths        []string
	isFolder     bool
	recs         []pgp.StoredKey
	symPass      string
	signer       *pgp.StoredKey
	signPass     string
	useArmor     bool
	compress     bool
	destLabel    string
	outDir       string
	cloudBackend cloud.StorageBackend
	cloudAuth    cloud.BackendAuth
	onDone       func(outPath string, err error)
}

func (ui *AppUI) runEncryptJob(req encryptJobRequest) {
	if len(req.paths) == 0 {
		return
	}
	vi := ui.lang() == "vi"
	trLocal := func(v, e string) string {
		if vi {
			return v
		}
		return e
	}

	outDir := strings.TrimSpace(req.outDir)
	if outDir == "" {
		outDir = filepath.Dir(req.paths[0])
	}

	ui.progressGen++
	myGen := ui.progressGen

	lastEmit := time.Time{}
	lastPct := -1
	emitProgress := func(title, detail string, ratio float64, force bool) {
		if ratio < 0 {
			ratio = 0
		}
		if ratio > 1 {
			ratio = 1
		}
		pct := int(ratio*100 + 0.5)
		now := time.Now()
		if !force && pct == lastPct && now.Sub(lastEmit) < 40*time.Millisecond {
			return
		}
		lastEmit = now
		lastPct = pct
		fyne.Do(func() {
			if ui.progressGen != myGen {
				return
			}
			if ui.setLocalProgress != nil {
				ui.setLocalProgress(true, title, detail, ratio)
			}
			if detail != "" {
				ui.notify(fmt.Sprintf("%s — %s (%d%%)", title, detail, pct))
			} else {
				ui.notify(fmt.Sprintf("%s (%d%%)", title, pct))
			}
		})
	}

	go func() {
		failJob := func(err error) {
			fyne.Do(func() {
				if ui.progressGen == myGen && ui.setLocalProgress != nil {
					ui.setLocalProgress(false, "", "", 0)
				}
				if req.onDone != nil {
					req.onDone("", err)
				}
				ui.showErr(err)
			})
		}

		var data []byte
		var targetName string
		encStartRatio := 0.10

		if req.isFolder || len(req.paths) > 1 {
			emitProgress(trLocal("Đang quét thư mục...", "Scanning files..."), filepath.Base(req.paths[0]), 0.02, true)
			type walkedFile struct {
				abs string
				rel string
			}
			var files []walkedFile
			var totalBytes int64
			baseDir := filepath.Dir(req.paths[0])
			for _, p := range req.paths {
				walkErr := filepath.Walk(p, func(wp string, info os.FileInfo, wErr error) error {
					if wErr != nil || info == nil || info.IsDir() || !info.Mode().IsRegular() {
						return nil
					}
					totalBytes += info.Size()
					if totalBytes > pgp.MaxDecryptedSize {
						return errors.New("total input exceeds the 512 MB limit")
					}
					rel, err := filepath.Rel(baseDir, wp)
					if err != nil {
						rel = filepath.Base(wp)
					}
					files = append(files, walkedFile{abs: wp, rel: rel})
					return nil
				})
				if walkErr != nil {
					failJob(walkErr)
					return
				}
			}

			var entries []struct {
				Path string
				Data []byte
			}
			totalFiles := len(files)
			for i, wf := range files {
				ratio := 0.05
				if totalFiles > 0 {
					ratio = 0.05 + 0.35*float64(i)/float64(totalFiles)
				}
				emitProgress(
					trLocal("Đang đọc tệp...", "Reading files..."),
					fmt.Sprintf("%d/%d: %s", i+1, totalFiles, filepath.Base(wf.abs)),
					ratio,
					i == 0,
				)
				b, rErr := os.ReadFile(wf.abs)
				if rErr == nil {
					entries = append(entries, struct {
						Path string
						Data []byte
					}{Path: wf.rel, Data: b})
				}
			}

			emitProgress(trLocal("Đang nén ZIP...", "Creating ZIP archive..."), "", 0.42, true)
			zipBytes, zErr := pgp.PackZipFilesWithProgress(entries, func(done, total int, current string) {
				r := 0.42
				if total > 0 {
					r = 0.42 + 0.13*float64(done)/float64(total)
				}
				emitProgress(
					trLocal("Đang nén ZIP...", "Creating ZIP archive..."),
					fmt.Sprintf("%d/%d: %s", done, total, filepath.Base(current)),
					r,
					done == total,
				)
			})
			if zErr != nil {
				failJob(zErr)
				return
			}
			zipName := filepath.Base(req.paths[0]) + ".zip"
			if len(req.paths) > 1 {
				// Nhiều mục: đặt tên theo thư mục chứa chúng.
				zipName = fmt.Sprintf("%s-%d-items.zip", filepath.Base(filepath.Dir(req.paths[0])), len(req.paths))
			}
			data = zipBytes
			targetName = zipName
			encStartRatio = 0.55
		} else {
			targetName = filepath.Base(req.paths[0])
			emitProgress(trLocal("Đang đọc tệp...", "Reading file..."), targetName, 0.05, true)
			info, stErr := os.Stat(req.paths[0])
			if stErr != nil {
				failJob(stErr)
				return
			}
			if !info.Mode().IsRegular() {
				failJob(errors.New("target is not a regular file"))
				return
			}
			if info.Size() > pgp.MaxDecryptedSize {
				failJob(errors.New("total input exceeds the 512 MB limit"))
				return
			}
			b, rErr := os.ReadFile(req.paths[0])
			if rErr != nil {
				failJob(rErr)
				return
			}
			data = b
		}

		ext := ".pgp"
		if req.useArmor {
			ext = ".asc"
		}
		outName := targetName + ext
		encTitle := trLocal("Đang mã hóa OpenPGP...", "Encrypting OpenPGP...")
		emitProgress(encTitle, outName, encStartRatio, true)

		encSpan := 0.90 - encStartRatio
		enc, encErr := pgp.EncryptBytesWithProgress(
			data,
			targetName,
			req.recs,
			req.symPass,
			req.signer,
			req.signPass,
			req.useArmor,
			req.compress,
			func(written, total int64) {
				frac := 1.0
				if total > 0 {
					frac = float64(written) / float64(total)
				}
				emitProgress(encTitle, outName, encStartRatio+encSpan*frac, written == total)
			},
		)
		for i := range data {
			data[i] = 0
		}
		data = nil
		if encErr != nil {
			failJob(encErr)
			return
		}

		var finalOut string
		var finalNotice string
		if req.cloudBackend != nil {
			dDesc := req.cloudBackend.Descriptor()
			emitProgress(
				fmt.Sprintf(trLocal("Đang tải lên %s...", "Uploading to %s..."), dDesc.DisplayName),
				outName,
				0.94,
				true,
			)
			if _, err := req.cloudBackend.Upload(context.Background(), req.cloudAuth, outName, enc, "", ""); err != nil {
				failJob(err)
				return
			}
			finalOut = outName
			finalNotice = fmt.Sprintf(trLocal("Đã mã hóa & tải lên %s: %s", "Encrypted & uploaded to %s: %s"), dDesc.DisplayName, outName)
		} else {
			emitProgress(trLocal("Đang lưu tệp...", "Saving file..."), outName, 0.95, true)
			outPath, err := fsutil.WriteNewFile(outDir, outName, enc, 0o600)
			if err != nil {
				failJob(err)
				return
			}
			finalOut = outPath
			finalNotice = fmt.Sprintf(trLocal("Đã mã hóa -> %s", "Encrypted -> %s"), outPath)
		}

		ui.store.AddHistory("encrypt", outName, "success", req.destLabel)

		fyne.Do(func() {
			ui.batchQueue = nil
			if ui.reloadLocal != nil {
				ui.reloadLocal() // hiện ngay tệp .pgp/.asc vừa tạo
			}
			ui.refreshAll()
			if ui.progressGen == myGen && ui.setLocalProgress != nil {
				ui.setLocalProgress(true, trLocal("Hoàn tất mã hóa", "Encryption complete"), outName, 1.0)
			}
			ui.notify(finalNotice)
			if req.onDone != nil {
				req.onDone(finalOut, nil)
			}
		})

		time.Sleep(2500 * time.Millisecond)
		fyne.Do(func() {
			if ui.progressGen == myGen && ui.setLocalProgress != nil {
				ui.setLocalProgress(false, "", "", 0)
			}
		})
	}()
}

func (ui *AppUI) decryptLocalFileToWorkspace(filePath string) {
	info, stErr := os.Stat(filePath)
	if stErr != nil {
		ui.showErr(stErr)
		return
	}
	if !info.Mode().IsRegular() {
		ui.showErr(errors.New("target is not a regular file"))
		return
	}
	if info.Size() > pgp.MaxDecryptedSize {
		ui.showErr(pgp.ErrMessageTooLarge)
		return
	}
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
		if ui.reloadLocal != nil {
			ui.reloadLocal()
		}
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
			lbl := keyLabelWithID(k)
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
