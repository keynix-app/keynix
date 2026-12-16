package fyneui

import (
	"context"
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
	"github.com/keynix-app/keynix/internal/app"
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
	if ui.store != nil {
		ui.store.Touch()
	}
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

	parentWritable := fsutil.IsDirWritable(filepath.Dir(entry.Path))
	if entry.IsDirectory {
		parentWritable = fsutil.IsDirWritable(entry.Path)
	}

	pill := ui.makePillBadge(tag, badgeCol, ColorLightText)
	var badgeObj fyne.CanvasObject = pill
	if encrypted {
		badgeObj = container.NewHBox(widget.NewIcon(resLockIcon), pill)
	}
	if !parentWritable {
		roPill := ui.makePillBadge("RO", ColorSwatchAmber, ColorLightText)
		badgeObj = container.NewHBox(badgeObj, roPill)
	}
	metaCard := ui.makeCard(container.NewVBox(
		container.NewHBox(badgeObj, ui.makeHeading(truncateMiddle(entry.Name, 24), 14)),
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
			decLbl := ui.tr("Giải mã & Mở Workspace", "Decrypt & Open")
			if !parentWritable {
				decLbl = ui.tr("Giải mã vào Inbox cục bộ", "Decrypt to Local Inbox")
			}
			decBtn := makePrimaryCTA(decLbl, theme.ConfirmIcon(), func() {
				ui.decryptLocalFileToWorkspace(entry.Path)
			})
			actions = append(actions, decBtn)
		} else {
			encBtn := makePrimaryCTA(ui.tr("Mã hóa tệp này", "Encrypt File"), theme.DocumentSaveIcon(), func() {
				ui.showEncryptConfigDialog([]string{entry.Path}, false)
			})
			actions = append(actions, encBtn)
			if parentWritable {
				signBtn := widget.NewButtonWithIcon(ui.tr("Ký tách rời (.sig.asc)", "Detached Sign (.sig.asc)"), theme.DocumentCreateIcon(), func() {
					ui.signLocalFile(entry.Path)
				})
				actions = append(actions, signBtn)
			}
		}

		queueBtn := widget.NewButtonWithIcon(ui.tr("Thêm vào hàng đợi Batch", "Add to Batch Queue"), theme.ContentAddIcon(), func() {
			ui.addBatchPaths([]string{entry.Path})
		})
		actions = append(actions, queueBtn)
		if parentWritable {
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
			actions = append(actions, shredBtn)
		}
	}

	return container.NewVBox(metaCard, widget.NewSeparator(), container.NewVBox(actions...))
}

func (ui *AppUI) buildCloudItemInspector(cf cloud.CloudFileEntry) fyne.CanvasObject {
	pills := []fyne.CanvasObject{ui.makePillBadge(strings.ToUpper(cf.Provider), ColorSwatchSky, ColorLightText)}
	if cf.CanEdit != nil && !*cf.CanEdit {
		pills = append(pills, ui.makePillBadge("RO", ColorSwatchAmber, ColorLightText))
	} else if cf.Shared {
		pills = append(pills, ui.makePillBadge(ui.tr("CHIA SẺ", "SHARED"), ColorSwatchMint, ColorLightText))
	}
	card := ui.makeCard(container.NewVBox(
		container.NewHBox(pills...),
		ui.makeHeading(truncateMiddle(cf.Name, 24), 14),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Kích thước", "Size"), formatBytesHuman(cf.Size)), 12),
		ui.makeMutedText(fmt.Sprintf("MIME: %s", cf.MimeType), 11.5),
		ui.makeMutedText(fmt.Sprintf("ID: %s", truncateMiddle(cf.ID, 30)), 11),
	), nil)

	var actions []fyne.CanvasObject
	if cf.IsFolder {
		openBtn := makePrimaryCTA(ui.tr("Mở thư mục", "Open Folder"), theme.FolderOpenIcon(), func() {
			if ui.openCloudFolder != nil {
				target := cf.ID
				if cf.Provider == "dropbox" {
					target = cf.Path
				}
				ui.openCloudFolder(cf.Provider, target, cf.Name)
			}
		})
		actions = append(actions, openBtn)
	} else {
		dlDecBtn := makePrimaryCTA(ui.tr("Tải & Giải mã (Theo dõi)", "Download & Decrypt"), theme.DownloadIcon(), func() {
			ui.downloadAndDecryptCloudFile(cf)
		})
		importBtn := widget.NewButtonWithIcon(ui.tr("Tải & Nhập khóa PGP", "Import Key from File"), theme.AccountIcon(), func() {
			ui.importKeyFromCloudFile(cf)
		})
		actions = append(actions, dlDecBtn, importBtn)
	}

	shareBtn := widget.NewButtonWithIcon(ui.tr("Chia sẻ (Link / Email)...", "Share (Link / Email)..."), theme.ContentCopyIcon(), func() {
		ui.showCloudShareDialog(cf)
	})
	actions = append(actions, shareBtn)

	if cf.Provider == "google" || cf.Provider == "onedrive" {
		permBtn := widget.NewButtonWithIcon(ui.tr("Quản lý quyền & Thu hồi...", "Permissions & Revoke..."), theme.VisibilityIcon(), func() {
			ui.showGoogleDrivePermissionsDialog(cf)
		})
		actions = append(actions, permBtn)
	}

	return container.NewVBox(card, widget.NewSeparator(), container.NewVBox(actions...))
}

func (ui *AppUI) buildMonitoredItemInspector(m vault.MonitoredItem) fyne.CanvasObject {
	statusTxt := ui.tr("Đã đồng bộ", "Synced")
	statusBg := ColorSwatchMint
	if m.IsDirty {
		statusTxt = ui.tr("Đã sửa", "Modified")
		statusBg = ColorSwatchCoral
	}
	pills := []fyne.CanvasObject{ui.makePillBadge(statusTxt, statusBg, ColorLightText)}
	if m.ReadOnly {
		pills = append(pills, ui.makePillBadge(ui.tr("CHỈ ĐỌC", "READ-ONLY"), ColorSwatchAmber, ColorLightText))
	}
	rows := []fyne.CanvasObject{
		container.NewHBox(pills...),
		ui.makeHeading(truncateMiddle(m.DecryptedName, 24), 14),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Nguồn", "Source"), m.SourceName), 12),
		ui.makeMutedText(fmt.Sprintf("%s: %s", ui.tr("Loại", "Type"), m.SourceType), 12),
		ui.makeMutedWrap(fmt.Sprintf("%s: %s", ui.tr("Người nhận", "Recipients"), strings.Join(m.RecipientLabels, ", "))),
	}
	if m.SignatureSummary != "" {
		rows = append(rows, ui.makeMutedWrap(fmt.Sprintf("%s: %s", ui.tr("Chữ ký", "Signature"), m.SignatureSummary)))
	}
	if m.LocalOutputPath != "" {
		rows = append(rows, ui.makeMutedWrap(fmt.Sprintf("%s: %s", ui.tr("Đã xuất tại", "Local copy"), m.LocalOutputPath)))
	}
	card := ui.makeCard(container.NewVBox(rows...), nil)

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
		ui.fyneApp.Clipboard().SetContent(k.PublicKeyArmored)
		ui.notify(fmt.Sprintf(ui.tr("Đã sao chép Public Key %s", "Copied public key %s"), k.ID))
	})
	exportPubBtn := widget.NewButtonWithIcon(ui.tr("Xuất tệp .pub.asc vào thư mục...", "Export .pub.asc to Folder..."), theme.DocumentSaveIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err != nil || lu == nil {
				return
			}
			written, eErr := app.ExportPublicKeyToDir(k, lu.Path())
			if eErr != nil {
				ui.showErr(eErr)
				return
			}
			ui.notify(fmt.Sprintf(ui.tr("Đã xuất khóa -> %s", "Exported key -> %s"), written))
		}, ui.win)
	})
	uploadBtn := widget.NewButtonWithIcon(ui.tr("Tải lên keys.openpgp.org", "Upload to Keyserver"), theme.UploadIcon(), func() {
		armored := k.PublicKeyArmored
		kid := k.ID
		ui.notify(ui.tr("Đang tải khóa lên keys.openpgp.org...", "Uploading key to keys.openpgp.org..."))
		go func() {
			_, err := cloud.UploadKeyserver(context.Background(), armored)
			fyne.Do(func() {
				if err != nil {
					ui.showErr(err)
					return
				}
				ui.notify(fmt.Sprintf(ui.tr("Đã tải %s lên keys.openpgp.org", "Uploaded %s to keys.openpgp.org"), kid))
			})
		}()
	})
	return container.NewVBox(card, identityCard, trustCard, widget.NewSeparator(), inspectBtn, copyPubBtn, exportPubBtn, uploadBtn)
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
		if fi, err := os.Lstat(ui.batchQueue[0]); err == nil && fi.IsDir() {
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
