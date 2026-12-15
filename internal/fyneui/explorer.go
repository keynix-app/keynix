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
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func (ui *AppUI) buildExplorerViews() {
	ui.homeView = ui.buildHomeView()
	ui.localView = ui.buildLocalExplorerView()
	ui.cloudViews = map[string]fyne.CanvasObject{}
	loaders := map[string]func(){}

	for _, b := range cloud.ListBackends() {
		id := b.Descriptor().ID
		loader, view := ui.buildCloudProviderView(b)
		ui.cloudViews[id] = view
		loaders[id] = loader
	}

	ui.triggerCloudLoad = func(provider string) {
		if fn, ok := loaders[provider]; ok {
			fn()
		}
	}
}

func matchesCategoryFilter(name string, isDir bool, cat string) bool {
	if cat == "" || cat == "all" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch cat {
	case "encrypted":
		return ext == ".pgp" || ext == ".gpg" || ext == ".asc" || ext == ".sig"
	case "docs":
		return !isDir && (ext == ".pdf" || ext == ".doc" || ext == ".docx" || ext == ".txt" || ext == ".md" || ext == ".csv" || ext == ".json" || ext == ".xlsx")
	case "media":
		return !isDir && (ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".webp" || ext == ".mp4" || ext == ".mov" || ext == ".zip")
	case "keys":
		return ext == ".asc" || ext == ".pub" || ext == ".key" || strings.Contains(strings.ToLower(name), "key")
	}
	return true
}

func isEncryptedFileExt(name string, isDir bool) bool {
	if isDir {
		return false
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".sig.asc") {
		return false
	}
	ext := filepath.Ext(lower)
	return ext == ".pgp" || ext == ".gpg" || ext == ".asc"
}

func classifyLocalIcon(name string, isDir bool) (tag string, icon fyne.Resource) {
	if isDir {
		return "DIR", theme.FolderIcon()
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".sig.asc") {
		return "SIG", theme.DocumentCreateIcon()
	}
	ext := filepath.Ext(lower)
	switch ext {
	case ".pgp", ".gpg", ".asc":
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), resLockIcon
	case ".sig":
		return "SIG", theme.DocumentCreateIcon()
	case ".pdf", ".doc", ".docx", ".txt", ".md", ".json", ".csv":
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), theme.DocumentIcon()
	case ".png", ".jpg", ".jpeg", ".mp4", ".zip":
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), theme.FileImageIcon()
	default:
		if ext == "" {
			return "FILE", theme.FileIcon()
		}
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), theme.FileIcon()
	}
}

func (ui *AppUI) buildHomeView() fyne.CanvasObject {
	linkEntry := widget.NewEntry()
	linkEntry.SetPlaceHolder(ui.tr("Dán liên kết Google Drive, Dropbox hoặc URL...", "Paste Google Drive, Dropbox, or HTTPS URL..."))
	linkStatus := widget.NewLabel("")
	linkStatus.Wrapping = fyne.TextWrapWord

	var fetchedBytes []byte
	var fetchedName, fetchedURL, fetchedArt string

	actFetchedBtn := widget.NewButtonWithIcon(ui.tr("Giải mã / Nhập khóa", "Decrypt / Import"), theme.ConfirmIcon(), func() {
		if len(fetchedBytes) == 0 {
			return
		}
		if fetchedArt == "pgp-public-key" || fetchedArt == "pgp-private-key" {
			parsed, err := pgp.ParseKeys(fetchedBytes, "cloud")
			if err != nil {
				ui.showErr(err)
				return
			}
			_ = ui.store.UpsertKeys(parsed)
			ui.refreshAll()
			ui.switchNav("keyring")
			ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ link.", "Imported %d key(s) from link."), len(parsed)))
			return
		}
		ui.resolveDecryptPassphrases(fetchedBytes, func(passMap map[string]string, symPass string) {
			snap, _ := ui.store.Snapshot()
			out, err := pgp.DecryptBytes(fetchedBytes, snap.Keyring, passMap, symPass)
			if err != nil {
				ui.showErr(err)
				return
			}
			outName := out.OriginalFilename
			if outName == "" {
				outName = pgp.StripPgpExtension(fetchedName)
			}
			wsID := ui.addMonitoredItem(fetchedName, outName, "link", "", "", "", fetchedURL, fetchedBytes, out)
			ui.refreshAll()
			ui.switchNav("monitored")
			if ui.openMonitorEditor != nil {
				ui.openMonitorEditor(wsID)
			}
		})
	})
	actFetchedBtn.Hide()

	fetchBtn := widget.NewButtonWithIcon(ui.tr("Tải & Giải mã", "Fetch Link"), theme.DownloadIcon(), func() {
		if strings.TrimSpace(linkEntry.Text) == "" {
			return
		}
		res, err := cloud.FetchRemoteLink(context.Background(), linkEntry.Text)
		if err != nil {
			ui.showErr(err)
			return
		}
		fetchedBytes = res.Bytes
		fetchedName = res.Filename
		fetchedURL = res.ResolvedURL
		fetchedArt = pgp.DetectPgpArtifact(res.Bytes, res.Filename)
		linkStatus.SetText(fmt.Sprintf("%s (%s) • %s • %s", res.Filename, formatBytesHuman(int64(res.Size)), res.Provider, fetchedArt))
		actFetchedBtn.Show()
		ui.store.AddHistory("cloud-fetch", res.Filename, "success", res.Provider)
		ui.refreshAll()
	})

	homeBody := container.NewVBox()
	renderHome := func() {
		snap, _ := ui.store.Snapshot()
		_, _, items, _ := cloud.BrowseLocal("")

		greeting := container.NewVBox(
			ui.makeHeading(ui.tr("Gần đây & Liên kết", "Recents & Share Links"), 18.5),
		)

		connNames := snap.CloudAuth.ConnectedProviders()
		statusPillText := ui.tr("Offline", "Offline")
		statusPillBg := ColorLightSubtle
		if ui.currentIsDark() {
			statusPillBg = ColorDarkSubtle
		}
		if len(connNames) > 0 {
			statusPillText = ui.tr("Sync Active", "Sync Active")
			statusPillBg = ColorSwatchMint
		}
		connDetail := ui.tr("Chưa kết nối", "Not connected")
		if len(connNames) > 0 {
			connDetail = fmt.Sprintf("%s: %s • %d %s", ui.tr("Đã kết nối", "Connected"), strings.Join(connNames, ", "), len(snap.Monitored), ui.tr("đang đồng bộ", "synced"))
		}

		var quickCloudBtns []fyne.CanvasObject
		for _, b := range cloud.ListBackends() {
			desc := b.Descriptor()
			id := desc.ID
			btn := widget.NewButton(desc.DisplayName, func() { ui.switchNav(id) })
			btn.Importance = widget.LowImportance
			quickCloudBtns = append(quickCloudBtns, btn)
		}

		pillFg := ColorLightText
		if ui.currentIsDark() && len(connNames) == 0 {
			pillFg = ColorDarkText
		}
		syncBanner := ui.makeCard(container.NewBorder(
			nil, nil,
			container.NewVBox(
				container.NewHBox(ui.makeHeading(ui.tr("Đám mây & Lưu trữ", "Cloud & Storage"), 14), ui.makePillBadge(statusPillText, statusPillBg, pillFg)),
				ui.makeMutedText(connDetail, 12),
			),
			container.NewHBox(quickCloudBtns...),
		), nil)

		linkCard := ui.makeCard(container.NewVBox(
			ui.makeHeading(ui.tr("Tải & Giải mã từ Link (SSRF-Safe)", "Fetch & Decrypt Share Link"), 13.5),
			container.NewBorder(nil, nil, nil, fetchBtn, linkEntry),
			container.NewHBox(linkStatus, actFetchedBtn),
		), nil)

		var cards []fyne.CanvasObject
		ql := strings.ToLower(strings.TrimSpace(ui.searchQuery))
		for _, m := range snap.Monitored {
			if ql != "" && !strings.Contains(strings.ToLower(m.DecryptedName), ql) {
				continue
			}
			mc := m
			tag := ui.tr("ĐỒNG BỘ", "SYNC")
			if mc.IsDirty {
				tag = ui.tr("ĐÃ SỬA", "EDITED")
			}
			cards = append(cards, ui.makeExplorerItemCard(explorerCardOpts{
				Title: mc.DecryptedName,
				Meta:  mc.SourceType,
				Tag:   tag,
				Icon:  theme.DocumentIcon(),
				OnTap: func() {
					ui.setSelectedItem(&InspectorItem{
						Kind:      "monitored",
						Title:     mc.DecryptedName,
						Monitored: &mc,
					})
				},
			}))
			if len(cards) >= 4 {
				break
			}
		}
		for _, it := range items {
			if len(cards) >= 8 {
				break
			}
			if ql != "" && !strings.Contains(strings.ToLower(it.Name), ql) {
				continue
			}
			itCopy := it
			tag, ico := classifyLocalIcon(itCopy.Name, itCopy.IsDirectory)
			meta := formatBytesHuman(itCopy.Size)
			if itCopy.IsDirectory {
				meta = ui.tr("Thư mục", "Folder")
			}
			cards = append(cards, ui.makeExplorerItemCard(explorerCardOpts{
				Title:     itCopy.Name,
				Meta:      meta,
				Tag:       tag,
				Icon:      ico,
				Encrypted: isEncryptedFileExt(itCopy.Name, itCopy.IsDirectory),
				OnTap: func() {
					ui.setSelectedItem(&InspectorItem{
						Kind:  "local",
						Title: itCopy.Name,
						Local: &itCopy,
					})
				},
				OnDoubleTap: func() {
					if itCopy.IsDirectory {
						ui.switchNav("local")
						if ui.refreshLocal != nil {
							ui.refreshLocal(itCopy.Path)
						}
					}
				},
			}))
		}

		openExpBtn := widget.NewButton(ui.tr("Mở Tệp của tôi ->", "Open My Files ->"), func() {
			ui.categoryFilter = "all"
			ui.switchNav("local")
		})
		openExpBtn.Importance = widget.LowImportance

		recentGrid := container.NewGridWrap(fyne.NewSize(200, 92), cards...)
		homeBody.Objects = []fyne.CanvasObject{
			greeting,
			linkCard,
			syncBanner,
			container.NewBorder(nil, nil, ui.makeHeading(ui.tr("Truy cập gần đây", "Recent Items"), 14.5), openExpBtn),
			recentGrid,
		}
		homeBody.Refresh()
	}

	ui.refreshFns = append(ui.refreshFns, renderHome)
	return container.NewVScroll(homeBody)
}

type pathCrumb struct {
	Label string
	Path  string
}

func splitPathCrumbs(dir string) []pathCrumb {
	clean := filepath.Clean(dir)
	if clean == "" || clean == "." {
		return nil
	}
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	sep := string(filepath.Separator)
	var crumbs []pathCrumb
	if vol != "" {
		rootPath := vol + sep
		crumbs = append(crumbs, pathCrumb{Label: vol, Path: rootPath})
		rest = strings.TrimPrefix(rest, sep)
		cur := rootPath
		for _, part := range strings.Split(rest, sep) {
			if part == "" {
				continue
			}
			cur = filepath.Join(cur, part)
			crumbs = append(crumbs, pathCrumb{Label: part, Path: cur})
		}
		return crumbs
	}
	if strings.HasPrefix(clean, sep) {
		crumbs = append(crumbs, pathCrumb{Label: sep, Path: sep})
		rest = strings.TrimPrefix(rest, sep)
		cur := sep
		for _, part := range strings.Split(rest, sep) {
			if part == "" {
				continue
			}
			cur = filepath.Join(cur, part)
			crumbs = append(crumbs, pathCrumb{Label: part, Path: cur})
		}
		return crumbs
	}
	cur := ""
	for _, part := range strings.Split(clean, sep) {
		if part == "" {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		crumbs = append(crumbs, pathCrumb{Label: part, Path: cur})
	}
	return crumbs
}

func (ui *AppUI) buildLocalExplorerView() fyne.CanvasObject {
	var curDir, parentDir string
	var allItems []cloud.LocalEntry
	var filteredItems []cloud.LocalEntry
	var selectedPath string
	checked := map[string]bool{}
	var updateSelectionBar func()
	setChecked := func(path string, on bool) {
		if on {
			checked[path] = true
		} else {
			delete(checked, path)
		}
	}

	crumbRow := container.NewHBox()
	_, _, subtleBg, borderCol, _, _ := ui.paletteColors()
	addrBg := canvas.NewRectangle(subtleBg)
	addrBg.CornerRadius = 6
	addrBg.StrokeColor = borderCol
	addrBg.StrokeWidth = 1
	addrBar := container.NewStack(
		addrBg,
		container.New(layout.NewCustomPaddedLayout(2, 2, 8, 8), crumbRow),
	)
	var upBtn *widget.Button
	var loadDir func(target string)
	renderBreadcrumbs := func() {
		_, _, sBg, bCol, _, _ := ui.paletteColors()
		addrBg.FillColor = sBg
		addrBg.StrokeColor = bCol
		addrBg.Refresh()

		crumbs := splitPathCrumbs(curDir)
		if len(crumbs) > 5 {
			collapsed := make([]pathCrumb, 0, 6)
			collapsed = append(collapsed, crumbs[0])
			collapsed = append(collapsed, pathCrumb{Label: "…", Path: crumbs[len(crumbs)-5].Path})
			collapsed = append(collapsed, crumbs[len(crumbs)-4:]...)
			crumbs = collapsed
		}
		var objs []fyne.CanvasObject
		for i, c := range crumbs {
			if i > 0 {
				objs = append(objs, ui.makeMutedText("›", 12.5))
			}
			if i == len(crumbs)-1 {
				curLbl := widget.NewLabel(c.Label)
				curLbl.TextStyle = fyne.TextStyle{Bold: true}
				curLbl.Truncation = fyne.TextTruncateEllipsis
				objs = append(objs, curLbl)
			} else {
				target := c.Path
				btn := widget.NewButton(c.Label, func() {
					if loadDir != nil {
						loadDir(target)
					}
				})
				btn.Importance = widget.LowImportance
				objs = append(objs, btn)
			}
		}
		crumbRow.Objects = objs
		crumbRow.Refresh()
		if upBtn != nil {
			if parentDir == "" || parentDir == curDir {
				upBtn.Disable()
			} else {
				upBtn.Enable()
			}
		}
	}

	gridHolder := container.NewGridWrap(fyne.NewSize(200, 92))
	gridScroll := container.NewVScroll(gridHolder)

	var renderItems func()
	var listTable *widget.Table
	selectEntry := func(it cloud.LocalEntry) {
		selectedPath = it.Path
		ui.setSelectedItem(&InspectorItem{
			Kind:  "local",
			Title: it.Name,
			Local: &it,
		})
	}
	listTable = makeExplorerTable(
		[]tableColumn{
			{Header: ui.tr("Tên tệp", "Name"), Width: 330},
			{Header: ui.tr("Loại", "Type"), Width: 105},
			{Header: ui.tr("Kích thước", "Size"), Width: 110},
			{Header: ui.tr("Cập nhật", "Modified"), Width: 155},
		},
		func() int { return len(filteredItems) },
		func(row int) bool {
			if row < 0 || row >= len(filteredItems) {
				return false
			}
			return checked[filteredItems[row].Path]
		},
		func(row, col int, ico *widget.Icon, lbl *widget.Label) {
			if row < 0 || row >= len(filteredItems) {
				ico.Hide()
				lbl.SetText("")
				return
			}
			it := filteredItems[row]
			switch col {
			case 0:
				_, res := classifyLocalIcon(it.Name, it.IsDirectory)
				ico.SetResource(res)
				ico.Show()
				lbl.SetText(it.Name)
			case 1:
				if isEncryptedFileExt(it.Name, it.IsDirectory) {
					ico.SetResource(resLockIcon)
					ico.Show()
				} else {
					ico.Hide()
				}
				lbl.SetText(humanFileTypeLabel(it.Name, "", it.IsDirectory, ui.lang() == "vi"))
			case 2:
				ico.Hide()
				if it.IsDirectory {
					lbl.SetText("—")
				} else {
					lbl.SetText(formatBytesHuman(it.Size))
				}
			case 3:
				ico.Hide()
				lbl.SetText(formatTimestampShort(it.ModifiedTime))
			}
		},
		func(row int, isOn bool) {
			if row < 0 || row >= len(filteredItems) {
				return
			}
			setChecked(filteredItems[row].Path, isOn)
			if updateSelectionBar != nil {
				updateSelectionBar()
			}
		},
		func(row int) {
			if row < 0 || row >= len(filteredItems) {
				return
			}
			selectEntry(filteredItems[row])
		},
		func(row int) {
			if row < 0 || row >= len(filteredItems) {
				return
			}
			it := filteredItems[row]
			if it.IsDirectory && loadDir != nil {
				loadDir(it.Path)
				return
			}
			selectEntry(it)
		},
	)

	contentHolder := container.NewStack(listTable)

	renderItems = func() {
		filteredItems = nil
		ql := strings.ToLower(strings.TrimSpace(ui.searchQuery))
		for _, it := range allItems {
			if ql != "" && !strings.Contains(strings.ToLower(it.Name), ql) {
				continue
			}
			if !matchesCategoryFilter(it.Name, it.IsDirectory, ui.categoryFilter) {
				continue
			}
			filteredItems = append(filteredItems, it)
		}

		if ui.viewMode == "list" {
			listTable.Refresh()
			contentHolder.Objects = []fyne.CanvasObject{listTable}
		} else {
			var cards []fyne.CanvasObject
			for _, it := range filteredItems {
				itCopy := it
				tag, ico := classifyLocalIcon(itCopy.Name, itCopy.IsDirectory)
				meta := formatBytesHuman(itCopy.Size)
				if itCopy.IsDirectory {
					meta = ui.tr("Thư mục", "Folder")
				}
				cards = append(cards, ui.makeExplorerItemCard(explorerCardOpts{
					Title:     itCopy.Name,
					Meta:      meta,
					Tag:       tag,
					Icon:      ico,
					Encrypted: isEncryptedFileExt(itCopy.Name, itCopy.IsDirectory),
					Selected:  itCopy.Path == selectedPath,
					ShowCheck: true,
					Checked:   checked[itCopy.Path],
					OnCheck: func(isOn bool) {
						setChecked(itCopy.Path, isOn)
						if updateSelectionBar != nil {
							updateSelectionBar()
						}
					},
					OnTap: func() {
						selectEntry(itCopy)
						renderItems()
					},
					OnDoubleTap: func() {
						if itCopy.IsDirectory && loadDir != nil {
							loadDir(itCopy.Path)
						}
					},
				}))
			}
			gridHolder.Objects = cards
			gridHolder.Refresh()
			contentHolder.Objects = []fyne.CanvasObject{gridScroll}
		}
		contentHolder.Refresh()
	}

	loadDir = func(target string) {
		cp, pp, items, err := cloud.BrowseLocal(target)
		if err != nil {
			ui.notify(err.Error())
			return
		}
		if cp != curDir {
			clear(checked)
			selectedPath = ""
			listTable.UnselectAll()
			if curDir != "" && ui.selectedItem != nil && ui.selectedItem.Kind == "local" {
				ui.selectedItem = nil
				ui.inspectorOpen = false
				ui.layoutThreePane()
				ui.renderInspector()
			}
		} else {
			// Cùng thư mục (làm mới): giữ dấu chọn của các mục còn tồn tại.
			still := map[string]bool{}
			for _, it := range items {
				still[it.Path] = true
			}
			for p := range checked {
				if !still[p] {
					delete(checked, p)
				}
			}
		}
		curDir = cp
		parentDir = pp
		allItems = items
		renderBreadcrumbs()
		renderItems()
		if updateSelectionBar != nil {
			updateSelectionBar()
		}
	}
	ui.refreshLocal = loadDir
	ui.reloadLocal = func() { loadDir(curDir) }

	reloadBtn := widget.NewButtonWithIcon("", theme.ViewRefreshIcon(), func() { loadDir(curDir) })
	reloadBtn.Importance = widget.LowImportance

	upBtn = widget.NewButtonWithIcon("", theme.NavigateBackIcon(), func() {
		if parentDir != "" && parentDir != curDir {
			loadDir(parentDir)
		}
	})
	upBtn.Importance = widget.LowImportance
	homeBtn := widget.NewButtonWithIcon("", theme.HomeIcon(), func() { loadDir("") })
	homeBtn.Importance = widget.LowImportance

	loadDir("")

	encryptSelBtn := widget.NewButtonWithIcon(ui.tr("Mã hóa đã chọn", "Encrypt Selected"), theme.DocumentSaveIcon(), func() {
		var paths []string
		isSingleDir := false
		for _, it := range allItems { // giữ thứ tự như danh sách
			if checked[it.Path] {
				paths = append(paths, it.Path)
				isSingleDir = it.IsDirectory
			}
		}
		if len(paths) == 0 {
			ui.notify(ui.tr("Chưa chọn tệp nào", "No items selected"))
			return
		}
		ui.showEncryptConfigDialog(paths, len(paths) == 1 && isSingleDir)
	})

	selAllCheck := widget.NewCheck(ui.tr("Chọn tất cả", "Select all"), nil)
	applySelectAll := func(selectAll bool) {
		if selectAll {
			for _, it := range filteredItems {
				checked[it.Path] = true
			}
		} else {
			for _, it := range filteredItems {
				delete(checked, it.Path)
			}
		}
		renderItems()
		updateSelectionBar()
	}
	selAllCheck.OnChanged = applySelectAll

	updateSelectionBar = func() {
		visibleChecked := 0
		for _, it := range filteredItems {
			if checked[it.Path] {
				visibleChecked++
			}
		}
		totalChecked := len(checked)

		selAllCheck.OnChanged = nil
		switch {
		case len(filteredItems) > 0 && visibleChecked == len(filteredItems):
			selAllCheck.Checked = true
			selAllCheck.Partial = false
		case visibleChecked > 0:
			selAllCheck.Checked = false
			selAllCheck.Partial = true
		default:
			selAllCheck.Checked = false
			selAllCheck.Partial = false
		}
		if totalChecked > 0 {
			selAllCheck.Text = fmt.Sprintf(ui.tr("Chọn tất cả (%d)", "Select all (%d)"), totalChecked)
		} else {
			selAllCheck.Text = ui.tr("Chọn tất cả", "Select all")
		}
		selAllCheck.Refresh()
		selAllCheck.OnChanged = applySelectAll

		if totalChecked == 0 {
			encryptSelBtn.Disable()
			encryptSelBtn.Hide()
		} else {
			singleDir := false
			if totalChecked == 1 {
				for _, it := range allItems {
					if checked[it.Path] {
						singleDir = it.IsDirectory
						break
					}
				}
			}
			if totalChecked == 1 && !singleDir {
				encryptSelBtn.SetText(ui.tr("Mã hóa (1)", "Encrypt (1)"))
			} else {
				encryptSelBtn.SetText(fmt.Sprintf(ui.tr("Nén & Mã hóa (%d)", "Zip & Encrypt (%d)"), totalChecked))
			}
			encryptSelBtn.Importance = widget.HighImportance
			encryptSelBtn.Enable()
			encryptSelBtn.Show()
		}
		encryptSelBtn.Refresh()
	}
	updateSelectionBar()

	viewToggle, syncViewToggle := ui.makeViewModeToggle(renderItems)

	catOpts := []choice{
		{"all", ui.tr("Tất cả", "All")},
		{"encrypted", ui.tr("Đã mã hóa", "Encrypted")},
		{"docs", ui.tr("Tài liệu", "Documents")},
		{"media", ui.tr("Ảnh & media", "Media")},
		{"keys", ui.tr("Khóa PGP", "PGP keys")},
	}
	catFilter, catValue := newChoiceSelect(catOpts, ui.categoryFilter)
	catFilter.OnChanged = func(string) {
		ui.categoryFilter = catValue()
		renderItems()
		updateSelectionBar()
	}

	ui.refreshFns = append(ui.refreshFns, func() {
		if ui.categoryFilter != "" && catValue() != ui.categoryFilter {
			for _, o := range catOpts {
				if o.value == ui.categoryFilter {
					catFilter.SetSelected(o.label)
				}
			}
		}
		syncViewToggle()
		renderBreadcrumbs()
		renderItems()
		updateSelectionBar()
	})

	progressTitle := ui.makeHeading("", 12.5)
	progressDetail := ui.makeMutedText("", 11.5)
	progressPct := ui.makeMutedText("0%", 11.5)
	progressBar := widget.NewProgressBar()
	progressBar.Min = 0
	progressBar.Max = 1
	progressCard := ui.makeCard(container.NewVBox(
		container.NewBorder(nil, nil, progressTitle, progressPct),
		progressBar,
		progressDetail,
	), nil)
	progressCard.Hide()

	ui.setLocalProgress = func(active bool, title, detail string, ratio float64) {
		if !active {
			progressCard.Hide()
			return
		}
		if ratio < 0 {
			ratio = 0
		}
		if ratio > 1 {
			ratio = 1
		}
		progressTitle.Text = title
		progressTitle.Refresh()
		progressDetail.Text = detail
		progressDetail.Refresh()
		progressPct.Text = fmt.Sprintf("%d%%", int(ratio*100+0.5))
		progressPct.Refresh()
		progressBar.SetValue(ratio)
		progressCard.Show()
	}

	row1 := container.NewBorder(nil, nil,
		container.NewHBox(upBtn, homeBtn, reloadBtn),
		viewToggle,
		addrBar,
	)
	row2 := container.NewBorder(nil, nil,
		container.NewHBox(selAllCheck, encryptSelBtn),
		container.NewHBox(ui.makeMutedText(ui.tr("Lọc:", "Filter:"), 12), catFilter),
	)
	toolbar := container.NewVBox(row1, widget.NewSeparator(), row2, widget.NewSeparator(), progressCard)
	return container.NewBorder(toolbar, nil, nil, nil, contentHolder)
}

func (ui *AppUI) buildCloudProviderView(b cloud.StorageBackend) (func(), fyne.CanvasObject) {
	desc := b.Descriptor()
	provider := desc.ID

	clientEntry := widget.NewEntry()
	lbl := desc.ClientIDLabel
	if lbl == "" {
		lbl = ui.tr("Client ID", "Client ID")
	}
	clientEntry.SetPlaceHolder(lbl + " (OAuth Loopback)")
	tokenEntry := widget.NewPasswordEntry()
	tokenEntry.SetPlaceHolder(ui.tr("Hoặc dán Access Token...", "Or paste Access Token..."))
	statusText := ui.makeMutedText(ui.tr("Chưa kết nối", "Not connected"), 12)

	var entries []cloud.CloudFileEntry
	var visible []cloud.CloudFileEntry
	var selectedID string

	gridHolder := container.NewGridWrap(fyne.NewSize(200, 92))
	gridScroll := container.NewVScroll(gridHolder)

	emptyHint := container.NewCenter(ui.makeMutedText(
		fmt.Sprintf(ui.tr("Chưa có tệp nào hiển thị từ %s. Kết nối hoặc bấm Làm mới.", "No files loaded from %s yet. Connect or click Refresh."), desc.DisplayName),
		13,
	))

	table := makeDataTable(
		[]tableColumn{
			{Header: ui.tr("Tên tệp", "Name"), Width: 300},
			{Header: ui.tr("Loại", "Type"), Width: 95},
			{Header: ui.tr("Kích thước", "Size"), Width: 105},
			{Header: ui.tr("Cập nhật", "Modified"), Width: 155},
		},
		func() int { return len(visible) },
		func(row, col int, ico *widget.Icon, cellLbl *widget.Label) {
			e := visible[row]
			if col == 0 {
				_, res := classifyLocalIcon(e.Name, e.IsFolder)
				ico.SetResource(res)
				ico.Show()
			} else if col == 1 && isEncryptedFileExt(e.Name, e.IsFolder) {
				ico.SetResource(resLockIcon)
				ico.Show()
			} else {
				ico.Hide()
			}
			switch col {
			case 0:
				cellLbl.SetText(e.Name)
			case 1:
				cellLbl.SetText(humanFileTypeLabel(e.Name, e.MimeType, e.IsFolder, ui.lang() == "vi"))
			case 2:
				if e.IsFolder || e.Size == 0 {
					cellLbl.SetText("—")
				} else {
					cellLbl.SetText(formatBytesHuman(e.Size))
				}
			case 3:
				cellLbl.SetText(formatTimestampShort(e.ModifiedTime))
			}
		},
		func(row int) {
			if row < 0 || row >= len(visible) {
				return
			}
			ec := visible[row]
			selectedID = ec.ID
			ui.setSelectedItem(&InspectorItem{
				Kind:  "cloud",
				Title: ec.Name,
				Cloud: &ec,
			})
		},
	)

	contentHolder := container.NewStack(emptyHint)

	renderCloud := func() {
		ql := strings.ToLower(strings.TrimSpace(ui.searchQuery))
		visible = nil
		for _, e := range entries {
			if ql == "" || strings.Contains(strings.ToLower(e.Name), ql) {
				visible = append(visible, e)
			}
		}
		if len(visible) == 0 {
			contentHolder.Objects = []fyne.CanvasObject{emptyHint}
			contentHolder.Refresh()
			return
		}
		if ui.viewMode == "list" {
			table.Refresh()
			contentHolder.Objects = []fyne.CanvasObject{table}
		} else {
			var cards []fyne.CanvasObject
			for _, e := range visible {
				ec := e
				tag, ico := classifyLocalIcon(ec.Name, ec.IsFolder)
				cards = append(cards, ui.makeExplorerItemCard(explorerCardOpts{
					Title:     ec.Name,
					Meta:      formatBytesHuman(ec.Size),
					Tag:       tag,
					Icon:      ico,
					Encrypted: isEncryptedFileExt(ec.Name, ec.IsFolder),
					Selected:  ec.ID == selectedID,
					OnTap: func() {
						selectedID = ec.ID
						ui.setSelectedItem(&InspectorItem{
							Kind:  "cloud",
							Title: ec.Name,
							Cloud: &ec,
						})
					},
				}))
			}
			gridHolder.Objects = cards
			gridHolder.Refresh()
			contentHolder.Objects = []fyne.CanvasObject{gridScroll}
		}
		contentHolder.Refresh()
	}

	authInputsBox := container.NewVBox()
	disconnectBtn := widget.NewButton(ui.tr("Ngắt", "Disconnect"), nil)
	disconnectBtn.Importance = widget.LowImportance

	loadFiles := func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			return
		}
		auth := snap.CloudAuth.GetBackendAuth(provider)
		if auth.ClientID != "" && clientEntry.Text == "" {
			clientEntry.SetText(auth.ClientID)
		}
		if auth.AccessToken == "" && auth.Endpoint == "" {
			statusText.Text = ui.tr("Chưa kết nối", "Disconnected")
			statusText.Refresh()
			authInputsBox.Show()
			disconnectBtn.Hide()
			entries = nil
			renderCloud()
			return
		}
		statusText.Text = ui.tr("Đã kết nối (Token mã hóa trong Vault)", "Connected (Encrypted in Vault)")
		statusText.Refresh()
		authInputsBox.Hide()
		disconnectBtn.Show()

		list, err := b.List(context.Background(), auth, "", ui.searchQuery)
		if err != nil {
			ui.notify(err.Error())
			return
		}
		entries = list
		renderCloud()
	}

	oauthBtn := widget.NewButtonWithIcon(ui.tr("Kết nối OAuth", "Connect OAuth"), theme.LoginIcon(), func() {
		if strings.TrimSpace(clientEntry.Text) == "" {
			dialog.ShowInformation(desc.DisplayName, ui.tr("Vui lòng nhập "+lbl, "Enter "+lbl), ui.win)
			return
		}
		_ = ui.store.Update(func(d *vault.VaultData) error {
			cur := d.CloudAuth.GetBackendAuth(provider)
			cur.ClientID = strings.TrimSpace(clientEntry.Text)
			d.CloudAuth.SetBackendAuth(provider, cur)
			return nil
		})
		authURL, err := cloud.StartEphemeralOAuth(provider, strings.TrimSpace(clientEntry.Text), "", func(res cloud.OAuthTokenResult) {
			_ = ui.store.Update(func(d *vault.VaultData) error {
				cur := d.CloudAuth.GetBackendAuth(res.Provider)
				cur.AccessToken = res.AccessToken
				cur.RefreshToken = res.RefreshToken
				cur.ExpiresAt = res.ExpiresAt
				d.CloudAuth.SetBackendAuth(res.Provider, cur)
				return nil
			})
			fyne.Do(func() {
				ui.refreshAll()
				loadFiles()
				ui.notify(desc.DisplayName + " connected!")
			})
		})
		if err != nil {
			ui.showErr(err)
			return
		}
		cloud.OpenBrowserURL(authURL)
		ui.notify(ui.tr("Đang chờ đăng nhập OAuth trên trình duyệt...", "Waiting for OAuth sign-in in your browser..."))
	})
	oauthBtn.Importance = widget.HighImportance

	saveTokBtn := widget.NewButton(ui.tr("Lưu Token", "Save Token"), func() {
		tok := strings.TrimSpace(tokenEntry.Text)
		if tok == "" {
			return
		}
		_ = ui.store.Update(func(d *vault.VaultData) error {
			cur := d.CloudAuth.GetBackendAuth(provider)
			cur.AccessToken = tok
			d.CloudAuth.SetBackendAuth(provider, cur)
			return nil
		})
		tokenEntry.SetText("")
		ui.refreshAll()
		loadFiles()
	})

	disconnectBtn.OnTapped = func() {
		_ = ui.store.Update(func(d *vault.VaultData) error {
			cur := d.CloudAuth.GetBackendAuth(provider)
			cur.AccessToken = ""
			cur.RefreshToken = ""
			cur.Endpoint = ""
			d.CloudAuth.SetBackendAuth(provider, cur)
			return nil
		})
		entries = nil
		ui.refreshAll()
		loadFiles()
	}

	authInputsBox.Objects = []fyne.CanvasObject{
		container.NewGridWithColumns(2, clientEntry, tokenEntry),
		container.NewHBox(oauthBtn, saveTokBtn),
	}

	refreshBtn := widget.NewButtonWithIcon(ui.tr("Làm mới", "Refresh"), theme.ViewRefreshIcon(), loadFiles)
	refreshBtn.Importance = widget.LowImportance
	uploadBtn := widget.NewButtonWithIcon(ui.tr("Mã hóa & Upload", "Encrypt & Upload"), theme.UploadIcon(), func() {
		dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			_ = rc.Close()
			if _, statErr := os.Stat(rc.URI().Path()); statErr == nil {
				ui.showEncryptConfigDialog([]string{rc.URI().Path()}, false)
			}
		}, ui.win)
	})

	viewToggle, syncViewToggle := ui.makeViewModeToggle(renderCloud)

	topBar := container.NewVBox(
		container.NewBorder(
			nil, nil,
			container.NewHBox(ui.makeHeading(desc.DisplayName, 16), statusText),
			container.NewHBox(refreshBtn, uploadBtn, disconnectBtn, viewToggle),
		),
		authInputsBox,
		widget.NewSeparator(),
	)

	ui.refreshFns = append(ui.refreshFns, func() {
		syncViewToggle()
		if ui.activeNav == provider {
			loadFiles()
		}
	})

	return loadFiles, container.NewBorder(topBar, nil, nil, nil, contentHolder)
}
