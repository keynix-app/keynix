package fyneui

import (
	"context"
	"fmt"
	"image/color"
	"os"
	"path/filepath"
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

func classifyLocalSwatch(name string, isDir bool) (tag string, swatch, tint color.Color, icon fyne.Resource) {
	if isDir {
		return "DIR", ColorSwatchAmber, ColorCatKeyTint, theme.FolderIcon()
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".pgp", ".gpg", ".asc", ".sig":
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), ColorSwatchLilac, ColorCatEncTint, theme.ConfirmIcon()
	case ".pdf", ".doc", ".docx", ".txt", ".md", ".json", ".csv":
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), ColorSwatchMint, ColorCatDocsTint, theme.DocumentIcon()
	case ".png", ".jpg", ".jpeg", ".mp4", ".zip":
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), ColorSwatchSky, ColorCatMediaTint, theme.FileImageIcon()
	default:
		if ext == "" {
			return "FILE", ColorSwatchSky, ColorCatMediaTint, theme.FileIcon()
		}
		return strings.ToUpper(strings.TrimPrefix(ext, ".")), ColorSwatchCoral, ColorCatKeyTint, theme.FileIcon()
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
			ui.makeMutedText(ui.tr("Tải tệp OpenPGP từ URL hoặc mở lại tệp gần đây", "Fetch OpenPGP artifacts from share links or resume recent files"), 12.5),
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
		connDetail := ui.tr("Kết nối bộ nhớ đám mây qua OAuth Loopback", "Connect cloud storage backends via RFC 8252 Loopback OAuth")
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
			swatch := ColorSwatchMint
			if mc.IsDirty {
				tag = ui.tr("ĐÃ SỬA", "EDITED")
				swatch = ColorSwatchCoral
			}
			cards = append(cards, ui.makeExplorerCard(mc.DecryptedName, mc.SourceType, tag, swatch, ColorCatEncTint, theme.DocumentIcon(), false, func() {
				ui.setSelectedItem(&InspectorItem{
					Kind:      "monitored",
					Title:     mc.DecryptedName,
					Monitored: &mc,
				})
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
			tag, swatch, acc, ico := classifyLocalSwatch(itCopy.Name, itCopy.IsDirectory)
			meta := formatBytesHuman(itCopy.Size)
			if itCopy.IsDirectory {
				meta = ui.tr("Thư mục", "Folder")
			}
			cards = append(cards, ui.makeExplorerCard(itCopy.Name, meta, tag, swatch, acc, ico, false, func() {
				ui.setSelectedItem(&InspectorItem{
					Kind:  "local",
					Title: itCopy.Name,
					Local: &itCopy,
				})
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

func (ui *AppUI) buildLocalExplorerView() fyne.CanvasObject {
	var curDir, parentDir string
	var allItems []cloud.LocalEntry
	var filteredItems []cloud.LocalEntry
	var selectedPath string

	pathLabel := widget.NewLabel("")
	pathLabel.TextStyle = fyne.TextStyle{Bold: true}
	pathLabel.Truncation = fyne.TextTruncateEllipsis

	gridHolder := container.NewGridWrap(fyne.NewSize(200, 92))
	gridScroll := container.NewVScroll(gridHolder)

	var loadDir func(target string)
	listTable := makeDataTable(
		[]tableColumn{
			{Header: ui.tr("Tên tệp", "Name"), Width: 300},
			{Header: ui.tr("Loại", "Type"), Width: 95},
			{Header: ui.tr("Kích thước", "Size"), Width: 110},
			{Header: ui.tr("Cập nhật", "Modified"), Width: 155},
		},
		func() int { return len(filteredItems) },
		func(row, col int, ico *widget.Icon, lbl *widget.Label) {
			it := filteredItems[row]
			if col == 0 {
				_, _, _, res := classifyLocalSwatch(it.Name, it.IsDirectory)
				ico.SetResource(res)
				ico.Show()
			} else {
				ico.Hide()
			}
			switch col {
			case 0:
				lbl.SetText(it.Name)
			case 1:
				lbl.SetText(humanFileTypeLabel(it.Name, "", it.IsDirectory, ui.lang() == "vi"))
			case 2:
				if it.IsDirectory {
					lbl.SetText("—")
				} else {
					lbl.SetText(formatBytesHuman(it.Size))
				}
			case 3:
				lbl.SetText(formatTimestampShort(it.ModifiedTime))
			}
		},
		func(row int) {
			if row < 0 || row >= len(filteredItems) {
				return
			}
			it := filteredItems[row]
			if it.IsDirectory && selectedPath == it.Path && loadDir != nil {
				loadDir(it.Path)
				return
			}
			selectedPath = it.Path
			ui.setSelectedItem(&InspectorItem{
				Kind:  "local",
				Title: it.Name,
				Local: &it,
			})
		},
	)

	contentHolder := container.NewStack(listTable)

	renderItems := func() {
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
				tag, swatch, acc, ico := classifyLocalSwatch(itCopy.Name, itCopy.IsDirectory)
				meta := formatBytesHuman(itCopy.Size)
				if itCopy.IsDirectory {
					meta = ui.tr("Thư mục", "Folder")
				}
				selected := itCopy.Path == selectedPath
				cards = append(cards, ui.makeExplorerCard(itCopy.Name, meta, tag, swatch, acc, ico, selected, func() {
					if itCopy.IsDirectory && selectedPath == itCopy.Path {
						ui.refreshLocal(itCopy.Path)
						return
					}
					selectedPath = itCopy.Path
					ui.setSelectedItem(&InspectorItem{
						Kind:  "local",
						Title: itCopy.Name,
						Local: &itCopy,
					})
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
		curDir = cp
		parentDir = pp
		allItems = items
		pathLabel.SetText(cp)
		renderItems()
	}
	ui.refreshLocal = loadDir
	loadDir("")

	upBtn := widget.NewButtonWithIcon(ui.tr("Lên", "Up"), theme.NavigateBackIcon(), func() {
		if parentDir != "" && parentDir != curDir {
			loadDir(parentDir)
		}
	})
	homeBtn := widget.NewButtonWithIcon(ui.tr("Thư mục Home", "Home"), theme.HomeIcon(), func() { loadDir("") })
	pickFileBtn := widget.NewButtonWithIcon(ui.tr("Chọn tệp", "Pick File"), theme.FileIcon(), func() {
		dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			_ = rc.Close()
			ui.addBatchPaths([]string{rc.URI().Path()})
		}, ui.win)
	})
	pickFolderBtn := widget.NewButtonWithIcon(ui.tr("Nén & Mã hóa Thư mục", "Zip & Encrypt Folder"), theme.FolderIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err != nil || lu == nil {
				return
			}
			ui.showEncryptConfigDialog([]string{lu.Path()}, true)
		}, ui.win)
	})

	listLbl, gridLbl := ui.tr("Danh sách", "List"), ui.tr("Lưới", "Grid")
	viewToggle := widget.NewRadioGroup([]string{listLbl, gridLbl}, func(s string) {
		if s == listLbl {
			ui.viewMode = "list"
		} else {
			ui.viewMode = "grid"
		}
		renderItems()
	})
	viewToggle.Horizontal = true
	if ui.viewMode == "grid" {
		viewToggle.SetSelected(gridLbl)
	} else {
		viewToggle.SetSelected(listLbl)
	}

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
	}

	ui.refreshFns = append(ui.refreshFns, func() {
		if ui.categoryFilter != "" && catValue() != ui.categoryFilter {
			for _, o := range catOpts {
				if o.value == ui.categoryFilter {
					catFilter.SetSelected(o.label)
				}
			}
		}
		renderItems()
	})

	row1 := container.NewBorder(nil, nil,
		container.NewHBox(upBtn, homeBtn),
		viewToggle,
		container.NewPadded(pathLabel),
	)
	row2 := container.NewBorder(nil, nil,
		container.NewHBox(ui.makeMutedText(ui.tr("Lọc:", "Filter:"), 12), catFilter),
		container.NewHBox(pickFileBtn, pickFolderBtn),
	)
	toolbar := container.NewVBox(row1, row2, widget.NewSeparator())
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
				_, _, _, res := classifyLocalSwatch(e.Name, e.IsFolder)
				ico.SetResource(res)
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
				tag, swatch, acc, ico := classifyLocalSwatch(ec.Name, ec.IsFolder)
				cards = append(cards, ui.makeExplorerCard(ec.Name, formatBytesHuman(ec.Size), tag, swatch, acc, ico, ec.ID == selectedID, func() {
					selectedID = ec.ID
					ui.setSelectedItem(&InspectorItem{
						Kind:  "cloud",
						Title: ec.Name,
						Cloud: &ec,
					})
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

	listLbl, gridLbl := ui.tr("Danh sách", "List"), ui.tr("Lưới", "Grid")
	viewToggle := widget.NewRadioGroup([]string{listLbl, gridLbl}, func(s string) {
		if s == listLbl {
			ui.viewMode = "list"
		} else {
			ui.viewMode = "grid"
		}
		renderCloud()
	})
	viewToggle.Horizontal = true
	if ui.viewMode == "grid" {
		viewToggle.SetSelected(gridLbl)
	} else {
		viewToggle.SetSelected(listLbl)
	}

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
		if ui.activeNav == provider {
			loadFiles()
		}
	})

	return loadFiles, container.NewBorder(topBar, nil, nil, nil, contentHolder)
}
