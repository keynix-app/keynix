package fyneui

import (
	"context"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func (ui *AppUI) buildCloudProviderView(b cloud.StorageBackend) (func(), func(folderID, label string), fyne.CanvasObject) {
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

	type cloudCrumb struct {
		id    string
		label string
	}
	curFolder := ""
	if provider == "dropbox" {
		curFolder = "/"
	}
	folderStack := []cloudCrumb{}
	folderLbl := ui.makeMutedText(ui.tr("Thư mục: Gốc", "Folder: Root"), 12)

	var entries []cloud.CloudFileEntry
	var visible []cloud.CloudFileEntry
	var selectedID string
	var stealthEntry *cloud.CloudFileEntry

	stealthBannerLbl := ui.makeMutedText(ui.tr("Phát hiện Stealth Share (_keynix_index.pgp) trong thư mục này", "Stealth Share (_keynix_index.pgp) detected in this folder"), 12)
	var loadFiles func()
	var upBtn *widget.Button
	var topBar *fyne.Container
	openStealthBtn := widget.NewButtonWithIcon(ui.tr("Mở Stealth Share...", "Open Stealth Share..."), theme.VisibilityIcon(), func() {
		if stealthEntry == nil {
			return
		}
		se := *stealthEntry
		listSnapshot := append([]cloud.CloudFileEntry(nil), entries...)
		go func() {
			auth, aErr := ui.freshCloudAuth(context.Background(), provider)
			fyne.Do(func() {
				if aErr != nil {
					ui.showErr(aErr)
					return
				}
				ui.openStealthCloudPackage(b, auth, se, listSnapshot)
			})
		}()
	})
	stealthBanner := ui.makeCard(container.NewBorder(nil, nil, stealthBannerLbl, openStealthBtn), nil)
	stealthBanner.Hide()

	enterFolder := func(cf cloud.CloudFileEntry) {
		if !cf.IsFolder {
			return
		}
		folderStack = append(folderStack, cloudCrumb{id: curFolder, label: cf.Name})
		if provider == "dropbox" {
			curFolder = cf.Path
		} else {
			curFolder = cf.ID
		}
		if loadFiles != nil {
			loadFiles()
		}
	}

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
					OnDoubleTap: func() {
						if ec.IsFolder {
							enterFolder(ec)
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

	authInputsBox := container.NewVBox()
	disconnectBtn := widget.NewButton(ui.tr("Ngắt", "Disconnect"), nil)
	disconnectBtn.Importance = widget.LowImportance
	driveScopeSelect, driveScopeValue := newChoiceSelect([]choice{
		{"drive.file", ui.tr("Chỉ tệp do Keynix tạo (drive.file — Tối giản)", "Keynix files only (drive.file — Minimal)")},
		{"drive.readonly", ui.tr("Chỉ đọc toàn Drive & Shared with me (drive.readonly — Người nhận)", "Read-Only Drive & Shared with me (drive.readonly — Recipient)")},
		{"drive", ui.tr("Đầy đủ 2 chiều (drive — Cộng tác RW)", "Full Access (drive — 2-Way Sync)")},
	}, "drive.file")
	oneDriveScopeSelect, oneDriveScopeValue := newChoiceSelect([]choice{
		{"Files.ReadWrite", ui.tr("Cá nhân (Files.ReadWrite — Mặc định)", "Personal Drive (Files.ReadWrite — Default)")},
		{"Files.Read.All", ui.tr("Chỉ đọc & Shared with me (Files.Read.All — Người nhận)", "Read-Only + Shared with me (Files.Read.All — Recipient)")},
		{"Files.ReadWrite.All", ui.tr("Đầy đủ 2 chiều & Shared (Files.ReadWrite.All)", "Full Collaboration & Shared (Files.ReadWrite.All)")},
	}, "Files.ReadWrite")
	switch provider {
	case "google":
		oneDriveScopeSelect.Hide()
	case "onedrive":
		driveScopeSelect.Hide()
	default:
		driveScopeSelect.Hide()
		oneDriveScopeSelect.Hide()
	}

	updateFolderBar := func() {
		lblText := ui.tr("Thư mục: My Drive", "Folder: My Drive")
		if provider == "dropbox" {
			lblText = fmt.Sprintf("%s: %s", ui.tr("Thư mục", "Folder"), curFolder)
		} else if curFolder == "sharedWithMe" {
			lblText = ui.tr("Chế độ: Được chia sẻ với tôi (Shared with me)", "View: Shared with me")
		} else if len(folderStack) > 0 {
			var names []string
			for _, c := range folderStack {
				if c.label != "" {
					names = append(names, c.label)
				}
			}
			lblText = ui.tr("Thư mục: ", "Folder: ") + strings.Join(names, " › ")
		}
		folderLbl.Text = lblText
		folderLbl.Refresh()
		if upBtn != nil {
			if len(folderStack) == 0 {
				upBtn.Disable()
			} else {
				upBtn.Enable()
			}
		}
	}

	loadFiles = func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			return
		}
		auth := snap.CloudAuth.GetBackendAuth(provider)
		if auth.ClientID != "" && clientEntry.Text == "" {
			clientEntry.SetText(auth.ClientID)
		}
		if provider == "google" {
			if mode := auth.Extra["scope_mode"]; mode != "" {
				// preserve saved scope_mode hint if set
				_ = mode
			}
		}
		if auth.AccessToken == "" && auth.Endpoint == "" {
			statusText.Text = ui.tr("Chưa kết nối", "Disconnected")
			statusText.Refresh()
			authInputsBox.Show()
			disconnectBtn.Hide()
			stealthBanner.Hide()
			entries = nil
			renderCloud()
			return
		}
		statusText.Text = ui.tr("Đang đồng bộ...", "Syncing...")
		statusText.Refresh()
		authInputsBox.Hide()
		disconnectBtn.Show()
		updateFolderBar()
		searchQ := ui.searchQuery
		folderTarget := curFolder
		go func() {
			refreshed, rErr := ui.freshCloudAuth(context.Background(), provider)
			if rErr != nil {
				fyne.Do(func() {
					statusText.Text = ui.tr("Lỗi kết nối", "Connection Error")
					statusText.Refresh()
					ui.notify(rErr.Error())
				})
				return
			}
			list, lErr := b.List(context.Background(), refreshed, folderTarget, searchQ)
			fyne.Do(func() {
				if lErr != nil {
					statusText.Text = ui.tr("Lỗi đồng bộ", "Sync Error")
					statusText.Refresh()
					ui.notify(lErr.Error())
					return
				}
				statusText.Text = ui.tr("Đã kết nối (Token mã hóa trong Vault)", "Connected (Encrypted in Vault)")
				statusText.Refresh()
				entries = list
				stealthEntry = nil
				for i := range entries {
					if entries[i].Name == app.StealthIndexFilename || entries[i].Name == ".keynix-index.pgp" {
						stealthEntry = &entries[i]
						break
					}
				}
				if stealthEntry != nil {
					stealthBanner.Show()
				} else {
					stealthBanner.Hide()
				}
				if topBar != nil {
					topBar.Refresh()
				}
				renderCloud()
			})
		}()
	}

	oauthBtn := widget.NewButtonWithIcon(ui.tr("Kết nối OAuth", "Connect OAuth"), theme.LoginIcon(), func() {
		if strings.TrimSpace(clientEntry.Text) == "" {
			dialog.ShowInformation(desc.DisplayName, ui.tr("Vui lòng nhập "+lbl, "Enter "+lbl), ui.win)
			return
		}
		scopeMode := ""
		switch provider {
		case "google":
			scopeMode = driveScopeValue()
		case "onedrive":
			scopeMode = oneDriveScopeValue()
		}
		_ = ui.store.Update(func(d *vault.VaultData) error {
			cur := d.CloudAuth.GetBackendAuth(provider)
			cur.ClientID = strings.TrimSpace(clientEntry.Text)
			if scopeMode != "" {
				if cur.Extra == nil {
					cur.Extra = map[string]string{}
				}
				cur.Extra["scope_mode"] = scopeMode
			}
			d.CloudAuth.SetBackendAuth(provider, cur)
			return nil
		})
		_, err := cloud.StartEphemeralOAuthWithScope(provider, strings.TrimSpace(clientEntry.Text), "", scopeMode, func(res cloud.OAuthTokenResult) {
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
		msg := fmt.Sprintf(
			ui.tr("Ngắt kết nối %s và xóa token đăng nhập đã lưu khỏi vault?", "Disconnect %s and remove its saved tokens from your vault?"),
			desc.DisplayName,
		)
		ui.confirmDanger(ui.tr("Ngắt kết nối Cloud?", "Disconnect Cloud Account?"), msg, ui.tr("Ngắt kết nối", "Disconnect"), func() {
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
		})
	}

	authInputsBox.Objects = []fyne.CanvasObject{
		container.NewGridWithColumns(2, clientEntry, tokenEntry),
		driveScopeSelect,
		oneDriveScopeSelect,
		container.NewHBox(oauthBtn, saveTokBtn),
	}

	upBtn = widget.NewButtonWithIcon("", theme.NavigateBackIcon(), func() {
		if len(folderStack) == 0 {
			return
		}
		prev := folderStack[len(folderStack)-1]
		folderStack = folderStack[:len(folderStack)-1]
		curFolder = prev.id
		loadFiles()
	})
	upBtn.Importance = widget.LowImportance
	upBtn.Disable()

	myFilesBtn := widget.NewButton(ui.tr("My Drive / Gốc", "My Files"), func() {
		folderStack = nil
		if provider == "dropbox" {
			curFolder = "/"
		} else {
			curFolder = ""
		}
		loadFiles()
	})
	myFilesBtn.Importance = widget.LowImportance

	sharedBtn := widget.NewButton(ui.tr("Được chia sẻ với tôi", "Shared with me"), func() {
		folderStack = nil
		curFolder = "sharedWithMe"
		loadFiles()
	})
	sharedBtn.Importance = widget.LowImportance
	if provider != "google" && provider != "onedrive" {
		sharedBtn.Hide()
	}

	refreshBtn := widget.NewButtonWithIcon(ui.tr("Làm mới", "Refresh"), theme.ViewRefreshIcon(), loadFiles)
	refreshBtn.Importance = widget.LowImportance
	uploadBtn := widget.NewButtonWithIcon(ui.tr("Mã hóa & Upload", "Encrypt & Upload"), theme.UploadIcon(), func() {
		dialog.ShowFileOpen(func(rc fyne.URIReadCloser, err error) {
			if err != nil || rc == nil {
				return
			}
			_ = rc.Close()
			if _, statErr := app.CheckRegularFileLimited(rc.URI().Path(), pgp.MaxDecryptedSize); statErr == nil {
				ui.showEncryptConfigDialog([]string{rc.URI().Path()}, false)
			} else {
				ui.showErr(statErr)
			}
		}, ui.win)
	})

	viewToggle, syncViewToggle := ui.makeViewModeToggle(renderCloud)

	navRow := container.NewBorder(
		nil, nil,
		container.NewHBox(upBtn, myFilesBtn, sharedBtn),
		folderLbl,
	)

	topBar = container.NewVBox(
		container.NewBorder(
			nil, nil,
			container.NewHBox(ui.makeHeading(desc.DisplayName, 16), statusText),
			container.NewHBox(refreshBtn, uploadBtn, disconnectBtn, viewToggle),
		),
		navRow,
		authInputsBox,
		stealthBanner,
		widget.NewSeparator(),
	)

	ui.refreshFns = append(ui.refreshFns, func() {
		syncViewToggle()
		if ui.activeNav == provider {
			loadFiles()
		}
	})

	openFolderFn := func(folderID, label string) {
		if folderID == "" || folderID == "root" {
			folderStack = nil
			curFolder = ""
		} else {
			folderStack = append(folderStack, cloudCrumb{id: curFolder, label: label})
			curFolder = folderID
		}
		loadFiles()
	}

	return loadFiles, openFolderFn, container.NewBorder(topBar, nil, nil, nil, contentHolder)
}
