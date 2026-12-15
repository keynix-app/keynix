package fyneui

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/i18n"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/update"
	"github.com/keynix-app/keynix/internal/vault"
	"github.com/keynix-app/keynix/internal/version"
)

type AppUI struct {
	fyneApp        fyne.App
	win            fyne.Window
	store          *vault.Store
	appTheme       *KeynixTheme
	fallbackLang   string
	gateLangPicked bool // language changed on the unlock screen; saved after unlock
	curLang        string
	statusLabel    *widget.Label
	clipClearToken int64

	// 2/3-Pane Calm Desktop Shell State
	activeNav      string // home | local | gdrive | dropbox | monitored | notepad | keyring
	viewMode       string // grid | list
	categoryFilter string // all | encrypted | docs | media | keys
	searchQuery    string
	inspectorOpen  bool

	sidebarHost   *fyne.Container
	centerHost    *fyne.Container
	inspectorHost *fyne.Container
	bodySplit     *fyne.Container

	homeView      fyne.CanvasObject
	localView     fyne.CanvasObject
	cloudViews    map[string]fyne.CanvasObject
	monitoredView fyne.CanvasObject
	notepadView   fyne.CanvasObject
	keyringView   fyne.CanvasObject

	// Background tasks started once per unlocked session (key scan, update check).
	bgStarted  bool
	updateHost *fyne.Container
	updateInfo *update.Info

	selectedItem *InspectorItem
	batchQueue   []string
	refreshFns   []func()

	// Cross-view callbacks
	setNotepadContent func(text string, autoDecrypt bool)
	openMonitorEditor func(id string)
	triggerCloudLoad  func(provider string)
	refreshLocal      func(dir string)
	reloadLocal       func() // đọc lại thư mục đang mở trong Tệp của tôi
	setLocalProgress  func(active bool, title, detail string, ratio float64)
	progressGen       int64
}

func Run(store *vault.Store) {
	a := app.NewWithID("org.keynix.desktop")
	a.SetIcon(resAppIcon)
	st := &KeynixTheme{ForcedVariant: "system"}
	a.Settings().SetTheme(st)

	startLang := i18n.Detect()
	title := "Keynix — Secure Key & Encryption Manager"
	if startLang == "vi" {
		title = "Keynix — Trình quản lý khóa & mã hóa"
	}
	w := a.NewWindow(title)
	w.SetIcon(resAppIcon)
	w.Resize(fyne.NewSize(1280, 800))

	// One window per vault: a second window would keep its own copy of the vault in
	// memory and overwrite the first one's changes when saving.
	lock, err := store.AcquireInstanceLock()
	if err != nil {
		msg := err.Error()
		if errors.Is(err, vault.ErrAlreadyRunning) {
			msg = "Keynix is already running. Switch to the open Keynix window."
			if startLang == "vi" {
				msg = "Keynix đang chạy. Hãy dùng cửa sổ Keynix đang mở."
			}
		}
		w.Resize(fyne.NewSize(420, 160))
		d := dialog.NewInformation("Keynix", msg, w)
		d.SetOnClosed(a.Quit)
		w.SetContent(container.NewStack())
		d.Show()
		w.ShowAndRun()
		return
	}
	defer lock.Release()

	ui := &AppUI{
		fyneApp:        a,
		win:            w,
		store:          store,
		appTheme:       st,
		fallbackLang:   startLang,
		statusLabel:    widget.NewLabel("Argon2id + AES-256-GCM Vault"),
		activeNav:      "local",
		viewMode:       "list",
		categoryFilter: "all",
		inspectorOpen:  false,
	}

	w.SetOnDropped(func(_ fyne.Position, uris []fyne.URI) {
		if _, unlocked := ui.store.Status(); !unlocked {
			return
		}
		var paths []string
		for _, u := range uris {
			if p := u.Path(); p != "" {
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 {
			return
		}
		if raw, err := os.ReadFile(paths[0]); err == nil {
			art := pgp.DetectPgpArtifact(raw, paths[0])
			if art == "pgp-public-key" || art == "pgp-private-key" {
				count := 0
				for _, p := range paths {
					if data, rErr := os.ReadFile(p); rErr == nil {
						if parsed, pErr := pgp.ParseKeys(data, "file"); pErr == nil {
							_ = ui.store.UpsertKeys(parsed)
							count += len(parsed)
						}
					}
				}
				ui.refreshAll()
				ui.switchNav("keyring")
				ui.notify(fmt.Sprintf(ui.tr("Đã tự động nhập %d khóa PGP.", "Auto-imported %d PGP key(s)."), count))
				return
			}
			if art == "pgp-signed-message" {
				if ui.setNotepadContent != nil {
					ui.setNotepadContent(string(raw), true)
				}
				ui.switchNav("notepad")
				return
			}
		}
		ui.addBatchPaths(paths)
		ui.switchNav("local")
		ui.inspectorOpen = true
		ui.layoutThreePane()
		ui.renderInspector()
		ui.notify(fmt.Sprintf(ui.tr("Đã thêm %d file vào hàng đợi.", "Added %d item(s) to queue."), len(paths)))
	})

	// Any keyboard input counts as activity for the auto-lock timer.
	if dc, ok := w.Canvas().(desktop.Canvas); ok {
		dc.SetOnKeyDown(func(*fyne.KeyEvent) { ui.store.Touch() })
	}
	go ui.autoLockLoop()

	ui.showVaultGate()
	w.ShowAndRun()
}

// autoLockLoop locks the vault and returns to the unlock screen after the configured idle time.
func (ui *AppUI) autoLockLoop() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for now := range t.C {
		if !ui.store.ShouldAutoLock(now) {
			continue
		}
		fyne.Do(func() {
			if !ui.store.ShouldAutoLock(time.Now()) {
				return
			}
			ui.lockNow()
			ui.notify(ui.tr("Đã tự động khóa vì không hoạt động.", "Locked automatically after inactivity."))
		})
	}
}

// lockNow wipes the vault from memory, clears sensitive UI/clipboard state and shows the unlock screen.
func (ui *AppUI) lockNow() {
	ui.bgStarted = false
	ui.progressGen++
	if ui.clipClearToken != 0 {
		ui.win.Clipboard().SetContent("")
		ui.clipClearToken = 0
	}
	ui.selectedItem = nil
	ui.batchQueue = nil
	ui.inspectorOpen = false
	ui.searchQuery = ""
	ui.homeView = nil
	ui.localView = nil
	ui.cloudViews = nil
	ui.monitoredView = nil
	ui.notepadView = nil
	ui.keyringView = nil
	ui.refreshFns = nil
	ui.sidebarHost = nil
	ui.centerHost = nil
	ui.inspectorHost = nil
	ui.bodySplit = nil
	ui.setNotepadContent = nil
	ui.openMonitorEditor = nil
	ui.triggerCloudLoad = nil
	ui.refreshLocal = nil
	ui.reloadLocal = nil
	ui.setLocalProgress = nil
	ui.store.Lock()
	ui.showVaultGate()
}

func inspectorMatchesNav(item *InspectorItem, navID string) bool {
	if item == nil {
		return false
	}
	switch navID {
	case "local":
		return item.Kind == "local"
	case "keyring":
		return item.Kind == "key"
	case "monitored":
		return item.Kind == "monitored"
	case "home", "notepad":
		return false
	default:
		return item.Kind == "cloud" && item.Cloud != nil && item.Cloud.Provider == navID
	}
}

func (ui *AppUI) switchNav(navID string) {
	prevNav := ui.activeNav
	ui.activeNav = navID
	if navID != prevNav {
		if ui.selectedItem != nil && !inspectorMatchesNav(ui.selectedItem, navID) {
			ui.selectedItem = nil
			ui.inspectorOpen = false
			ui.layoutThreePane()
			ui.renderInspector()
		} else if ui.selectedItem == nil && ui.inspectorOpen && !(navID == "local" && len(ui.batchQueue) > 0) {
			ui.inspectorOpen = false
			ui.layoutThreePane()
		}
	}
	ui.renderSidebar()
	ui.renderCenter()
	if _, ok := cloud.GetBackend(navID); ok && ui.triggerCloudLoad != nil {
		ui.triggerCloudLoad(navID)
	}
}

func (ui *AppUI) refreshAll() {
	snap, err := ui.store.Snapshot()
	if err == nil && snap.Settings.Theme != "" && ui.appTheme.ForcedVariant != snap.Settings.Theme {
		ui.appTheme.ForcedVariant = snap.Settings.Theme
		ui.fyneApp.Settings().SetTheme(ui.appTheme)
	}
	for _, fn := range ui.refreshFns {
		fn()
	}
	ui.renderSidebar()
	ui.renderInspector()
}

func (ui *AppUI) showRecoveryUnlockDialog() {
	codeEntry := widget.NewEntry()
	codeEntry.SetPlaceHolder("KNX-XXXX-XXXX-XXXX-...")
	newPw1 := widget.NewPasswordEntry()
	newPw1.SetPlaceHolder(fmt.Sprintf(ui.tr("Tối thiểu %d ký tự...", "Minimum %d characters..."), vault.MinPasswordLen))
	newPw2 := widget.NewPasswordEntry()
	d := ui.newFormSheet(
		ui.tr("Khôi phục Keynix Vault", "Recover Keynix Vault"),
		ui.tr("Khôi phục & Đặt mật khẩu mới", "Recover & Set New Password"),
		ui.tr("Hủy", "Cancel"),
		[]*widget.FormItem{
			widget.NewFormItem(ui.tr("Mã khôi phục (KNX-...)", "Recovery Key"), codeEntry),
			widget.NewFormItem(ui.tr("Mật khẩu chính mới", "New Master Password"), newPw1),
			widget.NewFormItem(ui.tr("Nhập lại mật khẩu mới", "Confirm Password"), newPw2),
		},
		func(ok bool) {
			if !ok {
				return
			}
			if newPw1.Text != newPw2.Text {
				ui.showErr(errors.New(ui.tr("Mật khẩu mới không khớp", "Passwords do not match")))
				return
			}
			if err := ui.store.UnlockWithRecoveryKey(codeEntry.Text, newPw1.Text); err != nil {
				ui.showErr(err)
				return
			}
			ui.showMainWorkspace()
		})
	d.Resize(fyne.NewSize(520, 260))
	d.Show()
}

func (ui *AppUI) showMainWorkspace() {
	ui.win.SetPadded(true) // the unlock screen turns window padding off
	ui.syncLang()
	ui.store.Touch()
	if snap, err := ui.store.Snapshot(); err == nil && snap.Settings.Theme != "" && snap.Settings.Theme != "system" {
		ui.appTheme.ForcedVariant = snap.Settings.Theme
		ui.fyneApp.Settings().SetTheme(ui.appTheme)
	}
	ui.refreshFns = nil
	if ui.activeNav == "" {
		ui.activeNav = "local"
	}
	if ui.viewMode == "" {
		ui.viewMode = "list"
	}

	ui.buildExplorerViews()
	ui.monitoredView = ui.buildMonitoredView()
	ui.notepadView = ui.buildNotepadTab()
	ui.keyringView = ui.buildKeyringTab()

	ui.sidebarHost = container.NewStack()
	ui.centerHost = container.NewStack()
	ui.inspectorHost = container.NewStack()

	// Top header bar
	brandImg := canvas.NewImageFromResource(resAppIcon)
	brandImg.FillMode = canvas.ImageFillContain
	brandImg.SetMinSize(fyne.NewSize(26, 26))
	brandTitle := ui.makeHeading("Keynix", 15.5)

	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder(ui.tr("Tìm kiếm nhanh (tên file, email, Key ID)...", "Quick search (file, email, Key ID)..."))
	searchEntry.SetText(ui.searchQuery)
	searchEntry.OnChanged = func(q string) {
		ui.searchQuery = q
		for _, fn := range ui.refreshFns {
			fn()
		}
	}
	searchEntry.OnSubmitted = func(_ string) {
		ui.showQuickSearchDialog()
	}

	newToolBtn := func(lbl string, ico fyne.Resource, act func()) *widget.Button {
		b := widget.NewButtonWithIcon(lbl, ico, act)
		b.Importance = widget.LowImportance
		return b
	}

	clipBtn := newToolBtn(ui.tr("Dán Clipboard", "Paste"), theme.ContentPasteIcon(), func() {
		clip := strings.TrimSpace(ui.win.Clipboard().Content())
		if clip == "" {
			ui.notify(ui.tr("Clipboard đang trống.", "Clipboard is empty."))
			return
		}
		if strings.Contains(clip, "-----BEGIN PGP PUBLIC KEY BLOCK-----") || strings.Contains(clip, "-----BEGIN PGP PRIVATE KEY BLOCK-----") {
			parsed, err := pgp.ParseKeys([]byte(clip), "clipboard")
			if err != nil {
				ui.showErr(err)
				return
			}
			_ = ui.store.UpsertKeys(parsed)
			ui.refreshAll()
			ui.switchNav("keyring")
			ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ Clipboard.", "Imported %d key(s) from Clipboard."), len(parsed)))
			return
		}
		if ui.setNotepadContent != nil {
			ui.setNotepadContent(clip, true)
		}
		ui.switchNav("notepad")
	})

	inspectorBtn := newToolBtn(ui.tr("Chi tiết", "Inspector"), theme.InfoIcon(), func() {
		ui.inspectorOpen = !ui.inspectorOpen
		ui.layoutThreePane()
	})
	historyBtn := newToolBtn("", theme.HistoryIcon(), func() { ui.showHistoryDialog() })
	settingsBtn := newToolBtn("", theme.SettingsIcon(), func() { ui.showSettingsDialog() })
	lockBtn := newToolBtn(ui.tr("Khóa", "Lock"), theme.LogoutIcon(), ui.lockNow)

	ui.updateHost = container.NewStack()
	ui.renderUpdateButton()
	rightTools := container.NewHBox(ui.updateHost, clipBtn, inspectorBtn, historyBtn, settingsBtn, lockBtn)
	topbar := container.NewBorder(
		nil, nil,
		container.NewHBox(brandImg, brandTitle),
		rightTools,
		container.NewPadded(searchEntry),
	)

	ui.bodySplit = container.NewStack()
	ui.renderSidebar()
	ui.renderCenter()
	ui.renderInspector()
	ui.layoutThreePane()

	root := container.NewBorder(
		container.NewVBox(container.NewPadded(topbar), widget.NewSeparator()),
		container.NewVBox(widget.NewSeparator(), container.NewPadded(ui.statusLabel)),
		nil, nil,
		ui.bodySplit,
	)

	ui.win.SetContent(root)
	ui.refreshAll()
	ui.startBackgroundTasks()
}

func (ui *AppUI) layoutThreePane() {
	if ui.bodySplit == nil {
		return
	}
	var rightObj fyne.CanvasObject
	if ui.inspectorOpen {
		rightObj = container.NewBorder(nil, nil, widget.NewSeparator(), nil, ui.inspectorHost)
	}
	layout := container.NewBorder(
		nil, nil,
		container.NewBorder(nil, nil, nil, widget.NewSeparator(), ui.sidebarHost),
		rightObj,
		ui.centerHost,
	)
	ui.bodySplit.Objects = []fyne.CanvasObject{layout}
	ui.bodySplit.Refresh()
}

func (ui *AppUI) renderSidebar() {
	if ui.sidebarHost == nil {
		return
	}
	snap, _ := ui.store.Snapshot()
	monCount := ""
	if len(snap.Monitored) > 0 {
		monCount = fmt.Sprintf("%d", len(snap.Monitored))
	}
	keyCount := ""
	if len(snap.Keyring) > 0 {
		keyCount = fmt.Sprintf("%d", len(snap.Keyring))
	}

	cta := makePrimaryCTA(ui.tr("Mã hóa mới", "New Encrypt"), theme.ContentAddIcon(), func() {
		ui.showEncryptPickerDialog()
	})

	navItems := []fyne.CanvasObject{
		ui.makeMutedText(ui.tr("LƯU TRỮ TỆP", "CLOUD & DRIVE"), 10.5),
		ui.makeNavButton("local", ui.tr("Tệp của tôi", "My Files"), theme.FolderOpenIcon(), ""),
		ui.makeNavButton("home", ui.tr("Gần đây & Link", "Recents & Link"), theme.HistoryIcon(), ""),
	}
	for _, b := range cloud.ListBackends() {
		d := b.Descriptor()
		navItems = append(navItems, ui.makeNavButton(d.ID, d.DisplayName, theme.DownloadIcon(), ""))
	}
	navItems = append(navItems,
		widget.NewSeparator(),
		ui.makeMutedText("OPENPGP", 10.5),
		ui.makeNavButton("monitored", ui.tr("Đồng bộ Sync", "Synced Items"), theme.ViewRefreshIcon(), monCount),
		ui.makeNavButton("notepad", ui.tr("Notepad & Ký", "Notepad"), theme.DocumentCreateIcon(), ""),
		ui.makeNavButton("keyring", ui.tr("Kho Khóa", "Keyring"), theme.AccountIcon(), keyCount),
	)
	navList := container.NewVBox(navItems...)

	var payloadBytes int64
	for _, m := range snap.Monitored {
		payloadBytes += int64(len(m.ContentBytesBase64) * 3 / 4)
	}
	ratio := float64(payloadBytes) / float64(50*1024*1024)

	cloudSummary := ui.tr("Offline Mode", "Offline Mode")
	if conns := snap.CloudAuth.ConnectedProviders(); len(conns) > 0 {
		cloudSummary = fmt.Sprintf("%d Cloud Sync", len(conns))
	}

	footerCard := container.NewVBox(
		widget.NewSeparator(),
		ui.makeHeading(ui.tr("Vault Argon2id", "Argon2id Vault"), 12.5),
		ui.makeMutedText(fmt.Sprintf("%d %s • %s", len(snap.Keyring), ui.tr("khóa", "keys"), cloudSummary), 11),
		ui.makeSlimProgressBar(ratio),
	)

	sideBgCol := ColorLightSidebar
	if ui.currentIsDark() {
		sideBgCol = ColorDarkSidebar
	}
	sideBg := canvas.NewRectangle(sideBgCol)
	minW := canvas.NewRectangle(nil)
	minW.SetMinSize(fyne.NewSize(218, 0))

	content := container.NewBorder(
		container.NewVBox(cta),
		footerCard,
		nil, nil,
		container.NewVScroll(navList),
	)
	ui.sidebarHost.Objects = []fyne.CanvasObject{container.NewStack(minW, sideBg, container.NewPadded(content))}
	ui.sidebarHost.Refresh()
}

func (ui *AppUI) renderCenter() {
	if ui.centerHost == nil {
		return
	}
	var target fyne.CanvasObject
	if cv, ok := ui.cloudViews[ui.activeNav]; ok {
		target = cv
	} else {
		switch ui.activeNav {
		case "local":
			target = ui.localView
		case "monitored":
			target = ui.monitoredView
		case "notepad":
			target = ui.notepadView
		case "keyring":
			target = ui.keyringView
		default:
			target = ui.homeView
		}
	}
	if target != nil {
		ui.centerHost.Objects = []fyne.CanvasObject{container.New(layout.NewCustomPaddedLayout(paneInset, paneInset, paneInset+4, paneInset+4), target)}
		ui.centerHost.Refresh()
	}
}

func (ui *AppUI) showQuickSearchDialog() {
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder(ui.tr("Tìm theo tên, email, Key ID hoặc tên file...", "Search name, email, Key ID, or file..."))
	searchEntry.SetText(ui.searchQuery)

	type hit struct {
		label string
		act   func()
	}
	var hits []hit
	filterHits := func(q string) {
		hits = nil
		ql := strings.ToLower(strings.TrimSpace(q))
		for _, k := range snap.Keyring {
			if ql == "" ||
				strings.Contains(strings.ToLower(k.Alias), ql) ||
				strings.Contains(strings.ToLower(k.PrimaryUserID), ql) ||
				strings.Contains(strings.ToLower(strings.Join(k.Tags, " ")), ql) ||
				strings.Contains(strings.ToLower(k.ID), ql) {
				kc := k
				hits = append(hits, hit{
					label: fmt.Sprintf("[%s %s] %s", ui.tr("Khóa", "Key"), kc.ID, keyDisplayName(kc)),
					act: func() {
						ui.selectKeyInspector(kc)
						ui.switchNav("keyring")
					},
				})
			}
		}
		for _, m := range snap.Monitored {
			if ql == "" || strings.Contains(strings.ToLower(m.DecryptedName), ql) || strings.Contains(strings.ToLower(m.SourceName), ql) {
				id := m.ID
				hits = append(hits, hit{
					label: fmt.Sprintf("[%s] %s (%s)", ui.tr("Đồng bộ", "Sync"), m.DecryptedName, m.SourceType),
					act: func() {
						ui.switchNav("monitored")
						if ui.openMonitorEditor != nil {
							ui.openMonitorEditor(id)
						}
					},
				})
			}
		}
	}
	filterHits(ui.searchQuery)

	list := widget.NewList(
		func() int { return len(hits) },
		func() fyne.CanvasObject { return widget.NewLabel("item") },
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			obj.(*widget.Label).SetText(hits[id].label)
		},
	)
	var d dialog.Dialog
	list.OnSelected = func(id widget.ListItemID) {
		if id < len(hits) {
			hits[id].act()
			if d != nil {
				d.Hide()
			}
		}
	}
	searchEntry.OnChanged = func(s string) {
		filterHits(s)
		list.Refresh()
	}

	content := container.NewBorder(searchEntry, nil, nil, nil, list)
	d = ui.newSheet(ui.tr("Tìm kiếm nhanh", "Quick Search"), content, ui.tr("Đóng", "Close"))
	d.Resize(fyne.NewSize(560, 400))
	d.Show()
}

func (ui *AppUI) showHistoryDialog() {
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	list := widget.NewList(
		func() int { return len(snap.History) },
		func() fyne.CanvasObject { return widget.NewLabel("row") },
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			h := snap.History[id]
			ts := h.Timestamp
			if len(ts) >= 19 {
				ts = ts[:19]
			}
			obj.(*widget.Label).SetText(fmt.Sprintf("[%s] %s — %s (%s) %s", ui.historyStatus(h.Status), ui.historyAction(h.Action), h.Target, ts, h.Details))
		},
	)
	clearBtn := widget.NewButton(ui.tr("Xóa lịch sử", "Clear History"), func() {
		_ = ui.store.Update(func(d *vault.VaultData) error {
			d.History = []vault.HistoryEntry{}
			return nil
		})
		snap.History = nil
		list.Refresh()
	})
	content := container.NewBorder(nil, clearBtn, nil, nil, list)
	d := ui.newSheet(ui.tr("Lịch sử thao tác", "Operation History"), content, ui.tr("Đóng", "Close"))
	d.Resize(fyne.NewSize(720, 420))
	d.Show()
}

// choice pairs a stored setting value with its translated label for a Select.
type choice struct{ value, label string }

func newChoiceSelect(opts []choice, current string) (*widget.Select, func() string) {
	labels := make([]string, len(opts))
	for i, o := range opts {
		labels[i] = o.label
	}
	sel := widget.NewSelect(labels, nil)
	for _, o := range opts {
		if o.value == current {
			sel.SetSelected(o.label)
		}
	}
	if sel.Selected == "" && len(opts) > 0 {
		sel.SetSelected(opts[0].label)
	}
	return sel, func() string {
		for _, o := range opts {
			if o.label == sel.Selected {
				return o.value
			}
		}
		return opts[0].value
	}
}

func (ui *AppUI) showSettingsDialog() {
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	s := snap.Settings

	themeSelect, themeValue := newChoiceSelect([]choice{
		{"system", ui.tr("Theo hệ thống", "System")},
		{"light", ui.tr("Sáng", "Light")},
		{"dark", ui.tr("Tối", "Dark")},
	}, s.Theme)

	var langOpts []choice
	for _, code := range i18n.Supported {
		langOpts = append(langOpts, choice{code, i18n.DisplayName(code)})
	}
	langSelect, langValue := newChoiceSelect(langOpts, ui.lang())

	off := ui.tr("Tắt", "Off")
	minutes := func(n int) string { return fmt.Sprintf(ui.tr("%d phút", "%d min"), n) }
	seconds := func(n int) string { return fmt.Sprintf(ui.tr("%d giây", "%d sec"), n) }

	cacheSelect, cacheValue := newChoiceSelect([]choice{
		{"0", off}, {"5", minutes(5)}, {"15", minutes(15)}, {"60", minutes(60)},
	}, fmt.Sprint(s.PassphraseCacheMinutes))
	clipSelect, clipValue := newChoiceSelect([]choice{
		{"0", off}, {"30", seconds(30)}, {"45", seconds(45)}, {"90", seconds(90)},
	}, fmt.Sprint(s.ClipboardClearSeconds))
	lockSelect, lockValue := newChoiceSelect([]choice{
		{"5", minutes(5)}, {"10", minutes(10)}, {"30", minutes(30)}, {"60", minutes(60)}, {"-1", off},
	}, fmt.Sprint(s.AutoLockMinutes))

	armorCheck := widget.NewCheck(ui.tr("Mặc định xuất ASCII Armor (.asc)", "Default ASCII Armor (.asc)"), nil)
	armorCheck.SetChecked(s.DefaultArmorOutput)

	compCheck := widget.NewCheck(ui.tr("Nén dữ liệu (Zlib)", "Compress before encrypting (Zlib)"), nil)
	compCheck.SetChecked(s.DefaultCompress)

	autoUpdateCheck := widget.NewCheck(ui.tr("Tự kiểm tra cập nhật", "Check for updates automatically"), nil)
	autoUpdateCheck.SetChecked(!s.DisableUpdateCheck)
	checkNowBtn := widget.NewButtonWithIcon(ui.tr("Kiểm tra ngay", "Check now"), theme.ViewRefreshIcon(), func() {
		go ui.runUpdateCheck(true)
	})
	versionRow := container.NewHBox(widget.NewLabelWithStyle(version.String(), fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), checkNowBtn)

	hwEnabled, hwLabel, hasRecovery := ui.store.RequiresHardwareKey()

	curPw := widget.NewPasswordEntry()
	newPw1 := widget.NewPasswordEntry()
	newPw1.SetPlaceHolder(fmt.Sprintf(ui.tr("Tối thiểu %d ký tự...", "Minimum %d characters..."), vault.MinPasswordLen))
	newPw2 := widget.NewPasswordEntry()

	changePwBtn := widget.NewButton(ui.tr("Đổi mật khẩu chính", "Change Master Password"), func() {
		if newPw1.Text != newPw2.Text {
			ui.showErr(errors.New(ui.tr("Mật khẩu mới không khớp", "New passwords do not match")))
			return
		}
		if err := ui.store.ChangeMasterPassword(curPw.Text, newPw1.Text); err != nil {
			ui.showErr(err)
			return
		}
		curPw.SetText("")
		newPw1.SetText("")
		newPw2.SetText("")
		ui.notify(ui.tr("Đã cập nhật mật khẩu chính.", "Master Password updated."))
	})
	if hwEnabled {
		changePwBtn.Disable()
	}

	// Hardware 2FA (FIDO2 hmac-secret) controls
	hwStateStr := ui.tr("Chưa bật — chỉ dùng mật khẩu chính", "Disabled — Master Password only")
	if hwEnabled {
		rec := ui.tr("không", "no")
		if hasRecovery {
			rec = ui.tr("có", "yes")
		}
		hwStateStr = fmt.Sprintf(ui.tr("Đang bật 2FA: %s (Mã khôi phục: %s)", "2FA active: %s (Recovery Key: %s)"), hwLabel, rec)
	}
	hwStatusLbl := widget.NewLabel(hwStateStr)
	hwStatusLbl.Wrapping = fyne.TextWrapWord

	var detectedDevs []hwkey.DeviceInfo
	devSelect := widget.NewSelect(nil, nil)
	devSelect.PlaceHolder = ui.tr("(Chọn thiết bị)", "(Select device)")
	fidoPinEntry := widget.NewPasswordEntry()
	fidoPinEntry.SetPlaceHolder(ui.tr("PIN của Security Key (nếu có đặt)...", "Security Key PIN (if set)..."))
	hwMasterPwEntry := widget.NewPasswordEntry()
	hwMasterPwEntry.SetPlaceHolder(ui.tr("Mật khẩu chính hiện tại để xác nhận...", "Current Master Password to authorize..."))

	selectedDevPath := func() string {
		if i := devSelect.SelectedIndex(); i >= 0 && i < len(detectedDevs) {
			return detectedDevs[i].Path
		}
		return ""
	}

	scanBtn := widget.NewButtonWithIcon(ui.tr("Quét USB Security Key", "Scan USB FIDO2 Keys"), theme.SearchIcon(), func() {
		devs, sErr := hwkey.EnumerateDevices()
		if sErr != nil {
			ui.showErr(sErr)
			return
		}
		detectedDevs = devs
		var opts []string
		for _, dev := range devs {
			capStr := ui.tr("không hỗ trợ hmac-secret", "no hmac-secret")
			if dev.SupportsHMACSecret {
				capStr = ui.tr("hỗ trợ hmac-secret", "hmac-secret OK")
			}
			opts = append(opts, fmt.Sprintf("%s (%s)", dev.DisplayName(), capStr))
		}
		if len(opts) == 0 {
			hwStatusLbl.SetText(ui.tr("Không tìm thấy khóa FIDO2 USB. Cắm YubiKey/Nitrokey rồi quét lại.", "No USB FIDO2 key detected. Plug a key in and rescan."))
			devSelect.Options = nil
			devSelect.ClearSelected()
			return
		}
		devSelect.Options = opts
		devSelect.SetSelected(opts[0])
		hwStatusLbl.SetText(fmt.Sprintf(ui.tr("Tìm thấy %d thiết bị FIDO2 USB.", "Found %d USB FIDO2 key(s)."), len(opts)))
	})

	var enableHwBtn, disableHwBtn *widget.Button
	setBusy := func(busy bool) {
		for _, b := range []*widget.Button{enableHwBtn, disableHwBtn, scanBtn} {
			if busy {
				b.Disable()
			} else {
				b.Enable()
			}
		}
		if !busy {
			if hwEnabled {
				enableHwBtn.Disable()
			} else {
				disableHwBtn.Disable()
			}
		}
	}

	enableHwBtn = widget.NewButtonWithIcon(ui.tr("Bật FIDO2 2FA + tạo Mã khôi phục", "Enable FIDO2 2FA + Recovery Key"), theme.ConfirmIcon(), func() {
		if hwMasterPwEntry.Text == "" {
			ui.showErr(errors.New(ui.tr("Nhập mật khẩu chính hiện tại để xác nhận", "Enter your current Master Password to authorize")))
			return
		}
		devPath := selectedDevPath()
		pw := hwMasterPwEntry.Text
		pin := fidoPinEntry.Text
		hwStatusLbl.SetText(ui.tr("Đang đăng ký — hãy chạm vào Security Key...", "Enrolling — please touch your Security Key..."))
		setBusy(true)
		go func() {
			enrolled, eErr := hwkey.EnrollHMACSecret(devPath, hwkey.DefaultRPID, "Keynix Vault", pin)
			var recCode string
			if eErr == nil {
				recCode, eErr = ui.store.EnableHardware2FA(pw, enrolled)
			}
			fyne.Do(func() {
				if eErr != nil {
					setBusy(false)
					hwStatusLbl.SetText(i18n.LocalizeError(eErr, ui.lang()))
					ui.showErr(eErr)
					return
				}
				hwEnabled = true
				setBusy(false)
				changePwBtn.Disable()
				hwMasterPwEntry.SetText("")
				fidoPinEntry.SetText("")
				hwStatusLbl.SetText(ui.tr("Đã bật FIDO2 2FA.", "FIDO2 2FA enabled."))
				ui.showRecoveryKeySheet(recCode, nil)
			})
		}()
	})
	enableHwBtn.Importance = widget.HighImportance

	disableHwBtn = widget.NewButton(ui.tr("Tắt FIDO2 2FA", "Disable FIDO2 2FA"), func() {
		if hwMasterPwEntry.Text == "" {
			ui.showErr(errors.New(ui.tr("Nhập mật khẩu chính hiện tại để xác nhận", "Enter your current Master Password to authorize")))
			return
		}
		pw := hwMasterPwEntry.Text
		pin := fidoPinEntry.Text
		devPath := selectedDevPath()
		hwStatusLbl.SetText(ui.tr("Xác nhận — hãy chạm vào Security Key đã đăng ký...", "Confirming — please touch your registered Security Key..."))
		setBusy(true)
		go func() {
			dErr := ui.store.DisableHardware2FA(pw, pin, devPath)
			fyne.Do(func() {
				if dErr != nil {
					setBusy(false)
					hwStatusLbl.SetText(i18n.LocalizeError(dErr, ui.lang()))
					ui.showErr(dErr)
					return
				}
				hwEnabled = false
				setBusy(false)
				changePwBtn.Enable()
				hwMasterPwEntry.SetText("")
				fidoPinEntry.SetText("")
				hwStatusLbl.SetText(ui.tr("Đã tắt FIDO2 2FA. Mã khôi phục cũ không còn hiệu lực.", "FIDO2 2FA disabled. The old Recovery Key no longer works."))
			})
		}()
	})
	setBusy(false)

	// Settings are split into tabs so nothing needs scrolling and related options
	// sit together: General, Encryption, Security.
	tabPad := func(o fyne.CanvasObject) fyne.CanvasObject {
		return container.New(layout.NewCustomPaddedLayout(sheetGap, 0, 0, 0), o)
	}

	general := widget.NewForm(
		widget.NewFormItem(ui.tr("Giao diện", "Theme"), themeSelect),
		widget.NewFormItem(ui.tr("Ngôn ngữ", "Language"), langSelect),
		widget.NewFormItem(ui.tr("Phiên bản", "Version"), versionRow),
		widget.NewFormItem("", autoUpdateCheck),
	)

	crypto := widget.NewForm(
		widget.NewFormItem(ui.tr("Lưu tạm passphrase", "Cache passphrase"), cacheSelect),
		widget.NewFormItem(ui.tr("Tự xóa Clipboard", "Auto-clear clipboard"), clipSelect),
		widget.NewFormItem(ui.tr("Mặc định", "Defaults"), container.NewVBox(armorCheck, compCheck)),
	)

	pwForm := widget.NewForm(
		widget.NewFormItem(ui.tr("Mật khẩu hiện tại", "Current password"), curPw),
		widget.NewFormItem(ui.tr("Mật khẩu mới", "New password"), newPw1),
		widget.NewFormItem(ui.tr("Nhập lại", "Confirm"), newPw2),
		widget.NewFormItem("", container.NewHBox(changePwBtn)),
	)
	hwBox := container.NewVBox(
		hwStatusLbl,
		container.NewBorder(nil, nil, nil, scanBtn, devSelect),
		hwMasterPwEntry,
		fidoPinEntry,
		container.NewHBox(enableHwBtn, disableHwBtn),
	)
	security := container.NewVBox(
		widget.NewForm(widget.NewFormItem(ui.tr("Tự khóa khi không dùng", "Auto-lock when idle"), lockSelect)),
		vSpace(sheetGap/2),
		widget.NewSeparator(),
		vSpace(sheetGap/2),
		ui.section(ui.tr("Mật khẩu chính", "Master Password"), pwForm),
	)

	tabs := container.NewAppTabs(
		container.NewTabItem(ui.tr("Chung", "General"), tabPad(general)),
		container.NewTabItem(ui.tr("Mã hóa", "Encryption"), tabPad(crypto)),
		container.NewTabItem(ui.tr("Bảo mật", "Security"), tabPad(security)),
		container.NewTabItem("FIDO2 2FA", tabPad(hwBox)),
	)

	d := ui.newConfirmSheet(ui.tr("Cài đặt", "Settings"), ui.tr("Lưu", "Save"), ui.tr("Hủy", "Cancel"), tabs, func(ok bool) {
		if !ok {
			return
		}
		var cacheMin, clipSec, lockMin int
		_, _ = fmt.Sscan(cacheValue(), &cacheMin)
		_, _ = fmt.Sscan(clipValue(), &clipSec)
		_, _ = fmt.Sscan(lockValue(), &lockMin)
		newTheme, newLang := themeValue(), langValue()
		if err := ui.store.Update(func(d *vault.VaultData) error {
			d.Settings.Theme = newTheme
			d.Settings.Language = newLang
			d.Settings.PassphraseCacheMinutes = cacheMin
			d.Settings.ClipboardClearSeconds = clipSec
			d.Settings.AutoLockMinutes = lockMin
			d.Settings.DefaultArmorOutput = armorCheck.Checked
			d.Settings.DefaultCompress = compCheck.Checked
			d.Settings.DisableUpdateCheck = !autoUpdateCheck.Checked
			return nil
		}); err != nil {
			ui.showErr(err)
			return
		}
		ui.curLang = newLang
		ui.appTheme.ForcedVariant = newTheme
		ui.fyneApp.Settings().SetTheme(ui.appTheme)
		ui.showMainWorkspace()
	})
	d.Resize(fyne.NewSize(600, 560))
	d.Show()
}

// historyAction translates the stored history action code for display.
func (ui *AppUI) historyAction(code string) string {
	labels := map[string][2]string{
		"cloud-decrypt": {"Giải mã file cloud", "Cloud decrypt"},
		"cloud-fetch":   {"Tải từ link", "Fetch link"},
		"decrypt":       {"Giải mã", "Decrypt"},
		"decrypt-text":  {"Giải mã văn bản", "Decrypt text"},
		"encrypt":       {"Mã hóa", "Encrypt"},
		"encrypt-back":  {"Encrypt Back", "Encrypt back"},
		"encrypt-text":  {"Mã hóa văn bản", "Encrypt text"},
		"key-create":    {"Tạo khóa", "Create key"},
		"key-import":    {"Nhập khóa", "Import key"},
		"shred":         {"Hủy file", "Shred"},
		"sign":          {"Ký", "Sign"},
		"sign-detached": {"Ký tách rời", "Detached sign"},
		"verify":        {"Xác minh", "Verify"},
	}
	if l, ok := labels[code]; ok {
		return ui.tr(l[0], l[1])
	}
	return code
}

// historyStatus translates the stored history status for display.
func (ui *AppUI) historyStatus(status string) string {
	switch status {
	case "success":
		return ui.tr("OK", "OK")
	case "error":
		return ui.tr("LỖI", "ERROR")
	}
	return status
}
