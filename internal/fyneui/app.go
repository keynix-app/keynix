package fyneui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	appusecase "github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/i18n"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/update"
	"github.com/keynix-app/keynix/internal/vault"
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
	bgStarted        bool
	updateHost       *fyne.Container
	updateInfo       *update.Info
	activeLocalDir   string
	dirWritableCache map[string]bool
	watchMu          sync.Mutex
	watchDir         string
	watchActive      bool
	watchBaselineDir string
	watchInterval    time.Duration
	watchStop        chan struct{}
	watchDone        chan struct{}

	selectedItem *InspectorItem
	batchQueue   []string
	refreshFns   []func()

	// Cross-view callbacks
	setNotepadContent func(text string, autoDecrypt bool)
	openMonitorEditor func(id string)
	triggerCloudLoad  func(provider string)
	openCloudFolder   func(provider, folderID, label string)
	refreshLocal      func(dir string)
	reloadLocal       func() // đọc lại thư mục đang mở trong Tệp của tôi
	setLocalProgress  func(active bool, title, detail string, ratio float64)
	onKeyScanDone     func()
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
		if _, err := appusecase.CheckRegularFileLimited(paths[0], pgp.MaxDecryptedSize); err == nil {
			if f, oErr := os.Open(paths[0]); oErr == nil {
				peek, rErr := io.ReadAll(io.LimitReader(f, 8192))
				_ = f.Close()
				if rErr == nil {
					art := pgp.DetectPgpArtifact(peek, paths[0])
					if art == "pgp-public-key" || art == "pgp-private-key" {
						svc := appusecase.NewService(ui.store, nil)
						count := 0
						for _, p := range paths {
							if parsed, pErr := svc.ImportKeysFromFile(p, "file", appusecase.MaxKeyImportBytes); pErr == nil {
								count += len(parsed)
							}
						}
						ui.refreshAll()
						ui.switchNav("keyring")
						ui.notify(fmt.Sprintf(ui.tr("Đã tự động nhập %d khóa PGP.", "Auto-imported %d PGP key(s)."), count))
						return
					}
					if art == "pgp-signed-message" {
						if raw, rErr := appusecase.ReadRegularFileLimited(paths[0], appusecase.MaxKeyImportBytes); rErr == nil {
							if ui.setNotepadContent != nil {
								ui.setNotepadContent(string(raw), true)
							}
							ui.switchNav("notepad")
							return
						}
					}
				}
			}
		}
		ui.addBatchPaths(paths)
		ui.switchNav("local")
		ui.inspectorOpen = true
		ui.layoutThreePane()
		ui.renderInspector()
		ui.notify(fmt.Sprintf(ui.tr("Đã thêm %d file vào hàng đợi.", "Added %d item(s) to queue."), len(paths)))
	})

	// Keyboard and text input count as activity for the auto-lock timer;
	// navigation and selection interactions also call Touch().
	if dc, ok := w.Canvas().(desktop.Canvas); ok {
		dc.SetOnKeyDown(func(*fyne.KeyEvent) { ui.store.Touch() })
	}
	w.Canvas().SetOnTypedRune(func(rune) { ui.store.Touch() })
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
		ui.fyneApp.Clipboard().SetContent("")
		ui.clipClearToken = 0
	}
	ui.selectedItem = nil
	ui.batchQueue = nil
	ui.activeLocalDir = ""
	ui.dirWritableCache = nil
	ui.stopLocalWatcher()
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
	ui.openCloudFolder = nil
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
	if ui.store != nil {
		ui.store.Touch()
	}
	prevNav := ui.activeNav
	ui.activeNav = navID
	ui.setWatchTarget(ui.activeLocalDir, navID)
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
	newPwMeter := ui.buildPasswordStrengthMeter(newPw1, nil)
	newPw2 := widget.NewPasswordEntry()
	d := ui.newFormSheet(
		ui.tr("Khôi phục Keynix Vault", "Recover Keynix Vault"),
		ui.tr("Khôi phục & Đặt mật khẩu mới", "Recover & Set New Password"),
		ui.tr("Hủy", "Cancel"),
		[]*widget.FormItem{
			widget.NewFormItem(ui.tr("Mã khôi phục (KNX-...)", "Recovery Key"), codeEntry),
			widget.NewFormItem(ui.tr("Mật khẩu chính mới", "New Master Password"), container.NewVBox(newPw1, newPwMeter)),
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
			ui.notify(ui.tr("Đã đặt lại mật khẩu chính (mã khôi phục cũ đã tự hủy — có thể tạo mã mới trong Cài đặt).", "Master Password reset (old recovery key invalidated — generate a new one in Settings if needed)."))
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
		clip := strings.TrimSpace(ui.fyneApp.Clipboard().Content())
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
			if uErr := ui.store.UpsertKeys(parsed); uErr != nil {
				ui.showErr(uErr)
				return
			}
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
		ui.makeMutedText(ui.tr("THƯ MỤC CHIA SẺ (NFS)", "SHARED MOUNTS"), 10.5),
	)
	for _, sd := range snap.Settings.TrustedSharedDirs {
		dirPath := sd
		lbl := filepath.Base(dirPath)
		if lbl == "" || lbl == string(filepath.Separator) {
			lbl = dirPath
		}
		badge := ""
		if writable, ok := ui.dirWritableCache[dirPath]; ok && !writable {
			badge = "RO"
		}
		btn := widget.NewButtonWithIcon(lbl, theme.StorageIcon(), func() {
			ui.switchNav("local")
			if ui.refreshLocal != nil {
				ui.refreshLocal(dirPath)
			}
		})
		if ui.activeNav == "local" && strings.HasPrefix(ui.activeLocalDir, dirPath) {
			btn.Importance = widget.MediumImportance
		} else {
			btn.Importance = widget.LowImportance
		}
		btn.Alignment = widget.ButtonAlignLeading
		if badge != "" {
			navItems = append(navItems, container.NewBorder(nil, nil, nil, ui.makePillBadge(badge, ColorSwatchAmber, ColorLightText), btn))
		} else {
			navItems = append(navItems, btn)
		}
	}
	mountBtn := widget.NewButtonWithIcon(ui.tr("+ Gắn thư mục chia sẻ...", "+ Mount Shared Folder..."), theme.FolderNewIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err != nil || lu == nil {
				return
			}
			p := lu.Path()
			if aErr := ui.addTrustedSharedDir(p); aErr != nil {
				ui.showErr(aErr)
				return
			}
			ui.switchNav("local")
			if ui.refreshLocal != nil {
				ui.refreshLocal(p)
			}
			ui.renderSidebar()
			ui.notify(fmt.Sprintf(ui.tr("Đã gắn thư mục chia sẻ: %s", "Mounted shared folder: %s"), p))
		}, ui.win)
	})
	mountBtn.Importance = widget.LowImportance
	mountBtn.Alignment = widget.ButtonAlignLeading
	navItems = append(navItems, mountBtn)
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
