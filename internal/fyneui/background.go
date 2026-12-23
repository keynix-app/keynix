package fyneui

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/i18n"
	"github.com/keynix-app/keynix/internal/keyscan"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/update"
	"github.com/keynix-app/keynix/internal/vault"
	"github.com/keynix-app/keynix/internal/version"
)

const (
	hintKeyScan         = "keyscan-on-open"
	updateCheckInterval = 24 * time.Hour
)

const defaultLocalDirWatchInterval = 2500 * time.Millisecond

func (ui *AppUI) setWatchTarget(dir, activeNav string) {
	ui.watchMu.Lock()
	ui.watchDir = dir
	ui.watchActive = activeNav == "local" && dir != ""
	if !ui.watchActive || ui.watchBaselineDir != dir {
		ui.watchBaselineDir = ""
	}
	ui.watchMu.Unlock()
}

func (ui *AppUI) hasWatchBaseline(dir string) bool {
	ui.watchMu.Lock()
	defer ui.watchMu.Unlock()
	return ui.watchBaselineDir == dir && dir != ""
}

func (ui *AppUI) stopLocalWatcher() {
	ui.watchMu.Lock()
	ui.watchDir = ""
	ui.watchActive = false
	ui.watchBaselineDir = ""
	stopCh := ui.watchStop
	doneCh := ui.watchDone
	ui.watchStop = nil
	ui.watchDone = nil
	ui.watchMu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}

func (ui *AppUI) startLocalWatcher() {
	ui.watchMu.Lock()
	prevStop := ui.watchStop
	prevDone := ui.watchDone
	ui.watchStop = nil
	ui.watchDone = nil
	ui.watchMu.Unlock()

	if prevStop != nil {
		close(prevStop)
	}
	if prevDone != nil {
		<-prevDone
	}

	ui.watchMu.Lock()
	ui.watchBaselineDir = ""
	interval := ui.watchInterval
	if interval <= 0 {
		interval = defaultLocalDirWatchInterval
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	ui.watchStop = stopCh
	ui.watchDone = doneCh
	ui.watchMu.Unlock()

	go func() {
		defer close(doneCh)
		t := time.NewTicker(interval)
		defer t.Stop()
		var lastDir, lastFP string
		for {
			select {
			case <-stopCh:
				return
			case <-t.C:
			}
			ui.watchMu.Lock()
			dir := ui.watchDir
			active := ui.watchActive
			ui.watchMu.Unlock()
			if !active || dir == "" {
				lastDir = ""
				lastFP = ""
				ui.watchMu.Lock()
				ui.watchBaselineDir = ""
				ui.watchMu.Unlock()
				continue
			}
			snap, err := ui.store.Snapshot()
			if err != nil {
				continue
			}
			fp, err := cloud.ComputeDirFingerprint(dir, snap.Settings.TrustedSharedDirs)
			if err != nil {
				continue
			}
			if lastDir == dir && lastFP != "" && fp != lastFP {
				lastFP = fp
				watchedDir := dir
				fyne.Do(func() {
					if ui.activeNav == "local" && ui.activeLocalDir == watchedDir && ui.reloadLocal != nil {
						ui.reloadLocal()
					}
				})
			} else {
				lastDir = dir
				lastFP = fp
				ui.watchMu.Lock()
				if ui.watchDir == dir && ui.watchActive {
					ui.watchBaselineDir = dir
				}
				ui.watchMu.Unlock()
			}
		}
	}()
}

// startBackgroundTasks runs once per unlocked session: offer to import keys found on
// this machine, start the NFS/local folder auto-refresh watcher, and check GitHub for updates.
func (ui *AppUI) startBackgroundTasks() {
	if ui.bgStarted {
		return
	}
	ui.bgStarted = true
	ui.startLocalWatcher()
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	if !snap.HintDismissed(hintKeyScan) {
		go ui.runKeyScan(false)
	}
	s := snap.Settings
	if !s.DisableUpdateCheck && time.Since(time.Unix(s.LastUpdateCheck, 0)) >= updateCheckInterval {
		go ui.runUpdateCheck(false)
	}
}

// ---------- key scan ----------

func knownKeyKinds(snap vault.VaultData) map[string]string {
	known := map[string]string{}
	for _, k := range snap.Keyring {
		known[strings.ToUpper(k.ID)] = k.Kind
	}
	return known
}

// runKeyScan scans in the background. Automatic runs stay silent when nothing new is
// found; manual runs always report.
func (ui *AppUI) runKeyScan(manual bool) {
	snap, err := ui.store.Snapshot()
	if err != nil {
		return
	}
	res := keyscan.Scan(context.Background(), keyscan.Options{}, knownKeyKinds(snap))
	fyne.Do(func() {
		defer func() {
			if ui.onKeyScanDone != nil {
				ui.onKeyScanDone()
			}
		}()
		if _, unlocked := ui.store.Status(); !unlocked {
			return
		}
		if len(res.Keys) == 0 {
			if manual {
				dialog.ShowInformation(ui.tr("Quét khóa", "Key scan"), ui.tr("Không có khóa mới.", "No new keys found."), ui.win)
			}
			return
		}
		ui.showKeyScanDialog(res, manual)
	})
}

func (ui *AppUI) keySourceLabel(f keyscan.Found) string {
	if f.Origin == keyscan.OriginGnuPG {
		return "GnuPG"
	}
	return truncateMiddle(filepath.Base(f.Path), 28)
}

func (ui *AppUI) showKeyScanDialog(res keyscan.Result, manual bool) {
	checks := make([]*widget.Check, len(res.Keys))
	rows := make([]fyne.CanvasObject, 0, len(res.Keys))
	for i, f := range res.Keys {
		name := f.Key.PrimaryUserID
		if name == "" {
			name = f.Key.ID
		}
		checks[i] = widget.NewCheck(truncateMiddle(name, 44), nil)
		checks[i].SetChecked(true)
		kind := ui.makePillBadge(ui.tr("Công khai", "Public"), ColorSwatchSky, ColorLightText)
		if f.HasSecret() {
			kind = ui.makePillBadge(ui.tr("Bí mật", "Secret"), ColorSwatchLilac, ColorLightText)
		}
		src := ui.makeMutedText(ui.keySourceLabel(f), 11.5)
		rows = append(rows, container.NewBorder(nil, nil, nil, container.NewHBox(src, kind), checks[i]))
	}

	var importBtn *widget.Button
	countSelected := func() int {
		n := 0
		for _, c := range checks {
			if c.Checked {
				n++
			}
		}
		return n
	}
	refreshBtn := func() {
		importBtn.SetText(fmt.Sprintf(ui.tr("Nhập %d khóa", "Import %d keys"), countSelected()))
		if countSelected() == 0 {
			importBtn.Disable()
		} else {
			importBtn.Enable()
		}
	}
	for _, c := range checks {
		c.OnChanged = func(bool) { refreshBtn() }
	}
	allCheck := widget.NewCheck(ui.tr("Chọn tất cả", "Select all"), func(on bool) {
		for _, c := range checks {
			c.SetChecked(on)
		}
	})
	allCheck.SetChecked(true)
	dontAsk := widget.NewCheck(ui.tr("Không hỏi lại khi mở app", "Don't ask on startup"), nil)
	dontAsk.SetChecked(manual && func() bool { s, _ := ui.store.Snapshot(); return s.HintDismissed(hintKeyScan) }())

	var d dialog.Dialog
	saveDontAsk := func() {
		on := dontAsk.Checked
		_ = ui.store.Update(func(vd *vault.VaultData) error {
			var hints []string
			for _, h := range vd.Settings.DismissedHints {
				if h != hintKeyScan {
					hints = append(hints, h)
				}
			}
			if on {
				hints = append(hints, hintKeyScan)
			}
			vd.Settings.DismissedHints = hints
			return nil
		})
	}
	importBtn = widget.NewButtonWithIcon("", theme.DownloadIcon(), func() {
		var picked []keyscan.Found
		for i, c := range checks {
			if c.Checked {
				picked = append(picked, res.Keys[i])
			}
		}
		saveDontAsk()
		d.Hide()
		ui.importScannedKeys(picked)
	})
	importBtn.Importance = widget.HighImportance
	refreshBtn()
	laterBtn := widget.NewButton(ui.tr("Để sau", "Not now"), func() {
		saveDontAsk()
		d.Hide()
	})

	list := container.NewVScroll(container.NewVBox(rows...))
	list.SetMinSize(fyne.NewSize(560, float32(min(len(rows), 8))*40))
	content := container.NewBorder(
		container.NewVBox(allCheck, widget.NewSeparator()),
		container.NewVBox(widget.NewSeparator(), container.NewBorder(nil, nil, dontAsk, container.NewHBox(laterBtn, importBtn))),
		nil, nil, list,
	)
	d = ui.newSheet(fmt.Sprintf(ui.tr("Tìm thấy %d khóa trên máy", "%d keys found on this computer"), len(res.Keys)), content, "")
	d.Show()
}

// importScannedKeys imports the chosen keys. Secret keys kept by GnuPG are exported one
// by one; gpg shows its own passphrase prompt for each.
func (ui *AppUI) importScannedKeys(picked []keyscan.Found) {
	var direct []pgp.StoredKey
	var fromGPG []keyscan.Found
	for _, f := range picked {
		if f.Origin == keyscan.OriginGnuPG && f.GnuPGSecret {
			fromGPG = append(fromGPG, f)
		} else {
			direct = append(direct, f.Key)
		}
	}
	if len(direct) > 0 {
		if err := ui.store.UpsertKeys(direct); err != nil {
			ui.showErr(err)
			return
		}
	}
	if len(fromGPG) == 0 {
		ui.afterKeyImport(len(direct), nil)
		return
	}
	ui.notify(ui.tr("Đang xuất khóa bí mật từ GnuPG…", "Exporting secret keys from GnuPG…"))
	go func() {
		count := len(direct)
		var failed []string
		for _, f := range fromGPG {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			keys, err := keyscan.ExportGnuPGSecret(ctx, f.Path, f.Key.Fingerprint)
			cancel()
			if err != nil {
				// Keep at least the public key, and report why the secret was not imported.
				_ = ui.store.UpsertKeys([]pgp.StoredKey{f.Key})
				count++
				failed = append(failed, fmt.Sprintf("%s: %s", f.Key.ID, i18n.LocalizeError(err, ui.lang())))
				continue
			}
			if err := ui.store.UpsertKeys(keys); err == nil {
				count += len(keys)
			}
		}
		fyne.Do(func() { ui.afterKeyImport(count, failed) })
	}()
}

func (ui *AppUI) afterKeyImport(count int, failed []string) {
	ui.store.AddHistory("key-import", "keyscan", "success", fmt.Sprint(count))
	ui.refreshAll()
	ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa.", "Imported %d key(s)."), count))
	if len(failed) > 0 {
		ui.showErr(errors.New(ui.tr("Chỉ nhập được public key cho:\n", "Only the public key was imported for:\n") + strings.Join(failed, "\n")))
	}
}

// ---------- update check ----------

func (ui *AppUI) runUpdateCheck(manual bool) {
	info, err := update.Check(context.Background(), version.Repo, version.Version)
	fyne.Do(func() {
		if _, unlocked := ui.store.Status(); !unlocked {
			return
		}
		if err != nil {
			if manual {
				ui.showErr(err)
			}
			return
		}
		snap, _ := ui.store.Snapshot()
		_ = ui.store.UpdateQuiet(func(d *vault.VaultData) error {
			d.Settings.LastUpdateCheck = time.Now().Unix()
			return nil
		})
		skipped := !manual && snap.Settings.SkippedVersion == info.Latest.Version()
		if info.Available && !skipped {
			ui.updateInfo = &info
		} else {
			ui.updateInfo = nil
		}
		ui.renderUpdateButton()
		if manual {
			if info.Available {
				ui.showUpdateDialog()
			} else {
				dialog.ShowInformation(ui.tr("Cập nhật", "Updates"),
					fmt.Sprintf(ui.tr("Đang dùng bản mới nhất (%s).", "You have the latest version (%s)."), version.Version), ui.win)
			}
		}
	})
}

// renderUpdateButton shows a top-bar button only when a newer release exists.
func (ui *AppUI) renderUpdateButton() {
	if ui.updateHost == nil {
		return
	}
	if ui.updateInfo == nil {
		ui.updateHost.Objects = nil
		ui.updateHost.Refresh()
		return
	}
	btn := widget.NewButtonWithIcon(fmt.Sprintf(ui.tr("Bản mới %s", "Update %s"), ui.updateInfo.Latest.Version()), theme.DownloadIcon(), ui.showUpdateDialog)
	btn.Importance = widget.HighImportance
	ui.updateHost.Objects = []fyne.CanvasObject{btn}
	ui.updateHost.Refresh()
}

func (ui *AppUI) showUpdateDialog() {
	if ui.updateInfo == nil {
		return
	}
	info := *ui.updateInfo
	var d *sheet
	download := widget.NewButtonWithIcon(ui.tr("Tải về", "Download"), theme.DownloadIcon(), func() {
		if u, err := url.Parse(info.Download); err == nil {
			_ = ui.fyneApp.OpenURL(u)
		}
		d.Hide()
	})
	download.Importance = widget.HighImportance
	notes := widget.NewButton(ui.tr("Có gì mới", "What's new"), func() {
		if u, err := url.Parse(info.Latest.HTMLURL); err == nil {
			_ = ui.fyneApp.OpenURL(u)
		}
	})
	skip := widget.NewButton(ui.tr("Bỏ qua bản này", "Skip this version"), func() {
		v := info.Latest.Version()
		_ = ui.store.Update(func(vd *vault.VaultData) error {
			vd.Settings.SkippedVersion = v
			return nil
		})
		ui.updateInfo = nil
		ui.renderUpdateButton()
		d.Hide()
	})
	skip.Importance = widget.LowImportance
	pkgName := path.Base(info.Download)
	if info.Download == "" || info.Download == info.Latest.HTMLURL {
		pkgName = ui.tr("Trang phát hành GitHub", "GitHub Releases page")
	}
	body := widget.NewForm(
		widget.NewFormItem(ui.tr("Đang dùng", "Installed"), widget.NewLabel(version.Version)),
		widget.NewFormItem(ui.tr("Bản mới", "Available"), widget.NewLabelWithStyle(info.Latest.Version(), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})),
		widget.NewFormItem(ui.tr("Gói tải về", "Package"), widget.NewLabel(pkgName)),
	)
	d = ui.newSheet(fmt.Sprintf(ui.tr("Có bản Keynix %s", "Keynix %s is available"), info.Latest.Version()), body, ui.tr("Để sau", "Later"), skip, notes, download)
	min := d.MinSize()
	w := min.Width
	if w < 560 {
		w = 560
	}
	d.Resize(fyne.NewSize(w, min.Height))
	d.Show()
}
