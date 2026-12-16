package fyneui

import (
	"errors"
	"fmt"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/hwkey"
	"github.com/keynix-app/keynix/internal/i18n"
	"github.com/keynix-app/keynix/internal/vault"
	"github.com/keynix-app/keynix/internal/version"
)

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
		ui.confirmDanger(
			ui.tr("Xóa toàn bộ lịch sử?", "Clear Operation History?"),
			ui.tr("Thao tác này sẽ xóa vĩnh viễn toàn bộ nhật ký kiểm toán thao tác trong vault. Tiếp tục?", "This will permanently delete all recorded audit history entries from your vault. Continue?"),
			ui.tr("Xóa lịch sử", "Clear History"),
			func() {
				if uErr := ui.store.Update(func(d *vault.VaultData) error {
					d.History = []vault.HistoryEntry{}
					return nil
				}); uErr != nil {
					ui.showErr(uErr)
					return
				}
				snap.History = nil
				list.Refresh()
			},
		)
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

	strictSignerCheck := widget.NewCheck(ui.tr("Bắt buộc chữ ký hợp lệ từ khóa trong Kho khóa khi giải mã", "Require valid known signer when decrypting"), nil)
	strictSignerCheck.SetChecked(s.RequireTrustedSigner)

	inboxEntry := widget.NewEntry()
	inboxEntry.SetText(s.LocalInboxDir)
	inboxEntry.SetPlaceHolder(ui.resolveLocalInboxDir())
	browseInboxBtn := widget.NewButtonWithIcon(ui.tr("Chọn...", "Browse..."), theme.FolderOpenIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err == nil && lu != nil {
				inboxEntry.SetText(lu.Path())
			}
		}, ui.win)
	})

	sharedDirs := append([]string(nil), s.TrustedSharedDirs...)
	sharedListBox := container.NewVBox()
	var renderSharedDirs func()
	renderSharedDirs = func() {
		if len(sharedDirs) == 0 {
			sharedListBox.Objects = []fyne.CanvasObject{ui.makeMutedWrap(ui.tr("Chưa gắn thư mục chia sẻ nào ngoài $HOME (ví dụ: /mnt/nfs/share).", "No external shared folders mounted yet (e.g. /mnt/nfs/share)."))}
			sharedListBox.Refresh()
			return
		}
		var rows []fyne.CanvasObject
		for i, p := range sharedDirs {
			idx := i
			pathStr := p
			rmBtn := widget.NewButtonWithIcon("", theme.DeleteIcon(), func() {
				sharedDirs = append(sharedDirs[:idx], sharedDirs[idx+1:]...)
				renderSharedDirs()
			})
			rmBtn.Importance = widget.LowImportance
			rows = append(rows, container.NewBorder(nil, nil, nil, rmBtn, ui.makeMutedText(pathStr, 12)))
		}
		sharedListBox.Objects = rows
		sharedListBox.Refresh()
	}
	renderSharedDirs()

	addSharedBtn := widget.NewButtonWithIcon(ui.tr("Gắn thư mục chia sẻ...", "Mount Shared Folder..."), theme.FolderNewIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err != nil || lu == nil {
				return
			}
			p := lu.Path()
			for _, cur := range sharedDirs {
				if cur == p {
					return
				}
			}
			sharedDirs = append(sharedDirs, p)
			renderSharedDirs()
		}, ui.win)
	})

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
		ui.confirmDanger(
			ui.tr("Tắt bảo vệ phần cứng FIDO2?", "Disable FIDO2 Hardware 2FA?"),
			ui.tr("Sau khi tắt, vault chỉ còn bảo vệ bằng mật khẩu chính và Mã khôi phục FIDO2 cũ sẽ bị vô hiệu hóa. Bạn vẫn sẽ cần chạm vào Security Key để xác nhận.", "Disabling FIDO2 2FA removes hardware protection and invalidates the old FIDO2 Recovery Key. You will still need to touch your Security Key to confirm."),
			ui.tr("Tiếp tục tắt FIDO2", "Disable FIDO2 2FA"),
			func() {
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
			},
		)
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
		widget.NewFormItem(ui.tr("Mặc định", "Defaults"), container.NewVBox(armorCheck, compCheck, strictSignerCheck)),
	)

	sharingTab := container.NewVBox(
		ui.section(ui.tr("Inbox giải mã (khi nguồn chỉ đọc / NFS RO)", "Local Decrypt Inbox (for Read-Only / NFS RO)"),
			container.NewBorder(nil, nil, nil, browseInboxBtn, inboxEntry)),
		vSpace(sheetGap/2),
		ui.section(ui.tr("Thư mục chia sẻ ngoài $HOME (NFS / SMB)", "Trusted Shared Folders (NFS / SMB)"),
			container.NewVBox(addSharedBtn, container.NewVScroll(sharedListBox))),
	)

	pwForm := widget.NewForm(
		widget.NewFormItem(ui.tr("Mật khẩu hiện tại", "Current password"), curPw),
		widget.NewFormItem(ui.tr("Mật khẩu mới", "New password"), container.NewVBox(newPw1, ui.buildPasswordStrengthMeter(newPw1, nil))),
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
	recPwEntry := widget.NewPasswordEntry()
	recPwEntry.SetPlaceHolder(ui.tr("Mật khẩu chính hiện tại để xác nhận...", "Current Master Password to authorize..."))
	recStatusText := func(hasRec bool) string {
		if hasRec {
			return ui.tr("Đang bật Mã khôi phục dùng 1 lần (KNX-...)", "One-time Recovery Key (KNX-...) is active.")
		}
		return ui.tr("Chưa tạo Mã khôi phục — nếu quên mật khẩu chính sẽ KHÔNG thể mở vault.", "No Recovery Key set — forgotten Master Password cannot be recovered.")
	}
	recStatusLbl := widget.NewLabel(recStatusText(hasRecovery))
	recStatusLbl.Wrapping = fyne.TextWrapWord

	var genRecBtn, disableRecBtn *widget.Button
	refreshRecButtons := func(hasRec bool) {
		recStatusLbl.SetText(recStatusText(hasRec))
		if hwEnabled || !hasRec {
			disableRecBtn.Disable()
		} else {
			disableRecBtn.Enable()
		}
	}
	genRecBtn = widget.NewButtonWithIcon(ui.tr("Tạo / Xoay Mã khôi phục (KNX-...)", "Generate / Rotate Recovery Key"), theme.DocumentCreateIcon(), func() {
		pw := recPwEntry.Text
		if pw == "" {
			ui.showErr(errors.New(ui.tr("Nhập mật khẩu chính hiện tại để xác nhận", "Enter your current Master Password to authorize")))
			return
		}
		if hwEnabled {
			pin := fidoPinEntry.Text
			genRecBtn.Disable()
			recStatusLbl.SetText(ui.tr("Đang chạm Security Key để xoay Mã khôi phục...", "Touch Security Key to rotate Recovery Key..."))
			go func() {
				code, gErr := ui.store.GenerateRecoveryKeyWithHardware(pw, pin, "")
				fyne.Do(func() {
					genRecBtn.Enable()
					if gErr != nil {
						refreshRecButtons(hasRecovery)
						ui.showErr(errors.New(i18n.LocalizeError(gErr, ui.lang())))
						return
					}
					hasRecovery = true
					recPwEntry.SetText("")
					refreshRecButtons(true)
					ui.showRecoveryKeySheet(code, nil)
				})
			}()
			return
		}
		code, gErr := ui.store.GenerateRecoveryKey(pw)
		if gErr != nil {
			ui.showErr(errors.New(i18n.LocalizeError(gErr, ui.lang())))
			return
		}
		hasRecovery = true
		recPwEntry.SetText("")
		refreshRecButtons(true)
		ui.showRecoveryKeySheet(code, nil)
	})
	disableRecBtn = widget.NewButtonWithIcon(ui.tr("Hủy Mã khôi phục", "Disable Recovery Key"), theme.DeleteIcon(), func() {
		pw := recPwEntry.Text
		if pw == "" {
			ui.showErr(errors.New(ui.tr("Nhập mật khẩu chính hiện tại để xác nhận", "Enter your current Master Password to authorize")))
			return
		}
		dialog.ShowConfirm(
			ui.tr("Hủy Mã khôi phục?", "Disable Recovery Key?"),
			ui.tr("Sau khi hủy, nếu quên mật khẩu chính bạn sẽ KHÔNG thể khôi phục vault. Tiếp tục?", "Once disabled, forgetting your Master Password will permanently lock your vault. Continue?"),
			func(ok bool) {
				if !ok {
					return
				}
				if dErr := ui.store.DisableRecoveryKey(pw); dErr != nil {
					ui.showErr(errors.New(i18n.LocalizeError(dErr, ui.lang())))
					return
				}
				hasRecovery = false
				recPwEntry.SetText("")
				refreshRecButtons(false)
				ui.notify(ui.tr("Đã hủy Mã khôi phục (bảo mật tối đa).", "Recovery Key disabled."))
			},
			ui.win,
		)
	})
	disableRecBtn.Importance = widget.LowImportance
	refreshRecButtons(hasRecovery)

	security := container.NewVScroll(container.NewVBox(
		widget.NewForm(widget.NewFormItem(ui.tr("Tự khóa khi không dùng", "Auto-lock when idle"), lockSelect)),
		vSpace(sheetGap/2),
		widget.NewSeparator(),
		vSpace(sheetGap/2),
		ui.section(ui.tr("Mật khẩu chính", "Master Password"), pwForm),
		vSpace(sheetGap/2),
		widget.NewSeparator(),
		vSpace(sheetGap/2),
		ui.section(ui.tr("Mã khôi phục phòng quên mật khẩu", "Vault Recovery Key"), container.NewVBox(
			recStatusLbl,
			recPwEntry,
			container.NewHBox(genRecBtn, disableRecBtn),
		)),
	))

	tabs := container.NewAppTabs(
		container.NewTabItem(ui.tr("Chung", "General"), tabPad(general)),
		container.NewTabItem(ui.tr("Mã hóa", "Encryption"), tabPad(crypto)),
		container.NewTabItem(ui.tr("Chia sẻ & NFS", "Sharing & NFS"), tabPad(sharingTab)),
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
			d.Settings.RequireTrustedSigner = strictSignerCheck.Checked
			d.Settings.LocalInboxDir = strings.TrimSpace(inboxEntry.Text)
			d.Settings.TrustedSharedDirs = append([]string(nil), sharedDirs...)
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
	d.Resize(fyne.NewSize(620, 660))
	d.Show()
}

// historyAction translates the stored history action code for display.
func (ui *AppUI) historyAction(code string) string {
	labels := map[string][2]string{
		"2fa-disable":     {"Tắt FIDO2 2FA", "Disable FIDO2 2FA"},
		"2fa-enable":      {"Bật FIDO2 2FA", "Enable FIDO2 2FA"},
		"cloud-decrypt":   {"Giải mã file cloud", "Cloud decrypt"},
		"cloud-fetch":     {"Tải từ link", "Fetch link"},
		"decrypt":         {"Giải mã", "Decrypt"},
		"decrypt-text":    {"Giải mã văn bản", "Decrypt text"},
		"encrypt":         {"Mã hóa", "Encrypt"},
		"encrypt-back":    {"Encrypt Back", "Encrypt back"},
		"encrypt-text":    {"Mã hóa văn bản", "Encrypt text"},
		"key-create":      {"Tạo khóa", "Create key"},
		"key-import":      {"Nhập khóa", "Import key"},
		"key-revoke-cert": {"Chứng chỉ thu hồi", "Revocation cert"},
		"password-change": {"Đổi mật khẩu chính", "Change Master Password"},
		"recover":          {"Khôi phục vault", "Recover vault"},
		"recovery-enable":  {"Tạo/xoay mã khôi phục", "Recovery key created"},
		"recovery-disable": {"Hủy mã khôi phục", "Recovery key disabled"},
		"shred":            {"Hủy file", "Shred"},
		"sign":            {"Ký", "Sign"},
		"sign-detached":   {"Ký tách rời", "Detached sign"},
		"stealth-share":   {"Chia sẻ Stealth", "Stealth share"},
		"verify":          {"Xác minh", "Verify"},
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
