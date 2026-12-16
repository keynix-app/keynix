package fyneui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/cloud"
	"github.com/keynix-app/keynix/internal/fsutil"
	"github.com/keynix-app/keynix/internal/pgp"
)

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
	signOpts := []string{ui.tr("Không ký số", "Do not sign")}
	for _, k := range snap.Keyring {
		if k.Kind == "keypair" {
			signLbl := keyLabelWithID(k)
			keyIDByLbl[signLbl] = k.ID
			signOpts = append(signOpts, signLbl)
		}
	}
	recPicker := ui.newSearchableRecipientPicker(snap.Keyring, 145)
	signerSelect := widget.NewSelect(signOpts, nil)
	signerSelect.SetSelected(signOpts[0])

	sym1 := widget.NewPasswordEntry()
	sym2 := widget.NewPasswordEntry()
	symBox := container.NewVBox(widget.NewLabel(ui.tr("Mật khẩu đối xứng", "Symmetric Passphrase")), sym1, sym2)
	symBox.Hide()

	methodRadio.OnChanged = func(s string) {
		if s == methodRadio.Options[1] {
			symBox.Show()
			recPicker.Root.Hide()
		} else {
			symBox.Hide()
			recPicker.Root.Show()
		}
	}

	armorCheck := widget.NewCheck("ASCII Armor (.asc)", nil)
	armorCheck.SetChecked(snap.Settings.DefaultArmorOutput)
	compCheck := widget.NewCheck(ui.tr("Nén dữ liệu (Zlib)", "Compress (Zlib)"), nil)
	compCheck.SetChecked(snap.Settings.DefaultCompress)
	stealthCheck := widget.NewCheck(ui.tr("Đóng gói Stealth (ẩn tên tệp thật -> .knx + _keynix_index.pgp)", "Stealth Share (hide filenames -> .knx + _keynix_index.pgp)"), nil)

	defaultDir := filepath.Dir(paths[0])
	sourceWritable := fsutil.IsDirWritable(defaultDir)
	localSameOpt := ui.tr("Lưu tại máy (cùng thư mục)", "Save Locally (Same Folder)")
	localCustomOpt := ui.tr("Lưu tại máy (chọn thư mục...)", "Save Locally (Choose Folder...)")
	var destOpts []string
	if sourceWritable {
		destOpts = append(destOpts, localSameOpt)
	}
	destOpts = append(destOpts, localCustomOpt)
	destBackendByLabel := map[string]cloud.StorageBackend{}
	for _, b := range cloud.ListBackends() {
		d := b.Descriptor()
		destOpts = append(destOpts, d.DisplayName)
		destBackendByLabel[d.DisplayName] = b
	}
	destSelect := widget.NewSelect(destOpts, nil)

	customDirEntry := widget.NewEntry()
	if sourceWritable {
		customDirEntry.SetText(defaultDir)
	} else {
		customDirEntry.SetText(ui.resolveLocalInboxDir())
	}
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
	if sourceWritable {
		destSelect.SetSelected(localSameOpt)
	} else {
		destSelect.SetSelected(localCustomOpt)
		customDirBox.Show()
	}

	body := container.NewVScroll(container.NewVBox(
		widget.NewLabel(fmt.Sprintf("%s: %s (%d)", ui.tr("Đầu vào", "Targets"), filepath.Base(paths[0]), len(paths))),
		methodRadio,
		recPicker.Root,
		symBox,
		widget.NewForm(
			widget.NewFormItem(ui.tr("Ký bằng khóa", "Sign as"), signerSelect),
			widget.NewFormItem(ui.tr("Nơi lưu kết quả", "Destination"), destSelect),
		),
		customDirBox,
		container.NewHBox(armorCheck, compCheck),
		stealthCheck,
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
			for _, id := range recPicker.SelectedIDs() {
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
			now := time.Now()
			for _, r := range recs {
				if vErr := pgp.ValidateRecipientKey(r, now); vErr != nil {
					ui.showErr(vErr)
					return
				}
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
			cloudAuth, err = ui.freshCloudAuth(context.Background(), dDesc.ID)
			if err != nil {
				ui.showErr(err)
				return
			}
			if cloudAuth.AccessToken == "" && cloudAuth.Endpoint == "" {
				ui.showErr(fmt.Errorf(ui.tr("Chưa kết nối %s", "%s not connected"), dDesc.DisplayName))
				return
			}
		} else if destSelect.Selected == localCustomOpt {
			outDir = strings.TrimSpace(customDirEntry.Text)
			if outDir == ui.resolveLocalInboxDir() {
				_ = os.MkdirAll(outDir, 0o700)
			}
			fi, statErr := os.Stat(outDir)
			if statErr != nil || !fi.IsDir() || !fsutil.IsDirWritable(outDir) {
				ui.showErr(errors.New(ui.tr("Thư mục lưu không hợp lệ hoặc chỉ đọc", "Output folder is invalid or read-only")))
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
				stealth:      stealthCheck.Checked,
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
	stealth      bool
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

		var cloudName string
		if req.cloudBackend != nil {
			cloudName = req.cloudBackend.Descriptor().DisplayName
		}

		if req.stealth {
			emitProgress(trLocal("Đang đóng gói Stealth Share...", "Packaging Stealth Share..."), filepath.Base(req.paths[0]), 0.25, true)
			subdir := ""
			if req.cloudBackend != nil && (req.cloudBackend.Descriptor().ID == "google" || req.cloudBackend.Descriptor().ID == "onedrive") {
				subdir = "Keynix-Stealth-" + time.Now().Format("20060102-150405")
			}
			stealthRes, sErr := app.NewService(ui.store, nil).CreateStealthShare(context.Background(), app.StealthShareRequest{
				Paths:               req.paths,
				Title:               filepath.Base(req.paths[0]),
				AccessHint:          "read-only",
				OutDir:              outDir,
				CloudBackend:        req.cloudBackend,
				CloudAuth:           req.cloudAuth,
				CreateCloudSubdir:   subdir,
				Recipients:          req.recs,
				SymmetricPassphrase: req.symPass,
				SigningKey:          req.signer,
				SigningPassphrase:   req.signPass,
				UseArmor:            req.useArmor,
				Compress:            req.compress,
				RecordHistory:       true,
			})
			if sErr != nil {
				failJob(sErr)
				return
			}
			notice := fmt.Sprintf(trLocal("Đã đóng gói Stealth (%d tệp) -> %s", "Created Stealth Share (%d file(s)) -> %s"), stealthRes.EntryCount, stealthRes.IndexPath)
			if req.cloudBackend != nil {
				notice = fmt.Sprintf(trLocal("Đã tải Stealth Share (%d tệp) lên %s", "Uploaded Stealth Share (%d file(s)) to %s"), stealthRes.EntryCount, cloudName)
			}
			fyne.Do(func() {
				ui.batchQueue = nil
				if ui.reloadLocal != nil {
					ui.reloadLocal()
				}
				ui.refreshAll()
				if ui.progressGen == myGen && ui.setLocalProgress != nil {
					ui.setLocalProgress(true, trLocal("Hoàn tất Stealth Share", "Stealth Share complete"), app.StealthIndexFilename, 1.0)
				}
				ui.notify(notice)
				if req.onDone != nil {
					req.onDone(stealthRes.IndexPath, nil)
				}
			})
			return
		}

		res, encErr := app.NewService(ui.store, nil).EncryptFiles(context.Background(), app.EncryptFilesRequest{
			Paths:               req.paths,
			IsFolder:            req.isFolder,
			OutDir:              outDir,
			Recipients:          req.recs,
			SymmetricPassphrase: req.symPass,
			SigningKey:          req.signer,
			SigningPassphrase:   req.signPass,
			UseArmor:            req.useArmor,
			Compress:            req.compress,
			CloudBackend:        req.cloudBackend,
			CloudAuth:           req.cloudAuth,
			HistoryTarget:       req.destLabel,
			RecordHistory:       true,
			OnProgress: func(ev app.ProgressEvent) {
				title := trLocal("Đang mã hóa OpenPGP...", "Encrypting OpenPGP...")
				force := ev.Ratio == 1.0
				switch ev.Phase {
				case app.PhaseScan:
					title = trLocal("Đang quét thư mục...", "Scanning files...")
					force = true
				case app.PhaseZip:
					title = trLocal("Đang nén ZIP...", "Creating ZIP archive...")
					detail := ev.Detail
					if ev.Total > 0 {
						detail = fmt.Sprintf("%d/%d: %s", ev.Done, ev.Total, filepath.Base(ev.Detail))
					}
					emitProgress(title, detail, ev.Ratio, ev.Done == ev.Total)
					return
				case app.PhaseUpload:
					title = fmt.Sprintf(trLocal("Đang tải lên %s...", "Uploading to %s..."), cloudName)
					force = true
				case app.PhaseSave:
					title = trLocal("Đang lưu tệp...", "Saving file...")
					force = true
				case app.PhaseDone:
					return
				}
				emitProgress(title, ev.Detail, ev.Ratio, force)
			},
		})
		if encErr != nil {
			failJob(encErr)
			return
		}

		finalOut := res.OutputPath
		finalNotice := fmt.Sprintf(trLocal("Đã mã hóa -> %s", "Encrypted -> %s"), finalOut)
		if req.cloudBackend != nil {
			finalNotice = fmt.Sprintf(trLocal("Đã mã hóa & tải lên %s: %s", "Encrypted & uploaded to %s: %s"), cloudName, res.OutputName)
		}

		fyne.Do(func() {
			ui.batchQueue = nil
			if ui.reloadLocal != nil {
				ui.reloadLocal() // hiện ngay tệp .pgp/.asc vừa tạo
			}
			ui.refreshAll()
			if ui.progressGen == myGen && ui.setLocalProgress != nil {
				ui.setLocalProgress(true, trLocal("Hoàn tất mã hóa", "Encryption complete"), res.OutputName, 1.0)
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
	if _, stErr := app.CheckRegularFileLimited(filePath, pgp.MaxDecryptedSize); stErr != nil {
		ui.showErr(stErr)
		return
	}
	f, err := os.Open(filePath)
	if err != nil {
		ui.showErr(err)
		return
	}
	peek, pErr := io.ReadAll(io.LimitReader(f, 1<<20))
	_ = f.Close()
	if pErr != nil {
		ui.showErr(pErr)
		return
	}
	art := pgp.DetectPgpArtifact(peek, filePath)
	if art == "pgp-public-key" || art == "pgp-private-key" {
		parsed, pErr := app.NewService(ui.store, nil).ImportKeysFromFile(filePath, "file", app.MaxKeyImportBytes)
		if pErr != nil {
			ui.showErr(pErr)
			return
		}
		ui.refreshAll()
		ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ %s", "Imported %d key(s) from %s"), len(parsed), filepath.Base(filePath)))
		return
	}
	ui.resolveDecryptPassphrases(peek, func(passMap map[string]string, symPass string) {
		const maxWorkspaceCaptureBytes int64 = 16 << 20
		snap, _ := ui.store.Snapshot()
		res, decErr := app.NewService(ui.store, nil).DecryptFile(app.DecryptFileRequest{
			InPath:               filePath,
			FallbackOutDir:       ui.resolveLocalInboxDir(),
			UseSenderFilename:    true,
			PassphrasesByKeyID:   passMap,
			SymmetricPassphrase:  symPass,
			RequireTrustedSigner: snap.Settings.RequireTrustedSigner,
			CaptureBytesLimit:    maxWorkspaceCaptureBytes,
			RecordHistory:        true,
		})
		if decErr != nil {
			ui.showErr(decErr)
			return
		}
		outName := filepath.Base(res.OutputPath)
		if ui.reloadLocal != nil {
			ui.reloadLocal()
		}
		if res.Outcome.DecryptedSize <= maxWorkspaceCaptureBytes {
			id := ui.addMonitoredItemWithOpts(filePath, outName, "local-file", "", "", "", "", sha256File(filePath), res.Outcome, MonitoredItemOpts{
				ReadOnly:        res.SourceReadOnly,
				LocalOutputPath: res.OutputPath,
			})
			ui.refreshAll()
			ui.switchNav("monitored")
			if ui.openMonitorEditor != nil {
				ui.openMonitorEditor(id)
			}
		} else {
			ui.refreshAll()
		}
		ui.showSignatureAlertIfNeeded(res.Outcome)
		if res.RedirectedToInbox {
			ui.notify(fmt.Sprintf(ui.tr("Nguồn chỉ đọc -> Đã giải mã vào Inbox: %s", "Read-only source -> Decrypted to Inbox: %s"), res.OutputPath))
		} else {
			ui.notify(fmt.Sprintf(ui.tr("Đã giải mã -> %s", "Decrypted -> %s"), res.OutputPath))
		}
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
			sigPath, sErr := app.NewService(ui.store, nil).SignFile(app.SignFileRequest{
				InPath:        filePath,
				Signer:        signer,
				Passphrase:    pass,
				RecordHistory: true,
			})
			if sErr != nil {
				ui.showErr(sErr)
				return
			}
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
	backend, ok := cloud.GetBackend(cf.Provider)
	if !ok {
		ui.showErr(fmt.Errorf(ui.tr("Không hỗ trợ kho lưu trữ: %s", "unknown storage backend: %s"), cf.Provider))
		return
	}
	ui.notify(fmt.Sprintf(ui.tr("Đang tải %s từ %s...", "Downloading %s from %s..."), cf.Name, backend.Descriptor().DisplayName))
	go func() {
		appSvc := app.NewService(ui.store, nil)
		auth, aErr := ui.freshCloudAuth(context.Background(), cf.Provider)
		if aErr != nil {
			fyne.Do(func() { ui.showErr(aErr) })
			return
		}
		tmpPath, dlSize, dlErr := appSvc.DownloadCloudFileToTemp(context.Background(), backend, auth, cf)
		fyne.Do(func() {
			if dlErr != nil {
				ui.showErr(dlErr)
				return
			}
			var peek []byte
			if f, oErr := os.Open(tmpPath); oErr == nil {
				peek, _ = io.ReadAll(io.LimitReader(f, 1<<20))
				_ = f.Close()
			}
			art := pgp.DetectPgpArtifact(peek, cf.Name)
			if art == "pgp-public-key" || art == "pgp-private-key" {
				defer func() { _ = os.Remove(tmpPath) }()
				parsed, pErr := appSvc.ImportKeysFromFile(tmpPath, "cloud", app.MaxKeyImportBytes)
				if pErr != nil {
					ui.showErr(pErr)
					return
				}
				ui.refreshAll()
				ui.switchNav("keyring")
				ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ %s", "Imported %d key(s) from %s"), len(parsed), cf.Name))
				return
			}
			ui.resolveDecryptPassphrases(peek, func(passMap map[string]string, symPass string) {
				defer func() { _ = os.Remove(tmpPath) }()
				const maxWorkspaceCaptureBytes int64 = 16 << 20
				snap, _ := ui.store.Snapshot()
				isRO := cf.CanEdit != nil && !*cf.CanEdit
				cipherSHA := sha256File(tmpPath)
				res, decErr := appSvc.DecryptFile(app.DecryptFileRequest{
					InPath:               tmpPath,
					FallbackOutDir:       ui.resolveLocalInboxDir(),
					DefaultOutName:       pgp.StripPgpExtension(cf.Name),
					UseSenderFilename:    true,
					PassphrasesByKeyID:   passMap,
					SymmetricPassphrase:  symPass,
					RequireTrustedSigner: snap.Settings.RequireTrustedSigner,
					CaptureBytesLimit:    maxWorkspaceCaptureBytes,
					RecordHistory:        true,
				})
				if decErr != nil {
					ui.showErr(decErr)
					return
				}
				_ = dlSize
				outName := filepath.Base(res.OutputPath)
				if res.Outcome.DecryptedSize <= maxWorkspaceCaptureBytes {
					wsID := ui.addMonitoredItemWithOpts(cf.Name, outName, cf.Provider, cf.Provider, cf.ID, cf.Path, "", cipherSHA, res.Outcome, MonitoredItemOpts{
						ReadOnly:        isRO,
						LocalOutputPath: res.OutputPath,
					})
					ui.refreshAll()
					ui.switchNav("monitored")
					if ui.openMonitorEditor != nil {
						ui.openMonitorEditor(wsID)
					}
				} else {
					ui.refreshAll()
				}
				ui.showSignatureAlertIfNeeded(res.Outcome)
				ui.notify(fmt.Sprintf(ui.tr("Đã tải & giải mã -> %s", "Downloaded & decrypted -> %s"), res.OutputPath))
			})
		})
	}()
}

func (ui *AppUI) importKeyFromCloudFile(cf cloud.CloudFileEntry) {
	backend, ok := cloud.GetBackend(cf.Provider)
	if !ok {
		ui.showErr(fmt.Errorf(ui.tr("Không hỗ trợ kho lưu trữ: %s", "unknown storage backend: %s"), cf.Provider))
		return
	}
	ui.notify(fmt.Sprintf(ui.tr("Đang tải khóa %s...", "Downloading key %s..."), cf.Name))
	go func() {
		appSvc := app.NewService(ui.store, nil)
		auth, aErr := ui.freshCloudAuth(context.Background(), cf.Provider)
		if aErr != nil {
			fyne.Do(func() { ui.showErr(aErr) })
			return
		}
		dlBytes, dlErr := appSvc.DownloadCloudFile(context.Background(), backend, auth, cf)
		fyne.Do(func() {
			if dlErr != nil {
				ui.showErr(dlErr)
				return
			}
			parsed, pErr := appSvc.ImportKeysFromBytes(dlBytes, "cloud")
			if pErr != nil {
				ui.showErr(pErr)
				return
			}
			ui.refreshAll()
			ui.notify(fmt.Sprintf(ui.tr("Đã nhập %d khóa từ %s", "Imported %d key(s) from %s"), len(parsed), cf.Name))
		})
	}()
}

func (ui *AppUI) shareCloudFile(cf cloud.CloudFileEntry) {
	backend, ok := cloud.GetBackend(cf.Provider)
	if !ok {
		ui.showErr(fmt.Errorf(ui.tr("Không hỗ trợ kho lưu trữ: %s", "unknown storage backend: %s"), cf.Provider))
		return
	}
	ui.notify(fmt.Sprintf(ui.tr("Đang tạo link chia sẻ cho %s...", "Creating share link for %s..."), cf.Name))
	go func() {
		auth, aErr := ui.freshCloudAuth(context.Background(), cf.Provider)
		if aErr != nil {
			fyne.Do(func() { ui.showErr(aErr) })
			return
		}
		shareURL, sErr := backend.Share(context.Background(), auth, cf)
		fyne.Do(func() {
			if sErr != nil {
				ui.showErr(sErr)
				return
			}
			ui.fyneApp.Clipboard().SetContent(shareURL)
			dialog.ShowInformation(ui.tr("Link chia sẻ đã sao chép", "Public Share Link Copied"), shareURL, ui.win)
		})
	}()
}
