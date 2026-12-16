package fyneui

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/app"
	"github.com/keynix-app/keynix/internal/cloud"
)

func (ui *AppUI) openStealthLocalPackage(indexPath, sourceDir string) {
	rawIdx, err := app.ReadRegularFileLimited(indexPath, app.MaxKeyImportBytes)
	if err != nil {
		ui.showErr(err)
		return
	}
	ui.resolveDecryptPassphrases(rawIdx, func(passMap map[string]string, symPass string) {
		snap, _ := ui.store.Snapshot()
		svc := app.NewService(ui.store, nil)
		opened, oErr := svc.OpenStealthIndex(rawIdx, passMap, symPass, snap.Settings.RequireTrustedSigner)
		if oErr != nil {
			ui.showErr(oErr)
			return
		}
		ui.showStealthPackageSheet(opened, sourceDir, nil, cloud.BackendAuth{}, nil, passMap, symPass)
	})
}

func (ui *AppUI) openStealthCloudPackage(backend cloud.StorageBackend, auth cloud.BackendAuth, indexEntry cloud.CloudFileEntry, folderEntries []cloud.CloudFileEntry) {
	ui.notify(ui.tr("Đang tải chỉ mục Stealth (_keynix_index.pgp)...", "Downloading stealth index (_keynix_index.pgp)..."))
	go func() {
		svc := app.NewService(ui.store, nil)
		rawIdx, dlErr := svc.DownloadCloudFile(context.Background(), backend, auth, indexEntry)
		fyne.Do(func() {
			if dlErr != nil {
				ui.showErr(dlErr)
				return
			}
			ui.resolveDecryptPassphrases(rawIdx, func(passMap map[string]string, symPass string) {
				snap, _ := ui.store.Snapshot()
				opened, oErr := svc.OpenStealthIndex(rawIdx, passMap, symPass, snap.Settings.RequireTrustedSigner)
				if oErr != nil {
					ui.showErr(oErr)
					return
				}
				ui.showStealthPackageSheet(opened, "", backend, auth, folderEntries, passMap, symPass)
			})
		})
	}()
}

func (ui *AppUI) showStealthPackageSheet(
	opened app.StealthIndexResult,
	sourceDir string,
	backend cloud.StorageBackend,
	auth cloud.BackendAuth,
	cloudEntries []cloud.CloudFileEntry,
	passMap map[string]string,
	symPass string,
) {
	ui.showSignatureAlertIfNeeded(opened.Outcome)

	cloudByID := map[string]cloud.CloudFileEntry{}
	cloudByName := map[string]cloud.CloudFileEntry{}
	for _, ce := range cloudEntries {
		cloudByID[ce.ID] = ce
		cloudByName[ce.Name] = ce
	}

	outDirEntry := widget.NewEntry()
	outDirEntry.SetText(filepath.Join(ui.resolveLocalInboxDir(), "Stealth-"+opened.Index.CreatedAt[:minInt(10, len(opened.Index.CreatedAt))]))
	browseOutBtn := widget.NewButtonWithIcon(ui.tr("Chọn...", "Browse..."), theme.FolderOpenIcon(), func() {
		dialog.ShowFolderOpen(func(lu fyne.ListableURI, err error) {
			if err == nil && lu != nil {
				outDirEntry.SetText(lu.Path())
			}
		}, ui.win)
	})

	checks := make([]*widget.Check, len(opened.Index.Entries))
	var rows []fyne.CanvasObject
	for i, ent := range opened.Index.Entries {
		lbl := fmt.Sprintf("%s (%s)", ent.OriginalName, formatBytesHuman(ent.Size))
		chk := widget.NewCheck(lbl, nil)
		chk.SetChecked(true)
		checks[i] = chk
		rows = append(rows, chk)
	}

	title := opened.Index.Title
	if title == "" {
		title = ui.tr("Gói chia sẻ Stealth", "Stealth Share Package")
	}
	sigSummary := ui.formatSignatureSummary(opened.Outcome.Signatures)

	body := container.NewVBox(
		ui.makeHeading(title, 15),
		ui.makeMutedWrap(fmt.Sprintf("%s: %s", ui.tr("Chữ ký chỉ mục", "Index signature"), sigSummary)),
		widget.NewSeparator(),
		ui.makeMutedText(ui.tr("Thư mục lưu tệp giải mã (tự kiểm tra SHA-256):", "Extract destination (SHA-256 verified):"), 12),
		container.NewBorder(nil, nil, nil, browseOutBtn, outDirEntry),
		widget.NewSeparator(),
		container.NewVScroll(container.NewVBox(rows...)),
	)

	d := ui.newConfirmSheet(
		ui.tr("Mở Stealth Share", "Open Stealth Share"),
		ui.tr("Giải mã các tệp đã chọn", "Decrypt Selected"),
		ui.tr("Đóng", "Close"),
		body,
		func(ok bool) {
			if !ok {
				return
			}
			outDir := strings.TrimSpace(outDirEntry.Text)
			if outDir == "" {
				ui.showErr(errors.New(ui.tr("Chưa chọn thư mục đích", "Destination folder is required")))
				return
			}
			var selected []app.StealthIndexEntry
			for i, chk := range checks {
				if chk.Checked {
					selected = append(selected, opened.Index.Entries[i])
				}
			}
			if len(selected) == 0 {
				return
			}
			ui.notify(fmt.Sprintf(ui.tr("Đang giải mã %d tệp Stealth...", "Decrypting %d stealth file(s)..."), len(selected)))
			go func() {
				snap, _ := ui.store.Snapshot()
				svc := app.NewService(ui.store, nil)
				extracted := 0
				for _, ent := range selected {
					var cf cloud.CloudFileEntry
					if backend != nil {
						if ent.CloudFileID != "" {
							cf = cloudByID[ent.CloudFileID]
						}
						if cf.ID == "" {
							cf = cloudByName[ent.BlobName]
						}
						if cf.ID == "" && cf.Path == "" {
							fyne.Do(func() {
								ui.showErr(fmt.Errorf(ui.tr("Không tìm thấy blob cloud cho %s (%s)", "Missing cloud blob for %s (%s)"), ent.OriginalName, ent.BlobName))
							})
							return
						}
					}
					_, exErr := svc.ExtractStealthEntry(context.Background(), app.ExtractStealthRequest{
						Entry:                ent,
						SourceDir:            sourceDir,
						CloudBackend:         backend,
						CloudAuth:            auth,
						CloudEntry:           cf,
						OutDir:               outDir,
						PassphrasesByKeyID:   passMap,
						SymmetricPassphrase:  symPass,
						RequireTrustedSigner: snap.Settings.RequireTrustedSigner,
					})
					if exErr != nil {
						fyne.Do(func() { ui.showErr(exErr) })
						return
					}
					extracted++
				}
				ui.store.AddHistory("decrypt", fmt.Sprintf("%d stealth file(s)", extracted), "success", outDir)
				fyne.Do(func() {
					ui.refreshAll()
					ui.notify(fmt.Sprintf(ui.tr("Đã giải mã & xác thực SHA-256 cho %d tệp -> %s", "Decrypted & SHA-256 verified %d file(s) -> %s"), extracted, outDir))
				})
			}()
		},
	)
	d.Resize(fyne.NewSize(620, 460))
	d.Show()
}

func (ui *AppUI) showCloudShareDialog(cf cloud.CloudFileEntry) {
	if cf.Provider != "google" && cf.Provider != "onedrive" {
		ui.shareCloudFile(cf)
		return
	}
	modeRadio := widget.NewRadioGroup([]string{
		ui.tr("Công khai qua Link (Anyone with link)", "Public Link (Anyone with link)"),
		ui.tr("Đích danh Email đồng nghiệp", "Specific Colleague Email"),
	}, nil)
	modeRadio.SetSelected(modeRadio.Options[1])

	emailEntry := widget.NewEntry()
	emailEntry.SetPlaceHolder("colleague@company.com")
	roleSelect, roleValue := newChoiceSelect([]choice{
		{"reader", ui.tr("Chỉ đọc (Reader / RO)", "Read-Only (Reader)")},
		{"writer", ui.tr("Chỉnh sửa (Editor / RW)", "Can Edit (Writer)")},
	}, "reader")

	targetBox := container.NewVBox(
		widget.NewForm(
			widget.NewFormItem("Email", emailEntry),
			widget.NewFormItem(ui.tr("Quyền", "Role"), roleSelect),
		),
	)
	modeRadio.OnChanged = func(s string) {
		if s == modeRadio.Options[1] {
			targetBox.Show()
		} else {
			targetBox.Hide()
		}
	}

	body := container.NewVBox(
		ui.makeMutedWrap(fmt.Sprintf("%s: %s", ui.tr("Mục chia sẻ", "Target"), cf.Name)),
		modeRadio,
		targetBox,
	)

	d := ui.newConfirmSheet(
		ui.tr("Chia sẻ Cloud", "Cloud Share Settings"),
		ui.tr("Tạo quyền chia sẻ", "Share Now"),
		ui.tr("Hủy", "Cancel"),
		body,
		func(ok bool) {
			if !ok {
				return
			}
			isUser := modeRadio.Selected == modeRadio.Options[1]
			email := strings.TrimSpace(emailEntry.Text)
			role := roleValue()
			if !isUser {
				ui.shareCloudFile(cf)
				return
			}
			ui.notify(fmt.Sprintf(ui.tr("Đang cấp quyền %s cho %s...", "Sharing %s with %s..."), cf.Name, email))
			go func() {
				auth, aErr := ui.freshCloudAuth(context.Background(), cf.Provider)
				if aErr != nil {
					fyne.Do(func() { ui.showErr(aErr) })
					return
				}
				var shareURL string
				var sErr error
				if cf.Provider == "onedrive" {
					shareURL, sErr = cloud.InviteOneDriveUser(context.Background(), auth.AccessToken, cf.ID, email, role)
				} else {
					shareURL, sErr = cloud.ShareGoogleDriveFileWithUser(context.Background(), auth.AccessToken, cf.ID, email, role)
				}
				fyne.Do(func() {
					if sErr != nil {
						ui.showErr(sErr)
						return
					}
					ui.fyneApp.Clipboard().SetContent(shareURL)
					dialog.ShowInformation(
						ui.tr("Đã chia sẻ đích danh", "Shared with Colleague"),
						fmt.Sprintf("%s (%s)\n%s", email, role, shareURL),
						ui.win,
					)
				})
			}()
		},
	)
	d.Resize(fyne.NewSize(500, 320))
	d.Show()
}

func (ui *AppUI) showGoogleDrivePermissionsDialog(cf cloud.CloudFileEntry) {
	if cf.Provider != "google" && cf.Provider != "onedrive" {
		return
	}
	statusLbl := widget.NewLabel(ui.tr("Đang tải danh sách quyền...", "Loading permissions..."))
	statusLbl.Wrapping = fyne.TextWrapWord
	listBox := container.NewVBox(statusLbl)

	var reloadPerms func()
	reloadPerms = func() {
		go func() {
			auth, aErr := ui.freshCloudAuth(context.Background(), cf.Provider)
			if aErr != nil {
				fyne.Do(func() { statusLbl.SetText(aErr.Error()) })
				return
			}
			var perms []cloud.DrivePermission
			var pErr error
			if cf.Provider == "onedrive" {
				perms, pErr = cloud.ListOneDrivePermissions(context.Background(), auth.AccessToken, cf.ID)
			} else {
				perms, pErr = cloud.ListGoogleDrivePermissions(context.Background(), auth.AccessToken, cf.ID)
			}
			fyne.Do(func() {
				if pErr != nil {
					statusLbl.SetText(pErr.Error())
					listBox.Objects = []fyne.CanvasObject{statusLbl}
					listBox.Refresh()
					return
				}
				var rows []fyne.CanvasObject
				for _, p := range perms {
					perm := p
					who := perm.EmailAddress
					if who == "" {
						who = perm.DisplayName
					}
					if who == "" {
						who = perm.Type
					}
					lbl := ui.makeMutedText(fmt.Sprintf("%s • %s (%s)", who, perm.Role, perm.Type), 12)
					if perm.Role == "owner" {
						rows = append(rows, lbl)
						continue
					}
					revBtn := widget.NewButton(ui.tr("Thu hồi", "Revoke"), func() {
						revPermID := perm.ID
						targetWho := who
						msg := fmt.Sprintf(
							ui.tr("Thu hồi quyền truy cập (%s) của %s trên tệp \"%s\"?", "Revoke %s access for %s on \"%s\"?"),
							perm.Role, targetWho, cf.Name,
						)
						ui.confirmDanger(ui.tr("Xác nhận thu hồi quyền", "Confirm Access Revocation"), msg, ui.tr("Thu hồi", "Revoke"), func() {
							go func() {
								a2, err2 := ui.freshCloudAuth(context.Background(), cf.Provider)
								if err2 != nil {
									fyne.Do(func() { ui.showErr(err2) })
									return
								}
								var rErr error
								if cf.Provider == "onedrive" {
									rErr = cloud.RevokeOneDrivePermission(context.Background(), a2.AccessToken, cf.ID, revPermID)
								} else {
									rErr = cloud.RevokeGoogleDrivePermission(context.Background(), a2.AccessToken, cf.ID, revPermID)
								}
								if rErr != nil {
									fyne.Do(func() { ui.showErr(rErr) })
									return
								}
								fyne.Do(func() {
									ui.notify(ui.tr("Đã thu hồi quyền truy cập.", "Access permission revoked."))
									reloadPerms()
								})
							}()
						})
					})
					revBtn.Importance = widget.LowImportance
					rows = append(rows, container.NewBorder(nil, nil, nil, revBtn, lbl))
				}
				if len(rows) == 0 {
					rows = []fyne.CanvasObject{ui.makeMutedText(ui.tr("Không có quyền chia sẻ nào.", "No shared permissions."), 12)}
				}
				listBox.Objects = rows
				listBox.Refresh()
			})
		}()
	}
	reloadPerms()

	d := ui.newSheet(
		fmt.Sprintf("%s — %s", ui.tr("Quyền truy cập", "Permissions"), truncateMiddle(cf.Name, 24)),
		container.NewVScroll(listBox),
		ui.tr("Đóng", "Close"),
	)
	d.Resize(fyne.NewSize(540, 380))
	d.Show()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
