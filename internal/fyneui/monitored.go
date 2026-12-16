package fyneui

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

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

func (ui *AppUI) buildMonitoredView() fyne.CanvasObject {
	var selectedMonitorID string
	monitorMeta := widget.NewLabel(ui.tr("Chọn một file đang theo dõi bên trái để xem/sửa và Encrypt Back.", "Select a monitored item on the left to inspect/edit and Encrypt Back."))
	monitorMeta.Wrapping = fyne.TextWrapWord

	monitorEditor := widget.NewMultiLineEntry()
	monitorEditor.SetMinRowsVisible(13)
	monitorEditor.OnChanged = func(string) { ui.store.Touch() }

	var encryptBackBtn, saveCopyBtn *widget.Button
	var monitoredItems []vault.MonitoredItem
	monitoredList := widget.NewList(
		func() int { return len(monitoredItems) },
		func() fyne.CanvasObject { return widget.NewLabel("mon") },
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			m := monitoredItems[id]
			ro := ""
			if m.ReadOnly {
				ro = " [RO]"
			}
			dirty := ""
			if m.IsDirty {
				dirty = " [Modified]"
			}
			obj.(*widget.Label).SetText(fmt.Sprintf("%s (%s)%s%s", m.DecryptedName, m.SourceType, ro, dirty))
		},
	)

	openItem := func(m vault.MonitoredItem) {
		selectedMonitorID = m.ID
		raw, _ := base64.StdEncoding.DecodeString(m.ContentBytesBase64)
		monitorEditor.SetText(string(raw))
		modeTxt := ui.tr("Hai chiều (RW)", "Read-Write")
		if m.ReadOnly {
			modeTxt = ui.tr("CHỈ ĐỌC (RO)", "READ-ONLY (RO)")
		}
		meta := fmt.Sprintf("%s -> %s | %s: %s | %s", m.SourceName, m.DecryptedName, ui.tr("Nguồn", "Source"), m.SourceType, modeTxt)
		if len(m.RecipientLabels) > 0 {
			meta += " | " + ui.tr("Người nhận: ", "Recipients: ") + strings.Join(m.RecipientLabels, ", ")
		}
		if m.SignatureSummary != "" {
			meta += "\n" + ui.tr("Chữ ký: ", "Signature: ") + m.SignatureSummary
		}
		if m.LocalOutputPath != "" {
			meta += "\n" + ui.tr("Đã lưu tại: ", "Saved at: ") + m.LocalOutputPath
		}
		monitorMeta.SetText(meta)
		if encryptBackBtn != nil {
			if m.ReadOnly {
				encryptBackBtn.Disable()
			} else {
				encryptBackBtn.Enable()
			}
		}
		if saveCopyBtn != nil {
			saveCopyBtn.Enable()
		}
		mc := m
		ui.setSelectedItem(&InspectorItem{
			Kind:      "monitored",
			Title:     mc.DecryptedName,
			Monitored: &mc,
		})
	}

	monitoredList.OnSelected = func(id widget.ListItemID) {
		if id < len(monitoredItems) {
			openItem(monitoredItems[id])
		}
	}

	ui.openMonitorEditor = func(id string) {
		snap, _ := ui.store.Snapshot()
		for _, m := range snap.Monitored {
			if m.ID == id {
				openItem(m)
				return
			}
		}
	}

	saveDraftBtn := widget.NewButton(ui.tr("Lưu nháp vào Vault", "Save Draft to Vault"), func() {
		if selectedMonitorID == "" {
			return
		}
		if uErr := ui.store.Update(func(d *vault.VaultData) error {
			for i := range d.Monitored {
				if d.Monitored[i].ID == selectedMonitorID {
					b := []byte(monitorEditor.Text)
					d.Monitored[i].ContentBytesBase64 = base64.StdEncoding.EncodeToString(b)
					d.Monitored[i].DecryptedSHA256 = pgp.ComputeSHA256(b)
					d.Monitored[i].IsDirty = true
					d.Monitored[i].LastModifiedAt = time.Now().UTC().Format(time.RFC3339)
				}
			}
			return nil
		}); uErr != nil {
			ui.showErr(uErr)
			return
		}
		ui.refreshAll()
		ui.notify(ui.tr("Đã lưu nháp vào Vault.", "Draft saved to vault."))
	})

	encryptBackWrap := makePrimaryCTA(ui.tr("Encrypt Back về nguồn", "Encrypt Back to Source"), theme.DocumentSaveIcon(), func() {
		if selectedMonitorID == "" {
			return
		}
		snap, err := ui.store.Snapshot()
		if err != nil {
			return
		}
		var target *vault.MonitoredItem
		for i := range snap.Monitored {
			if snap.Monitored[i].ID == selectedMonitorID {
				target = &snap.Monitored[i]
				break
			}
		}
		if target == nil {
			return
		}
		var recs []pgp.StoredKey
		var missing []string
		for _, rid := range target.RecipientKeyIDs {
			found := false
			for _, k := range snap.Keyring {
				if k.ID == rid {
					recs = append(recs, k)
					found = true
				}
			}
			if !found {
				missing = append(missing, rid)
			}
		}
		var executeBack func(sym string, forceConflict bool)
		executeBack = func(sym string, forceConflict bool) {
			plainBytes := []byte(monitorEditor.Text)
			targetCopy := *target
			recsCopy := append([]pgp.StoredKey(nil), recs...)
			useArmor := snap.Settings.DefaultArmorOutput
			compress := snap.Settings.DefaultCompress
			backend, hasCloud := cloud.GetBackend(targetCopy.SourceType)

			finishUI := func(appSvc *app.Service, res app.EncryptBackResult, ebErr error) {
				if errors.Is(ebErr, app.ErrEncryptBackConflict) {
					dialog.ShowConfirm(
						ui.tr("Phát hiện xung đột phiên bản!", "Version Conflict Detected!"),
						ui.tr(
							"Tệp nguồn đã bị người khác chỉnh sửa sau khi bạn giải mã.\nBạn có muốn GHI ĐÈ lên bản mới nhất trên nguồn không? (Chọn Không để giữ nguyên hoặc Lưu bản sao cục bộ.)",
							"The source file changed after you decrypted it.\nOverwrite the remote/disk version anyway? (Choose No to keep it intact or Save Local Copy.)",
						),
						func(overwrite bool) {
							if overwrite {
								executeBack(sym, true)
							}
						},
						ui.win,
					)
					return
				}
				if ebErr != nil {
					ui.showErr(ebErr)
					return
				}
				if res.NeedsCustomSave {
					dialog.ShowFileSave(func(wc fyne.URIWriteCloser, fErr error) {
						if fErr != nil || wc == nil {
							return
						}
						_, wErr := wc.Write(res.CipherBytes)
						cErr := wc.Close()
						if wErr != nil {
							ui.showErr(wErr)
							return
						}
						if cErr != nil {
							ui.showErr(cErr)
							return
						}
						if uErr := appSvc.CommitMonitoredEncryptBack(targetCopy.ID, targetCopy.SourceName, targetCopy.SourceType, plainBytes); uErr != nil {
							ui.showErr(uErr)
							return
						}
						ui.refreshAll()
						ui.notify(fmt.Sprintf(ui.tr("Đã Encrypt Back về %s", "Encrypted back to %s"), targetCopy.SourceName))
					}, ui.win)
					return
				}
				ui.refreshAll()
				ui.notify(fmt.Sprintf(ui.tr("Đã Encrypt Back về %s", "Encrypted back to %s"), targetCopy.SourceName))
			}

			appSvc := app.NewService(ui.store, nil)
			if !hasCloud {
				res, ebErr := appSvc.EncryptBackMonitored(context.Background(), app.EncryptBackRequest{
					Target:                 targetCopy,
					PlainBytes:             plainBytes,
					Recipients:             recsCopy,
					Symmetric:              sym,
					UseArmor:               useArmor,
					Compress:               compress,
					ForceOverwriteConflict: forceConflict,
				})
				finishUI(appSvc, res, ebErr)
				return
			}

			ui.notify(fmt.Sprintf(ui.tr("Đang Encrypt Back lên %s...", "Encrypting back to %s..."), targetCopy.SourceName))
			go func() {
				auth, aErr := ui.freshCloudAuth(context.Background(), targetCopy.SourceType)
				if aErr != nil {
					fyne.Do(func() { ui.showErr(aErr) })
					return
				}
				res, ebErr := appSvc.EncryptBackMonitored(context.Background(), app.EncryptBackRequest{
					Target:                 targetCopy,
					PlainBytes:             plainBytes,
					Recipients:             recsCopy,
					Symmetric:              sym,
					UseArmor:               useArmor,
					Compress:               compress,
					CloudBackend:           backend,
					CloudAuth:              auth,
					ForceOverwriteConflict: forceConflict,
				})
				fyne.Do(func() {
					finishUI(appSvc, res, ebErr)
				})
			}()
		}
		reEncrypt := func(sym string) {
			executeBack(sym, false)
		}
		if target.IsSymmetric || len(recs) == 0 {
			ui.promptPassphrase(ui.tr("Passphrase đối xứng cho Encrypt Back", "Symmetric Passphrase for Encrypt Back"), reEncrypt)
			return
		}
		// The recipient list comes from the file that was received: show it before
		// re-encrypting, so edits are never silently sent to someone unexpected.
		var lines []string
		for _, k := range recs {
			lines = append(lines, "• "+keyLabelWithID(k))
		}
		msg := fmt.Sprintf(ui.tr("Ghi đè %s và mã hóa cho:\n%s", "Overwrite %s, encrypted for:\n%s"), target.SourceName, strings.Join(lines, "\n"))
		if len(missing) > 0 {
			msg += "\n\n" + fmt.Sprintf(ui.tr("Không có trong Keyring nên sẽ KHÔNG đọc được nữa: %s", "Not in your keyring, will NOT be able to read it: %s"), strings.Join(missing, ", "))
		}
		dialog.ShowConfirm(ui.tr("Xác nhận Encrypt Back", "Confirm Encrypt Back"), msg, func(ok bool) {
			if ok {
				reEncrypt("")
			}
		}, ui.win)
	})
	if c, ok := encryptBackWrap.(*fyne.Container); ok && len(c.Objects) > 1 {
		encryptBackBtn, _ = c.Objects[1].(*widget.Button)
	}

	saveCopyBtn = widget.NewButtonWithIcon(ui.tr("Lưu bản sao...", "Save Local Copy..."), theme.DownloadIcon(), func() {
		if selectedMonitorID == "" {
			return
		}
		dialog.ShowFileSave(func(wc fyne.URIWriteCloser, err error) {
			if err != nil || wc == nil {
				return
			}
			_, wErr := wc.Write([]byte(monitorEditor.Text))
			cErr := wc.Close()
			if wErr != nil {
				ui.showErr(wErr)
				return
			}
			if cErr != nil {
				ui.showErr(cErr)
				return
			}
			ui.notify(ui.tr("Đã lưu bản sao cục bộ.", "Local copy saved."))
		}, ui.win)
	})
	saveCopyBtn.Disable()

	removeBtn := widget.NewButtonWithIcon(ui.tr("Bỏ theo dõi", "Stop Monitoring"), theme.DeleteIcon(), func() {
		if selectedMonitorID == "" {
			return
		}
		targetID := selectedMonitorID
		itemName := targetID
		for _, m := range monitoredItems {
			if m.ID == targetID && m.SourceName != "" {
				itemName = m.SourceName
				break
			}
		}
		msg := fmt.Sprintf(
			ui.tr("Bỏ theo dõi \"%s\"? Các chỉnh sửa nháp chưa Encrypt Back trong mục này sẽ không còn được theo dõi.", "Stop monitoring \"%s\"? Any unsaved vault drafts for this item will be discarded."),
			itemName,
		)
		ui.confirmDanger(ui.tr("Bỏ theo dõi đồng bộ?", "Stop Monitoring Item?"), msg, ui.tr("Bỏ theo dõi", "Stop Monitoring"), func() {
			if uErr := ui.store.Update(func(d *vault.VaultData) error {
				next := make([]vault.MonitoredItem, 0, len(d.Monitored))
				for _, m := range d.Monitored {
					if m.ID != targetID {
						next = append(next, m)
					}
				}
				d.Monitored = next
				return nil
			}); uErr != nil {
				ui.showErr(uErr)
				return
			}
			selectedMonitorID = ""
			monitorEditor.SetText("")
			ui.selectedItem = nil
			ui.refreshAll()
		})
	})

	ui.refreshFns = append(ui.refreshFns, func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			return
		}
		ql := strings.ToLower(strings.TrimSpace(ui.searchQuery))
		monitoredItems = nil
		for _, m := range snap.Monitored {
			if ql == "" || strings.Contains(strings.ToLower(m.DecryptedName), ql) || strings.Contains(strings.ToLower(m.SourceName), ql) {
				monitoredItems = append(monitoredItems, m)
			}
		}
		monitoredList.Refresh()
	})

	split := container.NewHSplit(
		ui.makeCard(container.NewBorder(ui.makeHeading(ui.tr("Danh sách đang theo dõi", "Monitored Sync Items"), 14), nil, nil, nil, monitoredList), nil),
		ui.makeCard(container.NewBorder(
			monitorMeta,
			container.NewHBox(saveDraftBtn, encryptBackWrap, saveCopyBtn, removeBtn),
			nil, nil,
			monitorEditor,
		), nil),
	)
	split.SetOffset(0.32)
	return split
}
