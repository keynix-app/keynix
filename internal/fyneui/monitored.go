package fyneui

import (
	"context"
	"encoding/base64"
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

	var monitoredItems []vault.MonitoredItem
	monitoredList := widget.NewList(
		func() int { return len(monitoredItems) },
		func() fyne.CanvasObject { return widget.NewLabel("mon") },
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			m := monitoredItems[id]
			dirty := ""
			if m.IsDirty {
				dirty = " [Modified]"
			}
			obj.(*widget.Label).SetText(fmt.Sprintf("%s (%s)%s", m.DecryptedName, m.SourceType, dirty))
		},
	)

	openItem := func(m vault.MonitoredItem) {
		selectedMonitorID = m.ID
		raw, _ := base64.StdEncoding.DecodeString(m.ContentBytesBase64)
		monitorEditor.SetText(string(raw))
		monitorMeta.SetText(fmt.Sprintf("%s -> %s | Source: %s | Recipients: %s", m.SourceName, m.DecryptedName, m.SourceType, strings.Join(m.RecipientLabels, ", ")))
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

	encryptBackBtn := makePrimaryCTA(ui.tr("Encrypt Back về nguồn", "Encrypt Back to Source"), theme.DocumentSaveIcon(), func() {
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
		reEncrypt := func(sym string) {
			plainBytes := []byte(monitorEditor.Text)
			targetCopy := *target
			recsCopy := append([]pgp.StoredKey(nil), recs...)
			useArmor := snap.Settings.DefaultArmorOutput
			compress := snap.Settings.DefaultCompress
			backend, hasCloud := cloud.GetBackend(targetCopy.SourceType)

			finishUI := func(appSvc *app.Service, res app.EncryptBackResult, ebErr error) {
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
					Target:     targetCopy,
					PlainBytes: plainBytes,
					Recipients: recsCopy,
					Symmetric:  sym,
					UseArmor:   useArmor,
					Compress:   compress,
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
					Target:       targetCopy,
					PlainBytes:   plainBytes,
					Recipients:   recsCopy,
					Symmetric:    sym,
					UseArmor:     useArmor,
					Compress:     compress,
					CloudBackend: backend,
					CloudAuth:    auth,
				})
				fyne.Do(func() {
					finishUI(appSvc, res, ebErr)
				})
			}()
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

	removeBtn := widget.NewButtonWithIcon(ui.tr("Bỏ theo dõi", "Stop Monitoring"), theme.DeleteIcon(), func() {
		if selectedMonitorID == "" {
			return
		}
		if uErr := ui.store.Update(func(d *vault.VaultData) error {
			next := make([]vault.MonitoredItem, 0, len(d.Monitored))
			for _, m := range d.Monitored {
				if m.ID != selectedMonitorID {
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
			container.NewHBox(saveDraftBtn, encryptBackBtn, removeBtn),
			nil, nil,
			monitorEditor,
		), nil),
	)
	split.SetOffset(0.32)
	return split
}
