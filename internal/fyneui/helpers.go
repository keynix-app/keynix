package fyneui

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/i18n"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

// lang returns the active UI language ("vi" or "en"). It is cached in ui.curLang and
// refreshed from the vault settings on unlock and when settings are saved.
func (ui *AppUI) lang() string {
	if ui.curLang != "" {
		return ui.curLang
	}
	if ui.fallbackLang != "" {
		return ui.fallbackLang
	}
	return "en"
}

// syncLang reloads the cached language from the unlocked vault.
func (ui *AppUI) syncLang() {
	if ui.gateLangPicked {
		ui.gateLangPicked = false
		chosen := i18n.Normalize(ui.fallbackLang)
		if err := ui.store.UpdateQuiet(func(d *vault.VaultData) error {
			d.Settings.Language = chosen
			return nil
		}); err == nil {
			ui.curLang = chosen
			return
		}
	}
	if snap, err := ui.store.Snapshot(); err == nil && snap.Settings.Language != "" {
		ui.curLang = i18n.Normalize(snap.Settings.Language)
		ui.fallbackLang = ui.curLang
	}
}

func (ui *AppUI) tr(vi, en string) string {
	if ui.lang() == "vi" {
		return vi
	}
	return en
}

// sigStatus formats one signature verification result.
func (ui *AppUI) sigStatus(valid bool, signer, keyID, errText string) string {
	if valid {
		return fmt.Sprintf(ui.tr("✔ Chữ ký hợp lệ: %s (%s)", "✔ Valid signature: %s (%s)"), signer, keyID)
	}
	if errText != "" {
		return fmt.Sprintf(ui.tr("✘ Chữ ký KHÔNG hợp lệ (%s): %s", "✘ INVALID signature (%s): %s"), keyID, i18n.LocalizeError(errors.New(errText), ui.lang()))
	}
	return fmt.Sprintf(ui.tr("✘ Chữ ký KHÔNG hợp lệ (%s)", "✘ INVALID signature (%s)"), keyID)
}

// showErr shows err in an error dialog, translated to the active language.
func (ui *AppUI) showErr(err error) {
	if err == nil {
		return
	}
	dialog.ShowError(errors.New(i18n.LocalizeError(err, ui.lang())), ui.win)
}

func (ui *AppUI) notify(msg string) {
	ui.statusLabel.SetText(msg)
}

func (ui *AppUI) copySensitive(text string) {
	ui.win.Clipboard().SetContent(text)
	snap, err := ui.store.Snapshot()
	sec := 45
	if err == nil {
		sec = snap.Settings.ClipboardClearSeconds
	}
	if sec <= 0 {
		ui.notify(ui.tr("Đã sao chép vào Clipboard.", "Copied to Clipboard."))
		return
	}
	ui.notify(fmt.Sprintf(ui.tr("Đã sao chép (tự xóa sau %ds).", "Copied (auto-clear in %ds)."), sec))
	token := time.Now().UnixNano()
	ui.clipClearToken = token
	go func() {
		time.Sleep(time.Duration(sec) * time.Second)
		fyne.Do(func() {
			if ui.clipClearToken == token {
				ui.win.Clipboard().SetContent("")
				ui.notify(ui.tr("Đã tự động xóa dữ liệu nhạy cảm khỏi Clipboard.", "Sensitive clipboard auto-cleared."))
			}
		})
	}()
}

func (ui *AppUI) promptPassphrase(title string, onOK func(pass string)) {
	passEntry := widget.NewPasswordEntry()
	passEntry.SetPlaceHolder(ui.tr("Nhập mật khẩu khóa...", "Enter passphrase..."))
	d := dialog.NewForm(
		title,
		ui.tr("Mở khóa", "Unlock"),
		ui.tr("Hủy", "Cancel"),
		[]*widget.FormItem{
			widget.NewFormItem(ui.tr("Mật khẩu", "Passphrase"), passEntry),
		},
		func(ok bool) {
			if ok {
				onOK(passEntry.Text)
			}
		},
		ui.win,
	)
	d.Resize(fyne.NewSize(420, 170))
	d.Show()
}

func (ui *AppUI) resolveSignPassphrase(signer pgp.StoredKey, onReady func(pass string)) {
	if !pgp.IsPassphraseProtected(signer) {
		onReady("")
		return
	}
	if cached, ok := ui.store.GetCachedPassphrase(signer.ID); ok {
		onReady(cached)
		return
	}
	ui.promptPassphrase(fmt.Sprintf("%s (%s)", ui.tr("Mở khóa để ký", "Unlock Signing Key"), signer.ID), func(pass string) {
		ui.store.CachePassphrase(signer.ID, pass)
		onReady(pass)
	})
}

func (ui *AppUI) resolveDecryptPassphrases(
	rawBytes []byte,
	onReady func(passMap map[string]string, symPass string),
) {
	snap, err := ui.store.Snapshot()
	if err != nil {
		ui.showErr(err)
		return
	}
	recIDs, isSym, err := pgp.InspectEncryptedRecipients(rawBytes)
	if err != nil {
		ui.showErr(err)
		return
	}
	if isSym {
		ui.promptPassphrase(ui.tr("Nhập mật khẩu đối xứng", "Enter Symmetric Passphrase"), func(pass string) {
			onReady(nil, pass)
		})
		return
	}
	cands := pgp.FindMatchingPrivateKeys(snap.Keyring, recIDs)
	if len(cands) == 0 {
		dialog.ShowInformation(
			ui.tr("Không tìm thấy khóa", "No Matching Key"),
			fmt.Sprintf("%s: %s", ui.tr("Không có khóa riêng phù hợp trong Keyring", "Missing private key for recipients"), strings.Join(recIDs, ", ")),
			ui.win,
		)
		return
	}
	for _, c := range cands {
		if !pgp.IsPassphraseProtected(c) {
			onReady(map[string]string{c.ID: ""}, "")
			return
		}
		if cached, ok := ui.store.GetCachedPassphrase(c.ID); ok {
			onReady(map[string]string{c.ID: cached}, "")
			return
		}
	}
	first := cands[0]
	ui.promptPassphrase(fmt.Sprintf("%s — %s (%s)", ui.tr("Giải mã bằng khóa", "Unlock Key"), first.PrimaryUserID, first.ID), func(pass string) {
		ui.store.CachePassphrase(first.ID, pass)
		onReady(map[string]string{first.ID: pass}, "")
	})
}

func (ui *AppUI) addMonitoredItem(
	sourceName, decryptedName, sourceType, provider, fileID, filePath, sourceURL string,
	encBytes []byte,
	out pgp.DecryptOutcome,
) string {
	snap, _ := ui.store.Snapshot()
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)

	labels := make([]string, 0, len(out.RecipientKeyIDs))
	for _, rid := range out.RecipientKeyIDs {
		lbl := rid
		for _, k := range snap.Keyring {
			if k.ID == rid {
				lbl = k.PrimaryUserID
				break
			}
		}
		labels = append(labels, lbl)
	}

	mime := "text/plain"
	if strings.HasSuffix(strings.ToLower(decryptedName), ".json") {
		mime = "application/json"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	item := vault.MonitoredItem{
		ID:                 id,
		SourceName:         sourceName,
		DecryptedName:      decryptedName,
		SourceType:         sourceType,
		CloudProvider:      provider,
		CloudFileID:        fileID,
		CloudPath:          filePath,
		SourceURL:          sourceURL,
		RecipientKeyIDs:    out.RecipientKeyIDs,
		RecipientLabels:    labels,
		EncryptedSHA256:    pgp.ComputeSHA256(encBytes),
		DecryptedSHA256:    pgp.ComputeSHA256(out.Data),
		ContentBytesBase64: base64.StdEncoding.EncodeToString(out.Data),
		MimeType:           mime,
		DecryptedAt:        now,
		LastModifiedAt:     now,
		IsDirty:            false,
		IsSymmetric:        out.IsSymmetric,
	}
	_ = ui.store.Update(func(d *vault.VaultData) error {
		d.Monitored = append([]vault.MonitoredItem{item}, d.Monitored...)
		return nil
	})
	return id
}

func keyValidityLabel(k pgp.StoredKey, vi bool) string {
	if k.Revoked {
		if vi {
			return "Đã thu hồi"
		}
		return "Revoked"
	}
	if k.ExpiresAt != nil {
		if t, err := time.Parse(time.RFC3339, *k.ExpiresAt); err == nil && time.Now().After(t) {
			if vi {
				return "Hết hạn"
			}
			return "Expired"
		}
	}
	if vi {
		return "Hợp lệ"
	}
	return "Valid"
}
