package fyneui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"image/color"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/cloud"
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
	ui.fyneApp.Clipboard().SetContent(text)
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
				ui.fyneApp.Clipboard().SetContent("")
				ui.notify(ui.tr("Đã tự động xóa dữ liệu nhạy cảm khỏi Clipboard.", "Sensitive clipboard auto-cleared."))
			}
		})
	}()
}

func (ui *AppUI) promptPassphrase(title string, onOK func(pass string)) {
	passEntry := widget.NewPasswordEntry()
	passEntry.SetPlaceHolder(ui.tr("Nhập mật khẩu khóa...", "Enter passphrase..."))
	d := ui.newFormSheet(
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
		})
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
	ui.promptPassphrase(fmt.Sprintf("%s — %s (%s)", ui.tr("Giải mã bằng khóa", "Unlock Key"), keyDisplayName(first), first.ID), func(pass string) {
		ui.store.CachePassphrase(first.ID, pass)
		onReady(map[string]string{first.ID: pass}, "")
	})
}

func sha256File(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (ui *AppUI) addMonitoredItem(
	sourceName, decryptedName, sourceType, provider, fileID, filePath, sourceURL string,
	encBytes []byte,
	out pgp.DecryptOutcome,
) string {
	return ui.addMonitoredItemWithCipherSHA(sourceName, decryptedName, sourceType, provider, fileID, filePath, sourceURL, pgp.ComputeSHA256(encBytes), out)
}

func (ui *AppUI) addMonitoredItemWithCipherSHA(
	sourceName, decryptedName, sourceType, provider, fileID, filePath, sourceURL string,
	encSHA256 string,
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
				lbl = keyDisplayName(k)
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
		EncryptedSHA256:    encSHA256,
		DecryptedSHA256:    pgp.ComputeSHA256(out.Data),
		ContentBytesBase64: base64.StdEncoding.EncodeToString(out.Data),
		MimeType:           mime,
		DecryptedAt:        now,
		LastModifiedAt:     now,
		IsDirty:            false,
		IsSymmetric:        out.IsSymmetric,
	}
	if uErr := ui.store.Update(func(d *vault.VaultData) error {
		d.Monitored = append([]vault.MonitoredItem{item}, d.Monitored...)
		return nil
	}); uErr != nil {
		ui.showErr(uErr)
		return ""
	}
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

type keyTrustInfo struct {
	Value string
	Label string
	Desc  string
	Badge color.Color
}

var keyTrustOrder = []string{"ultimate", "full", "marginal", "unknown", "never"}

func effectiveOwnerTrust(k pgp.StoredKey) string {
	t := strings.ToLower(strings.TrimSpace(k.OwnerTrust))
	if t == "" {
		if k.Kind == "keypair" {
			return "ultimate"
		}
		return "unknown"
	}
	return t
}

func keyTrustDetails(trust string, vi bool) keyTrustInfo {
	switch strings.ToLower(strings.TrimSpace(trust)) {
	case "ultimate":
		if vi {
			return keyTrustInfo{
				Value: "ultimate",
				Label: "Tuyệt đối",
				Desc:  "Khóa cá nhân của bạn; tin cậy hoàn toàn cho mọi chữ ký và chứng thực khóa.",
				Badge: ColorSwatchLilac,
			}
		}
		return keyTrustInfo{
			Value: "ultimate",
			Label: "Ultimate",
			Desc:  "Your own key; trusted unconditionally for encryption, signing, and key certifications.",
			Badge: ColorSwatchLilac,
		}
	case "full":
		if vi {
			return keyTrustInfo{
				Value: "full",
				Label: "Đầy đủ",
				Desc:  "Đã đối chiếu fingerprint trực tiếp; tin cậy hoàn toàn khi mã hóa và xác thực chữ ký.",
				Badge: ColorSwatchMint,
			}
		}
		return keyTrustInfo{
			Value: "full",
			Label: "Full",
			Desc:  "Fingerprint verified directly; fully trusted for encrypting files and verifying signatures.",
			Badge: ColorSwatchMint,
		}
	case "marginal":
		if vi {
			return keyTrustInfo{
				Value: "marginal",
				Label: "Một phần",
				Desc:  "Tin cậy có điều kiện; nên kiểm tra thêm trước khi gửi dữ liệu nhạy cảm.",
				Badge: ColorSwatchAmber,
			}
		}
		return keyTrustInfo{
			Value: "marginal",
			Label: "Marginal",
			Desc:  "Conditionally trusted; verify the fingerprint again before sending sensitive data.",
			Badge: ColorSwatchAmber,
		}
	case "never":
		if vi {
			return keyTrustInfo{
				Value: "never",
				Label: "Không tin cậy",
				Desc:  "Từ chối tin cậy khóa này (nghi ngờ giả mạo hoặc đã ngừng sử dụng).",
				Badge: ColorSwatchCoral,
			}
		}
		return keyTrustInfo{
			Value: "never",
			Label: "Never",
			Desc:  "Explicitly untrusted; do not rely on this key for encryption or signature verification.",
			Badge: ColorSwatchCoral,
		}
	default:
		if vi {
			return keyTrustInfo{
				Value: "unknown",
				Label: "Chưa xác định",
				Desc:  "Chưa xác minh chủ sở hữu; hãy đối chiếu fingerprint qua kênh riêng trước khi dùng.",
				Badge: ColorSwatchSky,
			}
		}
		return keyTrustInfo{
			Value: "unknown",
			Label: "Unknown",
			Desc:  "Owner not yet verified; compare the fingerprint out-of-band before trusting this key.",
			Badge: ColorSwatchSky,
		}
	}
}

func keyTrustChoices(vi bool) []choice {
	opts := make([]choice, 0, len(keyTrustOrder))
	for _, val := range keyTrustOrder {
		info := keyTrustDetails(val, vi)
		opts = append(opts, choice{
			value: val,
			label: fmt.Sprintf("%s (%s)", info.Label, val),
		})
	}
	return opts
}

func (ui *AppUI) setKeyOwnerTrust(keyID, trust string) {
	if uErr := ui.store.Update(func(d *vault.VaultData) error {
		for i := range d.Keyring {
			if d.Keyring[i].ID == keyID {
				d.Keyring[i].OwnerTrust = trust
				break
			}
		}
		return nil
	}); uErr != nil {
		ui.showErr(uErr)
		return
	}
	if ui.selectedItem != nil && ui.selectedItem.Kind == "key" && ui.selectedItem.Key != nil && ui.selectedItem.Key.ID == keyID {
		updated := *ui.selectedItem.Key
		updated.OwnerTrust = trust
		ui.selectedItem.Key = &updated
	}
	ui.refreshAll()
}

func (ui *AppUI) buildKeyTrustEditor(k pgp.StoredKey) fyne.CanvasObject {
	vi := ui.lang() == "vi"
	cur := effectiveOwnerTrust(k)
	info := keyTrustDetails(cur, vi)

	badgeHost := container.NewStack(ui.makePillBadge(info.Label, info.Badge, ColorLightText))
	descView := ui.makeMutedWrap(info.Desc)

	trustSelect, trustValue := newChoiceSelect(keyTrustChoices(vi), cur)
	trustSelect.OnChanged = func(string) {
		val := trustValue()
		next := keyTrustDetails(val, ui.lang() == "vi")
		badgeHost.Objects = []fyne.CanvasObject{ui.makePillBadge(next.Label, next.Badge, ColorLightText)}
		badgeHost.Refresh()
		if len(descView.Segments) > 0 {
			if seg, ok := descView.Segments[0].(*widget.TextSegment); ok {
				seg.Text = next.Desc
				descView.Refresh()
			}
		}
		ui.setKeyOwnerTrust(k.ID, val)
	}

	return ui.makeCard(container.NewVBox(
		container.NewBorder(nil, nil, ui.makeHeading(ui.tr("Độ tin cậy (Trust)", "Key Trust"), 13), badgeHost),
		trustSelect,
		descView,
	), nil)
}

func keyDisplayName(k pgp.StoredKey) string {
	if a := strings.TrimSpace(k.Alias); a != "" {
		return a
	}
	if u := strings.TrimSpace(k.PrimaryUserID); u != "" {
		return u
	}
	if n := strings.TrimSpace(k.Name); n != "" {
		return n
	}
	return k.ID
}

func keyLabelWithID(k pgp.StoredKey) string {
	return fmt.Sprintf("%s (%s)", keyDisplayName(k), k.ID)
}

func recipientOptionLabel(k pgp.StoredKey, vi bool) string {
	base := keyLabelWithID(k)
	if err := pgp.ValidateRecipientKey(k, time.Now()); err != nil {
		switch {
		case k.Revoked:
			if vi {
				return base + " [⚠ Đã thu hồi]"
			}
			return base + " [⚠ Revoked]"
		case strings.EqualFold(strings.TrimSpace(k.OwnerTrust), "never"):
			if vi {
				return base + " [⚠ Không tin cậy]"
			}
			return base + " [⚠ Untrusted]"
		default:
			if vi {
				return base + " [⚠ Hết hạn]"
			}
			return base + " [⚠ Expired]"
		}
	}
	return base
}

func normalizeKeyTags(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		t := strings.TrimSpace(part)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		if seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, t)
	}
	return out
}

func keyHasTag(k pgp.StoredKey, tag string) bool {
	if tag == "" {
		return true
	}
	want := strings.ToLower(strings.TrimSpace(tag))
	for _, t := range k.Tags {
		if strings.ToLower(strings.TrimSpace(t)) == want {
			return true
		}
	}
	return false
}

func collectAllKeyTags(keyring []pgp.StoredKey) []string {
	seen := map[string]string{}
	for _, k := range keyring {
		for _, t := range k.Tags {
			trimmed := strings.TrimSpace(t)
			if trimmed == "" {
				continue
			}
			low := strings.ToLower(trimmed)
			if _, ok := seen[low]; !ok {
				seen[low] = trimmed
			}
		}
	}
	out := make([]string, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i]) < strings.ToLower(out[j])
	})
	return out
}

func (ui *AppUI) setKeyAliasAndTags(keyID, alias string, tags []string) {
	cleanAlias := strings.TrimSpace(alias)
	cleanTags := append([]string(nil), tags...)
	if uErr := ui.store.Update(func(d *vault.VaultData) error {
		for i := range d.Keyring {
			if d.Keyring[i].ID == keyID {
				d.Keyring[i].Alias = cleanAlias
				d.Keyring[i].Tags = cleanTags
				break
			}
		}
		return nil
	}); uErr != nil {
		ui.showErr(uErr)
		return
	}
	if ui.selectedItem != nil && ui.selectedItem.Kind == "key" && ui.selectedItem.Key != nil && ui.selectedItem.Key.ID == keyID {
		updated := *ui.selectedItem.Key
		updated.Alias = cleanAlias
		updated.Tags = cleanTags
		ui.selectedItem.Title = keyDisplayName(updated)
		ui.selectedItem.Key = &updated
	}
	ui.refreshAll()
}

func (ui *AppUI) buildKeyIdentityAndTagsEditor(k pgp.StoredKey) fyne.CanvasObject {
	aliasEntry := widget.NewEntry()
	aliasEntry.SetText(k.Alias)
	aliasEntry.SetPlaceHolder(ui.tr("Đặt tên gợi nhớ (vd: Đối tác ABC)...", "Custom display name (e.g. Partner ABC)..."))

	tagsEntry := widget.NewEntry()
	tagsEntry.SetText(strings.Join(k.Tags, ", "))
	tagsEntry.SetPlaceHolder(ui.tr("Nhập tag, cách nhau dấu phẩy (vd: Đối tác, ABC)...", "Comma-separated tags (e.g. Partner, ABC)..."))

	save := func() {
		parsedTags := normalizeKeyTags(tagsEntry.Text)
		ui.setKeyAliasAndTags(k.ID, aliasEntry.Text, parsedTags)
		ui.notify(ui.tr("Đã lưu tên hiển thị & tag cho khóa.", "Saved display name & tags."))
	}
	aliasEntry.OnSubmitted = func(string) { save() }
	tagsEntry.OnSubmitted = func(string) { save() }

	saveBtn := widget.NewButtonWithIcon(ui.tr("Lưu tên & Tag", "Save Name & Tags"), theme.ConfirmIcon(), save)
	saveBtn.Importance = widget.MediumImportance

	var quickBox fyne.CanvasObject = container.NewHBox()
	if snap, err := ui.store.Snapshot(); err == nil {
		existing := collectAllKeyTags(snap.Keyring)
		if len(existing) > 0 {
			var chips []fyne.CanvasObject
			for _, t := range existing {
				tagVal := t
				chip := widget.NewButton("+ "+tagVal, func() {
					cur := normalizeKeyTags(tagsEntry.Text)
					for _, c := range cur {
						if strings.EqualFold(c, tagVal) {
							return
						}
					}
					cur = append(cur, tagVal)
					tagsEntry.SetText(strings.Join(cur, ", "))
				})
				chip.Importance = widget.LowImportance
				chips = append(chips, chip)
			}
			quickBox = container.NewVBox(
				ui.makeMutedText(ui.tr("Thêm nhanh tag có sẵn:", "Quick add existing tags:"), 11),
				container.NewGridWrap(fyne.NewSize(130, 30), chips...),
			)
		}
	}

	return ui.makeCard(container.NewVBox(
		ui.makeHeading(ui.tr("Tên hiển thị & Phân loại (Tag)", "Display Name & Tags"), 13),
		ui.makeMutedText(ui.tr("Tên hiển thị (thay cho User ID mặc định):", "Display name (overrides certificate User ID):"), 11.5),
		aliasEntry,
		ui.makeMutedText(ui.tr("Thẻ phân loại (Tag):", "Tags:"), 11.5),
		tagsEntry,
		quickBox,
		saveBtn,
	), nil)
}

func (ui *AppUI) freshCloudAuth(ctx context.Context, provider string) (cloud.BackendAuth, error) {
	if provider == "google-drive" {
		provider = "google"
	}
	snap, err := ui.store.Snapshot()
	if err != nil {
		return cloud.BackendAuth{}, err
	}
	auth := snap.CloudAuth.GetBackendAuth(provider)
	return cloud.EnsureValidAuth(ctx, auth, func(updated cloud.BackendAuth) {
		_ = ui.store.UpdateQuiet(func(d *vault.VaultData) error {
			d.CloudAuth.SetBackendAuth(provider, updated)
			return nil
		})
	})
}
