package fyneui

import (
	"fmt"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func (ui *AppUI) buildKeyringTab() fyne.CanvasObject {
	var filtered []pgp.StoredKey
	selectedIdx := -1
	filterMode := "all"
	tagFilterVal := ""
	sortMode := "default"
	searchQuery := ""
	var updateSelectionActions func()

	searchEntry := widget.NewEntry()
	searchEntry.SetPlaceHolder(ui.tr("Tìm theo tên, tag, email, Key ID hoặc Fingerprint...", "Search name, tag, email, Key ID, or Fingerprint..."))

	filterRadio := widget.NewRadioGroup([]string{
		ui.tr("Tất cả", "All"),
		ui.tr("Cặp khóa", "Key Pair"),
		ui.tr("Đáng tin cậy", "Trusted"),
		ui.tr("Công khai", "Public"),
	}, nil)
	filterRadio.Horizontal = true
	filterRadio.SetSelected(filterRadio.Options[0])

	allTagsLabel := ui.tr("Tất cả tag", "All tags")
	tagFilter := widget.NewSelect([]string{allTagsLabel}, nil)
	tagFilter.SetSelected(allTagsLabel)

	sortOpts := []choice{
		{"default", ui.tr("Sắp xếp: Mặc định", "Sort: Default")},
		{"name", ui.tr("Sắp xếp: Tên (A-Z)", "Sort: Name (A-Z)")},
		{"tag", ui.tr("Sắp xếp: Tag", "Sort: Tag")},
		{"trust", ui.tr("Sắp xếp: Tin cậy", "Sort: Trust")},
	}
	sortSelect, sortValue := newChoiceSelect(sortOpts, sortMode)

	table := makeDataTable(
		[]tableColumn{
			{Header: ui.tr("Tên hiển thị", "Display Name"), Width: 225},
			{Header: ui.tr("Tag", "Tags"), Width: 130},
			{Header: ui.tr("Key ID & Thuật toán", "Key ID & Algo"), Width: 215},
			{Header: ui.tr("Hiệu lực", "Validity"), Width: 90},
			{Header: ui.tr("Tin cậy", "Trust"), Width: 115},
		},
		func() int { return len(filtered) },
		func(row, col int, ico *widget.Icon, lbl *widget.Label) {
			k := filtered[row]
			trust := effectiveOwnerTrust(k)
			if col == 0 {
				if k.Kind == "keypair" {
					ico.SetResource(theme.AccountIcon())
				} else {
					ico.SetResource(theme.ConfirmIcon())
				}
				ico.Show()
			} else {
				ico.Hide()
			}
			switch col {
			case 0:
				lbl.SetText(keyDisplayName(k))
			case 1:
				if len(k.Tags) == 0 {
					lbl.SetText("—")
				} else {
					lbl.SetText(strings.Join(k.Tags, ", "))
				}
			case 2:
				kindShort := ui.tr("Công khai", "Pub")
				if k.Kind == "keypair" {
					kindShort = ui.tr("Bí mật", "Sec")
				}
				lbl.SetText(fmt.Sprintf("%s  •  %s (%s)", k.ID, kindShort, strings.ToUpper(k.Algorithm)))
			case 3:
				lbl.SetText(keyValidityLabel(k, ui.lang() == "vi"))
			case 4:
				lbl.SetText(keyTrustDetails(trust, ui.lang() == "vi").Label)
			}
		},
		nil,
	)

	syncTagOptions := func(keyring []pgp.StoredKey) {
		tags := collectAllKeyTags(keyring)
		opts := append([]string{allTagsLabel}, tags...)
		prevOnChanged := tagFilter.OnChanged
		tagFilter.OnChanged = nil
		tagFilter.Options = opts
		found := false
		for _, t := range tags {
			if strings.EqualFold(t, tagFilterVal) {
				tagFilterVal = t
				tagFilter.SetSelected(t)
				found = true
				break
			}
		}
		if !found {
			tagFilterVal = ""
			tagFilter.SetSelected(allTagsLabel)
		}
		tagFilter.Refresh()
		tagFilter.OnChanged = prevOnChanged
	}

	applyFilter := func() {
		snap, err := ui.store.Snapshot()
		if err != nil {
			filtered = nil
			table.Refresh()
			return
		}
		syncTagOptions(snap.Keyring)

		q := strings.ToLower(strings.TrimSpace(searchQuery))
		if q == "" {
			q = strings.ToLower(strings.TrimSpace(ui.searchQuery))
		}
		filtered = nil
		for _, k := range snap.Keyring {
			trust := effectiveOwnerTrust(k)
			switch filterMode {
			case "keypair":
				if k.Kind != "keypair" {
					continue
				}
			case "public":
				if k.Kind != "public" {
					continue
				}
			case "trusted":
				if trust != "ultimate" && trust != "full" && trust != "marginal" {
					continue
				}
			}
			if tagFilterVal != "" && !keyHasTag(k, tagFilterVal) {
				continue
			}
			if q != "" &&
				!strings.Contains(strings.ToLower(k.Alias), q) &&
				!strings.Contains(strings.ToLower(k.PrimaryUserID), q) &&
				!strings.Contains(strings.ToLower(strings.Join(k.Tags, " ")), q) &&
				!strings.Contains(strings.ToLower(k.ID), q) &&
				!strings.Contains(strings.ToLower(k.Fingerprint), q) {
				continue
			}
			filtered = append(filtered, k)
		}

		switch sortMode {
		case "name":
			sort.SliceStable(filtered, func(i, j int) bool {
				return strings.ToLower(keyDisplayName(filtered[i])) < strings.ToLower(keyDisplayName(filtered[j]))
			})
		case "tag":
			sort.SliceStable(filtered, func(i, j int) bool {
				ti := strings.ToLower(strings.Join(filtered[i].Tags, ","))
				tj := strings.ToLower(strings.Join(filtered[j].Tags, ","))
				if (ti == "") != (tj == "") {
					return ti != "" // keys with tags appear before untagged keys
				}
				if ti != tj {
					return ti < tj
				}
				return strings.ToLower(keyDisplayName(filtered[i])) < strings.ToLower(keyDisplayName(filtered[j]))
			})
		case "trust":
			rank := map[string]int{"ultimate": 0, "full": 1, "marginal": 2, "unknown": 3, "never": 4}
			sort.SliceStable(filtered, func(i, j int) bool {
				ri, okI := rank[effectiveOwnerTrust(filtered[i])]
				if !okI {
					ri = 3
				}
				rj, okJ := rank[effectiveOwnerTrust(filtered[j])]
				if !okJ {
					rj = 3
				}
				if ri != rj {
					return ri < rj
				}
				return strings.ToLower(keyDisplayName(filtered[i])) < strings.ToLower(keyDisplayName(filtered[j]))
			})
		}

		if selectedIdx >= len(filtered) {
			selectedIdx = -1
		}
		table.Refresh()
		if updateSelectionActions != nil {
			updateSelectionActions()
		}
	}
	ui.refreshFns = append(ui.refreshFns, applyFilter)

	tagFilter.OnChanged = func(s string) {
		if s == allTagsLabel {
			tagFilterVal = ""
		} else {
			tagFilterVal = s
		}
		applyFilter()
	}
	sortSelect.OnChanged = func(string) {
		sortMode = sortValue()
		applyFilter()
	}

	searchEntry.OnChanged = func(s string) {
		searchQuery = s
		applyFilter()
	}
	filterRadio.OnChanged = func(sel string) {
		switch sel {
		case filterRadio.Options[1]:
			filterMode = "keypair"
		case filterRadio.Options[2]:
			filterMode = "trusted"
		case filterRadio.Options[3]:
			filterMode = "public"
		default:
			filterMode = "all"
		}
		applyFilter()
	}

	inspectSelected := func() {
		if selectedIdx < 0 || selectedIdx >= len(filtered) {
			return
		}
		ui.showKeyInspectorDialog(filtered[selectedIdx])
	}

	table.OnSelected = func(id widget.TableCellID) {
		if id.Row < 0 || id.Row >= len(filtered) {
			selectedIdx = -1
			if updateSelectionActions != nil {
				updateSelectionActions()
			}
			return
		}
		if selectedIdx == id.Row {
			// Second click opens Certificate Inspector
			inspectSelected()
		}
		selectedIdx = id.Row
		if updateSelectionActions != nil {
			updateSelectionActions()
		}
		ui.selectKeyInspector(filtered[selectedIdx])
	}

	// Toolbar actions
	newBtn := widget.NewButtonWithIcon(ui.tr("Tạo cặp khóa", "New Key Pair"), theme.ContentAddIcon(), func() {
		ui.showCreateKeyDialog()
	})
	newBtn.Importance = widget.HighImportance

	importBtn := widget.NewButtonWithIcon(ui.tr("Nhập khóa", "Import"), theme.UploadIcon(), func() {
		ui.showImportKeyDialog()
	})

	ksBtn := widget.NewButtonWithIcon(ui.tr("Máy chủ khóa", "Keyserver"), theme.SearchIcon(), func() {
		ui.showKeyserverDialog()
	})

	scanBtn := widget.NewButtonWithIcon(ui.tr("Quét máy", "Scan computer"), theme.SearchReplaceIcon(), func() {
		ui.notify(ui.tr("Đang quét khóa trên máy…", "Scanning this computer for keys…"))
		go ui.runKeyScan(true)
	})

	inspectBtn := widget.NewButtonWithIcon(ui.tr("Chi tiết khóa", "Key Details"), theme.InfoIcon(), inspectSelected)

	exportBtn := widget.NewButtonWithIcon(ui.tr("Xuất Public", "Export Public"), theme.DownloadIcon(), func() {
		if selectedIdx < 0 || selectedIdx >= len(filtered) {
			return
		}
		k := filtered[selectedIdx]
		dialog.ShowFileSave(func(wc fyne.URIWriteCloser, err error) {
			if err != nil || wc == nil {
				return
			}
			_, _ = wc.Write([]byte(k.PublicKeyArmored))
			_ = wc.Close()
			ui.notify(fmt.Sprintf(ui.tr("Đã xuất %s", "Exported %s"), k.ID))
		}, ui.win)
	})

	deleteBtn := widget.NewButtonWithIcon(ui.tr("Xóa", "Delete"), theme.DeleteIcon(), func() {
		if selectedIdx < 0 || selectedIdx >= len(filtered) {
			return
		}
		k := filtered[selectedIdx]
		msg := fmt.Sprintf(ui.tr("Xóa Public Key %s (%s) khỏi Kho Khóa?", "Remove public key %s (%s) from Keyring?"), keyDisplayName(k), k.ID)
		if k.Kind == "keypair" || k.PrivateKeyArmored != "" {
			msg = fmt.Sprintf(ui.tr("CẢNH BÁO: %s (%s) chứa PRIVATE KEY!\nNếu chưa sao lưu, bạn sẽ MẤT VĨNH VIỄN khả năng giải mã dữ liệu đã mã hóa bằng khóa này.", "WARNING: %s (%s) includes a PRIVATE KEY!\nUnless backed up, removing it will PERMANENTLY prevent decrypting data encrypted to this key."), keyDisplayName(k), k.ID)
		}
		ui.confirmDanger(ui.tr("Xác nhận xóa khóa", "Remove Key"), msg, ui.tr("Xóa khóa", "Remove Key"), func() {
			if uErr := ui.store.Update(func(d *vault.VaultData) error {
				var out []pgp.StoredKey
				for _, x := range d.Keyring {
					if x.ID != k.ID {
						out = append(out, x)
					}
				}
				d.Keyring = out
				return nil
			}); uErr != nil {
				ui.showErr(uErr)
				return
			}
			selectedIdx = -1
			if ui.selectedItem != nil && ui.selectedItem.Kind == "key" && ui.selectedItem.Key != nil && ui.selectedItem.Key.ID == k.ID {
				ui.selectedItem = nil
				ui.inspectorOpen = false
				ui.layoutThreePane()
			}
			ui.refreshAll()
		})
	})
	deleteBtn.Importance = widget.LowImportance
	updateSelectionActions = func() {
		hasSel := selectedIdx >= 0 && selectedIdx < len(filtered)
		for _, b := range []*widget.Button{inspectBtn, exportBtn, deleteBtn} {
			if hasSel {
				b.Enable()
			} else {
				b.Disable()
			}
		}
	}
	updateSelectionActions()

	toolbar := container.NewHBox(newBtn, importBtn, ksBtn, scanBtn, widget.NewSeparator(), inspectBtn, exportBtn, deleteBtn)
	topControls := container.NewVBox(
		toolbar,
		container.NewBorder(nil, nil, filterRadio, container.NewHBox(tagFilter, sortSelect), searchEntry),
	)

	return container.NewBorder(container.NewVBox(topControls, widget.NewSeparator()), nil, nil, nil, table)
}
