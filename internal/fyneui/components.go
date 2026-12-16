package fyneui

import (
	"fmt"
	"image/color"
	"path/filepath"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

func (ui *AppUI) currentIsDark() bool {
	if ui.appTheme != nil && ui.fyneApp != nil {
		return ui.appTheme.isDark(ui.fyneApp.Settings().ThemeVariant())
	}
	return false
}

func (ui *AppUI) paletteColors() (canvasBg, cardBg, subtleBg, borderCol, textPrimary, textMuted color.Color) {
	if ui.currentIsDark() {
		return ColorDarkCanvas, ColorDarkCard, ColorDarkSubtle, ColorDarkBorder, ColorDarkText, ColorDarkMuted
	}
	return ColorLightCanvas, ColorLightCard, ColorLightSubtle, ColorLightBorder, ColorLightText, ColorLightMuted
}

func (ui *AppUI) accentColor() color.Color {
	if ui.currentIsDark() {
		return ColorAccentDark
	}
	return ColorAccentLight
}

// makeCard wraps content cleanly in a quiet panel with 1px hairline border.
func (ui *AppUI) makeCard(content fyne.CanvasObject, fillOverride color.Color) fyne.CanvasObject {
	_, cardBg, _, borderCol, _, _ := ui.paletteColors()
	if fillOverride != nil {
		cardBg = fillOverride
	}
	bg := canvas.NewRectangle(cardBg)
	bg.CornerRadius = 8
	bg.StrokeColor = borderCol
	bg.StrokeWidth = 1
	return container.NewStack(bg, container.NewPadded(container.NewPadded(content)))
}

// makePillBadge renders a compact status capsule.
func (ui *AppUI) makePillBadge(label string, bgCol, fgCol color.Color) fyne.CanvasObject {
	bg := canvas.NewRectangle(bgCol)
	bg.CornerRadius = 6
	txt := canvas.NewText(label, fgCol)
	txt.TextSize = 11
	txt.TextStyle = fyne.TextStyle{Bold: true}
	pad := canvas.NewRectangle(color.Transparent)
	pad.SetMinSize(fyne.NewSize(0, 22))
	return container.NewStack(pad, bg, container.NewCenter(container.NewPadded(txt)))
}

// makePrimaryCTA builds a crisp 38px primary button.
func makePrimaryCTA(label string, icon fyne.Resource, onTap func()) fyne.CanvasObject {
	btn := widget.NewButtonWithIcon(label, icon, onTap)
	btn.Importance = widget.HighImportance
	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(160, 38))
	return container.NewStack(sizer, btn)
}

// makeNavButton builds a sidebar item with a crisp 3px left indicator bar and soft highlight.
func (ui *AppUI) makeNavButton(navID, label string, icon fyne.Resource, badge string) fyne.CanvasObject {
	active := ui.activeNav == navID
	_, _, subtleBg, _, textCol, _ := ui.paletteColors()
	fullLabel := label
	if badge != "" {
		fullLabel = fmt.Sprintf("%s (%s)", label, badge)
	}

	var bg fyne.CanvasObject
	barSpacer := canvas.NewRectangle(color.Transparent)
	barSpacer.SetMinSize(fyne.NewSize(3, 20))
	var leftBar fyne.CanvasObject = barSpacer
	if active {
		r := canvas.NewRectangle(subtleBg)
		r.CornerRadius = 6
		bg = r
		bar := canvas.NewRectangle(ui.accentColor())
		bar.CornerRadius = 2
		bar.SetMinSize(fyne.NewSize(3, 20))
		leftBar = container.NewCenter(bar)
	} else {
		bg = canvas.NewRectangle(color.Transparent)
	}

	btn := widget.NewButtonWithIcon("", icon, func() {
		ui.switchNav(navID)
	})
	btn.Importance = widget.LowImportance
	btn.Alignment = widget.ButtonAlignLeading

	lblCol := textCol
	style := fyne.TextStyle{}
	if active {
		style = fyne.TextStyle{Bold: true}
	}
	txt := canvas.NewText(fullLabel, lblCol)
	txt.TextSize = 13.5
	txt.TextStyle = style
	txt.Alignment = fyne.TextAlignLeading

	iconGap := canvas.NewRectangle(color.Transparent)
	iconGap.SetMinSize(fyne.NewSize(25, 1))
	labelRow := container.NewVBox(layout.NewSpacer(), txt, layout.NewSpacer())

	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(188, 35))
	return container.NewStack(sizer, bg, btn, container.NewBorder(nil, nil, container.NewHBox(leftBar, iconGap), nil, labelRow))
}

// makeSlimProgressBar renders a 4px progress meter.
func (ui *AppUI) makeSlimProgressBar(ratio float64) fyne.CanvasObject {
	if ratio < 0.04 {
		ratio = 0.04
	}
	if ratio > 1 {
		ratio = 1
	}
	_, _, subtleBg, _, _, _ := ui.paletteColors()
	track := canvas.NewRectangle(subtleBg)
	track.CornerRadius = 2
	track.SetMinSize(fyne.NewSize(172, 4))

	fill := canvas.NewRectangle(ui.accentColor())
	fill.CornerRadius = 2
	fill.SetMinSize(fyne.NewSize(float32(172*ratio), 4))

	return container.NewStack(track, container.NewHBox(fill))
}

// tapActionBox wraps a CanvasObject so single taps and double taps are
// handled separately (widget.Button does not implement fyne.DoubleTappable).
type tapActionBox struct {
	widget.BaseWidget
	content     fyne.CanvasObject
	onTap       func()
	onDoubleTap func()
}

var (
	_ fyne.Tappable       = (*tapActionBox)(nil)
	_ fyne.DoubleTappable = (*tapActionBox)(nil)
)

func newTapActionBox(content fyne.CanvasObject, onTap, onDoubleTap func()) *tapActionBox {
	b := &tapActionBox{
		content:     content,
		onTap:       onTap,
		onDoubleTap: onDoubleTap,
	}
	b.ExtendBaseWidget(b)
	return b
}

func (b *tapActionBox) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(b.content)
}

func (b *tapActionBox) Tapped(_ *fyne.PointEvent) {
	if b.onTap != nil {
		b.onTap()
	}
}

func (b *tapActionBox) DoubleTapped(_ *fyne.PointEvent) {
	if b.onDoubleTap != nil {
		b.onDoubleTap()
		return
	}
	if b.onTap != nil {
		b.onTap()
	}
}

type explorerCardOpts struct {
	Title       string
	Meta        string
	Tag         string
	Icon        fyne.Resource
	Encrypted   bool
	Selected    bool
	ShowCheck   bool
	Checked     bool
	OnCheck     func(bool)
	OnTap       func()
	OnDoubleTap func()
}

// makeExplorerItemCard renders a monochromatic grid card (neutral container, crisp icon, clean typography).
func (ui *AppUI) makeExplorerItemCard(opts explorerCardOpts) fyne.CanvasObject {
	_, cardBg, subtleBg, borderCol, textCol, mutedCol := ui.paletteColors()
	fill := cardBg
	stroke := borderCol
	strokeW := float32(1)
	if opts.Selected {
		fill = subtleBg
		stroke = ui.accentColor()
		strokeW = 1.5
	}

	bg := canvas.NewRectangle(fill)
	bg.CornerRadius = 8
	bg.StrokeColor = stroke
	bg.StrokeWidth = strokeW

	ico := widget.NewIcon(opts.Icon)
	iconWrap := canvas.NewRectangle(subtleBg)
	iconWrap.CornerRadius = 6
	iconWrap.SetMinSize(fyne.NewSize(28, 28))
	leftIcon := container.NewStack(iconWrap, container.NewCenter(ico))

	var topLeft fyne.CanvasObject = leftIcon
	if opts.ShowCheck {
		chk := widget.NewCheck("", nil)
		chk.Checked = opts.Checked
		chk.OnChanged = opts.OnCheck
		topLeft = container.NewHBox(chk, leftIcon)
	}

	tagTxt := canvas.NewText(opts.Tag, mutedCol)
	tagTxt.TextSize = 10.5
	tagTxt.TextStyle = fyne.TextStyle{Bold: true}
	var topRight fyne.CanvasObject = container.NewCenter(tagTxt)
	if opts.Encrypted {
		lockIco := widget.NewIcon(resLockIcon)
		lockSizer := canvas.NewRectangle(color.Transparent)
		lockSizer.SetMinSize(fyne.NewSize(13, 13))
		topRight = container.NewCenter(container.NewHBox(container.NewStack(lockSizer, lockIco), tagTxt))
	}

	nameTxt := canvas.NewText(truncateMiddle(opts.Title, 20), textCol)
	nameTxt.TextSize = 13
	nameTxt.TextStyle = fyne.TextStyle{Bold: true}

	metaTxt := canvas.NewText(opts.Meta, mutedCol)
	metaTxt.TextSize = 11.5

	tapBox := newTapActionBox(canvas.NewRectangle(color.Transparent), opts.OnTap, opts.OnDoubleTap)

	inner := container.NewPadded(container.NewVBox(
		container.NewBorder(nil, nil, topLeft, topRight),
		nameTxt,
		metaTxt,
	))
	sizer := canvas.NewRectangle(color.Transparent)
	sizer.SetMinSize(fyne.NewSize(195, 90))
	return container.NewStack(sizer, bg, tapBox, inner)
}

func (ui *AppUI) makeHeading(text string, size float32) *canvas.Text {
	_, _, _, _, textCol, _ := ui.paletteColors()
	t := canvas.NewText(text, textCol)
	t.TextSize = size
	t.TextStyle = fyne.TextStyle{Bold: true}
	return t
}

// makeMutedWrap is secondary text that wraps to the width it is given, for narrow
// panes where a single-line canvas.Text would push the layout wider.
func (ui *AppUI) makeMutedWrap(text string) *widget.RichText {
	rt := widget.NewRichText(&widget.TextSegment{
		Text: text,
		Style: widget.RichTextStyle{
			ColorName: theme.ColorNamePlaceHolder, // the muted text colour of the theme
			SizeName:  theme.SizeNameCaptionText,
			Inline:    true,
		},
	})
	rt.Wrapping = fyne.TextWrapWord
	return rt
}

func (ui *AppUI) makeMutedText(text string, size float32) *canvas.Text {
	_, _, _, _, _, mutedCol := ui.paletteColors()
	t := canvas.NewText(text, mutedCol)
	t.TextSize = size
	return t
}

func truncateMiddle(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	if maxLen <= 6 {
		return string(r[:maxLen])
	}
	keep := (maxLen - 3) / 2
	return string(r[:keep]) + "..." + string(r[len(r)-keep:])
}

func formatBytesHuman(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	kb := float64(n) / 1024
	if kb < 1024 {
		return fmt.Sprintf("%.1f KB", kb)
	}
	mb := kb / 1024
	if mb < 1024 {
		return fmt.Sprintf("%.1f MB", mb)
	}
	return fmt.Sprintf("%.2f GB", mb/1024)
}

type tableColumn struct {
	Header string
	Width  float32
}

func configureTableHeaders(t *widget.Table, cols []tableColumn) {
	t.ShowHeaderRow = true
	t.ShowHeaderColumn = false
	t.StickyRowCount = 0
	t.CreateHeader = func() fyne.CanvasObject {
		sizer := canvas.NewRectangle(color.Transparent)
		sizer.SetMinSize(fyne.NewSize(0, 34))
		lbl := widget.NewLabel("Header")
		lbl.TextStyle = fyne.TextStyle{Bold: true}
		lbl.Truncation = fyne.TextTruncateEllipsis
		padL := canvas.NewRectangle(color.Transparent)
		padL.SetMinSize(fyne.NewSize(6, 0))
		return container.NewStack(sizer, container.NewBorder(nil, nil, padL, nil, lbl))
	}
	t.UpdateHeader = func(id widget.TableCellID, obj fyne.CanvasObject) {
		stack := obj.(*fyne.Container)
		rowBox := stack.Objects[1].(*fyne.Container)
		lbl := rowBox.Objects[0].(*widget.Label)
		lbl.TextStyle = fyne.TextStyle{Bold: true}
		if id.Row == -1 && id.Col >= 0 && id.Col < len(cols) {
			lbl.SetText(cols[id.Col].Header)
		}
	}
	for i, c := range cols {
		t.SetColumnWidth(i, c.Width)
	}
}

// makeDataTable renders a unified, spacious table with sticky column headers,
// 38px row height, optional column-0 vector icons, and clean ellipsis truncation.
func makeDataTable(
	cols []tableColumn,
	rowCount func() int,
	fillCell func(row, col int, ico *widget.Icon, lbl *widget.Label),
	onSelect func(row int),
) *widget.Table {
	t := widget.NewTable(
		func() (int, int) { return rowCount(), len(cols) },
		func() fyne.CanvasObject {
			sizer := canvas.NewRectangle(color.Transparent)
			sizer.SetMinSize(fyne.NewSize(0, 38))
			ico := widget.NewIcon(theme.FileIcon())
			lbl := widget.NewLabel("cell")
			lbl.Truncation = fyne.TextTruncateEllipsis
			return container.NewStack(sizer, container.NewBorder(nil, nil, ico, nil, lbl))
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			stack := obj.(*fyne.Container)
			rowBox := stack.Objects[1].(*fyne.Container)
			lbl := rowBox.Objects[0].(*widget.Label)
			ico := rowBox.Objects[1].(*widget.Icon)
			lbl.TextStyle = fyne.TextStyle{}
			fillCell(id.Row, id.Col, ico, lbl)
		},
	)
	configureTableHeaders(t, cols)
	t.OnSelected = func(id widget.TableCellID) {
		if id.Row >= 0 && onSelect != nil {
			onSelect(id.Row)
		}
	}
	return t
}

// makeExplorerTable renders the file explorer table with a permanent leading
// checkbox per row, icon + text cell, single-tap selection and double-tap activation.
func makeExplorerTable(
	cols []tableColumn,
	rowCount func() int,
	isChecked func(row int) bool,
	fillCell func(row, col int, ico *widget.Icon, lbl *widget.Label),
	onCheck func(row int, checked bool),
	onSelect func(row int),
	onDoubleTap func(row int),
) *widget.Table {
	var t *widget.Table
	selectingFromTap := false
	t = widget.NewTable(
		func() (int, int) { return rowCount(), len(cols) },
		func() fyne.CanvasObject {
			sizer := canvas.NewRectangle(color.Transparent)
			sizer.SetMinSize(fyne.NewSize(0, 38))
			chk := widget.NewCheck("", nil)
			ico := widget.NewIcon(theme.FileIcon())
			lbl := widget.NewLabel("cell")
			lbl.Truncation = fyne.TextTruncateEllipsis
			cellContent := container.NewBorder(nil, nil, ico, nil, lbl)
			tapBox := newTapActionBox(cellContent, nil, nil)
			rowBox := container.NewBorder(nil, nil, chk, nil, tapBox)
			return container.NewStack(sizer, rowBox)
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			stack := obj.(*fyne.Container)
			rowBox := stack.Objects[1].(*fyne.Container)
			tapBox := rowBox.Objects[0].(*tapActionBox)
			chk := rowBox.Objects[1].(*widget.Check)
			cellContent := tapBox.content.(*fyne.Container)
			lbl := cellContent.Objects[0].(*widget.Label)
			ico := cellContent.Objects[1].(*widget.Icon)

			lbl.TextStyle = fyne.TextStyle{}
			fillCell(id.Row, id.Col, ico, lbl)

			rowIdx, colIdx := id.Row, id.Col
			if colIdx == 0 {
				chk.OnChanged = nil
				if isChecked != nil {
					chk.Checked = isChecked(rowIdx)
				} else {
					chk.Checked = false
				}
				chk.Refresh()
				chk.Show()
				chk.OnChanged = func(b bool) {
					if onCheck != nil {
						onCheck(rowIdx, b)
					}
				}
			} else {
				chk.OnChanged = nil
				chk.Hide()
			}

			tapBox.onTap = func() {
				selectingFromTap = true
				t.Select(widget.TableCellID{Row: rowIdx, Col: colIdx})
				selectingFromTap = false
				if onSelect != nil {
					onSelect(rowIdx)
				}
			}
			tapBox.onDoubleTap = func() {
				if onDoubleTap != nil {
					onDoubleTap(rowIdx)
				}
			}
		},
	)
	configureTableHeaders(t, cols)
	t.OnSelected = func(id widget.TableCellID) {
		if selectingFromTap {
			return
		}
		if id.Row >= 0 && onSelect != nil {
			onSelect(id.Row)
		}
	}
	return t
}

func humanFileTypeLabel(name, mime string, isFolder bool, vi bool) string {
	if isFolder {
		if vi {
			return "Thư mục"
		}
		return "Folder"
	}
	ext := strings.ToUpper(strings.TrimPrefix(filepath.Ext(name), "."))
	if ext != "" {
		return ext
	}
	if strings.Contains(mime, "folder") {
		if vi {
			return "Thư mục"
		}
		return "Folder"
	}
	if strings.Contains(mime, "document") {
		return "DOC"
	}
	if strings.Contains(mime, "spreadsheet") {
		return "SHEET"
	}
	if strings.Contains(mime, "pdf") {
		return "PDF"
	}
	return "FILE"
}

func (ui *AppUI) makeViewModeToggle(onChange func()) (fyne.CanvasObject, func()) {
	var listBtn, gridBtn *widget.Button
	sync := func() {
		if ui.viewMode == "grid" {
			listBtn.Importance = widget.LowImportance
			gridBtn.Importance = widget.HighImportance
		} else {
			listBtn.Importance = widget.HighImportance
			gridBtn.Importance = widget.LowImportance
		}
		listBtn.Refresh()
		gridBtn.Refresh()
	}
	listBtn = widget.NewButtonWithIcon("", theme.ListIcon(), func() {
		if ui.viewMode != "list" {
			ui.viewMode = "list"
			sync()
			if onChange != nil {
				onChange()
			}
		}
	})
	gridBtn = widget.NewButtonWithIcon("", theme.GridIcon(), func() {
		if ui.viewMode != "grid" {
			ui.viewMode = "grid"
			sync()
			if onChange != nil {
				onChange()
			}
		}
	})
	sync()
	return container.NewHBox(listBtn, gridBtn), sync
}

func formatTimestampShort(iso string) string {
	iso = strings.TrimSpace(iso)
	if iso == "" {
		return "—"
	}
	s := strings.ReplaceAll(strings.TrimSuffix(iso, "Z"), "T", " ")
	if len(s) > 16 {
		return s[:16]
	}
	return s
}
