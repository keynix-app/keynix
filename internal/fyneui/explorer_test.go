package fyneui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
	"github.com/keynix-app/keynix/internal/pgp"
	"github.com/keynix-app/keynix/internal/vault"
)

func setupTestExplorerApp(t *testing.T, viewMode string) (*AppUI, string, func()) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	sub := filepath.Join(home, "docs")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "notes.txt"), []byte("hello keynix"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "secret.txt.pgp"), []byte("-----BEGIN PGP MESSAGE-----\nx\n-----END PGP MESSAGE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "inside.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}

	store, err := vault.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Setup("test-master-password-123"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateQuiet(func(d *vault.VaultData) error {
		d.Settings.Language = "en"
		d.Settings.DisableUpdateCheck = true
		d.Settings.DismissedHints = append(d.Settings.DismissedHints, hintKeyScan)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	a := test.NewApp()
	st := &KeynixTheme{ForcedVariant: "light"}
	a.Settings().SetTheme(st)
	w := a.NewWindow("Explorer Test")

	ui := &AppUI{
		fyneApp:        a,
		win:            w,
		store:          store,
		appTheme:       st,
		fallbackLang:   "en",
		statusLabel:    widget.NewLabel("ready"),
		activeNav:      "local",
		viewMode:       viewMode,
		categoryFilter: "all",
		inspectorOpen:  false,
		bgStarted:      true,
	}
	ui.showMainWorkspace()
	return ui, home, func() {
		ui.stopLocalWatcher()
		a.Quit()
	}
}

func walkCanvasObjects(root fyne.CanvasObject, visit func(fyne.CanvasObject)) {
	if root == nil {
		return
	}
	visit(root)
	switch c := root.(type) {
	case *fyne.Container:
		for _, child := range c.Objects {
			walkCanvasObjects(child, visit)
		}
	case *container.Scroll:
		walkCanvasObjects(c.Content, visit)
	case *container.AppTabs:
		for _, item := range c.Items {
			walkCanvasObjects(item.Content, visit)
		}
	case *container.Split:
		walkCanvasObjects(c.Leading, visit)
		walkCanvasObjects(c.Trailing, visit)
	case *widget.Card:
		walkCanvasObjects(c.Content, visit)
	case *widget.PopUp:
		walkCanvasObjects(c.Content, visit)
	case *widget.Form:
		for _, item := range c.Items {
			walkCanvasObjects(item.Widget, visit)
		}
	case *tapActionBox:
		walkCanvasObjects(c.content, visit)
	default:
		if w, ok := root.(fyne.Widget); ok {
			switch root.(type) {
			case *widget.Entry, *widget.Button, *widget.Label, *widget.Check, *widget.Select, *widget.RadioGroup, *widget.CheckGroup, *widget.ProgressBar, *widget.Separator:
			default:
				if r := test.WidgetRenderer(w); r != nil {
					for _, obj := range r.Objects() {
						if obj != root {
							walkCanvasObjects(obj, visit)
						}
					}
				}
			}
		}
	}
}

func TestEncryptedFileLockClassification(t *testing.T) {
	for _, encName := range []string{"a.pgp", "b.GPG", "c.asc"} {
		if !isEncryptedFileExt(encName, false) {
			t.Fatalf("expected %s to be classified as encrypted", encName)
		}
		_, ico := classifyLocalIcon(encName, false)
		if ico != resLockIcon {
			t.Fatalf("expected lock icon for %s, got %v", encName, ico)
		}
	}
	for _, plain := range []string{"dir.pgp", "doc.sig.asc", "notes.txt"} {
		isDir := plain == "dir.pgp"
		if isEncryptedFileExt(plain, isDir) {
			t.Fatalf("did not expect %s (dir=%v) to be classified as encrypted", plain, isDir)
		}
	}
}

func findBreadcrumbLabel(root fyne.CanvasObject) string {
	var found string
	walkCanvasObjects(root, func(obj fyne.CanvasObject) {
		if l, ok := obj.(*widget.Label); ok && l.TextStyle.Bold {
			found = l.Text
		}
	})
	return found
}

func TestSplitPathCrumbs(t *testing.T) {
	crumbs := splitPathCrumbs("/home/ocean/Documents")
	if len(crumbs) != 4 {
		t.Fatalf("expected 4 crumbs, got %d: %+v", len(crumbs), crumbs)
	}
	if crumbs[0].Label != "/" || crumbs[0].Path != "/" {
		t.Fatalf("unexpected root crumb: %+v", crumbs[0])
	}
	if crumbs[2].Label != "ocean" || crumbs[2].Path != "/home/ocean" {
		t.Fatalf("unexpected middle crumb: %+v", crumbs[2])
	}
	if crumbs[3].Label != "Documents" || crumbs[3].Path != "/home/ocean/Documents" {
		t.Fatalf("unexpected leaf crumb: %+v", crumbs[3])
	}
}

func TestExplorerDoubleClickFolderAndCheckboxes(t *testing.T) {
	for _, mode := range []string{"list", "grid"} {
		t.Run(mode, func(t *testing.T) {
			ui, home, cleanup := setupTestExplorerApp(t, mode)
			defer cleanup()

			var selAllCheck *widget.Check
			var encryptSelBtn *widget.Button
			var listTable *widget.Table
			walkCanvasObjects(ui.localView, func(obj fyne.CanvasObject) {
				switch v := obj.(type) {
				case *widget.Check:
					if strings.HasPrefix(v.Text, "Select all") {
						selAllCheck = v
					}
				case *widget.Button:
					if v.Icon == theme.DocumentSaveIcon() {
						encryptSelBtn = v
					}
				case *widget.Table:
					listTable = v
				}
			})

			if got := findBreadcrumbLabel(ui.localView); got != filepath.Base(home) {
				t.Fatalf("expected breadcrumb leaf %q, got %q", filepath.Base(home), got)
			}
			if selAllCheck == nil {
				t.Fatalf("expected Select all checkbox in toolbar")
			}
			if encryptSelBtn == nil || encryptSelBtn.Visible() {
				t.Fatalf("expected Encrypt button hidden when 0 items selected")
			}

			// Check Select All selects all 3 visible items (docs, notes.txt, secret.txt.pgp) and shows Encrypt button.
			selAllCheck.SetChecked(true)
			if !encryptSelBtn.Visible() || encryptSelBtn.Disabled() {
				t.Fatalf("expected Encrypt button visible and enabled after Select All")
			}
			if !strings.Contains(encryptSelBtn.Text, "(3)") {
				t.Fatalf("expected count (3) on encrypt button, got %q", encryptSelBtn.Text)
			}
			// Clear via Select All.
			selAllCheck.SetChecked(false)
			if encryptSelBtn.Visible() {
				t.Fatalf("expected Encrypt button hidden after clearing Select All")
			}

			// Verify leading checkbox + double-click folder opens "docs".
			if mode == "list" {
				if listTable == nil {
					t.Fatalf("expected listTable in list mode")
				}
				rows, cols := listTable.Length()
				if rows != 3 || cols != 4 {
					t.Fatalf("unexpected table dimensions: %dx%d", rows, cols)
				}
				// Find rows for "docs" and "secret.txt.pgp".
				docsRow := -1
				encRow := -1
				var docsTap *tapActionBox
				for r := 0; r < rows; r++ {
					cell := listTable.CreateCell()
					listTable.UpdateCell(widget.TableCellID{Row: r, Col: 0}, cell)
					var lbl *widget.Label
					var chk *widget.Check
					var tap *tapActionBox
					walkCanvasObjects(cell, func(o fyne.CanvasObject) {
						switch x := o.(type) {
						case *widget.Label:
							lbl = x
						case *widget.Check:
							chk = x
						case *tapActionBox:
							tap = x
						}
					})
					if chk == nil || !chk.Visible() {
						t.Fatalf("expected visible checkbox in col 0 of row %d", r)
					}
					if lbl != nil && lbl.Text == "docs" {
						docsRow = r
						docsTap = tap
					}
					if lbl != nil && lbl.Text == "secret.txt.pgp" {
						encRow = r
					}
				}
				if docsRow < 0 || docsTap == nil {
					t.Fatalf("docs folder row not found")
				}
				if encRow < 0 {
					t.Fatalf("secret.txt.pgp row not found")
				}
				// Verify col 1 (Type) on encrypted row has lock icon + PGP label.
				encCell := listTable.CreateCell()
				listTable.UpdateCell(widget.TableCellID{Row: encRow, Col: 1}, encCell)
				var typeLbl *widget.Label
				var typeIco *widget.Icon
				walkCanvasObjects(encCell, func(o fyne.CanvasObject) {
					switch x := o.(type) {
					case *widget.Label:
						typeLbl = x
					case *widget.Icon:
						typeIco = x
					}
				})
				if typeLbl == nil || typeLbl.Text != "PGP" {
					t.Fatalf("expected Type label PGP, got %v", typeLbl)
				}
				if typeIco == nil || !typeIco.Visible() || typeIco.Resource != resLockIcon {
					t.Fatalf("expected visible lock icon in Type column for encrypted file")
				}

				// Single click selects docs without navigating; double-click opens docs.
				docsTap.Tapped(&fyne.PointEvent{})
				if got := findBreadcrumbLabel(ui.localView); got != filepath.Base(home) {
					t.Fatalf("single tap should not open folder, got %q", got)
				}
				docsTap.DoubleTapped(&fyne.PointEvent{})
				if got := findBreadcrumbLabel(ui.localView); got != "docs" {
					t.Fatalf("expected double-click to open docs, got breadcrumb %q", got)
				}
				// Click parent breadcrumb button to jump back to home.
				var homeCrumb *widget.Button
				walkCanvasObjects(ui.localView, func(o fyne.CanvasObject) {
					if b, ok := o.(*widget.Button); ok && b.Text == filepath.Base(home) {
						homeCrumb = b
					}
				})
				if homeCrumb == nil {
					t.Fatalf("expected clickable parent breadcrumb %q", filepath.Base(home))
				}
				test.Tap(homeCrumb)
				if got := findBreadcrumbLabel(ui.localView); got != filepath.Base(home) {
					t.Fatalf("expected breadcrumb click to return to %q, got %q", filepath.Base(home), got)
				}
			} else {
				// Grid mode: verify cards always have checkboxes, encrypted card has lock icon, and double-tap opens folder.
				var cardChecks int
				var lockIcons int
				var docsTap *tapActionBox
				walkCanvasObjects(ui.localView, func(o fyne.CanvasObject) {
					switch x := o.(type) {
					case *widget.Check:
						if x != selAllCheck {
							cardChecks++
						}
					case *widget.Icon:
						if x.Resource == resLockIcon {
							lockIcons++
						}
					case *fyne.Container:
						// Each grid card is a Stack with [sizer, bg, tapBox, inner].
						if len(x.Objects) == 4 {
							if tb, ok := x.Objects[2].(*tapActionBox); ok {
								hasDocs := false
								walkCanvasObjects(x.Objects[3], func(c fyne.CanvasObject) {
									if ct, ok := c.(*canvas.Text); ok && ct.Text == "docs" {
										hasDocs = true
									}
								})
								if hasDocs {
									docsTap = tb
								}
							}
						}
					}
				})
				if cardChecks != 3 {
					t.Fatalf("expected 3 item checkboxes in grid mode, got %d", cardChecks)
				}
				if lockIcons < 2 {
					t.Fatalf("expected lock icons on encrypted card (main icon + PGP badge), got %d", lockIcons)
				}
				if docsTap == nil {
					t.Fatalf("expected tapActionBox on docs grid card")
				}
				// Single tap should select without navigating; double tap opens folder.
				docsTap.Tapped(&fyne.PointEvent{})
				if got := findBreadcrumbLabel(ui.localView); got != filepath.Base(home) {
					t.Fatalf("single tap in grid should not open folder, got %q", got)
				}
				docsTap.DoubleTapped(&fyne.PointEvent{})
				if got := findBreadcrumbLabel(ui.localView); got != "docs" {
					t.Fatalf("expected double-click in grid to open docs, got %q", got)
				}
			}
		})
	}
}

func TestRunEncryptJobDefaultAndCustomOutputFolderAndProgress(t *testing.T) {
	ui, home, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	srcPath := filepath.Join(home, "notes.txt")
	customDir := filepath.Join(home, "custom-out")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var progressBar *widget.ProgressBar
	walkCanvasObjects(ui.localView, func(o fyne.CanvasObject) {
		if pb, ok := o.(*widget.ProgressBar); ok {
			progressBar = pb
		}
	})
	if progressBar == nil {
		t.Fatalf("expected ProgressBar inside local explorer view")
	}

	// 1. Default output folder (same folder as source).
	doneCh := make(chan string, 1)
	errCh := make(chan error, 1)
	ui.runEncryptJob(encryptJobRequest{
		paths:     []string{srcPath},
		symPass:   "pass-1234",
		destLabel: "Same Folder",
		onDone: func(outPath string, err error) {
			if err != nil {
				errCh <- err
				return
			}
			doneCh <- outPath
		},
	})

	select {
	case err := <-errCh:
		t.Fatalf("default encrypt failed: %v", err)
	case outPath := <-doneCh:
		if filepath.Dir(outPath) != home {
			t.Fatalf("expected output in %s, got %s", home, outPath)
		}
		if _, err := os.Stat(outPath); err != nil {
			t.Fatalf("expected encrypted file at %s: %v", outPath, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for default encryption job")
	}

	if progressBar.Value != 1.0 {
		t.Fatalf("expected progress bar at 1.0 on completion, got %v", progressBar.Value)
	}

	// 2. Custom output folder.
	ui.runEncryptJob(encryptJobRequest{
		paths:     []string{srcPath},
		symPass:   "pass-1234",
		destLabel: "Custom Folder",
		outDir:    customDir,
		onDone: func(outPath string, err error) {
			if err != nil {
				errCh <- err
				return
			}
			doneCh <- outPath
		},
	})

	select {
	case err := <-errCh:
		t.Fatalf("custom dir encrypt failed: %v", err)
	case outPath := <-doneCh:
		if filepath.Dir(outPath) != customDir {
			t.Fatalf("expected output in %s, got %s", customDir, outPath)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("expected encrypted file at %s: %v", outPath, err)
		}
		dec, err := pgp.DecryptBytes(raw, nil, nil, "pass-1234")
		if err != nil || string(dec.Data) != "hello keynix" {
			t.Fatalf("decrypt verification failed: err=%v data=%q", err, string(dec.Data))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for custom dir encryption job")
	}
}

func TestEncryptConfigDialogOutputFolderOptions(t *testing.T) {
	ui, home, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	srcPath := filepath.Join(home, "notes.txt")
	ui.showEncryptConfigDialog([]string{srcPath}, false)

	top := ui.win.Canvas().Overlays().Top()
	if top == nil {
		t.Fatalf("expected encrypt config sheet overlay")
	}

	var destSel *widget.Select
	var dirEntry *widget.Entry
	var customDirBox *fyne.Container
	for _, o := range test.LaidOutObjects(top) {
		switch x := o.(type) {
		case *widget.Select:
			for _, opt := range x.Options {
				if strings.Contains(opt, "Choose Folder") {
					destSel = x
				}
			}
		case *widget.Entry:
			if x.Text == home {
				dirEntry = x
			}
		case *fyne.Container:
			if len(x.Objects) == 2 {
				if lbl, ok := x.Objects[0].(*widget.Label); ok && lbl.Text == "Output Folder" {
					customDirBox = x
				}
			}
		}
	}
	if destSel == nil {
		t.Fatalf("expected destination Select with Choose Folder option")
	}
	if destSel.Selected != "Save Locally (Same Folder)" {
		t.Fatalf("expected default destination 'Save Locally (Same Folder)', got %q", destSel.Selected)
	}
	if dirEntry == nil || customDirBox == nil {
		t.Fatalf("expected custom folder box and entry pre-filled with %s", home)
	}
	if customDirBox.Visible() {
		t.Fatalf("expected custom folder box hidden while Same Folder is selected")
	}

	destSel.SetSelected("Save Locally (Choose Folder...)")
	if !customDirBox.Visible() {
		t.Fatalf("expected custom folder box visible when Choose Folder is selected")
	}
}

func TestExplorerViewModeIconToggle(t *testing.T) {
	ui, _, cleanup := setupTestExplorerApp(t, "list")
	defer cleanup()

	var listBtn, gridBtn *widget.Button
	walkCanvasObjects(ui.localView, func(o fyne.CanvasObject) {
		if b, ok := o.(*widget.Button); ok && b.Text == "" {
			switch b.Icon {
			case theme.ListIcon():
				listBtn = b
			case theme.GridIcon():
				gridBtn = b
			}
		}
	})
	if listBtn == nil || gridBtn == nil {
		t.Fatalf("expected icon-only List and Grid buttons in explorer toolbar")
	}
	if listBtn.Importance != widget.HighImportance || gridBtn.Importance != widget.LowImportance {
		t.Fatalf("expected list button highlighted initially")
	}

	test.Tap(gridBtn)
	if ui.viewMode != "grid" {
		t.Fatalf("expected viewMode=grid after tapping grid icon, got %q", ui.viewMode)
	}
	if gridBtn.Importance != widget.HighImportance || listBtn.Importance != widget.LowImportance {
		t.Fatalf("expected grid button highlighted after switch")
	}

	test.Tap(listBtn)
	if ui.viewMode != "list" {
		t.Fatalf("expected viewMode=list after tapping list icon, got %q", ui.viewMode)
	}
}
