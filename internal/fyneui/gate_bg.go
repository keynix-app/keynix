package fyneui

import (
	"embed"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
)

//go:embed assets/deco/*.svg
var decoFS embed.FS

// decoImage loads one of the decorative illustrations drawn for the unlock screen.
func decoImage(name string) fyne.CanvasObject {
	data, err := decoFS.ReadFile("assets/deco/" + name + ".svg")
	if err != nil {
		return canvas.NewRectangle(color.Transparent)
	}
	img := canvas.NewImageFromResource(fyne.NewStaticResource("deco-"+name+".svg", data))
	img.FillMode = canvas.ImageFillContain
	return img
}

// gateBackground is the unlock screen's backdrop: a diagonal brand-red gradient with a
// few soft translucent circles, so the white card stands out without extra text.
func (ui *AppUI) gateBackground() fyne.CanvasObject {
	start := color.NRGBA{R: 240, G: 86, B: 92, A: 255} // light coral
	end := color.NRGBA{R: 168, G: 18, B: 26, A: 255}   // deep brand red
	if ui.currentIsDark() {
		start = color.NRGBA{R: 120, G: 24, B: 30, A: 255}
		end = color.NRGBA{R: 30, G: 10, B: 14, A: 255}
	}
	grad := canvas.NewLinearGradient(start, end, 135)

	soft := func(alpha uint8) *canvas.Circle {
		c := canvas.NewCircle(color.NRGBA{R: 255, G: 255, B: 255, A: alpha})
		return c
	}
	// Circle placement as fractions of the window: x, y (centre) and diameter relative
	// to the shorter side, so the pattern scales with the window.
	// Kept clear of the centre column where the card sits (x 0.30–0.70).
	decor := []decorSpot{
		{soft(22), 0.10, 0.16, 0.40},
		{soft(16), 0.92, 0.86, 0.50},
		{soft(26), 0.94, 0.40, 0.06},
		// a folder with a lock and a cloud, like files kept safe
		{decoImage("folder"), 0.17, 0.60, 0.26},
		{decoImage("cloud"), 0.11, 0.70, 0.20},
		// file types floating around
		{decoImage("doc"), 0.13, 0.27, 0.11},
		{decoImage("music"), 0.21, 0.40, 0.08},
		{decoImage("image"), 0.80, 0.22, 0.11},
		{decoImage("play"), 0.86, 0.60, 0.10},
		{decoImage("key"), 0.76, 0.84, 0.09},
	}
	objs := make([]fyne.CanvasObject, len(decor))
	for i, d := range decor {
		objs[i] = d.obj
	}
	return container.NewStack(grad, container.New(&decorLayout{spots: decor}, objs...))
}

type decorSpot struct {
	obj        fyne.CanvasObject
	x, y, size float32
}

type decorLayout struct{ spots []decorSpot }

func (l *decorLayout) Layout(_ []fyne.CanvasObject, size fyne.Size) {
	short := size.Width
	if size.Height < short {
		short = size.Height
	}
	narrow := size.Width < 760 // too little room beside the card: show only the soft circles
	for _, s := range l.spots {
		if _, isImage := s.obj.(*canvas.Image); isImage && narrow {
			s.obj.Hide()
			continue
		}
		s.obj.Show()
		d := s.size * short
		s.obj.Resize(fyne.NewSize(d, d))
		s.obj.Move(fyne.NewPos(s.x*size.Width-d/2, s.y*size.Height-d/2))
	}
}

func (l *decorLayout) MinSize([]fyne.CanvasObject) fyne.Size { return fyne.NewSize(0, 0) }
