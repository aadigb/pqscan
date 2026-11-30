// Package og draws the share card: white field, dashed blue frame, corner
// brackets, and one word in blue.
package og

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"

	_ "embed"
)

//go:embed fonts/Inter-Bold.ttf
var boldTTF []byte

//go:embed fonts/Inter-Regular.ttf
var regularTTF []byte

const (
	Width  = 1200
	Height = 630
)

var (
	blue  = color.RGBA{R: 0x19, G: 0x76, B: 0xD2, A: 0xFF}
	ink   = color.RGBA{R: 0x22, G: 0x22, B: 0x22, A: 0xFF}
	muted = color.RGBA{R: 0x8A, G: 0x8A, B: 0x8A, A: 0xFF}
	white = color.RGBA{R: 0xFF, G: 0xFF, B: 0xFF, A: 0xFF}

	facesOnce sync.Once
	faceBold  *opentype.Font
	faceReg   *opentype.Font
	faceErr   error
)

func load() {
	faceBold, faceErr = opentype.Parse(boldTTF)
	if faceErr != nil {
		return
	}
	faceReg, faceErr = opentype.Parse(regularTTF)
}

// Card is the text on the image.
type Card struct {
	Host   string
	Line   string
	Accent string
	Sub    string
	// Footer is the small line at the bottom. Empty becomes the brand.
	Footer string
}

// RenderPNG draws a 1200x630 card.
func RenderPNG(card Card) ([]byte, error) {
	facesOnce.Do(load)
	if faceErr != nil {
		return nil, faceErr
	}
	img := image.NewRGBA(image.Rect(0, 0, Width, Height))
	draw.Draw(img, img.Bounds(), image.NewUniform(white), image.Point{}, draw.Src)

	inset := 46
	frame := image.Rect(inset, inset, Width-inset, Height-inset)
	dashedRect(img, frame, blue, 14, 10, 3)
	brackets(img, frame.Inset(-10), blue, 28, 4)

	mark := image.Rect(frame.Min.X+36, frame.Min.Y+32, frame.Min.X+36+46, frame.Min.Y+32+46)
	brackets(img, mark.Inset(-6), blue, 10, 3)
	dashedRect(img, mark, blue, 4, 3, 2)
	drawCentered(img, faceBold, 22, "?", mark, blue)
	brand := "Is it quantum-safe?"
	brandSize := 22.0
	for brandSize > 14 && measure(faceBold, brandSize, brand) > frame.Dx()-160 {
		brandSize -= 1
	}
	drawText(img, faceBold, brandSize, mark.Max.X+14, mark.Min.Y+32, brand, blue)

	hostFace := faceBold
	hostSize := 72.0
	for hostSize > 36 && measure(hostFace, hostSize, card.Host) > frame.Dx()-160 {
		hostSize -= 4
	}
	lineSize := 54.0
	for lineSize > 28 && measure(hostFace, lineSize, card.Line) > frame.Dx()-160 {
		lineSize -= 2
	}
	cx := Width / 2
	hostY := 300
	drawCenteredAt(img, hostFace, hostSize, card.Host, cx, hostY, ink)
	drawAccentLine(img, hostFace, lineSize, card.Line, card.Accent, cx, hostY+86)
	if card.Sub != "" {
		subSize := 28.0
		for subSize > 18 && measure(faceReg, subSize, card.Sub) > frame.Dx()-160 {
			subSize -= 2
		}
		drawCenteredAt(img, faceReg, subSize, card.Sub, cx, hostY+156, muted)
	}

	footer := card.Footer
	if footer == "" {
		footer = "Is it quantum-safe?"
	}
	drawCenteredAt(img, faceReg, 22, footer, cx, frame.Max.Y-36, blue)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func drawAccentLine(img *image.RGBA, f *opentype.Font, size float64, line, accent string, cx, y int) {
	if accent == "" || !containsWord(line, accent) {
		drawCenteredAt(img, f, size, line, cx, y, ink)
		return
	}
	idx := indexWord(line, accent)
	pre, mid, post := line[:idx], line[idx:idx+len(accent)], line[idx+len(accent):]
	wPre := measure(f, size, pre)
	wMid := measure(f, size, mid)
	wPost := measure(f, size, post)
	total := wPre + wMid + wPost
	x := cx - total/2
	drawText(img, f, size, x, y, pre, ink)
	drawText(img, f, size, x+wPre, y, mid, blue)
	drawText(img, f, size, x+wPre+wMid, y, post, ink)
}

func containsWord(s, w string) bool { return indexWord(s, w) >= 0 }

func indexWord(s, w string) int {
	if w == "" {
		return -1
	}
	for i := 0; i+len(w) <= len(s); i++ {
		if s[i:i+len(w)] == w {
			return i
		}
	}
	return -1
}

func faceAt(f *opentype.Font, size float64) (font.Face, error) {
	return opentype.NewFace(f, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingFull})
}

func measure(f *opentype.Font, size float64, s string) int {
	face, err := faceAt(f, size)
	if err != nil {
		return len(s) * int(size)
	}
	defer face.Close()
	d := &font.Drawer{Face: face}
	return d.MeasureString(s).Round()
}

func drawText(img *image.RGBA, f *opentype.Font, size float64, x, y int, s string, col color.Color) {
	face, err := faceAt(f, size)
	if err != nil {
		return
	}
	defer face.Close()
	d := &font.Drawer{
		Dst:  img,
		Src:  image.NewUniform(col),
		Face: face,
		Dot:  fixed.P(x, y),
	}
	d.DrawString(s)
}

func drawCenteredAt(img *image.RGBA, f *opentype.Font, size float64, s string, cx, y int, col color.Color) {
	w := measure(f, size, s)
	drawText(img, f, size, cx-w/2, y, s, col)
}

func drawCentered(img *image.RGBA, f *opentype.Font, size float64, s string, box image.Rectangle, col color.Color) {
	w := measure(f, size, s)
	x := box.Min.X + (box.Dx()-w)/2
	y := box.Min.Y + (box.Dy()+int(size*0.72))/2
	drawText(img, f, size, x, y, s, col)
}

// LeaderboardCard uses counts from a finished scan. total 0 means there is no scan.
func LeaderboardCard(safe, total int, sub string) Card {
	if total <= 0 {
		return Card{Host: "Is it quantum-safe?", Line: "no scan yet"}
	}
	return Card{
		Host:   fmt.Sprintf("%d of %d", safe, total),
		Line:   "negotiated a hybrid",
		Accent: "",
		Sub:    sub,
	}
}

// ListCard summarizes one list the server actually checked.
func ListCard(safe, total int) Card {
	if total <= 0 {
		return Card{Host: "check a list", Line: "up to 20 hostnames"}
	}
	return Card{
		Host: fmt.Sprintf("%d of %d", safe, total),
		Line: "on this list are hybrid",
	}
}

func dashedRect(img *image.RGBA, r image.Rectangle, col color.Color, dash, gap, thick int) {
	hLine(img, r.Min.X, r.Max.X, r.Min.Y, col, dash, gap, thick)
	hLine(img, r.Min.X, r.Max.X, r.Max.Y, col, dash, gap, thick)
	vLine(img, r.Min.Y, r.Max.Y, r.Min.X, col, dash, gap, thick)
	vLine(img, r.Min.Y, r.Max.Y, r.Max.X, col, dash, gap, thick)
}

func brackets(img *image.RGBA, r image.Rectangle, col color.Color, length, thick int) {
	hSolid(img, r.Min.X, r.Min.X+length, r.Min.Y, col, thick)
	vSolid(img, r.Min.Y, r.Min.Y+length, r.Min.X, col, thick)
	hSolid(img, r.Max.X-length, r.Max.X, r.Min.Y, col, thick)
	vSolid(img, r.Min.Y, r.Min.Y+length, r.Max.X, col, thick)
	hSolid(img, r.Min.X, r.Min.X+length, r.Max.Y, col, thick)
	vSolid(img, r.Max.Y-length, r.Max.Y, r.Min.X, col, thick)
	hSolid(img, r.Max.X-length, r.Max.X, r.Max.Y, col, thick)
	vSolid(img, r.Max.Y-length, r.Max.Y, r.Max.X, col, thick)
}

func hLine(img *image.RGBA, x0, x1, y int, col color.Color, dash, gap, thick int) {
	on := true
	left := dash
	for x := x0; x <= x1; x++ {
		if on {
			vSolid(img, y, y+thick, x, col, 1)
		}
		left--
		if left <= 0 {
			on = !on
			if on {
				left = dash
			} else {
				left = gap
			}
		}
	}
}

func vLine(img *image.RGBA, y0, y1, x int, col color.Color, dash, gap, thick int) {
	on := true
	left := dash
	for y := y0; y <= y1; y++ {
		if on {
			hSolid(img, x, x+thick, y, col, 1)
		}
		left--
		if left <= 0 {
			on = !on
			if on {
				left = dash
			} else {
				left = gap
			}
		}
	}
}

func hSolid(img *image.RGBA, x0, x1, y int, col color.Color, thick int) {
	for t := 0; t < thick; t++ {
		for x := x0; x <= x1; x++ {
			set(img, x, y+t, col)
		}
	}
}

func vSolid(img *image.RGBA, y0, y1, x int, col color.Color, thick int) {
	for t := 0; t < thick; t++ {
		for y := y0; y <= y1; y++ {
			set(img, x+t, y, col)
		}
	}
}

func set(img *image.RGBA, x, y int, col color.Color) {
	if image.Pt(x, y).In(img.Bounds()) {
		img.Set(x, y, col)
	}
}

// HomeCard is the default share image.
func HomeCard() Card {
	return Card{Host: "Is it", Line: "quantum-safe?", Accent: "quantum-safe?"}
}

// ResultCard phrases a finished check the way the share text does.
func ResultCard(host string, status string, safe bool) Card {
	if status != "ok" {
		return Card{Host: host, Line: "could not be scanned", Accent: ""}
	}
	if safe {
		return Card{Host: host, Line: "is quantum-safe", Accent: "quantum-safe"}
	}
	return Card{Host: host, Line: "is NOT quantum-safe", Accent: "NOT"}
}
