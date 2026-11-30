package og

import (
	"bytes"
	"image/png"
	"testing"
)

func TestRenderPNG(t *testing.T) {
	b, err := RenderPNG(ResultCard("chase.com", "ok", false))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if img.Bounds().Dx() != Width || img.Bounds().Dy() != Height {
		t.Fatalf("bounds %v", img.Bounds())
	}
	// A pixel on the dashed frame should not be white.
	c := img.At(46, 80)
	r, g, b2, _ := c.RGBA()
	if r == 0xffff && g == 0xffff && b2 == 0xffff {
		t.Fatal("expected blue ink on the frame")
	}
	yes, err := RenderPNG(ResultCard("cloudflare.com", "ok", true))
	if err != nil || len(yes) < 1000 {
		t.Fatal(err)
	}
	home, err := RenderPNG(HomeCard())
	if err != nil || len(home) < 1000 {
		t.Fatal(err)
	}
}
