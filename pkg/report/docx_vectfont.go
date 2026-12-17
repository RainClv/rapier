package report

// Vector font loading for the docx traffic screenshots (P8-2 rework). The
// packet panes are drawn to match the real 流量 module UI, so they need the
// same faces the front end uses: Geist (UI chrome, sans) and Geist Mono
// (packet bytes), plus Noto Sans SC for the CJK labels in the chrome.
//
// The three faces are embedded in report/fonts/ as subset .ttf files (see
// report/fonts/OFL.txt for the SIL Open Font License and provenance). Geist is
// instantiated from the site's own variable fonts; Noto Sans SC is subset to
// GB2312 + the ASCII/UI glyphs. Go's standard image/font doesn't ship a
// TrueType rasterizer, so glyphs are rasterized through golang.org/x/image,
// which is the only new dependency and keeps the single-binary build intact.

import (
	"embed"
	"fmt"
	"image"
	"image/color"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
)

//go:embed fonts/*.ttf
var fontsFS embed.FS

// Shot face handles. Faces are immutable after load, so they're safe to share
// across concurrent exports.
var (
	shotFaces     map[string]*sfnt.Font
	shotFacesOnce sync.Once
	shotFacesErr  error
)

const (
	faceSans     = "geist-regular.ttf"
	faceSansSemi = "geist-semibold.ttf"
	faceMono     = "geist-mono.ttf"
	faceCJK      = "noto-sc-sub.ttf"
	faceDpi      = 72
)

// faceRegistry holds one cached opentype.Face per (font, size) combination.
// FontFace reuse is cheap once constructed; caching avoids rebuilding the
// glyph cache on every shot.
type faceRegistry struct {
	mu    sync.Mutex
	cache map[string]font.Face
}

var shotFaceRegistry = &faceRegistry{cache: map[string]font.Face{}}

func loadShotFaces() (map[string]*sfnt.Font, error) {
	shotFacesOnce.Do(func() {
		m := map[string]*sfnt.Font{}
		for _, name := range []string{faceSans, faceSansSemi, faceMono, faceCJK} {
			data, err := fontsFS.ReadFile("fonts/" + name)
			if err != nil {
				shotFacesErr = fmt.Errorf("read embedded font %s: %w", name, err)
				return
			}
			f, err := opentype.Parse(data)
			if err != nil {
				shotFacesErr = fmt.Errorf("parse embedded font %s: %w", name, err)
				return
			}
			m[name] = f
		}
		shotFaces = m
	})
	return shotFaces, shotFacesErr
}

// shotFace returns a cached opentype.Face for a font name and size in points.
// size is the em size; the caller scales pixel coordinates accordingly.
func shotFace(name string, size float64) (font.Face, error) {
	faces, err := loadShotFaces()
	if err != nil {
		return nil, err
	}
	sf, ok := faces[name]
	if !ok {
		return nil, fmt.Errorf("unknown font %q", name)
	}
	key := fmt.Sprintf("%s@%.2f", name, size)
	shotFaceRegistry.mu.Lock()
	defer shotFaceRegistry.mu.Unlock()
	if f, ok := shotFaceRegistry.cache[key]; ok {
		return f, nil
	}
	f, err := opentype.NewFace(sf, &opentype.FaceOptions{
		Size:    size,
		DPI:     faceDpi,
		Hinting: font.HintingNone,
	})
	if err != nil {
		return nil, err
	}
	shotFaceRegistry.cache[key] = f
	return f, nil
}

// drawVectorText draws text at (x, y) where y is the baseline. It uses face
// for every rune, falling back to cjkFallback only for runes face can't cover.
// No advance is returned; measureText is used for layout before drawing.
func drawVectorText(img *image.RGBA, x, y int, text string, c color.RGBA, face, cjkFallback font.Face) {
	if face == nil {
		return
	}
	d := &font.Drawer{
		Dst:  img,
		Src:  imageUniform(c),
		Face: face,
		Dot:  fixed.P(x, y),
	}
	// Fast path: the face covers everything, draw the whole run in one shot.
	if coversAll(text, face) || cjkFallback == nil {
		d.DrawString(text)
		return
	}
	// Mixed path: split into covered / fallback runs so CJK glyphs come from
	// the CJK face while ASCII keeps the sans/mono metrics.
	start := 0
	fallback := func(r rune) bool {
		return !faceHas(face, r) && faceHas(cjkFallback, r)
	}
	runes := []rune(text)
	for i, r := range runes {
		if !fallback(r) {
			continue
		}
		if i > start {
			d.DrawString(string(runes[start:i]))
		}
		prev := d.Face
		d.Face = cjkFallback
		d.DrawString(string(r))
		d.Face = prev
		start = i + 1
	}
	if start < len(runes) {
		d.DrawString(string(runes[start:]))
	}
}

func imageUniform(c color.RGBA) image.Image {
	return image.NewUniform(c)
}

func faceHas(face font.Face, r rune) bool {
	_, ok := face.GlyphAdvance(r)
	return ok
}

func coversAll(text string, face font.Face) bool {
	for _, r := range text {
		if _, ok := face.GlyphAdvance(r); !ok {
			return false
		}
	}
	return true
}
