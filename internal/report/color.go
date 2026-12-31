package report

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"time"

	"starchamber/policy"
)

// Palette colors text on a green (good) to red (bad) gradient.
type Palette struct {
	mode int // 0 off, 1 xterm 256-color, 2 24-bit
}

// NoColor is a palette that leaves text unchanged.
var NoColor = Palette{}

// NewPalette returns a palette for the current terminal. 24-bit color is used
// when COLORTERM says the terminal supports it, and on Windows; otherwise the
// xterm 256-color cube.
func NewPalette(enabled bool) Palette {
	if !enabled {
		return NoColor
	}
	ct := strings.ToLower(os.Getenv("COLORTERM"))
	if ct == "truecolor" || ct == "24bit" || runtime.GOOS == "windows" {
		return Palette{mode: 2}
	}
	return Palette{mode: 1}
}

// Enabled reports whether the palette adds color.
func (p Palette) Enabled() bool { return p.mode != 0 }

// gradientRGB maps a score in [0,1] to a color: hue 120° (green) at 0 down to
// 0° (red) at 1, through yellow and orange.
func gradientRGB(score float64) (int, int, int) {
	score = math.Max(0, math.Min(1, score))
	h := 120 * (1 - score) / 60 // hue in sixths of the circle, 0..2
	const s, l = 0.85, 0.50
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h, 2)-1))
	m := l - c/2
	var r, g float64
	if h < 1 {
		r, g = c, x
	} else {
		r, g = x, c
	}
	return int(math.Round((r + m) * 255)), int(math.Round((g + m) * 255)), int(math.Round(m * 255))
}

func (p Palette) rgb(s string, r, g, b int, bold bool) string {
	if p.mode == 0 {
		return s
	}
	var code string
	if p.mode == 2 {
		code = fmt.Sprintf("38;2;%d;%d;%d", r, g, b)
	} else {
		cube := func(v int) int { return int(math.Round(float64(v) / 255 * 5)) }
		code = fmt.Sprintf("38;5;%d", 16+36*cube(r)+6*cube(g)+cube(b))
	}
	if bold {
		code = "1;" + code
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Paint colors s by score (0 good, 1 bad). A negative score means "not on the
// scale" and is shown in gray.
func (p Palette) Paint(s string, score float64) string {
	if score < 0 {
		return p.rgb(s, 140, 140, 140, false)
	}
	r, g, b := gradientRGB(score)
	return p.rgb(s, r, g, b, score >= 1)
}

// Bar draws the gradient as a legend.
func (p Palette) Bar(width int) string {
	var b strings.Builder
	for i := range width {
		b.WriteString(p.Paint("█", float64(i)/float64(width-1)))
	}
	return b.String()
}

// Score places a rating on the good-to-bad scale, taking into account how
// soon its status gets worse:
//
//	0.00        permitted, with no scheduled change
//	0.10-0.30   permitted, but deprecated or forbidden later (sooner is higher)
//	0.50-0.75   deprecated (higher as the forbidden date approaches)
//	1.00        forbidden
//	-1          unrated (not on the scale)
func Score(pol *policy.Policy, rating policy.Rating, on time.Time) float64 {
	years := -1.0
	if rating.Next != nil && pol.Severity(rating.Next.Status) > pol.Severity(rating.Status) {
		years = rating.Next.FromTime().Sub(on).Hours() / (24 * 365.25)
	}
	switch pol.Category(rating.Status) {
	case "permitted":
		if years < 0 {
			return 0
		}
		return 0.30 - 0.04*math.Min(years, 5)
	case "deprecated":
		if years < 0 {
			return 0.60
		}
		return 0.75 - 0.04*math.Min(years, 6)
	case "forbidden":
		return 1
	}
	return -1
}

// componentScore places a single primitive's status on the scale.
func componentScore(pol *policy.Policy, status string) float64 {
	switch pol.Category(status) {
	case "permitted":
		return 0
	case "deprecated":
		return 0.6
	case "forbidden":
		return 1
	}
	return -1
}
