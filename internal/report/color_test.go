package report

import (
	"strings"
	"testing"
	"time"

	"starchamber/policy"
)

func TestGradientEnds(t *testing.T) {
	if r, g, b := gradientRGB(0); !(g > 200 && r < 40 && b < 40) {
		t.Errorf("score 0 = (%d,%d,%d), want green", r, g, b)
	}
	if r, g, b := gradientRGB(0.5); !(r > 200 && g > 200 && b < 40) {
		t.Errorf("score 0.5 = (%d,%d,%d), want yellow", r, g, b)
	}
	if r, g, b := gradientRGB(1); !(r > 200 && g < 40 && b < 40) {
		t.Errorf("score 1 = (%d,%d,%d), want red", r, g, b)
	}
}

func TestScoreOrder(t *testing.T) {
	pol, err := policy.Default()
	if err != nil {
		t.Fatal(err)
	}
	on := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	score := func(name string) float64 {
		return Score(pol, pol.Rate(pol.TLS.Groups[name], on, 0, nil, nil), on)
	}
	order := []string{"X25519MLKEM768", "secp384r1", "sect409k1", "secp256r1", "secp192r1"}
	for i := 1; i < len(order); i++ {
		if a, b := score(order[i-1]), score(order[i]); !(a < b) {
			t.Errorf("score(%s)=%.2f should be below score(%s)=%.2f", order[i-1], a, order[i], b)
		}
	}
	if s := Score(pol, pol.Unlisted(), on); s >= 0 {
		t.Errorf("unrated score = %.2f, want negative", s)
	}
}

func TestPaint(t *testing.T) {
	if got := NoColor.Paint("x", 1); got != "x" {
		t.Errorf("NoColor painted %q", got)
	}
	if got := (Palette{mode: 2}).Paint("x", 0); !strings.HasPrefix(got, "\x1b[38;2;") || !strings.HasSuffix(got, "x\x1b[0m") {
		t.Errorf("24-bit paint = %q", got)
	}
	if got := (Palette{mode: 1}).Paint("x", 1); !strings.HasPrefix(got, "\x1b[1;38;5;") {
		t.Errorf("256-color paint = %q", got)
	}
}
