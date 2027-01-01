package report

import (
	"bytes"
	"encoding/json"
	"starchamber/internal/sshprobe"
	"starchamber/policy"
	"strings"
	"testing"
	"time"
)

func TestCampaign2PeerTextEscaping(t *testing.T) {
	p, _ := policy.Default()
	for _, bad := range []string{"\x1b[2J", "\x07", "\rFORGED"} {
		r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "SSH", "v1")
		banner := "SSH-2.0-fixture" + bad
		r.SSH(&sshprobe.Results{Banner: banner})
		var text, wire bytes.Buffer
		r.WriteText(&text, false, NoColor)
		if e := r.WriteJSON(&wire); e != nil {
			t.Fatal(e)
		}
		var decoded Report
		if e := json.Unmarshal(wire.Bytes(), &decoded); e != nil {
			t.Fatal(e)
		}
		if len(decoded.Notes) == 0 || !strings.Contains(decoded.Notes[0], bad) {
			t.Fatal("JSON lost original evidence")
		}
		if strings.Contains(text.String(), bad) {
			t.Errorf("peer-controlled bytes %x emitted verbatim in no-color text", []byte(bad))
		}
	}
}
func TestCampaign2SSHDirections(t *testing.T) {
	p, _ := policy.Default()
	names := []string{"aes128-ctr", "aes256-ctr", "chacha20-poly1305@openssh.com", "campaign2-unknown"}
	count := 0
	for a := 0; a < 16; a++ {
		for b := 0; b < 16; b++ {
			var c, s []string
			want := map[string]bool{}
			for i, n := range names {
				if a&(1<<i) != 0 {
					c = append(c, n)
					want[n] = true
				}
				if b&(1<<i) != 0 {
					s = append(s, n)
					want[n] = true
				}
			}
			r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "SSH", "v1")
			r.SSH(&sshprobe.Results{CiphersC2S: c, CiphersS2C: s})
			seen := map[string]bool{}
			for _, f := range r.Findings {
				if f.Section == "Ciphers" {
					if !want[f.Name] || seen[f.Name] {
						t.Fatalf("invented/duplicated cipher %s", f.Name)
					}
					seen[f.Name] = true
				}
			}
			if len(seen) != len(want) {
				t.Fatalf("a=%x b=%x lost direction: got=%v want=%v", a, b, seen, want)
			}
			count++
		}
	}
	t.Logf("%d direction combinations", count)
}

func TestCampaign2PrintableTextAndPalette(t *testing.T) {
	p, _ := policy.Default()
	r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "SSH", "v1")
	r.SSH(&sshprobe.Results{Banner: "SSH-2.0-peer-Ålice-東京", CiphersC2S: []string{"aes128-ctr"}})
	for _, pal := range []Palette{NoColor, NewPalette(true)} {
		var out bytes.Buffer
		r.WriteText(&out, false, pal)
		if !strings.Contains(out.String(), "peer-Ålice-東京") {
			t.Fatal("printable Unicode was lost")
		}
		if pal.Enabled() && !strings.Contains(out.String(), "\x1b[") {
			t.Fatal("intentional palette styling lost")
		}
	}
	if !strings.Contains(r.Notes[0], "peer-Ålice-東京") {
		t.Fatal("rendering changed evidence")
	}
}
