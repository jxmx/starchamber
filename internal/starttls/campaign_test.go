package starttls

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
)

func TestCampaignSMTPValidHistories(t *testing.T) {
	n := 0
	for lines := 1; lines <= 8; lines++ {
		for _, code := range []int{220, 250, 354} {
			for _, text := range []string{"", "STARTTLS", "hello world", "-", "250 another code"} {
				var b strings.Builder
				for i := 0; i < lines; i++ {
					sep := "-"
					if i == lines-1 {
						sep = " "
					}
					fmt.Fprintf(&b, "%03d%s%s\r\n", code, sep, text)
				}
				got, e := reply(bufio.NewReader(strings.NewReader(b.String())), code)
				if e != nil || len(got) != lines {
					t.Fatalf("%q %v", b.String(), e)
				}
				for _, s := range got {
					if s != text {
						t.Fatal("text lost")
					}
				}
				n++
			}
		}
	}
	t.Logf("%d valid SMTP histories", n)
}
func TestCampaignSMTPSeparatorDomain(t *testing.T) {
	bad := 0
	for c := 0; c < 128; c++ {
		if c == ' ' || c == '-' || c == '\r' || c == '\n' {
			continue
		}
		wire := fmt.Sprintf("250%cx\r\n250 done\r\n", c)
		_, e := reply(bufio.NewReader(strings.NewReader(wire)), 250)
		if e == nil {
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("accepted %d invalid separator bytes in ASCII domain", bad)
	}
}
