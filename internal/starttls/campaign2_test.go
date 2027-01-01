package starttls

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

type campaign2SMTP struct {
	*bytes.Reader
	written bytes.Buffer
}

func (c *campaign2SMTP) Write(b []byte) (int, error)      { return c.written.Write(b) }
func (c *campaign2SMTP) Close() error                     { return nil }
func (c *campaign2SMTP) LocalAddr() net.Addr              { return nil }
func (c *campaign2SMTP) RemoteAddr() net.Addr             { return nil }
func (c *campaign2SMTP) SetDeadline(time.Time) error      { return nil }
func (c *campaign2SMTP) SetReadDeadline(time.Time) error  { return nil }
func (c *campaign2SMTP) SetWriteDeadline(time.Time) error { return nil }
func campaign2SMTPConn(reply string) *campaign2SMTP {
	return &campaign2SMTP{Reader: bytes.NewReader([]byte(reply))}
}
func TestCampaign2EHLOFraming(t *testing.T) {
	for _, name := range []string{"ok\r\nNOOP", "ok\nNOOP", "ok\rNOOP", "bad\x00name"} {
		c := campaign2SMTPConn("220 fixture\r\n250 STARTTLS\r\n220 ready\r\n")
		e := smtpUpgrade(c, name)
		if e == nil {
			t.Errorf("EHLO bytes %x accepted; command bytes=%x", []byte(name), c.written.Bytes())
		}
	}
}
func TestCampaign2SMTPValidUpgradeNames(t *testing.T) {
	n := 0
	for _, name := range []string{"localhost", "mail.example", "[127.0.0.1]", "[IPv6:::1]"} {
		for _, offer := range []string{"STARTTLS", "starttls", "StArTtLs"} {
			c := campaign2SMTPConn("220 fixture\r\n250 " + offer + "\r\n220 ready\r\n")
			if e := smtpUpgrade(c, name); e != nil {
				t.Fatalf("valid EHLO %q offer %q %v", name, offer, e)
			}
			if got := c.written.String(); got != "EHLO "+name+"\r\nSTARTTLS\r\n" {
				t.Fatalf("wrong valid command trace %q", got)
			}
			n++
		}
	}
	t.Logf("%d valid EHLO/case traces", n)
}
func TestCampaign2SMTPFailureTransitions(t *testing.T) {
	for _, tc := range []struct {
		reply    string
		commands int
	}{{"550 unavailable\r\n", 0}, {"220 fixture\r\n250 no-upgrade\r\n", 1}, {"220 fixture\r\n250 STARTTLS\r\n454 refused\r\n", 2}} {
		c := campaign2SMTPConn(tc.reply)
		if e := smtpUpgrade(c, "fixture.example"); e == nil {
			t.Fatal("refusal yielded upgraded connection")
		}
		if got := strings.Count(c.written.String(), "\r\n"); got != tc.commands {
			t.Fatalf("continued after refusal: %d commands want %d", got, tc.commands)
		}
	}
}
