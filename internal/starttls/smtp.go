// Package starttls upgrades plaintext protocol connections to the point where
// a TLS ClientHello can be sent.
package starttls

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// SMTP returns a dialer that connects to an SMTP server, sends EHLO and
// STARTTLS, and returns the connection ready for the TLS handshake.
func SMTP(addr, ehlo string, timeout time.Duration) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		conn.SetDeadline(time.Now().Add(timeout))
		if err := smtpUpgrade(conn, ehlo); err != nil {
			conn.Close()
			return nil, err
		}
		conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

func smtpUpgrade(conn net.Conn, ehlo string) error {
	if ehlo == "" || strings.IndexFunc(ehlo, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("smtp: EHLO name must be one nonempty token without control characters")
	}
	r := bufio.NewReader(conn)
	if _, err := reply(r, 220); err != nil {
		return fmt.Errorf("smtp greeting: %w", err)
	}
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", ehlo); err != nil {
		return err
	}
	lines, err := reply(r, 250)
	if err != nil {
		return fmt.Errorf("smtp EHLO: %w", err)
	}
	found := false
	for _, l := range lines {
		if strings.EqualFold(strings.TrimSpace(l), "STARTTLS") {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("smtp: server does not offer STARTTLS")
	}
	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return err
	}
	if _, err := reply(r, 220); err != nil {
		return fmt.Errorf("smtp STARTTLS: %w", err)
	}
	if r.Buffered() > 0 {
		return fmt.Errorf("smtp: unexpected data after STARTTLS")
	}
	return nil
}

// reply reads one (possibly multi-line) SMTP reply and checks its code. It
// returns the text of each line.
func reply(r *bufio.Reader, want int) ([]string, error) {
	var lines []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(line, "\r\n") {
			return nil, fmt.Errorf("malformed reply terminator")
		}
		line = strings.TrimSuffix(line, "\r\n")
		if len(line) < 3 || strings.Trim(line[:3], "0123456789") != "" {
			return nil, fmt.Errorf("malformed reply %q", line)
		}
		if len(line) > 3 && line[3] != ' ' && line[3] != '-' {
			return nil, fmt.Errorf("malformed reply %q", line)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return nil, fmt.Errorf("malformed reply %q", line)
		}
		if code != want {
			return nil, fmt.Errorf("server replied %q", line)
		}
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		lines = append(lines, text)
		if len(line) == 3 || line[3] == ' ' {
			return lines, nil
		}
	}
}
