package starttls

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// IMAP returns a dialer that connects to an IMAP server, checks that it
// offers STARTTLS, sends STARTTLS and returns the connection ready for the
// TLS handshake (RFC 9051 and RFC 3501).
func IMAP(addr string, timeout time.Duration) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			return nil, err
		}
		conn.SetDeadline(time.Now().Add(timeout))
		if err := imapUpgrade(conn); err != nil {
			conn.Close()
			return nil, err
		}
		conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

func imapUpgrade(conn net.Conn) error {
	r := bufio.NewReader(conn)
	greeting, err := imapLine(r)
	if err != nil {
		return fmt.Errorf("imap greeting: %w", err)
	}
	switch status, _, _ := strings.Cut(strings.TrimPrefix(greeting, "* "), " "); {
	case !strings.HasPrefix(greeting, "* "):
		return fmt.Errorf("imap greeting: malformed %q", greeting)
	case strings.EqualFold(status, "PREAUTH"):
		// STARTTLS is only allowed before authentication.
		return fmt.Errorf("imap: server pre-authenticated the connection, so STARTTLS is not possible")
	case !strings.EqualFold(status, "OK"):
		return fmt.Errorf("imap greeting: server replied %q", greeting)
	}

	// Ask for the capabilities even if the greeting listed them: the list in
	// the greeting is optional and may be incomplete.
	untagged, err := imapCommand(conn, r, "A1", "CAPABILITY")
	if err != nil {
		return fmt.Errorf("imap CAPABILITY: %w", err)
	}
	found := false
	for _, l := range untagged {
		fields := strings.Fields(l)
		if len(fields) < 2 || !strings.EqualFold(fields[1], "CAPABILITY") {
			continue
		}
		for _, c := range fields[2:] {
			if strings.EqualFold(c, "STARTTLS") {
				found = true
			}
		}
	}
	if !found {
		return fmt.Errorf("imap: server does not offer STARTTLS")
	}
	if _, err := imapCommand(conn, r, "A2", "STARTTLS"); err != nil {
		return fmt.Errorf("imap STARTTLS: %w", err)
	}
	if r.Buffered() > 0 {
		return fmt.Errorf("imap: unexpected data after STARTTLS")
	}
	return nil
}

// imapCommand sends a tagged command and reads responses up to its tagged
// completion, which must be OK. It returns the untagged responses.
func imapCommand(conn net.Conn, r *bufio.Reader, tag, command string) ([]string, error) {
	if _, err := fmt.Fprintf(conn, "%s %s\r\n", tag, command); err != nil {
		return nil, err
	}
	var untagged []string
	for {
		line, err := imapLine(r)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "* ") {
			untagged = append(untagged, line)
			continue
		}
		rest, ok := strings.CutPrefix(line, tag+" ")
		if !ok {
			return nil, fmt.Errorf("unexpected response %q", line)
		}
		if status, _, _ := strings.Cut(rest, " "); !strings.EqualFold(status, "OK") {
			return nil, fmt.Errorf("server replied %q", line)
		}
		return untagged, nil
	}
}

// imapLine reads one response line without its line ending.
func imapLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
