package starttls

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeIMAP serves a greeting, then answers each command with the reply
// script gives for it ("" closes the connection).
func fakeIMAP(t *testing.T, greeting string, script map[string]string) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		server.Write([]byte(greeting))
		r := bufio.NewReader(server)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			_, cmd, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
			reply, ok := script[cmd]
			if !ok || reply == "" {
				return
			}
			server.Write([]byte(reply))
		}
	}()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { client.Close() })
	return client
}

func TestIMAPUpgrade(t *testing.T) {
	okCaps := "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\nA1 OK done\r\n"
	okTLS := "A2 OK Begin TLS negotiation now\r\n"
	tests := []struct {
		name     string
		greeting string
		script   map[string]string
		wantErr  string
	}{
		{
			name:     "ok",
			greeting: "* OK [CAPABILITY IMAP4rev1] ready\r\n",
			script:   map[string]string{"CAPABILITY": okCaps, "STARTTLS": okTLS},
		},
		{
			name:     "lowercase and extra untagged",
			greeting: "* ok ready\r\n",
			script: map[string]string{
				"CAPABILITY": "* capability imap4rev1 starttls\r\n* OK still here\r\nA1 ok\r\n",
				"STARTTLS":   "A2 ok\r\n",
			},
		},
		{
			name:     "no starttls",
			greeting: "* OK ready\r\n",
			script:   map[string]string{"CAPABILITY": "* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\nA1 OK\r\n"},
			wantErr:  "does not offer STARTTLS",
		},
		{
			name:     "preauth",
			greeting: "* PREAUTH welcome\r\n",
			wantErr:  "pre-authenticated",
		},
		{
			name:     "bye",
			greeting: "* BYE too busy\r\n",
			wantErr:  "BYE too busy",
		},
		{
			name:     "starttls refused",
			greeting: "* OK ready\r\n",
			script:   map[string]string{"CAPABILITY": okCaps, "STARTTLS": "A2 NO not now\r\n"},
			wantErr:  "NO not now",
		},
		{
			name:     "data after starttls",
			greeting: "* OK ready\r\n",
			script:   map[string]string{"CAPABILITY": okCaps, "STARTTLS": okTLS + "junk"},
			wantErr:  "unexpected data",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := imapUpgrade(fakeIMAP(t, tt.greeting, tt.script))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("got error %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got error %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}
