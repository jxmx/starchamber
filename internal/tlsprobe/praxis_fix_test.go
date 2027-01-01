package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPraxisFixSSLv2FramingControl(t *testing.T) {
	// Structurally conserved SSLv2 metadata fixture, not a completed negotiation.
	msg := []byte{4, 0, 1, 0, 2, 0, 1, 0, 3, 0, 16}
	msg = append(msg, 0x30, 1, 0, 0x80)
	msg = append(msg, make([]byte, 16)...)
	frame := append(binary.BigEndian.AppendUint16(nil, 0x8000|uint16(len(msg))), msg...)
	if !readSSLv2(memConn2{bytes.NewReader(frame)}) {
		t.Fatal("conserved version/certificate/cipher/connection-id lengths were refused")
	}
}
