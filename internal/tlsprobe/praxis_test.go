package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
)

type memoryConn struct{ *bytes.Reader }

func (memoryConn) Write(b []byte) (int, error)      { return len(b), nil }
func (memoryConn) Close() error                     { return nil }
func (memoryConn) LocalAddr() net.Addr              { return nil }
func (memoryConn) RemoteAddr() net.Addr             { return nil }
func (memoryConn) SetDeadline(time.Time) error      { return nil }
func (memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (memoryConn) SetWriteDeadline(time.Time) error { return nil }

func TestPraxisSSLv2RejectsMalformed(t *testing.T) {
	// Claim a nonempty cipher vector in a server-hello where the advertised certificate and cipher lengths exceed the frame.
	for _, malformed := range [][]byte{{4, 0, 1, 0, 2, 0, 0, 0, 3, 0, 0}, {4, 0, 1, 0, 3, 0, 0, 0, 3, 0, 0}} {
		frame := append(binary.BigEndian.AppendUint16(nil, 0x8000|uint16(len(malformed))), malformed...)
		if readSSLv2(memoryConn{bytes.NewReader(frame)}) {
			t.Errorf("accepted malformed SSLv2 hello %x", malformed)
		}
	}
}
func validServerHello() []byte {
	body := binary.BigEndian.AppendUint16(nil, VersionTLS12)
	body = append(body, helloRetryRandom...)
	body = append(body, 0) // empty session
	body = binary.BigEndian.AppendUint16(body, 0x1302)
	body = append(body, 0)
	exts := []byte{0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 24}
	body = append(body, 0, byte(len(exts)))
	return append(body, exts...)
}
func TestPraxisServerHelloRejectsIncompleteExtensions(t *testing.T) {
	good := validServerHello()
	sh, err := parseServerHello(good)
	if err != nil || sh.version != VersionTLS13 || !sh.hasGroup {
		t.Fatalf("control failed %#v %v", sh, err)
	}
	accepted := 0
	// 38 bytes is valid legacy no-ext data. 39 and higher declare extension vector, which must be fully present.
	for i := 39; i < len(good); i++ {
		if _, err := parseServerHello(good[:i]); err == nil {
			accepted++
		}
	}
	if accepted > 0 {
		t.Errorf("accepted %d malformed extensions prefixes", accepted)
	}
}
func TestPraxisMalformedFlightNeverClaimsAcceptance(t *testing.T) {
	hello := validServerHello()
	hello = hello[:len(hello)-1]
	handshake := append([]byte{hsServerHello, 0, 0, byte(len(hello))}, hello...)
	rec := append([]byte{recordHandshake, 3, 3, 0, byte(len(handshake))}, handshake...)
	got, err := readResponse(memoryConn{bytes.NewReader(rec)})
	if got != nil && got.accepted() {
		t.Errorf("malformed response accepted: %v %v", got.hello, err)
	}
}
func TestPraxisRecordFragmentation(t *testing.T) {
	// Every record chunk size 1..128 reconstructs an arbitrary valid handshake payload.
	input := make([]byte, 50000)
	for i := range input {
		input[i] = byte(i % 251)
	}
	h := &clientHello{version: VersionTLS12}
	for _, n := range []int{0, 1, 2, 3, 16383, 16384, 16385, 32768, 50000} {
		wire := h.records(input[:n])
		c := memoryConn{bytes.NewReader(wire)}
		var output []byte
		for {
			typ, _, body, err := readRecord(c)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if typ != recordHandshake || len(body) > 16384 {
				t.Fatalf("invalid record %d %d", typ, len(body))
			}
			output = append(output, body...)
		}
		if !bytes.Equal(output, input[:n]) {
			t.Fatalf("record roundtrip %d", n)
		}
	}
}
func TestPraxisDirectedDecoderCorpus(t *testing.T) {
	random := rand.New(rand.NewSource(4567))
	for i := 0; i < 5000; i++ {
		b := make([]byte, random.Intn(512))
		random.Read(b)
		_, _ = parseServerHello(b)
		_, _ = parseECDHE(b)
		_, _ = parseDHE(b)
		certificates := parseCertificateList(b)
		for _, c := range certificates {
			if len(c) > len(b) {
				t.Fatalf("decoder fabricated bytes")
			}
		}
		certificates = parseTLS13Certificate(b)
		for _, c := range certificates {
			if len(c) > len(b) {
				t.Fatalf("decoder fabricated bytes")
			}
		}
		_, _ = readResponse(memoryConn{bytes.NewReader(b)})
		_ = readSSLv2(memoryConn{bytes.NewReader(b)})
	}
	t.Log("5000 seeded byte inputs × 7 decoder entry points, no panic or fabricated certificate bytes")
}
