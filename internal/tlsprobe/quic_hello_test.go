package tlsprobe

import (
	"errors"
	"net"
	"testing"
	"time"
)

// serveQUICHello answers each connection's first Initial packet with one
// ServerHello body, without doing a real handshake.
func serveQUICHello(t *testing.T, body []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt, _ := parseLong(buf[:n])
			if pkt == nil || pkt.typ != packetInitial {
				continue
			}
			_, server, err := initialKeys(pkt.dcid)
			if err != nil {
				continue
			}
			msg := append([]byte{hsServerHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
			f := appendVarint(appendVarint(appendVarint(nil, frameCrypto), 0), uint64(len(msg)))
			pc.WriteTo(server.seal(packetInitial, pkt.scid, randomBytes(8), nil, 0, append(f, msg...), 0), addr)
		}
	}()
	return pc.LocalAddr().String()
}

// The offered-suite check applies to QUIC as it does to TLS over TCP.
func TestQUICUnofferedSuite(t *testing.T) {
	body := validServerHello()
	const suiteAt = 2 + 32 + 1
	body[suiteAt], body[suiteAt+1] = 0xfe, 0xfe
	opt := quicOptions()
	opt.Timeout = time.Second
	res, err := NewQUIC(serveQUICHello(t, body), opt).Run()
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Versions) != 0 {
		t.Errorf("TLS 1.3 reported from a suite that was not offered: %+v", res)
	}
}

// A malformed ServerHello is an error for the reachability probe, and a
// rejected offer later, as over TCP; it must not discard earlier results.
func TestQUICMalformedHello(t *testing.T) {
	body := validServerHello()
	opt := quicOptions()
	opt.Timeout = time.Second
	p := NewQUIC(serveQUICHello(t, body[:len(body)-1]), opt)
	if _, err := p.Run(); !errors.Is(err, errBadServerHello) {
		t.Errorf("Run: %v, want errBadServerHello", err)
	}
	resp, err := p.send(&clientHello{version: VersionTLS12, tls13: true, suites: tls13Suites(), groups: opt.Groups, sigAlgs: opt.SigAlgs})
	if err != nil || resp.accepted() {
		t.Errorf("send: %+v, %v", resp, err)
	}
}
