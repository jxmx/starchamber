package tlsprobe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 9001 appendix A.1.
func TestInitialKeys(t *testing.T) {
	dcid := unhex(t, "8394c8f03e515708")
	secret, err := hkdf.Extract(sha256.New, dcid, initialSaltV1)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := expandLabel(sha256.New, secret, "client in", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	if want := "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"; hex.EncodeToString(cs) != want {
		t.Fatalf("client initial secret %x, want %s", cs, want)
	}

	client, server, err := initialKeys(dcid)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name        string
		k           *quicKeys
		key, iv, hp string
	}{
		{"client", client, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{"server", server, "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"},
	} {
		if hex.EncodeToString(tt.k.iv) != tt.iv {
			t.Errorf("%s iv %x, want %s", tt.name, tt.k.iv, tt.iv)
		}
		want, err := newQUICKeysRaw(unhex(t, tt.key), unhex(t, tt.iv), unhex(t, tt.hp))
		if err != nil {
			t.Fatal(err)
		}
		sample := bytes.Repeat([]byte{0x5a}, 16)
		if !bytes.Equal(tt.k.mask(sample), want.mask(sample)) {
			t.Errorf("%s header protection key differs", tt.name)
		}
		nonce := tt.k.nonce(7)
		if !bytes.Equal(tt.k.aead.Seal(nil, nonce, []byte("x"), nil), want.aead.Seal(nil, nonce, []byte("x"), nil)) {
			t.Errorf("%s packet key differs", tt.name)
		}
	}
}

func newQUICKeysRaw(key, iv, hp []byte) (*quicKeys, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	return &quicKeys{aead: aead, iv: iv, hp: block}, nil
}

func TestVarint(t *testing.T) {
	for _, v := range []uint64{0, 37, 63, 64, 15293, 16383, 16384, 494878333, 1 << 30, 151288809941952652} {
		r := &reader{b: appendVarint(nil, v)}
		if got := r.varint(); got != v || r.err || len(r.b) != 0 {
			t.Errorf("varint %d round trip gave %d", v, got)
		}
	}
}

// RFC 9000 appendix A.3.
func TestDecodePN(t *testing.T) {
	if got := decodePN(0xa82f30ea, 0x9b32, 16); got != 0xa82f9b32 {
		t.Errorf("decodePN = 0x%x, want 0xa82f9b32", got)
	}
	if got := decodePN(-1, 0, 8); got != 0 {
		t.Errorf("first packet decodes to %d", got)
	}
}

func TestAckFrame(t *testing.T) {
	s := newPNSpace()
	for _, pn := range []uint64{0, 1, 2, 5, 6, 9} {
		s.receive(pn)
	}
	// Largest 9, delay 0, 2 more ranges, first range 0; gap 1, length 1; gap 1, length 2.
	if got, want := s.ackFrame(), []byte{0x02, 9, 0, 2, 0, 1, 1, 1, 2}; !bytes.Equal(got, want) {
		t.Errorf("ackFrame = %v, want %v", got, want)
	}
	if _, err := parseFrames(s.ackFrame()); err != nil {
		t.Errorf("parseFrames(ackFrame): %v", err)
	}
}

func TestCryptoStreamReorder(t *testing.T) {
	msg := append([]byte{2, 0, 0, 6}, "abcdef"...)
	var s cryptoStream
	s.add(6, msg[6:])
	if s.next() != nil {
		t.Fatal("message before its start arrived")
	}
	s.add(0, msg[:4])
	s.add(2, msg[2:8]) // overlaps both
	if got := s.next(); !bytes.Equal(got, msg) {
		t.Fatalf("next = %q, want %q", got, msg)
	}
}

// quicTestServer is a minimal QUIC server around crypto/tls's QUIC API: it
// carries the handshake in Initial and Handshake packets and nothing more.
type quicTestServer struct {
	t     *testing.T
	pc    net.PacketConn
	cfg   *tls.Config
	retry bool

	mu    sync.Mutex
	conns map[string]*quicTestConn
}

type quicTestConn struct {
	addr           net.Addr
	clientCID, cid []byte
	retried        bool
	tc             *tls.QUICConn
	cIn, sIn       *quicKeys
	cHS, sHS       *quicKeys
	pn             [2]uint64
	sent           [2]int // bytes sent in each level's CRYPTO stream
	largest        [2]int64
	fed            int
	in             cryptoStream
	closed         bool
}

func startQUICServer(t *testing.T, cfg *tls.Config, retry bool) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	s := &quicTestServer{t: t, pc: pc, cfg: cfg, retry: retry, conns: map[string]*quicTestConn{}}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.datagram(addr, slices.Clone(buf[:n]))
		}
	}()
	return pc.LocalAddr().String()
}

func (s *quicTestServer) datagram(addr net.Addr, d []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(d) > 0 {
		var pkt *longPacket
		if pkt, d = parseLong(d); pkt == nil {
			return
		}
		c := s.conns[addr.String()]
		if c == nil {
			if pkt.typ != packetInitial || len(d)+len(pkt.raw) < minInitialSize {
				return
			}
			c = &quicTestConn{addr: addr, clientCID: pkt.scid, cid: randomBytes(8), largest: [2]int64{-1, -1}}
			s.conns[addr.String()] = c
			if s.retry && !c.retried {
				c.retried = true
				// Retry: the client must come back with the token and our CID.
				r := []byte{0xc0 | packetRetry<<4}
				r = append(r, 0, 0, 0, 1)
				r = vec8(r, c.clientCID)
				r = vec8(r, c.cid)
				r = append(r, "retry-token"...)
				r = append(r, make([]byte, 16)...) // integrity tag, not checked by the client
				s.pc.WriteTo(r, addr)
				return
			}
			s.accept(c, pkt.dcid)
		} else if c.tc == nil {
			if string(pkt.token) != "retry-token" || !bytes.Equal(pkt.dcid, c.cid) {
				// Sent before the client saw the Retry, such as the second
				// datagram of a large ClientHello: a server drops these.
				return
			}
			s.accept(c, pkt.dcid)
		}
		s.packet(c, pkt)
	}
}

func (s *quicTestServer) accept(c *quicTestConn, dcid []byte) {
	var err error
	if c.cIn, c.sIn, err = initialKeys(dcid); err != nil {
		s.t.Error(err)
		return
	}
	c.tc = tls.QUICServer(&tls.QUICConfig{TLSConfig: s.cfg})
	if err := c.tc.Start(context.Background()); err != nil {
		s.t.Error(err)
	}
}

func (s *quicTestServer) packet(c *quicTestConn, pkt *longPacket) {
	if c.closed || pkt.typ != packetInitial {
		return // the client's Handshake packets carry only ACKs
	}
	pn, payload, err := c.cIn.open(pkt, c.largest[0])
	if err != nil {
		return
	}
	c.largest[0] = max(c.largest[0], int64(pn))
	f, _ := parseFrames(payload)
	if f.closed {
		c.closed = true
		return
	}
	for _, cf := range f.crypto {
		c.in.add(cf.off, cf.data)
	}
	if len(c.in.buf) == c.fed {
		return
	}
	data := c.in.buf[c.fed:]
	c.fed = len(c.in.buf)
	if err := c.tc.HandleData(tls.QUICEncryptionLevelInitial, data); err != nil {
		var alert tls.AlertError
		if errors.As(err, &alert) {
			f := appendVarint(nil, frameClose)
			f = appendVarint(f, 0x100+uint64(alert))
			f = appendVarint(f, 0)
			f = appendVarint(f, 0)
			s.send(c, packetInitial, f)
		}
		c.closed = true
		return
	}
	for {
		ev := c.tc.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return
		case tls.QUICTransportParametersRequired:
			// initial_source_connection_id
			c.tc.SetTransportParameters(append(appendVarint(appendVarint(nil, 0x0f), 8), c.cid...))
		case tls.QUICSetWriteSecret:
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				newHash, keyLen := suiteHash(ev.Suite)
				c.sHS, err = newQUICKeys(newHash, ev.Data, keyLen)
				if err != nil {
					s.t.Error(err)
				}
			}
		case tls.QUICWriteData:
			typ, space := byte(packetInitial), 0
			if ev.Level == tls.QUICEncryptionLevelHandshake {
				typ, space = packetHandshake, 1
			} else if ev.Level != tls.QUICEncryptionLevelInitial {
				continue
			}
			for off, data := 0, ev.Data; len(data) > 0; {
				n := min(len(data), 1000)
				f := appendVarint(nil, frameCrypto)
				f = appendVarint(f, uint64(c.sent[space]+off))
				f = appendVarint(f, uint64(n))
				f = append(f, data[:n]...)
				s.send(c, typ, f)
				off += n
				data = data[n:]
			}
			c.sent[space] += len(ev.Data)
		}
	}
}

func (s *quicTestServer) send(c *quicTestConn, typ byte, frames []byte) {
	keys, space := c.sIn, 0
	if typ == packetHandshake {
		keys, space = c.sHS, 1
	}
	pkt := keys.seal(typ, c.clientCID, c.cid, nil, c.pn[space], frames, 0)
	c.pn[space]++
	s.pc.WriteTo(pkt, c.addr)
}

func quicServerConfig(t *testing.T) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{testCert(t)},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h3"},
	}
}

func quicOptions() Options {
	return Options{
		ServerName: "probe.test", Timeout: 3 * time.Second,
		Groups:  []uint16{23, 24, 25, 29, 256, 513, 514, 4587, 4588, 4589},
		SigAlgs: []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501},
	}
}

func TestQUICProbe(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "retry"}[retry], func(t *testing.T) {
			addr := startQUICServer(t, quicServerConfig(t), retry)
			res, err := NewQUIC(addr, quicOptions()).Run()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(res.Versions, []uint16{VersionTLS13}) {
				t.Errorf("versions %v, want TLS 1.3 only", res.Versions)
			}
			for _, s := range []uint16{0x1301, 0x1302, 0x1303} {
				if !slices.Contains(res.TLS13Suites, s) {
					t.Errorf("suite 0x%04x not found in %x", s, res.TLS13Suites)
				}
			}
			// crypto/tls's default groups, including the ML-KEM hybrid, whose
			// key share makes the ClientHello span two datagrams.
			for _, g := range []uint16{4588, 29, 23, 24, 25} {
				if !slices.Contains(res.TLS13Groups, g) {
					t.Errorf("group %d not found in %v", g, res.TLS13Groups)
				}
			}
			if !slices.Contains(res.TLS13SigAlgs, 0x0503) {
				t.Errorf("signature schemes %x, want ecdsa_secp384r1_sha384", res.TLS13SigAlgs)
			}
			if len(res.CertChains) != 1 || len(res.CertChains[0]) != 1 {
				t.Errorf("certificate chains: %d", len(res.CertChains))
			}
		})
	}
}

func TestQUICWrongALPN(t *testing.T) {
	cfg := quicServerConfig(t)
	cfg.NextProtos = []string{"doq"}
	res, err := NewQUIC(startQUICServer(t, cfg, false), quicOptions()).Run()
	if err != nil {
		t.Fatal(err)
	}
	// Enumeration works through HelloRetryRequests, which come before ALPN
	// is checked, but the full handshake fails and must say why.
	if len(res.CertChains) != 0 || !strings.Contains(strings.Join(res.Notes, "\n"), "ALPN h3") {
		t.Errorf("versions %v, notes %q", res.Versions, res.Notes)
	}
}

func TestQUICNoServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	opt := quicOptions()
	opt.Timeout = time.Second
	if _, err := NewQUIC(addr, opt).Run(); !errors.Is(err, errNoQUICResponse) {
		t.Errorf("got %v, want errNoQUICResponse", err)
	}
}
