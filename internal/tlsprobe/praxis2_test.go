package tlsprobe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"math/big"
	"net"
	"slices"
	"starchamber/internal/dh"
	"testing"
	"time"
)

type memConn2 struct{ *bytes.Reader }

func (memConn2) Write(b []byte) (int, error)      { return len(b), nil }
func (memConn2) Close() error                     { return nil }
func (memConn2) LocalAddr() net.Addr              { return nil }
func (memConn2) RemoteAddr() net.Addr             { return nil }
func (memConn2) SetDeadline(time.Time) error      { return nil }
func (memConn2) SetReadDeadline(time.Time) error  { return nil }
func (memConn2) SetWriteDeadline(time.Time) error { return nil }

func wireHello2(version, suite uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, version)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // empty session ID
	body = binary.BigEndian.AppendUint16(body, suite)
	body = append(body, 0) // null compression
	hs := append([]byte{hsServerHello, 0, 0, byte(len(body))}, body...)
	return append([]byte{recordHandshake, 3, 3, 0, byte(len(hs))}, hs...)
}

func TestPraxis2VersionSelectionOfferedSuite(t *testing.T) {
	for _, tc := range []struct {
		suite uint16
		want  bool
	}{{legacySuites()[0], true}, {0xFEFE, false}} {
		dial := func() (net.Conn, error) { return memConn2{bytes.NewReader(wireHello2(VersionTLS12, tc.suite))}, nil }
		prober := New(dial, Options{})
		got, e := prober.legacyVersion(VersionTLS12)
		if e != nil || got != tc.want {
			t.Errorf("suite %04x: reports version accepted=%t want=%t err=%v", tc.suite, got, tc.want, e)
		}
	}
}

func TestPraxis2SameLeafDifferentChain(t *testing.T) {
	p := New(nil, Options{})
	p.addChain([][]byte{[]byte("leaf")})
	p.addChain([][]byte{[]byte("leaf"), []byte("issuer")})
	p.addChain([][]byte{[]byte("leaf"), []byte("issuer")})
	if len(p.res.CertChains) != 2 {
		t.Errorf("distinct observed paths collapsed to %d, need preserve both or enrich", len(p.res.CertChains))
	}
}

type shortWriterConn struct {
	memConn2
	written bool
}

func (c *shortWriterConn) Write(b []byte) (int, error) { c.written = true; return len(b) / 2, nil }

func TestPraxis2ShortWriteProbe(t *testing.T) {
	conn := &shortWriterConn{memConn2{bytes.NewReader(wireHello2(VersionTLS12, legacySuites()[0]))}, false}
	prober := New(func() (net.Conn, error) { return conn, nil }, Options{})
	response, e := prober.send(&clientHello{version: VersionTLS12, suites: []uint16{legacySuites()[0]}})
	// io.Writer contract: n<len(b) must return nonnil error. This synthetic writer violates
	// that contract, so a successful result is an observation, not production defect.
	if !conn.written {
		t.Fatal("unreachable fixture")
	}
	t.Logf("contract-violating writer gave response accepted=%t err=%v (not counted)", response != nil && response.accepted(), e)
}

func TestPraxis2KeySharesIndependentPeer(t *testing.T) {
	// Compute the opposite endpoint's cryptographic result with the standard library.
	// This is agreement, not a full protocol handshake or a cryptographic implementation proof.
	cases := []struct {
		group      uint16
		curve      ecdh.Curve
		kemBits    int
		kemFirst   bool
		pointBytes int
	}{
		{23, ecdh.P256(), 0, false, 65}, {24, ecdh.P384(), 0, false, 97}, {25, ecdh.P521(), 0, false, 133}, {29, ecdh.X25519(), 0, false, 32},
		{513, nil, 768, false, 0}, {514, nil, 1024, false, 0},
		{4587, ecdh.P256(), 768, false, 65}, {4588, ecdh.X25519(), 768, true, 32}, {4589, ecdh.P384(), 1024, false, 97},
	}
	for _, tc := range cases {
		ks, e := newKeyShare(tc.group)
		if e != nil || ks == nil {
			t.Fatalf("group %d: %v", tc.group, e)
		}
		var clientPoint, clientKem []byte
		if tc.kemFirst {
			clientPoint = ks.public[len(ks.public)-tc.pointBytes:]
			clientKem = ks.public[:len(ks.public)-tc.pointBytes]
		} else {
			clientPoint = ks.public[:tc.pointBytes]
			clientKem = ks.public[tc.pointBytes:]
		}
		var ec, kem, peerPoint, ciphertext []byte
		if tc.curve != nil {
			peer, e := tc.curve.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			public, e := tc.curve.NewPublicKey(clientPoint)
			if e != nil {
				t.Fatal(e)
			}
			ec, e = peer.ECDH(public)
			if e != nil {
				t.Fatal(e)
			}
			peerPoint = peer.PublicKey().Bytes()
		}
		switch tc.kemBits {
		case 768:
			ek, e := mlkem.NewEncapsulationKey768(clientKem)
			if e != nil {
				t.Fatal(e)
			}
			kem, ciphertext = ek.Encapsulate()
		case 1024:
			ek, e := mlkem.NewEncapsulationKey1024(clientKem)
			if e != nil {
				t.Fatal(e)
			}
			kem, ciphertext = ek.Encapsulate()
		}
		wire, want := append(slices.Clone(peerPoint), ciphertext...), append(slices.Clone(ec), kem...)
		if tc.kemFirst {
			wire, want = append(slices.Clone(ciphertext), peerPoint...), append(slices.Clone(kem), ec...)
		}
		got, e := ks.secret(wire)
		if e != nil || !bytes.Equal(got, want) {
			t.Fatalf("group %d peer agreement failed: %v", tc.group, e)
		}
	}
	for g := uint16(256); g <= 260; g++ {
		ks, e := newKeyShare(g)
		if e != nil || ks == nil {
			t.Fatalf("group %d: %v", g, e)
		}
		group, ok := dh.ByName(ffdheGroups[g])
		if !ok {
			t.Fatal(g)
		}
		p := group.P()
		if len(ks.public) != (p.BitLen()+7)/8 {
			t.Fatal("fixed-width client share missing")
		}
		y := big.NewInt(11)
		peerPublic := new(big.Int).Exp(big.NewInt(2), y, p)
		expected := new(big.Int).Exp(new(big.Int).SetBytes(ks.public), y, p).FillBytes(make([]byte, len(ks.public)))
		got, e := ks.secret(peerPublic.FillBytes(make([]byte, len(ks.public))))
		if e != nil || !bytes.Equal(got, expected) {
			t.Fatalf("FFDHE group %d peer agreement failed: %v", g, e)
		}
	}
	t.Log("14 ECDH, ML-KEM, hybrid and FFDHE groups agreed with an independently computed peer result")
}

func TestPraxis2FFDHEPublicShareConstraints(t *testing.T) {
	ks, e := newKeyShare(256)
	if e != nil {
		t.Fatal(e)
	}
	group, _ := dh.ByName("ffdhe2048")
	p := group.P()
	for _, v := range []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1)), p, new(big.Int).Add(p, big.NewInt(1))} {
		_, e := ks.secret(v.FillBytes(make([]byte, len(ks.public))))
		if e == nil {
			t.Errorf("rejected-domain public share accepted: value relative to p=%d", new(big.Int).Sub(v, p).Sign())
		}
	}
	// Fixed-width TLS group key_exchange value: a tiny integer is encoded with
	// left-padding to the known FFDHE modulus length, not a one-byte vector.
	if _, e := ks.secret([]byte{2}); e == nil {
		t.Error("short FFDHE share accepted without fixed-width encoding")
	}
}

type scriptedTLS2 struct {
	memConn2
	respond func([]byte) []byte
}

func (s *scriptedTLS2) Write(b []byte) (int, error) {
	s.Reader = bytes.NewReader(s.respond(b))
	return len(b), nil
}

func decodeOffer2(record []byte) (version uint16, suites, groups []uint16, ok bool) {
	// This independent fixture decoder covers the ordinary single-record generated ClientHello.
	if len(record) < 43 || record[0] != recordHandshake || record[5] != hsClientHello {
		return
	}
	body := record[9:]
	version = binary.BigEndian.Uint16(body)
	pos := 34
	if pos >= len(body) {
		return
	}
	pos += 1 + int(body[pos])
	vec := func() []byte {
		if pos+2 > len(body) {
			return nil
		}
		n := int(binary.BigEndian.Uint16(body[pos:]))
		pos += 2
		if pos+n > len(body) {
			return nil
		}
		out := body[pos : pos+n]
		pos += n
		return out
	}
	raw := vec()
	if raw == nil || len(raw)%2 != 0 {
		return
	}
	for i := 0; i < len(raw); i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(raw[i:]))
	}
	if pos >= len(body) {
		return
	}
	pos += 1 + int(body[pos])
	extbytes := vec()
	for len(extbytes) >= 4 {
		code, n := binary.BigEndian.Uint16(extbytes), int(binary.BigEndian.Uint16(extbytes[2:]))
		if len(extbytes) < 4+n {
			return
		}
		ext := extbytes[4 : 4+n]
		extbytes = extbytes[4+n:]
		if code == extSupportedVersions {
			return version, suites, nil, false
		} // fixture only TLS1.2
		if code == extSupportedGroups && len(ext) >= 2 {
			ext = ext[2:]
			if len(ext)%2 != 0 {
				return
			}
			for i := 0; i < len(ext); i += 2 {
				groups = append(groups, binary.BigEndian.Uint16(ext[i:]))
			}
		}
	}
	return version, suites, groups, true
}
func wrapHandshake2(typ byte, body []byte) []byte {
	msg := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	msg = append(msg, body...)
	rec := []byte{recordHandshake, 3, 3, byte(len(msg) >> 8), byte(len(msg))}
	return append(rec, msg...)
}
func appendV16_2(out []byte, value []byte) []byte {
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}
func TestPraxis2TLS12FFDHEEnumeration(t *testing.T) {
	// Scripted peer chooses a real listed modulus from its selected group.
	// Each group's availability is demonstrated with an isolated single-group hello, then
	// the normal enumerator is given both groups. No actual signing or authentication.
	const suite = uint16(0x009f)
	if !isDHE(suite) {
		t.Fatal("fixture suite not DHE")
	}
	gA, _ := dh.ByName("ffdhe2048")
	gB, _ := dh.ByName("ffdhe3072")
	dial := func() (net.Conn, error) {
		return &scriptedTLS2{memConn2{bytes.NewReader(nil)}, func(request []byte) []byte {
			version, suites, groups, ok := decodeOffer2(request)
			if !ok || version != VersionTLS12 || !slices.Contains(suites, suite) {
				return nil
			}
			prime := gA.P()
			if slices.Contains(groups, 257) && !slices.Contains(groups, 256) {
				prime = gB.P()
			}
			body := appendV16_2(nil, prime.Bytes())
			body = appendV16_2(body, []byte{2})
			body = appendV16_2(body, []byte{4})
			body = append(body, 0x04, 0x01, 0, 1, 1) // synthetic signature metadata
			response := wireHello2(VersionTLS12, suite)
			response = append(response, wrapHandshake2(hsServerKeyExchange, body)...)
			return append(response, wrapHandshake2(hsServerHelloDone, nil)...)
		}}, nil
	}
	for _, tc := range []struct {
		group    uint16
		expected *big.Int
	}{{256, gA.P()}, {257, gB.P()}} {
		p := New(dial, Options{})
		response, e := p.send(&clientHello{version: VersionTLS12, suites: []uint16{suite}, groups: []uint16{tc.group}, sigAlgs: []uint16{0x0401}})
		if e != nil || !response.accepted() {
			t.Fatalf("single-group control %d %v", tc.group, e)
		}
		actual := p.record(response)
		if actual == nil || actual.dhPrime.Cmp(tc.expected) != 0 {
			t.Fatalf("single-group control prime mismatch %d", tc.group)
		}
	}
	p := New(dial, Options{Groups: []uint16{256, 257}, SigAlgs: []uint16{0x0401}})
	if e := p.enumTLS12(); e != nil {
		t.Fatal(e)
	}
	if !slices.ContainsFunc(p.res.DHPrimes, func(x *big.Int) bool { return x.Cmp(gB.P()) == 0 }) {
		t.Errorf("separately accepted ffdhe3072 omitted from full enumeration; observed %d distinct primes", len(p.res.DHPrimes))
	}
}

func TestPraxis2LegacyVersionCoverage(t *testing.T) {
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}}
	addr := serve(t, cfg, nil)
	control, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}})
	if err != nil {
		t.Skipf("independent standard TLS1.0 control unavailable: %v", err)
	}
	control.Close()
	result, e := New(func() (net.Conn, error) { return net.DialTimeout("tcp", addr, time.Second) }, defaultOptions()).Run()
	if e != nil {
		t.Fatal(e)
	}
	if !slices.Contains(result.Versions, VersionTLS10) {
		t.Fatal("standard TLS1.0 control succeeded but scanner did not detect version")
	}
	// The specific TLS version is correctly found and is forbidden by both built-ins.
	// README's "every IANA-registered cipher suite" may be read broadly, but the actual
	// detailed cipher enumeration is explicitly TLS1.2/1.3-only. Record coverage limit.
	t.Logf("legacy TLS1.0 fixture: versions=%v TLS12Suites=%v TLS13Suites=%v", result.Versions, result.TLS12Suites, result.TLS13Suites)
}
