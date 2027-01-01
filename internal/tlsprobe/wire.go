package tlsprobe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
)

// Protocol versions.
const (
	VersionSSL2  uint16 = 0x0002
	VersionSSL3  uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// VersionName returns the policy name of a protocol version.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL2:
		return "SSLv2"
	case VersionSSL3:
		return "SSLv3"
	case VersionTLS10:
		return "TLSv1.0"
	case VersionTLS11:
		return "TLSv1.1"
	case VersionTLS12:
		return "TLSv1.2"
	case VersionTLS13:
		return "TLSv1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

const (
	recordChangeCipherSpec = 20
	recordAlert            = 21
	recordHandshake        = 22
	recordApplicationData  = 23

	hsClientHello       = 1
	hsServerHello       = 2
	hsCertificate       = 11
	hsServerKeyExchange = 12
	hsServerHelloDone   = 14

	extServerName           = 0
	extSupportedGroups      = 10
	extECPointFormats       = 11
	extSignatureAlgorithms  = 13
	extALPN                 = 16
	extPadding              = 21
	extExtendedMasterSecret = 23
	extSupportedVersions    = 43
	extKeyShare             = 51
	extQUICTransportParams  = 57
	extRenegotiationInfo    = 0xff01

	maxRecord = 1<<14 + 2048
)

// helloRetryRandom marks a ServerHello as a HelloRetryRequest (RFC 8446 4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// clientHello describes one probe.
type clientHello struct {
	version    uint16 // legacy_version
	suites     []uint16
	groups     []uint16
	sigAlgs    []uint16
	tls13      bool // offer only TLS 1.3, with an empty key_share
	serverName string
	noExt      bool   // SSLv3: no extensions
	keyShare   []byte // TLS 1.3 KeyShareEntry to send; empty asks for a HelloRetryRequest
	alpn       []string
	quicParams []byte // QUIC transport parameters; set only for QUIC
}

func u16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) }
func u24(b []byte, v int) []byte    { return append(b, byte(v>>16), byte(v>>8), byte(v)) }

func vec16(b []byte, body []byte) []byte { return append(u16(b, uint16(len(body))), body...) }
func vec8(b []byte, body []byte) []byte  { return append(append(b, byte(len(body))), body...) }

func list16(vals []uint16) []byte {
	var b []byte
	for _, v := range vals {
		b = u16(b, v)
	}
	return b
}

func ext(b []byte, typ uint16, body []byte) []byte { return vec16(u16(b, typ), body) }

// marshal returns the ClientHello as one or more TLS records.
func (h *clientHello) marshal() []byte { return h.records(h.handshake()) }

// handshake returns the ClientHello handshake message.
func (h *clientHello) handshake() []byte {
	random := make([]byte, 32)
	rand.Read(random)
	// QUIC forbids a legacy session ID (RFC 9001 section 8.4).
	var sessionID []byte
	if h.quicParams == nil {
		sessionID = make([]byte, 32)
		rand.Read(sessionID)
	}

	var body []byte
	body = u16(body, h.version)
	body = append(body, random...)
	body = vec8(body, sessionID)
	body = vec16(body, list16(h.suites))
	body = vec8(body, []byte{0}) // null compression

	if !h.noExt {
		var exts []byte
		if h.serverName != "" && net.ParseIP(h.serverName) == nil {
			name := vec16([]byte{0}, []byte(h.serverName))
			exts = ext(exts, extServerName, vec16(nil, name))
		}
		if len(h.groups) > 0 {
			exts = ext(exts, extSupportedGroups, vec16(nil, list16(h.groups)))
		}
		if len(h.sigAlgs) > 0 {
			exts = ext(exts, extSignatureAlgorithms, vec16(nil, list16(h.sigAlgs)))
		}
		if len(h.alpn) > 0 {
			var protos []byte
			for _, a := range h.alpn {
				protos = vec8(protos, []byte(a))
			}
			exts = ext(exts, extALPN, vec16(nil, protos))
		}
		if h.quicParams != nil {
			exts = ext(exts, extQUICTransportParams, h.quicParams)
		}
		if h.tls13 {
			exts = ext(exts, extSupportedVersions, vec8(nil, list16([]uint16{VersionTLS13})))
			exts = ext(exts, extKeyShare, vec16(nil, h.keyShare))
		} else {
			exts = ext(exts, extECPointFormats, vec8(nil, []byte{0}))
			exts = ext(exts, extRenegotiationInfo, []byte{0})
			exts = ext(exts, extExtendedMasterSecret, nil)
		}
		// Some servers fail on ClientHellos of 256-511 bytes; pad past that range.
		if n := len(body) + 2 + len(exts) + 4; n >= 256 && n < 512 {
			exts = ext(exts, extPadding, make([]byte, max(512-n-4, 1)))
		}
		body = vec16(body, exts)
	}

	hs := u24([]byte{hsClientHello}, len(body))
	return append(hs, body...)
}

// records wraps a handshake message in TLS records.
func (h *clientHello) records(hs []byte) []byte {
	recVersion := VersionTLS10
	if h.version == VersionSSL3 {
		recVersion = VersionSSL3
	}
	var out []byte
	for len(hs) > 0 {
		n := min(len(hs), 1<<14)
		out = append(out, recordHandshake)
		out = u16(out, recVersion)
		out = vec16(out, hs[:n])
		hs = hs[n:]
	}
	return out
}

// serverHello is the parsed ServerHello or HelloRetryRequest.
type serverHello struct {
	version  uint16 // negotiated version (supported_versions if present)
	suite    uint16
	hrr      bool
	group    uint16
	hasGroup bool
	share    []byte // the server's key_exchange bytes (ServerHello only)
}

// response is what the server sent back to one probe.
type response struct {
	alert        int // TLS alert description, or -1
	closed       bool
	hello        *serverHello
	certificates [][]byte
	keyExchange  []byte // ServerKeyExchange body
	reason       string // QUIC CONNECTION_CLOSE reason, if any
}

func (r *response) accepted() bool { return r.hello != nil }

var errNotTLS = errors.New("server response is not TLS")

// readResponse reads records until the server's first flight is complete,
// an alert arrives, or the connection closes.
func readResponse(conn net.Conn) (*response, error) {
	resp := &response{alert: -1}
	var hs []byte
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(conn, hdr); err != nil {
			resp.closed = true
			return resp, nil
		}
		typ, length := hdr[0], int(binary.BigEndian.Uint16(hdr[3:]))
		if typ < recordChangeCipherSpec || typ > recordApplicationData || hdr[1] != 3 || length > maxRecord {
			return resp, errNotTLS
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(conn, data); err != nil {
			resp.closed = true
			return resp, nil
		}
		switch typ {
		case recordAlert:
			if len(data) >= 2 {
				resp.alert = int(data[1])
			}
			return resp, nil
		case recordChangeCipherSpec:
			continue
		case recordApplicationData:
			return resp, nil // encrypted TLS 1.3 handshake follows
		}
		hs = append(hs, data...)
		for len(hs) >= 4 {
			mtype := hs[0]
			mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+mlen {
				break
			}
			msg := hs[4 : 4+mlen]
			hs = hs[4+mlen:]
			switch mtype {
			case hsServerHello:
				sh, err := parseServerHello(msg)
				if err != nil {
					return resp, err
				}
				resp.hello = sh
				if sh.hrr || sh.version == VersionTLS13 {
					return resp, nil
				}
			case hsCertificate:
				resp.certificates = parseCertificateList(msg)
			case hsServerKeyExchange:
				resp.keyExchange = msg
			case hsServerHelloDone:
				return resp, nil
			}
		}
	}
}

type reader struct {
	b   []byte
	err bool
}

func (r *reader) bytes(n int) []byte {
	if r.err || len(r.b) < n {
		r.err = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) u8() int {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}
func (r *reader) u16() int {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}
func (r *reader) u24() int {
	b := r.bytes(3)
	if b == nil {
		return 0
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}

func parseServerHello(msg []byte) (*serverHello, error) {
	r := &reader{b: msg}
	sh := &serverHello{version: uint16(r.u16())}
	random := r.bytes(32)
	sessionLen := r.u8()
	r.bytes(sessionLen)
	sh.suite = uint16(r.u16())
	compression := r.u8()
	if r.err || sessionLen > 32 || compression != 0 {
		return nil, errors.New("invalid ServerHello")
	}
	sh.hrr = string(random) == string(helloRetryRandom)
	if len(r.b) == 0 {
		if sh.hrr {
			return nil, errors.New("HelloRetryRequest without extensions")
		}
		return sh, nil
	}
	exts := &reader{b: r.bytes(r.u16())}
	if r.err || len(r.b) != 0 {
		return nil, errors.New("invalid ServerHello extension vector")
	}
	seen := map[int]bool{}
	for len(exts.b) > 0 {
		typ, body := exts.u16(), exts.bytes(exts.u16())
		if exts.err || seen[typ] {
			return nil, errors.New("invalid or duplicate ServerHello extension")
		}
		seen[typ] = true
		e := &reader{b: body}
		switch typ {
		case extSupportedVersions:
			sh.version = uint16(e.u16())
		case extKeyShare:
			sh.group, sh.hasGroup = uint16(e.u16()), true
			if !sh.hrr {
				sh.share = e.bytes(e.u16())
				if len(sh.share) == 0 {
					return nil, errors.New("empty server key share")
				}
			}
		default:
			continue
		}
		if e.err || len(e.b) != 0 {
			return nil, errors.New("invalid ServerHello extension body")
		}
	}
	if sh.hrr && sh.version != VersionTLS13 {
		return nil, errors.New("invalid HelloRetryRequest version")
	}
	return sh, nil
}

func parseCertificateList(msg []byte) [][]byte {
	r := &reader{b: msg}
	list := &reader{b: r.bytes(r.u24())}
	if r.err || len(r.b) != 0 {
		return nil
	}
	var certs [][]byte
	for len(list.b) > 0 {
		n := list.u24()
		cert := list.bytes(n)
		if list.err || n == 0 {
			return nil
		}
		certs = append(certs, cert)
	}
	return certs
}

// keyExchange is the parsed TLS 1.2 ServerKeyExchange of an ECDHE or DHE suite.
type keyExchange struct {
	group   uint16   // ECDHE named group
	dhPrime *big.Int // DHE prime
	sigAlg  uint16
	hasSig  bool
}

func parseECDHE(msg []byte) (*keyExchange, error) {
	r := &reader{b: msg}
	if r.u8() != 3 { // named_curve
		return nil, errors.New("ECDHE key exchange without a named curve")
	}
	kx := &keyExchange{group: uint16(r.u16())}
	r.bytes(r.u8()) // public point
	kx.sigAlg = uint16(r.u16())
	kx.hasSig = !r.err
	if r.err && kx.group == 0 {
		return nil, errors.New("short ECDHE key exchange")
	}
	return kx, nil
}

func parseDHE(msg []byte) (*keyExchange, error) {
	r := &reader{b: msg}
	p := r.bytes(r.u16())
	r.bytes(r.u16()) // g
	r.bytes(r.u16()) // Ys
	if r.err {
		return nil, errors.New("short DHE key exchange")
	}
	kx := &keyExchange{dhPrime: new(big.Int).SetBytes(p)}
	kx.sigAlg = uint16(r.u16())
	kx.hasSig = !r.err
	return kx, nil
}

// sslv2Hello is an SSLv2 CLIENT-HELLO offering the SSLv2 cipher kinds.
func sslv2Hello() []byte {
	specs := []byte{
		0x01, 0x00, 0x80, 0x02, 0x00, 0x80, 0x03, 0x00, 0x80, 0x04, 0x00, 0x80,
		0x05, 0x00, 0x80, 0x06, 0x00, 0x40, 0x07, 0x00, 0xC0,
	}
	challenge := make([]byte, 16)
	rand.Read(challenge)
	var msg []byte
	msg = append(msg, 1) // CLIENT-HELLO
	msg = u16(msg, VersionSSL2)
	msg = u16(msg, uint16(len(specs)))
	msg = u16(msg, 0)
	msg = u16(msg, uint16(len(challenge)))
	msg = append(msg, specs...)
	msg = append(msg, challenge...)
	return append(u16(nil, uint16(len(msg))|0x8000), msg...)
}

// readSSLv2 reports whether the server answered with an SSLv2 SERVER-HELLO
// that offers at least one cipher.
func readSSLv2(conn net.Conn) bool {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0]&0x80 == 0 {
		return false
	}
	n := int(binary.BigEndian.Uint16(hdr) & 0x7fff)
	if n < 11 {
		return false
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return false
	}
	// SERVER-HELLO: type, session-id-hit, cert type, version(2), cert len(2), cipher specs len(2)...
	certLen := int(binary.BigEndian.Uint16(msg[5:7]))
	cipherLen := int(binary.BigEndian.Uint16(msg[7:9]))
	connIDLen := int(binary.BigEndian.Uint16(msg[9:11]))
	return msg[0] == 4 && binary.BigEndian.Uint16(msg[3:5]) == VersionSSL2 && cipherLen > 0 && cipherLen%3 == 0 && 11+certLen+cipherLen+connIDLen == len(msg)
}
