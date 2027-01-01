package tlsprobe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"slices"
	"time"
)

// This file carries the TLS 1.3 probes over QUIC version 1 (RFC 9000 and RFC
// 9001), for HTTP/3 and other QUIC servers. It implements only what a client
// needs to get the server's handshake flight: Initial and Handshake packets,
// CRYPTO, ACK, PADDING and CONNECTION_CLOSE frames, and Retry. It never
// completes the handshake.

const (
	quicVersion1 = 1

	packetInitial   = 0
	packetHandshake = 2
	packetRetry     = 3

	frameCrypto     = 0x06
	frameClose      = 0x1c // transport CONNECTION_CLOSE
	frameCloseApp   = 0x1d // application CONNECTION_CLOSE
	minInitialSize  = 1200 // client datagrams carrying Initial packets (RFC 9000 14.1)
	quicRetransmit  = time.Second
	maxCryptoStream = 1 << 20
)

// initialSaltV1 derives the Initial keys (RFC 9001 section 5.2).
var initialSaltV1 = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

var (
	errNoQUICResponse = errors.New("no QUIC response")
	errBadServerHello = errors.New("malformed ServerHello over QUIC")
)

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80<<24)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc0<<56)
}

func (r *reader) varint() uint64 {
	first := r.bytes(1)
	if first == nil {
		return 0
	}
	rest := r.bytes(1<<(first[0]>>6) - 1)
	v := uint64(first[0] & 0x3f)
	for _, c := range rest {
		v = v<<8 | uint64(c)
	}
	return v
}

// quicKeys protects the packets one side sends at one encryption level.
type quicKeys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func newQUICKeys(newHash func() hash.Hash, secret []byte, keyLen int) (*quicKeys, error) {
	key, err := expandLabel(newHash, secret, "quic key", nil, keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(newHash, secret, "quic iv", nil, 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := expandLabel(newHash, secret, "quic hp", nil, keyLen)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return &quicKeys{aead: aead, iv: iv, hp: hp}, nil
}

// initialKeys derives both sides' Initial keys from the client's first
// Destination Connection ID.
func initialKeys(dcid []byte) (client, server *quicKeys, err error) {
	secret, err := hkdf.Extract(sha256.New, dcid, initialSaltV1)
	if err != nil {
		return nil, nil, err
	}
	for _, side := range []struct {
		label string
		keys  **quicKeys
	}{{"client in", &client}, {"server in", &server}} {
		s, err := expandLabel(sha256.New, secret, side.label, nil, 32)
		if err != nil {
			return nil, nil, err
		}
		if *side.keys, err = newQUICKeys(sha256.New, s, 16); err != nil {
			return nil, nil, err
		}
	}
	return client, server, nil
}

func (k *quicKeys) nonce(pn uint64) []byte {
	n := slices.Clone(k.iv)
	for i := range 8 {
		n[11-i] ^= byte(pn >> (8 * i))
	}
	return n
}

func (k *quicKeys) mask(sample []byte) []byte {
	m := make([]byte, 16)
	k.hp.Encrypt(m, sample)
	return m
}

// seal builds a long-header packet with a 4-byte packet number, padding the
// payload so the packet is at least minLen bytes.
func (k *quicKeys) seal(typ byte, dcid, scid, token []byte, pn uint64, payload []byte, minLen int) []byte {
	hdr := []byte{0xc0 | typ<<4 | 3}
	hdr = binary.BigEndian.AppendUint32(hdr, quicVersion1)
	hdr = vec8(hdr, dcid)
	hdr = vec8(hdr, scid)
	if typ == packetInitial {
		hdr = appendVarint(hdr, uint64(len(token)))
		hdr = append(hdr, token...)
	}
	// The Length field is always a 2-byte varint, so the header size does not
	// depend on the padding.
	const tagLen = 16
	if n := len(hdr) + 2 + 4 + len(payload) + tagLen; n < minLen {
		payload = append(slices.Clone(payload), make([]byte, minLen-n)...) // PADDING frames
	}
	length := 4 + len(payload) + tagLen
	hdr = append(hdr, byte(length>>8)|0x40, byte(length))
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(pn))

	pkt := k.aead.Seal(slices.Clone(hdr), k.nonce(pn), payload, hdr)
	m := k.mask(pkt[pnOffset+4 : pnOffset+4+16])
	pkt[0] ^= m[0] & 0x0f
	for i := range 4 {
		pkt[pnOffset+i] ^= m[1+i]
	}
	return pkt
}

// longPacket is one long-header packet from a datagram, still protected.
type longPacket struct {
	typ      byte
	version  uint32
	dcid     []byte
	scid     []byte
	token    []byte // Initial and Retry
	raw      []byte // the whole packet
	pnOffset int
}

// parseLong splits the first long-header packet off a datagram. It returns
// nil at a short-header packet or anything it cannot parse.
func parseLong(d []byte) (*longPacket, []byte) {
	if len(d) < 7 || d[0]&0x80 == 0 {
		return nil, nil
	}
	r := &reader{b: d[1:]}
	p := &longPacket{typ: d[0] >> 4 & 3}
	p.version = binary.BigEndian.Uint32(r.bytes(4))
	p.dcid = r.bytes(r.u8())
	p.scid = r.bytes(r.u8())
	if r.err {
		return nil, nil
	}
	if p.version == 0 { // Version Negotiation: the rest lists versions
		p.raw, p.token = d, r.b
		return p, nil
	}
	if p.typ == packetRetry {
		if len(r.b) < 16 {
			return nil, nil
		}
		p.raw, p.token = d, r.b[:len(r.b)-16] // the rest, less the integrity tag
		return p, nil
	}
	if p.typ == packetInitial {
		p.token = r.bytes(int(r.varint()))
	}
	length := int(r.varint())
	if r.err || length > len(r.b) {
		return nil, nil
	}
	p.pnOffset = len(d) - len(r.b)
	end := p.pnOffset + length
	p.raw = d[:end]
	return p, d[end:]
}

// open removes packet protection. largest is the highest packet number
// received so far in the packet's number space, or -1.
func (k *quicKeys) open(p *longPacket, largest int64) (uint64, []byte, error) {
	if len(p.raw) < p.pnOffset+4+16 {
		return 0, nil, errors.New("short packet")
	}
	b := slices.Clone(p.raw)
	m := k.mask(b[p.pnOffset+4 : p.pnOffset+4+16])
	b[0] ^= m[0] & 0x0f
	pnLen := int(b[0]&3) + 1
	var truncated uint64
	for i := range pnLen {
		b[p.pnOffset+i] ^= m[1+i]
		truncated = truncated<<8 | uint64(b[p.pnOffset+i])
	}
	pn := decodePN(largest, truncated, pnLen*8)
	hdr := b[:p.pnOffset+pnLen]
	payload, err := k.aead.Open(nil, k.nonce(pn), b[p.pnOffset+pnLen:], hdr)
	return pn, payload, err
}

// decodePN recovers a full packet number (RFC 9000 appendix A.3).
func decodePN(largest int64, truncated uint64, bits int) uint64 {
	expected := uint64(largest + 1)
	win := uint64(1) << bits
	hwin, mask := win/2, win-1
	candidate := expected&^mask | truncated
	switch {
	case candidate+hwin <= expected && candidate < 1<<62-win:
		return candidate + win
	case candidate > expected+hwin && candidate >= win:
		return candidate - win
	}
	return candidate
}

type cryptoFrame struct {
	off  uint64
	data []byte
}

// quicFrames is what the frames of one packet carried.
type quicFrames struct {
	crypto    []cryptoFrame
	closed    bool
	errorCode uint64
	reason    string
}

func parseFrames(payload []byte) (*quicFrames, error) {
	f := &quicFrames{}
	r := &reader{b: payload}
	for len(r.b) > 0 && !r.err {
		switch t := r.varint(); t {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			r.varint() // largest acknowledged
			r.varint() // delay
			n := r.varint()
			r.varint() // first range
			for i := uint64(0); i < n && !r.err; i++ {
				r.varint()
				r.varint()
			}
			if t == 0x03 {
				r.varint()
				r.varint()
				r.varint()
			}
		case frameCrypto:
			off := r.varint()
			data := r.bytes(int(r.varint()))
			f.crypto = append(f.crypto, cryptoFrame{off, data})
		case frameClose, frameCloseApp:
			f.closed = true
			f.errorCode = r.varint()
			if t == frameClose {
				r.varint() // frame type
			}
			f.reason = string(r.bytes(int(r.varint())))
		default:
			return f, fmt.Errorf("unexpected frame type 0x%x", t)
		}
	}
	if r.err {
		return f, errors.New("malformed frame")
	}
	return f, nil
}

// cryptoStream reassembles CRYPTO frame data into handshake messages.
type cryptoStream struct {
	buf     []byte
	read    int
	pending map[uint64][]byte
}

func (s *cryptoStream) add(off uint64, data []byte) {
	if off+uint64(len(data)) > maxCryptoStream {
		return
	}
	if s.pending == nil {
		s.pending = map[uint64][]byte{}
	}
	s.pending[off] = slices.Clone(data)
	for progress := true; progress; {
		progress = false
		for o, d := range s.pending {
			if o > uint64(len(s.buf)) {
				continue
			}
			if end := o + uint64(len(d)); end > uint64(len(s.buf)) {
				s.buf = append(s.buf, d[uint64(len(s.buf))-o:]...)
			}
			delete(s.pending, o)
			progress = true
		}
	}
}

// next returns the next complete handshake message, or nil.
func (s *cryptoStream) next() []byte {
	b := s.buf[s.read:]
	if len(b) < 4 {
		return nil
	}
	n := 4 + (int(b[1])<<16 | int(b[2])<<8 | int(b[3]))
	if len(b) < n {
		return nil
	}
	s.read += n
	return b[:n]
}

// pnSpace tracks one packet number space.
type pnSpace struct {
	next     uint64          // the client's next packet number
	received map[uint64]bool // the server's packet numbers
	largest  int64
	acked    int // len(received) when last acknowledged
}

func newPNSpace() *pnSpace { return &pnSpace{received: map[uint64]bool{}, largest: -1} }

func (s *pnSpace) receive(pn uint64) {
	s.received[pn] = true
	s.largest = max(s.largest, int64(pn))
}

// ackFrame acknowledges every packet received in the space.
func (s *pnSpace) ackFrame() []byte {
	pns := make([]uint64, 0, len(s.received))
	for pn := range s.received {
		pns = append(pns, pn)
	}
	slices.Sort(pns)
	slices.Reverse(pns)
	type span struct{ hi, lo uint64 }
	var spans []span
	for _, pn := range pns {
		if n := len(spans); n > 0 && spans[n-1].lo == pn+1 {
			spans[n-1].lo = pn
		} else {
			spans = append(spans, span{pn, pn})
		}
	}
	b := appendVarint(nil, 0x02)
	b = appendVarint(b, spans[0].hi)
	b = appendVarint(b, 0) // delay
	b = appendVarint(b, uint64(len(spans)-1))
	b = appendVarint(b, spans[0].hi-spans[0].lo)
	for i := 1; i < len(spans); i++ {
		b = appendVarint(b, spans[i-1].lo-spans[i].hi-2) // gap
		b = appendVarint(b, spans[i].hi-spans[i].lo)
	}
	return b
}

// quicConn is the client side of one QUIC handshake attempt.
type quicConn struct {
	udp        net.Conn
	dcid, scid []byte
	token      []byte
	retried    bool

	clientInitial, serverInitial     *quicKeys
	clientHandshake, serverHandshake *quicKeys
	initial, handshake               *pnSpace
	cryptoInitial, cryptoHandshake   cryptoStream
}

func (c *quicConn) setInitialKeys() error {
	var err error
	c.clientInitial, c.serverInitial, err = initialKeys(c.dcid)
	return err
}

// datagram coalesces an Initial and a Handshake packet, padded to the
// minimum size for a datagram that carries an Initial packet.
func (c *quicConn) datagram(initialFrames, handshakeFrames []byte) []byte {
	var hs []byte
	if handshakeFrames != nil && c.clientHandshake != nil {
		hs = c.clientHandshake.seal(packetHandshake, c.dcid, c.scid, nil, c.handshake.next, handshakeFrames, 0)
		c.handshake.next++
	}
	var out []byte
	if initialFrames != nil {
		out = c.clientInitial.seal(packetInitial, c.dcid, c.scid, c.token, c.initial.next, initialFrames, minInitialSize-len(hs))
		c.initial.next++
	}
	return append(out, hs...)
}

// sendHello sends the ClientHello in CRYPTO frames, one padded Initial packet
// per datagram. A hybrid ML-KEM key share needs more than one.
func (c *quicConn) sendHello(chMsg []byte) error {
	chunk := max(minInitialSize-100-len(c.token), 256)
	for off := 0; off < len(chMsg); off += chunk {
		data := chMsg[off:min(off+chunk, len(chMsg))]
		f := appendVarint(nil, frameCrypto)
		f = appendVarint(f, uint64(off))
		f = appendVarint(f, uint64(len(data)))
		f = append(f, data...)
		if _, err := c.udp.Write(c.datagram(f, nil)); err != nil {
			return err
		}
	}
	return nil
}

// sendAcks acknowledges what the server sent. Once the client has handshake
// keys, the Handshake packet proves its address, which lifts the server's
// anti-amplification limit so the rest of a large certificate chain arrives.
func (c *quicConn) sendAcks(force bool) {
	var in, hs []byte
	if len(c.initial.received) > 0 && (force || len(c.initial.received) != c.initial.acked) {
		in, c.initial.acked = c.initial.ackFrame(), len(c.initial.received)
	}
	if c.clientHandshake != nil && len(c.handshake.received) > 0 && (force || len(c.handshake.received) != c.handshake.acked) {
		hs, c.handshake.acked = c.handshake.ackFrame(), len(c.handshake.received)
	}
	if in == nil && hs == nil {
		return
	}
	if in == nil {
		in = []byte{0x01} // PING, so the datagram still carries an Initial packet
	}
	c.udp.Write(c.datagram(in, hs))
}

// close abandons the handshake politely, so the server frees its state.
func (c *quicConn) close() {
	f := appendVarint(nil, frameClose)
	f = appendVarint(f, 0) // NO_ERROR
	f = appendVarint(f, 0) // frame type
	f = appendVarint(f, 0) // no reason
	var hs []byte
	if c.clientHandshake != nil {
		hs = f
	}
	c.udp.Write(c.datagram(f, hs))
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// quicTransportParams is the client's transport parameters extension body
// (RFC 9000 section 18.2).
func quicTransportParams(scid []byte) []byte {
	var b []byte
	param := func(id uint64, v []byte) {
		b = appendVarint(b, id)
		b = appendVarint(b, uint64(len(v)))
		b = append(b, v...)
	}
	num := func(v uint64) []byte { return appendVarint(nil, v) }
	param(0x01, num(10_000)) // max_idle_timeout, ms
	param(0x04, num(1<<20))  // initial_max_data
	param(0x05, num(1<<18))  // initial_max_stream_data_bidi_local
	param(0x06, num(1<<18))  // initial_max_stream_data_bidi_remote
	param(0x07, num(1<<18))  // initial_max_stream_data_uni
	param(0x08, num(100))    // initial_max_streams_bidi
	param(0x09, num(100))    // initial_max_streams_uni
	param(0x0f, scid)        // initial_source_connection_id
	return b
}

// quicExchange sends one ClientHello over QUIC. Without a key share it
// returns at the ServerHello or HelloRetryRequest. With one (ks), it derives
// the handshake keys and also returns the certificate chain and
// CertificateVerify scheme, or nil if the server did not use the key share.
// errNoQUICResponse means nothing came back at all.
func (p *Prober) quicExchange(h *clientHello, ks *keyShare, suite uint16) (*response, *tls13Result, error) {
	udp, err := net.Dial("udp", p.quicAddr)
	if err != nil {
		return nil, nil, err
	}
	defer udp.Close()

	c := &quicConn{udp: udp, dcid: randomBytes(8), scid: randomBytes(8), initial: newPNSpace(), handshake: newPNSpace()}
	if err := c.setInitialKeys(); err != nil {
		return nil, nil, err
	}
	ch := *h
	ch.alpn = p.opt.ALPN
	ch.quicParams = quicTransportParams(c.scid)
	chMsg := ch.handshake()

	deadline := time.Now().Add(p.opt.Timeout)
	if err := c.sendHello(chMsg); err != nil {
		return nil, nil, err
	}
	defer c.close()

	resp := &response{alert: -1}
	var hsr *tls13Result
	var shMsg []byte
	var pending []*longPacket // Handshake packets that arrived before the keys
	heard := false

	// closeWith records the server's CONNECTION_CLOSE.
	closeWith := func(f *quicFrames) {
		resp.closed, resp.reason = true, f.reason
		if f.errorCode >= 0x100 && f.errorCode <= 0x1ff { // TLS alert (RFC 9001 20.1)
			resp.alert = int(f.errorCode - 0x100)
		} else if resp.reason == "" {
			resp.reason = fmt.Sprintf("error 0x%x", f.errorCode)
		}
		if hsr != nil {
			hsr.alert = resp.alert
		}
	}

	// handle processes one packet and reports whether the server closed.
	handle := func(pkt *longPacket) (bool, error) {
		if !bytes.Equal(pkt.dcid, c.scid) {
			return false, nil
		}
		if pkt.version == 0 {
			return false, fmt.Errorf("server does not support QUIC version 1 (Version Negotiation)")
		}
		if pkt.version != quicVersion1 {
			return false, nil
		}
		var keys *quicKeys
		var space *pnSpace
		var stream *cryptoStream
		switch pkt.typ {
		case packetRetry:
			if c.retried || shMsg != nil || len(pkt.token) == 0 {
				return false, nil
			}
			heard = true
			c.retried, c.token, c.dcid = true, slices.Clone(pkt.token), slices.Clone(pkt.scid)
			if err := c.setInitialKeys(); err != nil {
				return false, err
			}
			return false, c.sendHello(chMsg)
		case packetInitial:
			keys, space, stream = c.serverInitial, c.initial, &c.cryptoInitial
		case packetHandshake:
			if c.serverHandshake == nil {
				pending = append(pending, &longPacket{typ: pkt.typ, version: pkt.version, dcid: pkt.dcid,
					raw: slices.Clone(pkt.raw), pnOffset: pkt.pnOffset})
				return false, nil
			}
			keys, space, stream = c.serverHandshake, c.handshake, &c.cryptoHandshake
		default:
			return false, nil
		}
		pn, payload, err := keys.open(pkt, space.largest)
		if err != nil {
			p.opt.Log("quic: dropping packet: %v", err)
			return false, nil
		}
		heard = true
		space.receive(pn)
		if pkt.typ == packetInitial && len(pkt.scid) > 0 {
			c.dcid = slices.Clone(pkt.scid) // the server's chosen connection ID
		}
		f, err := parseFrames(payload)
		for _, cf := range f.crypto {
			stream.add(cf.off, cf.data)
		}
		if err != nil {
			p.opt.Log("quic: %v", err)
		}
		if f.closed {
			closeWith(f)
			return true, nil
		}
		return false, nil
	}

	buf := make([]byte, 65536)
	for {
		wait := time.Now().Add(quicRetransmit)
		if deadline.Before(wait) {
			wait = deadline
		}
		udp.SetReadDeadline(wait)
		n, err := udp.Read(buf)
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				// For example ICMP port unreachable.
				return nil, nil, fmt.Errorf("%w from %s: %v", errNoQUICResponse, p.quicAddr, err)
			}
			if !time.Now().Before(deadline) {
				if !heard {
					return nil, nil, fmt.Errorf("%w from %s (UDP) within %v", errNoQUICResponse, p.quicAddr, p.opt.Timeout)
				}
				resp.closed = true
				return resp, hsr, nil
			}
			if shMsg == nil {
				c.sendHello(chMsg) // assume the hello was lost
			} else {
				c.sendAcks(true) // probe the server to resend
			}
			continue
		}

		for d := buf[:n]; len(d) > 0; {
			var pkt *longPacket
			if pkt, d = parseLong(d); pkt == nil {
				break
			}
			closed, err := handle(pkt)
			if err != nil {
				return nil, nil, err
			}
			if closed {
				return resp, hsr, nil
			}
		}

		if shMsg == nil {
			msg := c.cryptoInitial.next()
			if msg == nil {
				continue
			}
			if msg[0] != hsServerHello {
				return nil, nil, fmt.Errorf("expected ServerHello, got message %d", msg[0])
			}
			sh, err := parseServerHello(msg[4:])
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %v", errBadServerHello, err)
			}
			resp.hello, shMsg = sh, slices.Clone(msg)
			if ks == nil || sh.hrr || sh.version != VersionTLS13 || sh.suite != suite || len(sh.share) == 0 {
				return resp, nil, nil
			}
			shared, err := ks.secret(sh.share)
			if err != nil {
				return nil, nil, err
			}
			clientSecret, serverSecret, err := handshakeSecrets(suite, shared, chMsg, shMsg)
			if err != nil {
				return nil, nil, err
			}
			newHash, keyLen := suiteHash(suite)
			if c.clientHandshake, err = newQUICKeys(newHash, clientSecret, keyLen); err != nil {
				return nil, nil, err
			}
			if c.serverHandshake, err = newQUICKeys(newHash, serverSecret, keyLen); err != nil {
				return nil, nil, err
			}
			hsr = &tls13Result{alert: -1}
			for _, pkt := range pending {
				if closed, err := handle(pkt); err != nil || closed {
					return resp, hsr, err
				}
			}
			pending = nil
		}

		for msg := c.cryptoHandshake.next(); msg != nil; msg = c.cryptoHandshake.next() {
			switch msg[0] {
			case hsCertificate:
				hsr.chain = parseTLS13Certificate(msg[4:])
			case hsCertificateVerify:
				if len(msg) >= 6 {
					hsr.sigAlg, hsr.hasSig = binary.BigEndian.Uint16(msg[4:]), true
				}
				return resp, hsr, nil
			}
		}
		c.sendAcks(false)
	}
}
