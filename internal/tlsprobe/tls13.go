package tlsprobe

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"time"

	"starchamber/internal/dh"
)

// This file runs the TLS 1.3 handshake far enough to decrypt the server's
// Certificate and CertificateVerify, for any group this program can compute,
// including the ML-KEM groups and hybrids. It never completes the handshake.

const (
	hsEncryptedExtensions = 8
	hsCertificateVerify   = 15
)

// keyShare is the client side of one key exchange.
type keyShare struct {
	public []byte
	secret func(server []byte) ([]byte, error)
}

func ecdhShare(curve ecdh.Curve) (*ecdh.PrivateKey, error) { return curve.GenerateKey(rand.Reader) }

func ecdhSecret(priv *ecdh.PrivateKey, server []byte) ([]byte, error) {
	pub, err := priv.Curve().NewPublicKey(server)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

var ffdheGroups = map[uint16]string{256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192"}

// hybrid builds a share from an ECDH part and an ML-KEM part. mlkemFirst gives
// the order on the wire and in the shared secret (X25519MLKEM768 puts ML-KEM
// first; the SecP*MLKEM* groups put the ECDH part first).
func hybrid(curve ecdh.Curve, mlkem768 bool, mlkemFirst bool) (*keyShare, error) {
	priv, err := ecdhShare(curve)
	if err != nil {
		return nil, err
	}
	var ek []byte
	var decap func([]byte) ([]byte, error)
	ctLen := mlkem.CiphertextSize768
	if mlkem768 {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		ek, decap = dk.EncapsulationKey().Bytes(), dk.Decapsulate
	} else {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		ek, decap, ctLen = dk.EncapsulationKey().Bytes(), dk.Decapsulate, mlkem.CiphertextSize1024
	}
	pub := priv.PublicKey().Bytes()
	ks := &keyShare{}
	if mlkemFirst {
		ks.public = append(append([]byte{}, ek...), pub...)
	} else {
		ks.public = append(append([]byte{}, pub...), ek...)
	}
	ks.secret = func(server []byte) ([]byte, error) {
		if len(server) != ctLen+len(pub) {
			return nil, fmt.Errorf("hybrid share is %d bytes", len(server))
		}
		var ct, point []byte
		if mlkemFirst {
			ct, point = server[:ctLen], server[ctLen:]
		} else {
			point, ct = server[:len(pub)], server[len(pub):]
		}
		ss1, err := decap(ct)
		if err != nil {
			return nil, err
		}
		ss2, err := ecdhSecret(priv, point)
		if err != nil {
			return nil, err
		}
		if mlkemFirst {
			return append(ss1, ss2...), nil
		}
		return append(ss2, ss1...), nil
	}
	return ks, nil
}

// newKeyShare returns a key share for a group, or nil if this program cannot
// compute that group.
func newKeyShare(group uint16) (*keyShare, error) {
	curves := map[uint16]ecdh.Curve{23: ecdh.P256(), 24: ecdh.P384(), 25: ecdh.P521(), 29: ecdh.X25519()}
	if curve, ok := curves[group]; ok {
		priv, err := ecdhShare(curve)
		if err != nil {
			return nil, err
		}
		return &keyShare{
			public: priv.PublicKey().Bytes(),
			secret: func(server []byte) ([]byte, error) { return ecdhSecret(priv, server) },
		}, nil
	}
	switch group {
	case 513, 514: // MLKEM768, MLKEM1024
		var ek []byte
		var decap func([]byte) ([]byte, error)
		if group == 513 {
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, err
			}
			ek, decap = dk.EncapsulationKey().Bytes(), dk.Decapsulate
		} else {
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, err
			}
			ek, decap = dk.EncapsulationKey().Bytes(), dk.Decapsulate
		}
		return &keyShare{public: ek, secret: decap}, nil
	case 4587: // SecP256r1MLKEM768
		return hybrid(ecdh.P256(), true, false)
	case 4588: // X25519MLKEM768
		return hybrid(ecdh.X25519(), true, true)
	case 4589: // SecP384r1MLKEM1024
		return hybrid(ecdh.P384(), false, false)
	}
	if name, ok := ffdheGroups[group]; ok {
		g, _ := dh.ByName(name)
		p := g.P()
		size := (p.BitLen() + 7) / 8
		x, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 256))
		if err != nil {
			return nil, err
		}
		x.Add(x, big.NewInt(2))
		pub := new(big.Int).Exp(big.NewInt(2), x, p)
		return &keyShare{
			public: pub.FillBytes(make([]byte, size)),
			secret: func(server []byte) ([]byte, error) {
				y := new(big.Int).SetBytes(server)
				if len(server) != size || y.Cmp(big.NewInt(1)) <= 0 || y.Cmp(new(big.Int).Sub(p, big.NewInt(1))) >= 0 {
					return nil, errors.New("bad ffdhe share")
				}
				return new(big.Int).Exp(y, x, p).FillBytes(make([]byte, size)), nil
			},
		}, nil
	}
	return nil, nil
}

// canDecrypt reports whether this program can decrypt a TLS 1.3 suite.
func canDecrypt(suite uint16) bool { return suite == 0x1301 || suite == 0x1302 }

func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	info := u16(nil, uint16(length))
	info = vec8(info, []byte("tls13 "+label))
	info = vec8(info, context)
	return hkdf.Expand(h, secret, string(info), length)
}

// tls13Result is what one full TLS 1.3 handshake revealed.
type tls13Result struct {
	alert  int // -1 if none
	chain  [][]byte
	sigAlg uint16
	hasSig bool
}

// tls13Handshake runs a TLS 1.3 handshake with one key share and returns the
// server's certificate chain and CertificateVerify signature scheme.
func (p *Prober) tls13Handshake(group, suite uint16, sigAlgs []uint16) (*tls13Result, error) {
	ks, err := newKeyShare(group)
	if err != nil || ks == nil {
		return nil, fmt.Errorf("cannot compute group 0x%04x", group)
	}
	entry := vec16(u16(nil, group), ks.public)
	ch := &clientHello{
		version: VersionTLS12, tls13: true, suites: []uint16{suite}, groups: []uint16{group},
		sigAlgs: sigAlgs, serverName: p.opt.ServerName, keyShare: entry,
	}
	p.res.Probes++
	if p.quicAddr != "" {
		resp, r, err := p.quicExchange(ch, ks, suite)
		if err != nil {
			return nil, err
		}
		if r == nil {
			if resp.alert >= 0 {
				return &tls13Result{alert: resp.alert}, nil
			}
			return nil, errors.New("server did not accept the key share")
		}
		return r, nil
	}

	chMsg := ch.handshake()
	conn, err := p.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.opt.Timeout))
	if _, err := conn.Write(ch.records(chMsg)); err != nil {
		return nil, err
	}
	return readTLS13(conn, chMsg, ks, suite)
}

// suiteHash returns the hash and AES key length of a TLS 1.3 AES-GCM suite.
func suiteHash(suite uint16) (func() hash.Hash, int) {
	if suite == 0x1302 {
		return sha512.New384, 32
	}
	return sha256.New, 16
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// handshakeSecrets returns the client and server handshake traffic secrets
// (RFC 8446 section 7.1) for a shared secret and the ClientHello and
// ServerHello messages.
func handshakeSecrets(suite uint16, shared, chMsg, shMsg []byte) (client, server []byte, err error) {
	newHash, _ := suiteHash(suite)
	hlen := newHash().Size()
	early, err := hkdf.Extract(newHash, make([]byte, hlen), nil)
	if err != nil {
		return nil, nil, err
	}
	derived, err := expandLabel(newHash, early, "derived", newHash().Sum(nil), hlen)
	if err != nil {
		return nil, nil, err
	}
	hsSecret, err := hkdf.Extract(newHash, shared, derived)
	if err != nil {
		return nil, nil, err
	}
	th := newHash()
	th.Write(chMsg)
	th.Write(shMsg)
	transcript := th.Sum(nil)
	if client, err = expandLabel(newHash, hsSecret, "c hs traffic", transcript, hlen); err != nil {
		return nil, nil, err
	}
	if server, err = expandLabel(newHash, hsSecret, "s hs traffic", transcript, hlen); err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

func readRecord(conn net.Conn) (byte, []byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, nil, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if hdr[1] != 3 || n > maxRecord {
		return 0, nil, nil, errNotTLS
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return 0, nil, nil, err
	}
	return hdr[0], hdr, body, nil
}

func readTLS13(conn net.Conn, chMsg []byte, ks *keyShare, suite uint16) (*tls13Result, error) {
	res := &tls13Result{alert: -1}

	// Plaintext: the ServerHello.
	var hs []byte
	var shMsg []byte
	for shMsg == nil {
		typ, _, body, err := readRecord(conn)
		if err != nil {
			return nil, err
		}
		switch typ {
		case recordAlert:
			if len(body) >= 2 {
				res.alert = int(body[1])
			}
			return res, nil
		case recordHandshake:
			hs = append(hs, body...)
		default:
			return nil, fmt.Errorf("unexpected record type %d before ServerHello", typ)
		}
		if len(hs) >= 4 {
			n := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			if len(hs) >= n {
				if hs[0] != hsServerHello {
					return nil, fmt.Errorf("expected ServerHello, got message %d", hs[0])
				}
				shMsg = hs[:n]
			}
		}
	}
	sh, err := parseServerHello(shMsg[4:])
	if err != nil {
		return nil, err
	}
	if sh.hrr || sh.version != VersionTLS13 || sh.suite != suite || len(sh.share) == 0 {
		return nil, errors.New("server did not accept the key share")
	}
	shared, err := ks.secret(sh.share)
	if err != nil {
		return nil, err
	}

	newHash, keyLen := suiteHash(suite)
	_, serverSecret, err := handshakeSecrets(suite, shared, chMsg, shMsg)
	if err != nil {
		return nil, err
	}
	key, err := expandLabel(newHash, serverSecret, "key", nil, keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(newHash, serverSecret, "iv", nil, 12)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	// Encrypted: EncryptedExtensions, Certificate, CertificateVerify.
	hs = nil
	var seq uint64
	for {
		typ, hdr, body, err := readRecord(conn)
		if err != nil {
			return nil, err
		}
		switch typ {
		case recordChangeCipherSpec:
			continue
		case recordAlert:
			if len(body) >= 2 {
				res.alert = int(body[1])
			}
			return res, nil
		case recordApplicationData:
		default:
			return nil, fmt.Errorf("unexpected record type %d", typ)
		}
		nonce := make([]byte, 12)
		copy(nonce, iv)
		for i := range 8 {
			nonce[11-i] ^= byte(seq >> (8 * i))
		}
		seq++
		plain, err := aead.Open(nil, nonce, body, hdr)
		if err != nil {
			return nil, fmt.Errorf("decrypting handshake: %w", err)
		}
		i := len(plain) - 1
		for i >= 0 && plain[i] == 0 {
			i--
		}
		if i < 0 {
			return nil, errors.New("empty encrypted record")
		}
		inner, content := plain[i], plain[:i]
		if inner == recordAlert {
			if len(content) >= 2 {
				res.alert = int(content[1])
			}
			return res, nil
		}
		if inner != recordHandshake {
			continue
		}
		hs = append(hs, content...)
		for len(hs) >= 4 {
			n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+n {
				break
			}
			mtype, msg := hs[0], hs[4:4+n]
			hs = hs[4+n:]
			switch mtype {
			case hsCertificate:
				res.chain = parseTLS13Certificate(msg)
			case hsCertificateVerify:
				if len(msg) >= 2 {
					res.sigAlg, res.hasSig = binary.BigEndian.Uint16(msg), true
				}
				return res, nil
			}
		}
	}
}

func parseTLS13Certificate(msg []byte) [][]byte {
	r := &reader{b: msg}
	r.bytes(r.u8()) // certificate_request_context
	list := &reader{b: r.bytes(r.u24())}
	if r.err || len(r.b) != 0 {
		return nil
	}
	var chain [][]byte
	for len(list.b) > 0 {
		n := list.u24()
		cert := list.bytes(n)
		list.bytes(list.u16()) // extensions
		if list.err || n == 0 {
			return nil
		}
		chain = append(chain, cert)
	}
	return chain
}
