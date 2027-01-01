// Package sshprobe reads an SSH server's algorithm lists and, where needed,
// runs just enough of a key exchange to learn its RSA host key size and the
// primes it serves for Diffie-Hellman group exchange.
package sshprobe

import (
	"bufio"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"starchamber/internal/dh"
)

const (
	msgKexInit      = 20
	msgKexInitReply = 30 // KEXDH_INIT, KEX_ECDH_INIT, KEX_HYBRID_INIT
	msgKexReply     = 31 // KEXDH_REPLY, KEX_ECDH_REPLY, KEX_HYBRID_REPLY, KEX_DH_GEX_GROUP
	msgGexInit      = 32
	msgGexReply     = 33
	msgGexRequest   = 34
	msgIgnore       = 2
	msgDebug        = 4
	maxPacket       = 256 * 1024
	clientIdent     = "SSH-2.0-starchamber_1.0"
)

// Results is what the probe learned.
type Results struct {
	Banner          string         `json:"banner"`
	Kex             []string       `json:"kex"`
	HostKey         []string       `json:"host_key"`
	CiphersC2S      []string       `json:"ciphers_client_to_server"`
	CiphersS2C      []string       `json:"ciphers_server_to_client"`
	MACsC2S         []string       `json:"macs_client_to_server"`
	MACsS2C         []string       `json:"macs_server_to_client"`
	Compression     []string       `json:"compression"`
	RSAHostKeyBits  int            `json:"rsa_host_key_bits,omitempty"`
	RSAHostKeySizes map[string]int `json:"rsa_host_key_sizes,omitempty"`
	GEXPrimes       []GEXPrime     `json:"gex_primes,omitempty"`
	Notes           []string       `json:"notes,omitempty"`
}

// GEXPrime is a prime the server returned for a group-exchange request.
type GEXPrime struct {
	Method    string `json:"method"`
	Requested int    `json:"requested_bits"`
	Bits      int    `json:"bits"`
	Listed    string `json:"listed_group,omitempty"` // e.g. "ffdhe3072", or empty
}

type conn struct {
	c net.Conn
	r *bufio.Reader
}

func dial(addr string, timeout time.Duration) (*conn, string, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, "", err
	}
	c.SetDeadline(time.Now().Add(timeout))
	s := &conn{c: c, r: bufio.NewReader(c)}
	if _, err := io.WriteString(c, clientIdent+"\r\n"); err != nil {
		c.Close()
		return nil, "", err
	}
	for range 50 {
		line, err := s.r.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, "", fmt.Errorf("ssh: reading banner: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				c.Close()
				return nil, line, fmt.Errorf("ssh: server does not speak SSH 2: %q", line)
			}
			return s, line, nil
		}
	}
	c.Close()
	return nil, "", errors.New("ssh: no SSH banner")
}

func (s *conn) readPacket() ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:4]))
	pad := int(hdr[4])
	if pad < 4 || n < 1+pad+1 || n > maxPacket || (n+4)%8 != 0 {
		return nil, fmt.Errorf("ssh: bad packet length %d", n)
	}
	rest := make([]byte, n-1)
	if _, err := io.ReadFull(s.r, rest); err != nil {
		return nil, err
	}
	return rest[:n-1-pad], nil
}

// next returns the next packet that is not IGNORE or DEBUG.
func (s *conn) next() ([]byte, error) {
	for {
		p, err := s.readPacket()
		if err != nil {
			return nil, err
		}
		if p[0] != msgIgnore && p[0] != msgDebug {
			return p, nil
		}
	}
}

func (s *conn) writePacket(payload []byte) error {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	buf := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	buf = append(buf, byte(pad))
	buf = append(buf, payload...)
	padding := make([]byte, pad)
	rand.Read(padding)
	_, err := s.c.Write(append(buf, padding...))
	return err
}

type reader struct {
	b   []byte
	err bool
}

func (r *reader) str() []byte {
	if r.err || len(r.b) < 4 {
		r.err = true
		return nil
	}
	n := int(binary.BigEndian.Uint32(r.b))
	if len(r.b) < 4+n {
		r.err = true
		return nil
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v
}

func (r *reader) mpint() *big.Int { return new(big.Int).SetBytes(r.str()) }

func appendString(b, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

func appendMpint(b []byte, n *big.Int) []byte {
	v := n.Bytes()
	if len(v) > 0 && v[0]&0x80 != 0 {
		v = append([]byte{0}, v...)
	}
	return appendString(b, v)
}

func appendNameList(b []byte, names []string) []byte {
	return appendString(b, []byte(strings.Join(names, ",")))
}

func splitList(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(string(b), ",")
}

type kexInit struct {
	kex, hostKey, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C []string
	firstGuess                                                     bool
}

func parseKexInit(p []byte) (*kexInit, error) {
	if len(p) < 17 || p[0] != msgKexInit {
		return nil, errors.New("ssh: expected complete KEXINIT header")
	}
	r := &reader{b: p[17:]}
	k := &kexInit{
		kex: splitList(r.str()), hostKey: splitList(r.str()),
		encC2S: splitList(r.str()), encS2C: splitList(r.str()),
		macC2S: splitList(r.str()), macS2C: splitList(r.str()),
		compC2S: splitList(r.str()), compS2C: splitList(r.str()),
	}
	r.str()
	r.str() // language name-lists
	if r.err || len(r.b) != 5 {
		return nil, errors.New("ssh: short or overlong KEXINIT")
	}
	k.firstGuess = r.b[0] != 0 // the last 4 bytes are reserved
	return k, nil
}

func (k *kexInit) marshal() []byte {
	b := []byte{msgKexInit}
	cookie := make([]byte, 16)
	rand.Read(cookie)
	b = append(b, cookie...)
	for _, l := range [][]string{k.kex, k.hostKey, k.encC2S, k.encS2C, k.macC2S, k.macS2C, k.compC2S, k.compS2C, nil, nil} {
		b = appendNameList(b, l)
	}
	b = append(b, 0)                           // first_kex_packet_follows
	return binary.BigEndian.AppendUint32(b, 0) // reserved
}

// Probe connects to an SSH server and reports what it supports.
func Probe(addr string, timeout time.Duration) (*Results, error) {
	s, banner, err := dial(addr, timeout)
	if err != nil {
		return nil, err
	}
	defer s.c.Close()
	p, err := s.next()
	if err != nil {
		return nil, fmt.Errorf("ssh: reading KEXINIT: %w", err)
	}
	k, err := parseKexInit(p)
	if err != nil {
		return nil, err
	}
	res := &Results{
		Banner: banner, Kex: k.kex, HostKey: k.hostKey,
		CiphersC2S: k.encC2S, CiphersS2C: k.encS2C,
		MACsC2S: k.macC2S, MACsS2C: k.macS2C, Compression: k.compC2S,
	}

	var rsaAlgs []string
	for _, a := range k.hostKey {
		if isRSAHostAlgorithm(a) {
			rsaAlgs = append(rsaAlgs, a)
		}
	}
	for _, alg := range rsaAlgs {
		bits, e := rsaHostKeyBits(addr, timeout, k, alg)
		if e != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("RSA host key size not checked (%s): %v", alg, e))
			continue
		}
		if res.RSAHostKeySizes == nil {
			res.RSAHostKeySizes = map[string]int{}
		}
		res.RSAHostKeySizes[alg] = bits
	}
	// Usually one key serves every RSA algorithm. If the sizes differ, no
	// single number is right.
	for _, bits := range res.RSAHostKeySizes {
		if res.RSAHostKeyBits != 0 && res.RSAHostKeyBits != bits {
			res.RSAHostKeyBits = 0
			break
		}
		res.RSAHostKeyBits = bits
	}

	for _, gex := range []string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1"} {
		if !slices.Contains(k.kex, gex) {
			continue
		}
		for _, n := range []int{2048, 3072, 4096, 8192} {
			prime, err := gexPrime(addr, timeout, k, gex, n)
			if err != nil {
				res.Notes = append(res.Notes, fmt.Sprintf("group exchange %d-bit request: %v", n, err))
				continue
			}
			gp := GEXPrime{Method: gex, Requested: n, Bits: prime.BitLen()}
			if g, ok := dh.Lookup(prime); ok {
				gp.Listed = g.Name
			}
			res.GEXPrimes = append(res.GEXPrimes, gp)
		}
	}
	return res, nil
}

// start opens a connection and exchanges KEXINIT, offering only the given key
// exchange and host key algorithms and echoing the server's other lists.
func start(addr string, timeout time.Duration, server *kexInit, kex, hostKey []string) (*conn, error) {
	s, _, err := dial(addr, timeout)
	if err != nil {
		return nil, err
	}
	p, err := s.next()
	var offered *kexInit
	if err == nil {
		offered, err = parseKexInit(p)
	}
	if err == nil {
		ours := *server
		ours.kex, ours.hostKey = kex, hostKey
		if !haveCommon(kex, offered.kex) || !haveCommon(hostKey, offered.hostKey) {
			err = errors.New("ssh: no common key exchange or host key")
		} else {
			err = s.writePacket(ours.marshal())
			if err == nil && offered.guessedWrong(kex, hostKey) {
				_, err = s.next() // the packet sent on a wrong guess is ignored
			}
		}
	}
	if err != nil {
		s.c.Close()
		return nil, err
	}
	return s, nil
}

func haveCommon(a, b []string) bool {
	return slices.ContainsFunc(a, func(name string) bool { return slices.Contains(b, name) })
}

// guessedWrong reports whether the server sent a key exchange packet on a
// wrong guess (RFC 4253 section 7): the two sides' first choices differ.
func (k *kexInit) guessedWrong(kex, hostKey []string) bool {
	return k.firstGuess && (kex[0] != k.kex[0] || hostKey[0] != k.hostKey[0])
}

var dhGroups = map[string]string{
	"diffie-hellman-group14-sha256": "modp_2048",
	"diffie-hellman-group14-sha1":   "modp_2048",
	"diffie-hellman-group15-sha512": "modp_3072",
	"diffie-hellman-group16-sha512": "modp_4096",
	"diffie-hellman-group17-sha512": "modp_6144",
	"diffie-hellman-group18-sha512": "modp_8192",
}

func dhPublic(p *big.Int) *big.Int {
	x, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 256))
	x.Add(x, big.NewInt(2))
	return new(big.Int).Exp(big.NewInt(2), x, p)
}

// kexInitMessage builds the client's first key-exchange message for a method
// this probe can perform.
func kexInitMessage(method string) ([]byte, bool) {
	msg := []byte{msgKexInitReply}
	switch method {
	case "curve25519-sha256", "curve25519-sha256@libssh.org":
		key, _ := ecdh.X25519().GenerateKey(rand.Reader)
		return appendString(msg, key.PublicKey().Bytes()), true
	case "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521":
		curve := map[string]ecdh.Curve{
			"ecdh-sha2-nistp256": ecdh.P256(), "ecdh-sha2-nistp384": ecdh.P384(), "ecdh-sha2-nistp521": ecdh.P521(),
		}[method]
		key, _ := curve.GenerateKey(rand.Reader)
		return appendString(msg, key.PublicKey().Bytes()), true
	case "mlkem768x25519-sha256":
		dk, _ := mlkem.GenerateKey768()
		x, _ := ecdh.X25519().GenerateKey(rand.Reader)
		return appendString(msg, append(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...)), true
	}
	if name, ok := dhGroups[method]; ok {
		g, _ := dh.ByName(name)
		return appendMpint(msg, dhPublic(g.P())), true
	}
	return nil, false
}

func rsaHostKeyBits(addr string, timeout time.Duration, server *kexInit, rsaAlg string) (int, error) {
	var method string
	var init []byte
	for _, m := range server.kex {
		if b, ok := kexInitMessage(m); ok {
			method, init = m, b
			break
		}
	}
	if method == "" {
		return 0, errors.New("no key exchange method this probe can perform")
	}
	s, err := start(addr, timeout, server, []string{method}, []string{rsaAlg})
	if err != nil {
		return 0, err
	}
	defer s.c.Close()
	if err := s.writePacket(init); err != nil {
		return 0, err
	}
	p, err := s.next()
	if err != nil {
		return 0, err
	}
	if p[0] != msgKexReply {
		return 0, fmt.Errorf("unexpected message %d", p[0])
	}
	r := &reader{b: p[1:]}
	raw := r.str()
	if r.err {
		return 0, errors.New("short host key field")
	}
	return rsaBlobBits(raw, rsaAlg)
}

func isRSAHostAlgorithm(name string) bool {
	switch name {
	case "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com", "ssh-rsa-cert-v01@openssh.com":
		return true
	}
	return false
}

// rsaBlobBits extracts the modulus from the negotiated key or OpenSSH host
// certificate. It checks the envelope, not trust, certificate signatures or
// completion/authentication of the key exchange.
func rsaBlobBits(raw []byte, negotiated string) (int, error) {
	blob := &reader{b: raw}
	typ := string(blob.str())
	certificate := strings.HasSuffix(negotiated, "-cert-v01@openssh.com")
	want := "ssh-rsa"
	if certificate {
		want = "ssh-rsa-cert-v01@openssh.com"
	}
	if typ != want {
		return 0, fmt.Errorf("unexpected host key %q", typ)
	}
	if certificate {
		blob.str() // nonce
	}
	e, n := blob.str(), blob.str()
	if blob.err || len(e) == 0 || len(n) == 0 || e[0]&0x80 != 0 || n[0]&0x80 != 0 {
		return 0, errors.New("invalid RSA key integers")
	}
	exponent, modulus := new(big.Int).SetBytes(e), new(big.Int).SetBytes(n)
	if exponent.Sign() <= 0 || modulus.Sign() <= 0 {
		return 0, errors.New("invalid RSA key integers")
	}
	if certificate {
		if len(blob.b) < 12 || binary.BigEndian.Uint32(blob.b[8:12]) != 2 {
			return 0, errors.New("invalid OpenSSH host certificate")
		}
		blob.b = blob.b[12:] // serial and host certificate type
		blob.str()
		blob.str() // key id and principals
		if blob.err || len(blob.b) < 16 {
			return 0, errors.New("short OpenSSH certificate validity")
		}
		blob.b = blob.b[16:]
		for range 5 { // critical options, extensions, reserved, signature key, signature
			blob.str()
		}
	}
	if blob.err || len(blob.b) != 0 {
		return 0, errors.New("invalid or trailing RSA host key data")
	}
	return modulus.BitLen(), nil
}

func gexPrime(addr string, timeout time.Duration, server *kexInit, method string, n int) (*big.Int, error) {
	s, err := start(addr, timeout, server, []string{method}, server.hostKey)
	if err != nil {
		return nil, err
	}
	defer s.c.Close()
	req := []byte{msgGexRequest}
	req = binary.BigEndian.AppendUint32(req, 1024)
	req = binary.BigEndian.AppendUint32(req, uint32(n))
	req = binary.BigEndian.AppendUint32(req, 8192)
	if err := s.writePacket(req); err != nil {
		return nil, err
	}
	p, err := s.next()
	if err != nil {
		return nil, err
	}
	if p[0] != msgKexReply {
		return nil, fmt.Errorf("unexpected message %d", p[0])
	}
	r := &reader{b: p[1:]}
	pRaw, gRaw := r.str(), r.str()
	if r.err || len(r.b) != 0 || len(pRaw) == 0 || len(gRaw) == 0 || pRaw[0]&0x80 != 0 || gRaw[0]&0x80 != 0 {
		return nil, errors.New("invalid group message")
	}
	prime, generator := new(big.Int).SetBytes(pRaw), new(big.Int).SetBytes(gRaw)
	if prime.Sign() <= 0 || generator.Sign() <= 0 {
		return nil, errors.New("invalid group parameters")
	}
	return prime, nil
}
