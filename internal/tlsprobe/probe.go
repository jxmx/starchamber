// Package tlsprobe enumerates what a TLS server supports by sending
// hand-built ClientHellos and reading the server's plaintext replies. It does
// not depend on the local TLS library supporting the algorithms it tests.
package tlsprobe

import (
	"crypto/tls"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"
)

// Dialer opens a connection that is ready for a TLS ClientHello (for STARTTLS
// protocols, after the upgrade command).
type Dialer func() (net.Conn, error)

// Options lists the codes to offer. The caller fills them from the policy so
// that everything the policy rates is tested.
type Options struct {
	ServerName string
	Timeout    time.Duration
	Groups     []uint16 // all TLS named groups to test
	SigAlgs    []uint16 // all signature schemes to test
	ALPN       []string // QUIC only: application protocols to offer (default h3)
	Log        func(format string, args ...any)
}

// SignatureObservation binds an observed scheme to the leaf from its exchange.
type SignatureObservation struct {
	Version, Scheme uint16
	Leaf            []byte
}

// Results is everything the probe learned.
type Results struct {
	SignatureObservations []SignatureObservation `json:"-"`
	Versions              []uint16               `json:"versions"`
	TLS13Suites           []uint16               `json:"tls13_suites,omitempty"`
	TLS13Groups           []uint16               `json:"tls13_groups,omitempty"`
	TLS12Suites           []uint16               `json:"tls12_suites,omitempty"`
	TLS12Groups           []uint16               `json:"tls12_groups,omitempty"`
	TLS12SigAlgs          []uint16               `json:"tls12_signature_schemes,omitempty"`
	TLS13SigAlgs          []uint16               `json:"tls13_signature_schemes,omitempty"`
	DHPrimes              []*big.Int             `json:"-"`
	CertChains            [][][]byte             `json:"-"`
	Notes                 []string               `json:"notes,omitempty"`
	Probes                int                    `json:"probes"`
}

// Prober runs the probes against one server.
type Prober struct {
	dial     Dialer
	quicAddr string // set for a QUIC server; dial is then unused
	opt      Options
	res      *Results
}

// New returns a Prober.
func New(dial Dialer, opt Options) *Prober {
	if opt.Timeout == 0 {
		opt.Timeout = 10 * time.Second
	}
	if opt.Log == nil {
		opt.Log = func(string, ...any) {}
	}
	return &Prober{dial: dial, opt: opt, res: &Results{}}
}

// NewQUIC returns a Prober for a QUIC server at host:port, such as an HTTP/3
// server. QUIC always uses TLS 1.3, so only TLS 1.3 is probed.
func NewQUIC(addr string, opt Options) *Prober {
	if len(opt.ALPN) == 0 {
		opt.ALPN = []string{"h3"}
	}
	p := New(nil, opt)
	p.quicAddr = addr
	return p
}

func (p *Prober) note(format string, args ...any) {
	p.res.Notes = append(p.res.Notes, fmt.Sprintf(format, args...))
}

// send runs one probe. Errors are returned only when the server cannot be
// reached at all; a rejected hello is a response without a ServerHello.
func (p *Prober) send(h *clientHello) (*response, error) {
	p.res.Probes++
	if p.quicAddr != "" {
		resp, _, err := p.quicExchange(h, nil, 0)
		if errors.Is(err, errNoQUICResponse) || errors.Is(err, errBadServerHello) {
			p.opt.Log("probe: %v", err)
			return &response{alert: -1, closed: true}, nil
		}
		return resp, err
	}
	conn, err := p.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.opt.Timeout))
	if _, err := conn.Write(h.marshal()); err != nil {
		return &response{alert: -1, closed: true}, nil
	}
	resp, err := readResponse(conn)
	if err != nil {
		p.opt.Log("probe: %v", err)
		return &response{alert: -1, closed: true}, nil
	}
	return resp, nil
}

// legacySuites returns every registered pre-TLS 1.3 cipher suite.
func legacySuites() []uint16 {
	var out []uint16
	for code, name := range CipherSuiteNames {
		if strings.Contains(name, "_WITH_") {
			out = append(out, code)
		}
	}
	slices.Sort(out)
	return out
}

// tls13Suites returns every registered TLS 1.3 cipher suite.
func tls13Suites() []uint16 {
	var out []uint16
	for code, name := range CipherSuiteNames {
		if !strings.Contains(name, "_WITH_") && !strings.HasSuffix(name, "_SCSV") {
			out = append(out, code)
		}
	}
	slices.Sort(out)
	return out
}

// chunks splits suites so no ClientHello offers more than 128 at once.
func chunks(s []uint16) [][]uint16 {
	var out [][]uint16
	for len(s) > 0 {
		n := min(len(s), 128)
		out = append(out, s[:n])
		s = s[n:]
	}
	return out
}

func isECGroup(g uint16) bool { return g < 256 || g == 0xFF01 || g == 0xFF02 }

func (p *Prober) ecGroups() []uint16 {
	var out []uint16
	for _, g := range p.opt.Groups {
		if isECGroup(g) {
			out = append(out, g)
		}
	}
	return out
}

func (p *Prober) legacyGroups() []uint16 {
	var out []uint16
	for _, g := range p.opt.Groups {
		if isECGroup(g) || (g >= 256 && g <= 511) {
			out = append(out, g)
		}
	}
	return out
}

// Run performs all probes.
func (p *Prober) Run() (*Results, error) {
	if p.quicAddr != "" {
		return p.runQUIC()
	}
	// Reachability first, so connection errors are reported once.
	conn, err := p.dial()
	if err != nil {
		return nil, err
	}
	conn.Close()

	if err := p.versions(); err != nil {
		return nil, err
	}
	if slices.Contains(p.res.Versions, VersionTLS13) {
		if err := p.enumTLS13(); err != nil {
			return nil, err
		}
	}
	if slices.Contains(p.res.Versions, VersionTLS12) {
		if err := p.enumTLS12(); err != nil {
			return nil, err
		}
	}
	if slices.Contains(p.res.Versions, VersionTLS13) {
		p.tls13Details()
	}
	return p.res, nil
}

// runQUIC probes a QUIC server: TLS 1.3 only, carried in QUIC packets.
func (p *Prober) runQUIC() (*Results, error) {
	// The first probe doubles as the reachability check: UDP has no
	// connection to fail, so no answer at all is an error here.
	p.res.Probes++
	resp, _, err := p.quicExchange(&clientHello{
		version: VersionTLS12, tls13: true, suites: tls13Suites(),
		groups: p.opt.Groups, sigAlgs: p.opt.SigAlgs, serverName: p.opt.ServerName,
	}, nil, 0)
	if err != nil {
		return nil, err
	}
	if !resp.accepted() || resp.hello.version != VersionTLS13 || !slices.Contains(tls13Suites(), resp.hello.suite) {
		switch {
		case resp.accepted():
			p.note("the server answered the QUIC handshake with a version or cipher suite that was not offered")
		case resp.alert == 120:
			p.note("the server refused the QUIC handshake: it does not support ALPN %s", strings.Join(p.opt.ALPN, ", "))
		case resp.alert >= 0:
			p.note("the server refused the QUIC handshake with TLS alert %d", resp.alert)
		case resp.reason != "":
			p.note("the server closed the QUIC connection: %s", resp.reason)
		}
		return p.res, nil
	}
	p.res.Versions = []uint16{VersionTLS13}
	p.note("TLS carried over QUIC version 1 (RFC 9000), offering ALPN %s", strings.Join(p.opt.ALPN, ", "))
	if err := p.enumTLS13(); err != nil {
		return nil, err
	}
	p.tls13Details()
	return p.res, nil
}

func (p *Prober) versions() error {
	// SSLv2 has its own record format.
	p.res.Probes++
	if conn, err := p.dial(); err == nil {
		conn.SetDeadline(time.Now().Add(p.opt.Timeout))
		if _, err := conn.Write(sslv2Hello()); err == nil && readSSLv2(conn) {
			p.res.Versions = append(p.res.Versions, VersionSSL2)
		}
		conn.Close()
	} else {
		return err
	}

	for _, v := range []uint16{VersionSSL3, VersionTLS10, VersionTLS11, VersionTLS12} {
		ok, err := p.legacyVersion(v)
		if err != nil {
			return err
		}
		if ok {
			p.res.Versions = append(p.res.Versions, v)
		}
	}

	resp, err := p.send(&clientHello{
		version: VersionTLS12, tls13: true, suites: tls13Suites(),
		groups: p.opt.Groups, sigAlgs: p.opt.SigAlgs, serverName: p.opt.ServerName,
	})
	if err != nil {
		return err
	}
	if resp.accepted() && resp.hello.version == VersionTLS13 && slices.Contains(tls13Suites(), resp.hello.suite) {
		p.res.Versions = append(p.res.Versions, VersionTLS13)
	}
	return nil
}

func (p *Prober) legacyVersion(v uint16) (bool, error) {
	for _, chunk := range chunks(legacySuites()) {
		h := &clientHello{version: v, suites: chunk, serverName: p.opt.ServerName}
		if v == VersionSSL3 {
			h.noExt = true
		} else {
			h.groups, h.sigAlgs = p.legacyGroups(), p.opt.SigAlgs
		}
		resp, err := p.send(h)
		if err != nil {
			return false, err
		}
		if resp.accepted() && resp.hello.version == v && slices.Contains(chunk, resp.hello.suite) {
			return true, nil
		}
	}
	return false, nil
}

// enumTLS13 finds TLS 1.3 cipher suites and groups through HelloRetryRequests.
func (p *Prober) enumTLS13() error {
	base := clientHello{
		version: VersionTLS12, tls13: true, groups: p.opt.Groups,
		sigAlgs: p.opt.SigAlgs, serverName: p.opt.ServerName,
	}
	offer := tls13Suites()
	for len(offer) > 0 {
		h := base
		h.suites = offer
		resp, err := p.send(&h)
		if err != nil {
			return err
		}
		if !resp.accepted() || resp.hello.version != VersionTLS13 || !slices.Contains(offer, resp.hello.suite) {
			break
		}
		p.res.TLS13Suites = append(p.res.TLS13Suites, resp.hello.suite)
		offer = slices.DeleteFunc(offer, func(s uint16) bool { return s == resp.hello.suite })
	}
	if len(p.res.TLS13Suites) == 0 {
		p.note("TLS 1.3 is supported but no cipher suite could be enumerated")
		return nil
	}

	groups := slices.Clone(p.opt.Groups)
	for len(groups) > 0 {
		h := base
		h.suites, h.groups = p.res.TLS13Suites, groups
		resp, err := p.send(&h)
		if err != nil {
			return err
		}
		if !resp.accepted() || !resp.hello.hasGroup || !slices.Contains(groups, resp.hello.group) {
			break
		}
		p.res.TLS13Groups = append(p.res.TLS13Groups, resp.hello.group)
		groups = slices.DeleteFunc(groups, func(g uint16) bool { return g == resp.hello.group })
	}
	return nil
}

func suiteKex(code uint16) string {
	name := CipherSuiteNames[code]
	kex, _, _ := strings.Cut(strings.TrimPrefix(name, "TLS_"), "_WITH_")
	return kex
}

func isECDHE(code uint16) bool { return strings.HasPrefix(suiteKex(code), "ECDHE_") }
func isDHE(code uint16) bool   { return strings.HasPrefix(suiteKex(code), "DHE_") }

// authFamily is the certificate type an ephemeral suite signs with.
func authFamily(code uint16) string {
	switch suiteKex(code) {
	case "ECDHE_RSA", "DHE_RSA":
		return "RSA"
	case "ECDHE_ECDSA":
		return "ECDSA"
	case "DHE_DSS":
		return "DSA"
	}
	return ""
}

// record keeps what a TLS 1.2 ServerHello flight revealed.
func (p *Prober) record(resp *response) *keyExchange {
	if len(resp.certificates) > 0 {
		p.addChain(resp.certificates)
	}
	if resp.keyExchange == nil {
		return nil
	}
	suite := resp.hello.suite
	var kx *keyExchange
	var err error
	switch {
	case isECDHE(suite):
		kx, err = parseECDHE(resp.keyExchange)
	case isDHE(suite):
		kx, err = parseDHE(resp.keyExchange)
	default:
		return nil
	}
	if err != nil {
		p.opt.Log("%s: %v", CipherSuiteNames[suite], err)
		return nil
	}
	if kx.dhPrime != nil {
		p.addPrime(kx.dhPrime)
	}
	if kx.group != 0 && !slices.Contains(p.res.TLS12Groups, kx.group) {
		p.res.TLS12Groups = append(p.res.TLS12Groups, kx.group)
	}
	if kx.hasSig {
		p.addSignature(VersionTLS12, kx.sigAlg, resp.certificates)
		if !slices.Contains(p.res.TLS12SigAlgs, kx.sigAlg) {
			p.res.TLS12SigAlgs = append(p.res.TLS12SigAlgs, kx.sigAlg)
		}
	}
	return kx
}

func (p *Prober) addSignature(version, scheme uint16, chain [][]byte) {
	var leaf []byte
	if len(chain) > 0 {
		leaf = chain[0]
	}
	for _, o := range p.res.SignatureObservations {
		if o.Version == version && o.Scheme == scheme && slices.Equal(o.Leaf, leaf) {
			return
		}
	}
	p.res.SignatureObservations = append(p.res.SignatureObservations, SignatureObservation{Version: version, Scheme: scheme, Leaf: slices.Clone(leaf)})
}

func (p *Prober) addPrime(prime *big.Int) {
	for _, q := range p.res.DHPrimes {
		if q.Cmp(prime) == 0 {
			return
		}
	}
	p.res.DHPrimes = append(p.res.DHPrimes, prime)
}

func (p *Prober) addChain(chain [][]byte) {
	for _, c := range p.res.CertChains {
		if slices.EqualFunc(c, chain, func(a, b []byte) bool { return string(a) == string(b) }) {
			return
		}
	}
	p.res.CertChains = append(p.res.CertChains, chain)
}

func (p *Prober) enumTLS12() error {
	base := clientHello{
		version: VersionTLS12, groups: p.legacyGroups(),
		sigAlgs: p.opt.SigAlgs, serverName: p.opt.ServerName,
	}

	// Cipher suites, by elimination within each chunk.
	for _, chunk := range chunks(legacySuites()) {
		offer := slices.Clone(chunk)
		for len(offer) > 0 {
			h := base
			h.suites = offer
			resp, err := p.send(&h)
			if err != nil {
				return err
			}
			if !resp.accepted() || resp.hello.version != VersionTLS12 || !slices.Contains(offer, resp.hello.suite) {
				break
			}
			suite := resp.hello.suite
			p.res.TLS12Suites = append(p.res.TLS12Suites, suite)
			p.record(resp)
			offer = slices.DeleteFunc(offer, func(s uint16) bool { return s == suite })
		}
	}

	// ECDHE groups, by elimination.
	var ecdhe, dhe []uint16
	for _, s := range p.res.TLS12Suites {
		if isECDHE(s) {
			ecdhe = append(ecdhe, s)
		}
		if isDHE(s) {
			dhe = append(dhe, s)
		}
	}
	if len(ecdhe) > 0 {
		groups := p.ecGroups()
		for len(groups) > 0 {
			h := base
			h.suites, h.groups = ecdhe, groups
			resp, err := p.send(&h)
			if err != nil {
				return err
			}
			if !resp.accepted() || !isECDHE(resp.hello.suite) {
				break
			}
			kx := p.record(resp)
			if kx == nil || !slices.Contains(groups, kx.group) {
				break
			}
			groups = slices.DeleteFunc(groups, func(g uint16) bool { return g == kx.group })
		}
	}

	// Observe each offered finite-field choice independently; also preserve
	// the default prime when a client does not offer an FFDHE group.
	if len(dhe) > 0 {
		for _, group := range p.opt.Groups {
			if group < 256 || group > 511 {
				continue
			}
			h := base
			h.suites, h.groups = dhe, []uint16{group}
			resp, err := p.send(&h)
			if err != nil {
				return err
			}
			if resp.accepted() && resp.hello.version == VersionTLS12 && slices.Contains(dhe, resp.hello.suite) {
				p.record(resp)
			}
		}
		h := base
		h.suites, h.groups = dhe, p.ecGroups()
		resp, err := p.send(&h)
		if err != nil {
			return err
		}
		if resp.accepted() {
			p.record(resp)
		}
	}

	// Signature schemes for each certificate type, by elimination.
	families := map[string][]uint16{}
	for _, s := range p.res.TLS12Suites {
		if f := authFamily(s); f != "" {
			families[f] = append(families[f], s)
		}
	}
	for _, f := range []string{"RSA", "ECDSA", "DSA"} {
		suites := families[f]
		if len(suites) == 0 {
			continue
		}
		offer := slices.Clone(p.opt.SigAlgs)
		for len(offer) > 0 {
			h := base
			h.suites, h.sigAlgs = suites, offer
			resp, err := p.send(&h)
			if err != nil {
				return err
			}
			if !resp.accepted() {
				break
			}
			kx := p.record(resp)
			if kx == nil || !kx.hasSig || !slices.Contains(offer, kx.sigAlg) {
				break // the server fell back to a scheme that was not offered
			}
			offer = slices.DeleteFunc(offer, func(a uint16) bool { return a == kx.sigAlg })
		}
	}
	return nil
}

// tls13Details runs TLS 1.3 handshakes far enough to read the encrypted
// certificate and CertificateVerify, enumerating signature schemes by
// elimination.
func (p *Prober) tls13Details() {
	var group, suite uint16
	for _, g := range p.res.TLS13Groups {
		if ks, _ := newKeyShare(g); ks != nil {
			group = g
			break
		}
	}
	for _, s := range p.res.TLS13Suites {
		if canDecrypt(s) {
			suite = s
			break
		}
	}
	if group == 0 || suite == 0 {
		p.note("TLS 1.3 signature schemes not checked: no group or cipher suite this program can decrypt")
		p.tls13Certificate()
		return
	}
	offer := slices.Clone(p.opt.SigAlgs)
	for len(offer) > 0 {
		r, err := p.tls13Handshake(group, suite, offer)
		if err != nil {
			p.note("TLS 1.3 handshake: %v", err)
			break
		}
		if len(r.chain) > 0 {
			p.addChain(r.chain)
		}
		if r.alert == 120 && p.quicAddr != "" && len(p.res.TLS13SigAlgs) == 0 {
			p.note("the server refused the QUIC handshake: it does not support ALPN %s", strings.Join(p.opt.ALPN, ", "))
			return
		}
		if !r.hasSig || !slices.Contains(offer, r.sigAlg) {
			break
		}
		p.res.TLS13SigAlgs = append(p.res.TLS13SigAlgs, r.sigAlg)
		p.addSignature(VersionTLS13, r.sigAlg, r.chain)
		offer = slices.DeleteFunc(offer, func(a uint16) bool { return a == r.sigAlg })
	}
	if len(p.res.TLS13SigAlgs) == 0 {
		p.tls13Certificate()
	}
}

// tls13Certificate fetches the TLS 1.3 certificate chain with crypto/tls.
func (p *Prober) tls13Certificate() {
	if p.quicAddr != "" {
		p.note("TLS 1.3 certificate not retrieved: over QUIC it can be read only with an AES-GCM suite and a group this program computes")
		return
	}
	p.res.Probes++
	conn, err := p.dial()
	if err != nil {
		p.note("TLS 1.3 certificate: %v", err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.opt.Timeout))
	cfg := &tls.Config{
		ServerName:         p.opt.ServerName,
		InsecureSkipVerify: true, // we inspect the certificate; we do not trust it
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
	}
	tc := tls.Client(conn, cfg)
	if err := tc.Handshake(); err != nil {
		p.note("TLS 1.3 certificate could not be fetched (the local TLS library may not share a group with the server): %v", err)
		return
	}
	var chain [][]byte
	for _, c := range tc.ConnectionState().PeerCertificates {
		chain = append(chain, c.Raw)
	}
	if len(chain) > 0 {
		p.addChain(chain)
	}
}
