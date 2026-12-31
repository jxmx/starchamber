package tlsprobe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"starchamber/internal/starttls"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serverConfig(t *testing.T) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{testCert(t)},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP384, tls.X25519},
	}
}

// serve accepts connections, optionally runs pre (e.g. a STARTTLS dialogue),
// and then attempts a TLS handshake.
func serve(t *testing.T, cfg *tls.Config, pre func(net.Conn) error) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if pre != nil && pre(c) != nil {
					return
				}
				tls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func defaultOptions() Options {
	return Options{
		Timeout: 5 * time.Second,
		Groups:  []uint16{23, 24, 25, 29, 30, 256, 4588},
		SigAlgs: []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0201, 0x0203},
	}
}

func check(t *testing.T, res *Results) {
	t.Helper()
	if !slices.Equal(res.Versions, []uint16{VersionTLS12, VersionTLS13}) {
		t.Errorf("versions = %v", res.Versions)
	}
	if len(res.TLS13Suites) != 3 {
		t.Errorf("TLS 1.3 suites = %x", res.TLS13Suites)
	}
	slices.Sort(res.TLS13Groups)
	if !slices.Equal(res.TLS13Groups, []uint16{24, 29}) {
		t.Errorf("TLS 1.3 groups = %v", res.TLS13Groups)
	}
	slices.Sort(res.TLS12Suites)
	if !slices.Equal(res.TLS12Suites, []uint16{0xC02C, 0xCCA9}) {
		t.Errorf("TLS 1.2 suites = %x", res.TLS12Suites)
	}
	slices.Sort(res.TLS12Groups)
	if !slices.Equal(res.TLS12Groups, []uint16{24, 29}) {
		t.Errorf("TLS 1.2 groups = %v", res.TLS12Groups)
	}
	if !slices.Contains(res.TLS12SigAlgs, 0x0503) {
		t.Errorf("TLS 1.2 signature schemes = %x", res.TLS12SigAlgs)
	}
	if !slices.Contains(res.TLS13SigAlgs, 0x0503) {
		t.Errorf("TLS 1.3 signature schemes = %x (notes %v)", res.TLS13SigAlgs, res.Notes)
	}
	if len(res.CertChains) != 1 {
		t.Errorf("certificate chains = %d", len(res.CertChains))
	}
}

func TestProbeTLS(t *testing.T) {
	addr := serve(t, serverConfig(t), nil)
	dial := func() (net.Conn, error) { return net.DialTimeout("tcp", addr, 5*time.Second) }
	res, err := New(dial, defaultOptions()).Run()
	if err != nil {
		t.Fatal(err)
	}
	check(t, res)
}

func TestProbeSMTPStartTLS(t *testing.T) {
	pre := func(c net.Conn) error {
		r := bufio.NewReader(c)
		fmt.Fprint(c, "220 mail.test ESMTP\r\n")
		if l, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(l, "EHLO ") {
			return fmt.Errorf("want EHLO, got %q", l)
		}
		fmt.Fprint(c, "250-mail.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
		if l, err := r.ReadString('\n'); err != nil || l != "STARTTLS\r\n" {
			return fmt.Errorf("want STARTTLS, got %q", l)
		}
		fmt.Fprint(c, "220 go ahead\r\n")
		return nil
	}
	addr := serve(t, serverConfig(t), pre)
	res, err := New(starttls.SMTP(addr, "client.test", 5*time.Second), defaultOptions()).Run()
	if err != nil {
		t.Fatal(err)
	}
	check(t, res)
}

func TestClientHelloRoundTrip(t *testing.T) {
	// 100 suites puts the hello in the 256-511 byte range that must be padded.
	suites := make([]uint16, 100)
	for i := range suites {
		suites[i] = uint16(0xC000 + i)
	}
	h := &clientHello{version: VersionTLS12, suites: suites, groups: []uint16{23}, sigAlgs: []uint16{0x0403}, serverName: "a.test"}
	rec := h.marshal()
	if rec[0] != recordHandshake || rec[5] != hsClientHello {
		t.Fatalf("not a handshake record: % x", rec[:6])
	}
	if n := int(rec[3])<<8 | int(rec[4]); n != len(rec)-5 {
		t.Fatalf("record length %d, have %d", n, len(rec)-5)
	}
	// Like OpenSSL, count the 4-byte handshake header toward the 512 bytes.
	if n := int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8]) + 4; n < 512 {
		t.Fatalf("hello not padded to 512 bytes: %d", n)
	}
}
