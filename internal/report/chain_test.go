package report

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

type issued struct {
	der  []byte
	cert *x509.Certificate
	key  crypto.Signer
}

func mint(t *testing.T, cn string, key crypto.Signer, sig x509.SignatureAlgorithm, parent *issued, aia ...string) *issued {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: sig,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		IssuingCertificateURL: aia,
	}
	signer, pcert := key, tmpl
	if parent != nil {
		signer, pcert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pcert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &issued{der, c, key}
}

// A P-384 root signs an RSA-2048 intermediate, which signs a P-256 leaf.
func testChain(t *testing.T) (root, inter, leaf *issued) {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	interKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root = mint(t, "root", rootKey, x509.ECDSAWithSHA384, nil)
	inter = mint(t, "inter", interKey, x509.ECDSAWithSHA384, root, "http://ca.test/root.crt")
	leaf = mint(t, "leaf", leafKey, x509.SHA256WithRSA, inter, "http://ca.test/inter.crt")
	return
}

func TestCertificateChain(t *testing.T) {
	root, inter, leaf := testChain(t)
	on := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	res := &tlsprobe.Results{Versions: []uint16{0x0304}, CertChains: [][][]byte{{leaf.der, inter.der, root.der}}}

	want := map[string]map[string]string{
		"nist": {
			"leaf key ECDSA P-256":                   "deprecated",
			"leaf signature sha256WithRSAEncryption": "permitted",
			"CA key RSA 2048":                        "permitted",
			"CA signature ecdsa-with-SHA384":         "permitted",
			"root key ECDSA P-384":                   "permitted",
		},
		"cnsa2": {
			"leaf key ECDSA P-256":                   "forbidden",
			"leaf signature sha256WithRSAEncryption": "forbidden",
			"CA key RSA 2048":                        "forbidden",
			"CA signature ecdsa-with-SHA384":         "deprecated",
			"root key ECDSA P-384":                   "deprecated",
		},
	}
	for profile, names := range want {
		pol, err := policy.Profile(profile)
		if err != nil {
			t.Fatal(err)
		}
		r := New(pol, on, "x", "TLS", "test")
		r.TLS(res)
		for name, cat := range names {
			if f := find(r, "Certificates", name); f == nil || f.Category != cat {
				t.Errorf("%s: %s = %+v, want %s", profile, name, f, cat)
			}
		}
		for _, f := range r.Findings {
			if strings.HasPrefix(f.Name, "root signature") {
				t.Errorf("%s: a root's self-signature was rated: %+v", profile, f)
			}
		}
		if f := find(r, "Certificates", "leaf signature sha256WithRSAEncryption"); f == nil || !strings.Contains(f.Detail, "signed by CN=inter key RSA 2048") {
			t.Errorf("%s: leaf signature detail = %+v", profile, f)
		}
	}

	// The CA signs with ECDSA P-256 instead: under CNSA its signature on the leaf
	// is rated on that curve, which CNSA does not list.
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	inter2 := mint(t, "inter2", p256, x509.ECDSAWithSHA384, root)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	leaf2 := mint(t, "leaf2", leafKey, x509.ECDSAWithSHA384, inter2)
	pol, _ := policy.Profile("cnsa2")
	r := New(pol, on, "x", "TLS", "test")
	r.TLS(&tlsprobe.Results{Versions: []uint16{0x0304}, CertChains: [][][]byte{{leaf2.der, inter2.der}}})
	if f := find(r, "Certificates", "leaf signature ecdsa-with-SHA384"); f == nil || f.Category != "forbidden" {
		t.Errorf("P-256 issuer under CNSA = %+v", f)
	}
	if f := find(r, "Certificates", "leaf key ECDSA P-384"); f == nil || f.Category != "deprecated" {
		t.Errorf("P-384 leaf under CNSA = %+v", f)
	}
}

func TestCertificateChainFetch(t *testing.T) {
	root, inter, leaf := testChain(t)
	on := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	pol, _ := policy.Default()
	res := &tlsprobe.Results{Versions: []uint16{0x0304}, CertChains: [][][]byte{{leaf.der, inter.der}}}

	// Without fetching, the chain stops at the intermediate and says so.
	r := New(pol, on, "x", "TLS", "test")
	r.TLS(res)
	if find(r, "Certificates", "root key ECDSA P-384") != nil {
		t.Error("root rated without fetching")
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "its issuer, CN=root, was not sent") {
		t.Errorf("notes = %q", r.Notes)
	}

	r = New(pol, on, "x", "TLS", "test")
	r.FetchIssuers = func(url string) ([][]byte, error) {
		if url == "http://ca.test/root.crt" {
			return [][]byte{root.der}, nil
		}
		return nil, errors.New("not found")
	}
	r.TLS(res)
	f := find(r, "Certificates", "root key ECDSA P-384")
	if f == nil || !strings.Contains(f.Detail, "fetched from http://ca.test/root.crt") {
		t.Errorf("fetched root = %+v (notes %q)", f, r.Notes)
	}
	if f := find(r, "Certificates", "CA signature ecdsa-with-SHA384"); f == nil || !strings.Contains(f.Detail, "ECDSA P-384") {
		t.Errorf("CA signature = %+v", f)
	}
}
