package chain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

type testCert struct {
	der  []byte
	cert *x509.Certificate
	key  crypto.Signer
}

func issue(t *testing.T, cn string, parent *testCert, aia ...string) *testCert {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		IssuingCertificateURL: aia,
	}
	signer, pcert := crypto.Signer(key), tmpl
	if parent != nil {
		signer, pcert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, pcert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCert{der: der, cert: c, key: key}
}

func subjects(path []*Cert) []string {
	var out []string
	for _, c := range path {
		out = append(out, c.Subject)
	}
	return out
}

func TestBuild(t *testing.T) {
	root := issue(t, "root", nil)
	inter := issue(t, "inter", root)
	leaf := issue(t, "leaf", inter)
	stray := issue(t, "stray", nil)

	// Out of order, with a certificate that is not on the path.
	path, unused, errs := Build([][]byte{leaf.der, stray.der, root.der, inter.der})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := subjects(path); len(got) != 3 || got[0] != "CN=leaf" || got[1] != "CN=inter" || got[2] != "CN=root" {
		t.Errorf("path = %q", got)
	}
	if len(unused) != 1 || unused[0].Subject != "CN=stray" {
		t.Errorf("unused = %q", subjects(unused))
	}

	// The usual case: the root is not sent.
	path, _, _ = Build([][]byte{leaf.der, inter.der})
	if len(path) != 2 || path[1].SelfIssued() {
		t.Errorf("path = %q", subjects(path))
	}
}

func p7c(t *testing.T, certs ...[]byte) []byte {
	t.Helper()
	var all []byte
	for _, c := range certs {
		all = append(all, c...)
	}
	sd, err := asn1.Marshal(struct {
		Version     int
		Digests     asn1.RawValue
		ContentInfo struct{ Type asn1.ObjectIdentifier }
		Certs       asn1.RawValue
		SignerInfos asn1.RawValue
	}{
		Version:     1,
		Digests:     asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
		ContentInfo: struct{ Type asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}},
		Certs:       asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: all},
		SignerInfos: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sd}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestDecode(t *testing.T) {
	a, b := issue(t, "a", nil), issue(t, "b", nil)
	bundle := p7c(t, a.der, b.der)
	for name, data := range map[string][]byte{
		"der":       a.der,
		"pem":       append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.der})...),
		"p7c":       bundle,
		"p7c-pem":   pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: bundle}),
		"not-certs": []byte("hello"),
	} {
		got, err := Decode(data)
		want := map[string]int{"der": 1, "pem": 2, "p7c": 2, "p7c-pem": 2}[name]
		if want == 0 {
			if err == nil {
				t.Errorf("%s: no error", name)
			}
			continue
		}
		if err != nil || len(got) != want {
			t.Errorf("%s: got %d certificates, %v; want %d", name, len(got), err, want)
		}
	}
}

func TestComplete(t *testing.T) {
	root := issue(t, "root", nil)
	inter := issue(t, "inter", root, "http://ca.test/root.p7c")
	leaf := issue(t, "leaf", inter, "http://ca.test/inter.crt")
	served := map[string][]byte{
		"http://ca.test/root.p7c":  p7c(t, issue(t, "other", nil).der, root.der),
		"http://ca.test/inter.crt": inter.der,
	}
	fetched := 0
	fetch := func(url string) ([][]byte, error) {
		fetched++
		if d, ok := served[url]; ok {
			return Decode(d)
		}
		return nil, errors.New("not found")
	}

	path, _, _ := Build([][]byte{leaf.der})
	path, notes := Complete(path, fetch, 4)
	if got := subjects(path); len(got) != 3 || got[2] != "CN=root" {
		t.Fatalf("path = %q, notes %q", got, notes)
	}
	if path[1].From != "http://ca.test/inter.crt" || path[2].From != "http://ca.test/root.p7c" {
		t.Errorf("from = %q, %q", path[1].From, path[2].From)
	}
	if fetched != 2 {
		t.Errorf("fetched %d times, want 2", fetched)
	}

	// The limit stops it.
	path, _, _ = Build([][]byte{leaf.der})
	if path, _ = Complete(path, fetch, 1); len(path) != 2 {
		t.Errorf("limit 1: path = %q", subjects(path))
	}
}
