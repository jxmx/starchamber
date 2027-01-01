package certinfo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func selfSigned(t *testing.T, key crypto.Signer, sig x509.SignatureAlgorithm) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParse(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)

	cases := []struct {
		der                          []byte
		keyType, curve, sig, sigHash string
		bits                         int
	}{
		{selfSigned(t, rsaKey, x509.SHA256WithRSA), "RSA", "", "sha256WithRSAEncryption", "", 2048},
		{selfSigned(t, rsaKey, x509.SHA384WithRSAPSS), "RSA", "", "rsassaPss", "sha384", 2048},
		{selfSigned(t, ecKey, x509.ECDSAWithSHA384), "ECDSA", "P-384", "ecdsa-with-SHA384", "", 0},
		{selfSigned(t, edKey, x509.PureEd25519), "Ed25519", "", "ED25519", "", 0},
	}
	for _, c := range cases {
		info, err := Parse(c.der)
		if err != nil {
			t.Fatal(err)
		}
		if info.KeyType != c.keyType || info.Curve != c.curve || info.SigAlg != c.sig || info.SigHash != c.sigHash || info.KeyBits != c.bits {
			t.Errorf("got %+v, want %s %s %s %s %d", info, c.keyType, c.curve, c.sig, c.sigHash, c.bits)
		}
		if info.Subject != "CN=c.test" {
			t.Errorf("subject = %q", info.Subject)
		}
	}
}

func TestCAIssuers(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf.test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		OCSPServer:            []string{"http://ocsp.test/"},
		IssuingCertificateURL: []string{"http://ca.test/ca.crt", "http://ca.test/ca.p7c"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.CAIssuers) != 2 || info.CAIssuers[0] != "http://ca.test/ca.crt" || info.CAIssuers[1] != "http://ca.test/ca.p7c" {
		t.Errorf("CAIssuers = %q", info.CAIssuers)
	}
	if !info.SelfIssued() {
		t.Error("SelfIssued = false for a self-signed certificate")
	}
	if none, _ := Parse(selfSigned(t, key, x509.ECDSAWithSHA256)); len(none.CAIssuers) != 0 {
		t.Errorf("CAIssuers = %q, want none", none.CAIssuers)
	}
}
