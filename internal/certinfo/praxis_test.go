package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	mathrand "math/rand"
	"testing"
)

func TestPraxisCertOuterAndInnerSignatureAgreement(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	control := selfSigned(t, key, x509.ECDSAWithSHA384)
	var cert certificate
	if rest, e := asn1.Unmarshal(control, &cert); e != nil || len(rest) != 0 {
		t.Fatalf("invalid control %v", e)
	}
	// Two identical encoded signature algorithm identifiers are required; a mismatch is malformed.
	cert.SigAlg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	der, e := asn1.Marshal(cert)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = x509.ParseCertificate(der); e == nil {
		t.Fatal("standard parser unexpectedly accepted invalid fixture")
	}
	if i, e := Parse(der); e == nil {
		t.Errorf("accepts contradictory signature algorithms: %s", i.SigAlg)
	}
}
func TestPraxisParseTruncation(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := selfSigned(t, key, x509.ECDSAWithSHA256)
	if _, e := Parse(cert); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < len(cert); i++ {
		if _, e := Parse(cert[:i]); e == nil {
			t.Fatalf("certificate prefix %d/%d accepted", i, len(cert))
		}
	}
	t.Logf("%d strict truncations rejected", len(cert))
}
func TestPraxisMalformedKnownKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := selfSigned(t, key, x509.ECDSAWithSHA256)
	var cert certificate
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	cert.TBS.SPKI.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	cert.TBS.SPKI.Algorithm.Parameters = asn1.RawValue{Tag: 5}
	cert.TBS.SPKI.PublicKey = asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24}
	changed, e := asn1.Marshal(cert)
	if e != nil {
		t.Fatal(e)
	}
	if info, e := Parse(changed); e == nil {
		t.Errorf("invalid RSA public key accepted with key type=%s bits=%d", info.KeyType, info.KeyBits)
	}
}
func TestPraxisRejectTrailingCertificateData(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := selfSigned(t, key, x509.ECDSAWithSHA256)
	for i := 0; i < 256; i++ {
		changed := append(append([]byte{}, der...), byte(i))
		if _, e := Parse(changed); e == nil {
			t.Fatalf("accepted trailing octet %d", i)
		}
	}
}
func TestPraxisDirectedCertCorpus(t *testing.T) {
	random := mathrand.New(mathrand.NewSource(4567))
	for i := 0; i < 5000; i++ {
		b := make([]byte, random.Intn(512))
		random.Read(b)
		info, e := Parse(b)
		if e == nil && len(info.SHA256) != 64 {
			t.Fatal("bad identity")
		}
	}
	t.Log("5000 seeded DER inputs; no panic or invalid SHA256 identity when accepted")
}
