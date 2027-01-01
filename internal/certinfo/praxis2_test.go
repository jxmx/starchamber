package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"
)

func TestPraxis2SignatureMismatchControl(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	original := selfSigned(t, k, x509.ECDSAWithSHA384)
	var c certificate
	if tail, e := asn1.Unmarshal(original, &c); e != nil || len(tail) != 0 {
		t.Fatal(e)
	}
	preserved, e := asn1.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := x509.ParseCertificate(preserved); e != nil {
		t.Fatalf("unmutated reserialization invalid: %v", e)
	}
	if _, e := Parse(preserved); e != nil {
		t.Fatalf("control parse: %v", e)
	}
	c.SigAlg.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	mismatch, e := asn1.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := x509.ParseCertificate(mismatch); e == nil || !strings.Contains(e.Error(), "signature algorithm identifiers") {
		t.Fatalf("oracle did not specifically reject signature mismatch: %v", e)
	}
	if info, e := Parse(mismatch); e == nil {
		t.Errorf("independently confirmed signature mismatch accepted, outer label=%s", info.SigAlg)
	}
}
