package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestPraxisFixUnsupportedAlgorithmMetadataPreserved(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := selfSigned(t, key, x509.ECDSAWithSHA256)
	var c certificate
	if _, e := asn1.Unmarshal(der, &c); e != nil {
		t.Fatal(e)
	}
	// Synthetic unrecognized algorithm metadata, never claimed to be a valid signature.
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	c.TBS.SigAlg.Algorithm = unknown
	c.SigAlg.Algorithm = unknown
	changed, e := asn1.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	got, e := Parse(changed)
	if e != nil || got.SigAlg != "OID "+unknown.String() {
		t.Fatalf("unsupported metadata lost: %+v %v", got, e)
	}
}
