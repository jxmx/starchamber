package certinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"testing"
)

func TestCampaignCertificateMetadata(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		key, e := ecdsa.GenerateKey(curve, rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		for _, sig := range []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512} {
			der := selfSigned(t, key, sig)
			oracle, e := x509.ParseCertificate(der)
			if e != nil {
				t.Fatal(e)
			}
			got, e := Parse(der)
			if e != nil {
				t.Fatal(e)
			}
			if got.KeyType != "ECDSA" || got.Curve != curve.Params().Name || got.Subject != oracle.Subject.String() || got.Issuer != oracle.Issuer.String() || got.SHA256 != fmt.Sprintf("%x", sha256.Sum256(der)) {
				t.Fatalf("metadata mismatch %+v", got)
			}
			for cut := 0; cut < len(der); cut++ {
				if _, e := Parse(der[:cut]); e == nil {
					t.Fatalf("prefix %d/%d accepted", cut, len(der))
				}
			}
		}
	}
	t.Log("9 curve/signature combinations and every DER truncation")
}
