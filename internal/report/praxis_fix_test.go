package report

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"starchamber/internal/sshprobe"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

func TestPraxisFixActionableComponentsAndUnknownFinding(t *testing.T) {
	p, _ := policy.Profile("nist")
	r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "TLS", "v1")
	r.Add("x", "a", "", policy.Rating{Status: policy.NotCovered, Components: []policy.Component{{Primitive: "known component", Status: "deprecated"}, {Primitive: "unknown component", Status: policy.NotCovered}}})
	if r.ExitCode() != 1 || r.Category != "deprecated" || r.Findings[0].Category != "unrated" {
		t.Fatalf("coverage and actionable severity conflated: %+v", r)
	}
}
func TestPraxisFixSignatureAssociation(t *testing.T) {
	p, _ := policy.Profile("nist")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	low := mint(t, "low", a, x509.ECDSAWithSHA384, nil)
	high := mint(t, "high", b, x509.ECDSAWithSHA384, nil)
	for _, chains := range [][][][]byte{{{low.der}, {high.der}}, {{high.der}, {low.der}}} {
		for _, observation := range []struct {
			leaf            []byte
			category, curve string
		}{{low.der, "deprecated", "P-256"}, {high.der, "permitted", "P-384"}} {
			r := New(p, now, "fixture", "TLS", "v1")
			r.TLS(&tlsprobe.Results{
				Versions:              []uint16{tlsprobe.VersionTLS12},
				TLS12SigAlgs:          []uint16{0x0503},
				SignatureObservations: []tlsprobe.SignatureObservation{{Version: tlsprobe.VersionTLS12, Scheme: 0x0503, Leaf: observation.leaf}},
				CertChains:            chains,
			})
			f := find(r, "TLS 1.2 signature schemes", "ecdsa_secp384r1_sha384")
			if f == nil || f.Category != observation.category || !strings.Contains(f.Detail, observation.curve) {
				t.Fatalf("unassociated certificate used: %+v", f)
			}
		}
	}
}
func TestPraxisFixGEXEvidenceByMethod(t *testing.T) {
	p, _ := policy.Profile("nist")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := New(p, now, "fixture", "SSH", "v1")
	const sha256 = "diffie-hellman-group-exchange-sha256"
	const sha1 = "diffie-hellman-group-exchange-sha1"
	res := &sshprobe.Results{Kex: []string{sha256, sha1}, GEXPrimes: []sshprobe.GEXPrime{
		{Method: sha256, Requested: 2048, Bits: 2048, Listed: "modp_2048"},
		{Method: sha1, Requested: 2048, Bits: 1024},
	}}
	r.SSH(res)
	if f := find(r, "Key exchange", sha256); f == nil || f.Category != "permitted" {
		t.Fatalf("sha256 evidence: %+v", f)
	}
	if f := find(r, "Key exchange", sha1); f == nil || f.Category != "forbidden" || !strings.Contains(f.Detail, "unlisted") {
		t.Fatalf("sha1 evidence: %+v", f)
	}
}
