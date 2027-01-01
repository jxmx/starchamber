package report

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os"
	"starchamber/internal/sshprobe"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
	"strings"
	"testing"
	"time"
)

func TestPraxisExitCodeMonotone(t *testing.T) {
	for _, profile := range policy.ProfileNames() {
		pol, err := policy.Profile(profile)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range pol.Meta.Severity {
			for _, b := range pol.Meta.Severity {
				r := New(pol, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "TLS", "v1")
				r.Add("a", "a", "", policy.Rating{Status: a})
				old := r.ExitCode()
				r.Add("b", "b", "", policy.Rating{Status: b})
				if r.ExitCode() < old {
					t.Errorf("%s exit code decreased from %d to %d adding %s after %s", profile, old, r.ExitCode(), b, a)
				}
			}
		}
	}
}

func TestPraxisAEADIgnoresUnusedMACs(t *testing.T) {
	p, _ := policy.Profile("cnsa2")
	r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "SSH", "v1")
	r.SSH(&sshprobe.Results{Kex: []string{"mlkem1024-sha384"}, HostKey: []string{"ssh-mldsa-87"}, CiphersC2S: []string{"aes256-gcm@openssh.com"}, CiphersS2C: []string{"aes256-gcm@openssh.com"}, MACsC2S: []string{"hmac-sha2-256"}, MACsS2C: []string{"hmac-sha2-256"}})
	t.Logf("AEAD-only SSH with mandatory advertised MAC lists: %s %d %+v", r.Category, r.ExitCode(), r.Findings)
	// README explicitly says SSH HMACs forbidden, even though MACs do not negotiate when AEAD is selected.
	// This test is an observation, not a normative assertion.
}

func TestPraxisSignatureRatingPermutation(t *testing.T) {
	p, _ := policy.Profile("nist")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	low := mint(t, "P256", p256, x509.ECDSAWithSHA384, nil)
	high := mint(t, "P384", p384, x509.ECDSAWithSHA384, nil)
	var statuses []string
	for _, chains := range [][][][]byte{{{low.der}, {high.der}}, {{high.der}, {low.der}}} {
		r := New(p, now, "fixture", "TLS", "v1")
		r.TLS(&tlsprobe.Results{Versions: []uint16{0x0303}, TLS12SigAlgs: []uint16{0x0503}, CertChains: chains})
		f := find(r, "TLS 1.2 signature schemes", "ecdsa_secp384r1_sha384")
		if f == nil {
			t.Fatal("missing signature finding")
		}
		statuses = append(statuses, f.Category)
	}
	if statuses[0] != statuses[1] {
		t.Errorf("same observed leaves in different order change signature classification: %v", statuses)
	}
}
func TestPraxisForbiddenSticky(t *testing.T) {
	for _, profile := range policy.ProfileNames() {
		p, _ := policy.Profile(profile)
		for _, status := range p.Meta.Severity {
			r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "TLS", "v1")
			r.Add("a", "a", "", policy.Rating{Status: "not_approved"})
			r.Add("b", "b", "", policy.Rating{Status: status})
			if r.ExitCode() != 2 {
				t.Fatalf("%s adding %s changed forbidden exit to %d", profile, status, r.ExitCode())
			}
		}
	}
}

func TestPraxisCustomPolicyCategoryCannotHideForbidden(t *testing.T) {
	raw, err := os.ReadFile("../../policy/cnsa-2.0.toml")
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), `not_approved = "forbidden"`, `not_approved = "permited"`, 1)
	p, err := policy.Load([]byte(changed))
	if err != nil {
		return
	}
	r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "SSH", "v1")
	r.Add("algorithm", "unapproved", "", policy.Rating{Status: "not_approved"})
	if r.ExitCode() != 2 {
		t.Errorf("invalid category yields %q, forbidden status=%q, exit=%d", r.Category, r.Status, r.ExitCode())
	}
}
