package report

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"

	"starchamber/internal/sshprobe"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

func TestPraxis2SuiteNextChanges(t *testing.T) {
	// Every published Next must identify the first date on which the overall status changes.
	// The independent model enumerates all schedule boundaries and observes each fresh report.
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	for _, profile := range policy.ProfileNames() {
		p, err := policy.Profile(profile)
		if err != nil {
			t.Fatal(err)
		}
		var dates []string
		for _, schedule := range p.Schedules {
			for _, step := range schedule {
				if !step.Until.IsZero() {
					d := step.Until.AddDate(0, 0, 1).Format(time.DateOnly)
					if d > now.Format(time.DateOnly) && !slices.Contains(dates, d) {
						dates = append(dates, d)
					}
				}
			}
		}
		slices.Sort(dates)
		names := []string{}
		for _, name := range tlsprobe.CipherSuiteNames {
			if strings.Contains(name, "_WITH_") {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		failures := 0
		for _, name := range names {
			render := func(on time.Time) Finding {
				r := New(p, on, "fixture", "TLS", "v1")
				r.tls12Suite(name)
				return r.Findings[0]
			}
			current := render(now)
			var actual *policy.Change
			for _, day := range dates {
				date, _ := time.Parse(time.DateOnly, day)
				later := render(date)
				if later.Status != current.Status {
					actual = &policy.Change{Status: later.Status, From: day}
					break
				}
			}
			if (current.Next == nil) != (actual == nil) || current.Next != nil && actual != nil && *current.Next != *actual {
				failures++
				if failures <= 5 {
					t.Errorf("%s/%s current=%s announced=%+v actual=%+v", profile, name, current.Status, current.Next, actual)
				}
			}
		}
		t.Logf("%s: %d known legacy suite names, %d distinct dates, %d inconsistent Next observations", profile, len(names), len(dates), failures)
	}
}

func TestPraxis2ResolvedIssuerOrder(t *testing.T) {
	// A later probe can provide the missing real signing cert for an earlier observed leaf.
	// Report from the final observations should not preserve a less-supported attribution.
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	p, _ := policy.Profile("cnsa2")
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ca := mint(t, "ca", caKey, x509.ECDSAWithSHA384, nil)
	leaf := mint(t, "leaf", leafKey, x509.ECDSAWithSHA384, ca)
	if err := leaf.cert.CheckSignatureFrom(ca.cert); err != nil {
		t.Fatal(err)
	}
	for i, chains := range [][][][]byte{{{leaf.der}, {leaf.der, ca.der}}, {{leaf.der, ca.der}, {leaf.der}}} {
		r := New(p, now, "fixture", "TLS", "v1")
		r.TLS(&tlsprobe.Results{Versions: []uint16{0x0304}, CertChains: chains})
		finding := find(r, "Certificates", "leaf signature ecdsa-with-SHA384")
		if finding == nil {
			t.Fatal("missing leaf signature")
		}
		if finding.Category != "forbidden" || !strings.Contains(finding.Detail, "ECDSA P-256") {
			t.Errorf("ordering %d: category=%s details=%s; observed signing P-256 issuer", i, finding.Category, finding.Detail)
		}
	}
}

func TestPraxis2UnknownRSACertSizeNotRatedAsKnownPermitted(t *testing.T) {
	p, _ := policy.Profile("nist")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := New(p, now, "fixture", "SSH", "v1")
	r.SSH(&sshprobe.Results{HostKey: []string{"rsa-sha2-512-cert-v01@openssh.com"}})
	f := find(r, "Host key algorithms", "rsa-sha2-512-cert-v01@openssh.com")
	if f == nil {
		t.Fatal("missing finding")
	}
	if f.Category == "permitted" && !strings.Contains(f.Detail, "unknown") {
		t.Errorf("unmeasured RSA certificate key reported permitted with no qualifying detail: %+v", f)
	}
}
