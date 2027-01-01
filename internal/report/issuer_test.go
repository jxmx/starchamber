package report

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"

	"starchamber/internal/sshprobe"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

var reviewDate = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// allowWeakRSA lets the test create RSA keys that crypto/rsa refuses by default.
func allowWeakRSA(t *testing.T) (restore func()) {
	t.Helper()
	old, set := os.LookupEnv("GODEBUG")
	os.Setenv("GODEBUG", "rsa1024min=0")
	return func() {
		if set {
			os.Setenv("GODEBUG", old)
		} else {
			os.Unsetenv("GODEBUG")
		}
	}
}

// crypto/rsa refuses to verify with keys under 1024 bits. That must not hide
// the weak issuer from the report.
func TestWeakRSAIssuerIsRated(t *testing.T) {
	restore := allowWeakRSA(t)
	defer restore()
	caKey, err := rsa.GenerateKey(rand.Reader, 768)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ca := mint(t, "weak root", caKey, x509.SHA256WithRSA, nil)
	leaf := mint(t, "leaf", leafKey, x509.SHA256WithRSA, ca)
	restore()

	p, _ := policy.Profile("nist")
	r := New(p, reviewDate, "fixture", "TLS", "v1")
	r.TLS(&tlsprobe.Results{Versions: []uint16{tlsprobe.VersionTLS13}, CertChains: [][][]byte{{leaf.der, ca.der}}})
	if f := find(r, "Certificates", "root key RSA 768"); f == nil || f.Category != "forbidden" {
		t.Errorf("weak root key: %+v", f)
	}
	f := find(r, "Certificates", "leaf signature sha256WithRSAEncryption")
	if f == nil || f.Category != "forbidden" || !strings.Contains(f.Detail, "not verified") {
		t.Errorf("signature by the weak key: %+v", f)
	}
}

// Signatures this Go version cannot check, such as ML-DSA, still have a known
// issuer: the chain is rated, and a self-issued root is still a root.
func TestUnverifiableSignatureKeepsIssuer(t *testing.T) {
	// Replace ecdsa-with-SHA384 by an unassigned OID of the same length.
	known := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03}
	other := append(bytes.Clone(known[:9]), 0x09)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	root := mint(t, "root", rootKey, x509.ECDSAWithSHA384, nil)
	leaf := mint(t, "leaf", leafKey, x509.ECDSAWithSHA384, root)
	rootDER, leafDER := bytes.ReplaceAll(root.der, known, other), bytes.ReplaceAll(leaf.der, known, other)

	p, _ := policy.Profile("nist")
	r := New(p, reviewDate, "fixture", "TLS", "v1")
	r.TLS(&tlsprobe.Results{Versions: []uint16{tlsprobe.VersionTLS13}, CertChains: [][][]byte{{leafDER, rootDER}}})
	if find(r, "Certificates", "root key ECDSA P-384") == nil {
		t.Errorf("self-issued root not recognized: %+v", r.Findings)
	}
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Name, "leaf signature") && !strings.Contains(f.Detail, "signed by CN=root") {
			t.Errorf("issuer lost: %+v", f)
		}
	}
	for _, n := range r.Notes {
		if strings.Contains(n, "the chain ends at") {
			t.Errorf("complete chain reported as incomplete: %s", n)
		}
	}
}

func TestSameKeyObservationsRatedOnce(t *testing.T) {
	p, _ := policy.Profile("nist")
	a, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	la, lb := mint(t, "a", a, x509.ECDSAWithSHA384, nil), mint(t, "b", b, x509.ECDSAWithSHA384, nil)
	r := New(p, reviewDate, "fixture", "TLS", "v1")
	r.TLS(&tlsprobe.Results{
		Versions: []uint16{tlsprobe.VersionTLS12}, TLS12SigAlgs: []uint16{0x0503},
		SignatureObservations: []tlsprobe.SignatureObservation{
			{Version: tlsprobe.VersionTLS12, Scheme: 0x0503, Leaf: la.der},
			{Version: tlsprobe.VersionTLS12, Scheme: 0x0503, Leaf: lb.der},
		},
		CertChains: [][][]byte{{la.der}, {lb.der}},
	})
	n := 0
	for _, f := range r.Findings {
		if f.Section == "TLS 1.2 signature schemes" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d identical signature findings, want 1", n)
	}
}

// Each caIssuers URL is fetched once per report, however many chains name it.
func TestIssuerFetchedOnce(t *testing.T) {
	root, inter, leaf := testChain(t)
	p, _ := policy.Profile("nist")
	r := New(p, reviewDate, "fixture", "TLS", "v1")
	calls := map[string]int{}
	r.FetchIssuers = func(url string) ([][]byte, error) {
		calls[url]++
		return [][]byte{map[string][]byte{"http://ca.test/root.crt": root.der, "http://ca.test/inter.crt": inter.der}[url]}, nil
	}
	r.TLS(&tlsprobe.Results{Versions: []uint16{tlsprobe.VersionTLS13}, CertChains: [][][]byte{{leaf.der}, {leaf.der, inter.der}}})
	if len(calls) != 2 || calls["http://ca.test/root.crt"] != 1 || calls["http://ca.test/inter.crt"] != 1 {
		t.Errorf("fetches: %v", calls)
	}
}

// Bidirectional overrides and raw C1 bytes can disguise a report line too.
func TestInvisibleTextEscaped(t *testing.T) {
	p, _ := policy.Default()
	r := New(p, reviewDate, "fixture", "SSH", "v1")
	r.SSH(&sshprobe.Results{Banner: "SSH-2.0-a\u202eb\u2028c\x9b2Jd 東京"})
	var out bytes.Buffer
	if err := r.WriteText(&out, false, NoColor); err != nil {
		t.Fatal(err)
	}
	if want := `SSH-2.0-a\u202eb\u2028c\x9b2Jd 東京`; !strings.Contains(out.String(), want) {
		t.Errorf("want %q in %q", want, out.String())
	}
}
