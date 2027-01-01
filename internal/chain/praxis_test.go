package chain

import (
	"bytes"
	"crypto/x509"
	"math/rand"
	"testing"
)

func TestPraxisIssuerAmbiguity(t *testing.T) {
	root := issue(t, "same CA", nil)
	wrong := issue(t, "same CA", nil)
	leaf := issue(t, "leaf", root)
	if err := leaf.cert.CheckSignatureFrom(root.cert); err != nil {
		t.Fatal(err)
	}
	if err := leaf.cert.CheckSignatureFrom(wrong.cert); err == nil {
		t.Fatal("wrong issuer verifies")
	}
	for _, sent := range [][][]byte{{leaf.der, root.der, wrong.der}, {leaf.der, wrong.der, root.der}} {
		path, _, errs := Build(sent)
		if len(errs) > 0 || len(path) != 2 {
			t.Fatalf("bad path %v %v", path, errs)
		}
		if !bytes.Equal(path[1].DER, root.der) {
			t.Errorf("selected non-signing cert %s instead of cryptographically verified issuer", path[1].SHA256)
		}
	}
}

func TestPraxisSelfIssuedRollover(t *testing.T) {
	old := issue(t, "stable CA", nil)
	rollover := issue(t, "stable CA", old)
	leaf := issue(t, "leaf", rollover)
	if err := rollover.cert.CheckSignatureFrom(old.cert); err != nil {
		t.Fatal(err)
	}
	if err := rollover.cert.CheckSignatureFrom(rollover.cert); err == nil {
		t.Fatal("rollover is not self-signed")
	}
	path, _, errs := Build([][]byte{leaf.der, rollover.der, old.der})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(path) != 3 {
		t.Errorf("self-issued rollover stopped path at %d, want 3", len(path))
	}
}

func TestPraxisValidChainAllPermutations(t *testing.T) {
	root := issue(t, "root", nil)
	a := issue(t, "a", root)
	b := issue(t, "b", a)
	leaf := issue(t, "leaf", b)
	members := []*testCert{a, b, root}
	combinations := 0
	for i := range members {
		for j := range members {
			for k := range members {
				if i == j || j == k || i == k {
					continue
				}
				sent := [][]byte{leaf.der, members[i].der, members[j].der, members[k].der}
				path, unused, errs := Build(sent)
				if len(errs) != 0 || len(unused) != 0 || len(path) != 4 {
					t.Fatalf("bad path len %d", len(path))
				}
				for j := 0; j < 3; j++ {
					child, _ := x509.ParseCertificate(path[j].DER)
					parent, _ := x509.ParseCertificate(path[j+1].DER)
					if err := child.CheckSignatureFrom(parent); err != nil {
						t.Fatal(err)
					}
				}
				combinations++
			}
		}
	}
	t.Logf("%d distinct tail permutations passed", combinations)
}
func TestPraxisDirectedBundleCorpus(t *testing.T) {
	random := rand.New(rand.NewSource(4567))
	for i := 0; i < 5000; i++ {
		b := make([]byte, random.Intn(512))
		random.Read(b)
		out, e := Decode(b)
		if e == nil && len(out) == 0 {
			t.Fatal("successful empty bundle")
		}
	}
	t.Log("5000 seeded bundle inputs; no panic or successful empty result")
}
