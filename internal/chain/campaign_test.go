package chain

import (
	"bytes"
	"encoding/pem"
	"testing"
)

func TestCampaignChainRepresentations(t *testing.T) {
	root := issue(t, "campaign root", nil)
	inter := issue(t, "campaign inter", root)
	leaf := issue(t, "campaign leaf", inter)
	stray := issue(t, "campaign stray", nil)
	for _, c := range []*testCert{root, inter, leaf, stray} {
		for _, data := range [][]byte{c.der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}), p7c(t, c.der)} {
			got, e := Decode(data)
			if e != nil || len(got) != 1 || !bytes.Equal(got[0], c.der) {
				t.Fatalf("format not conserved: %v", e)
			}
		}
	}
	tails := [][]byte{root.der, inter.der, stray.der}
	n := 0
	var perm func(int)
	perm = func(i int) {
		if i == len(tails) {
			sent := append([][]byte{leaf.der}, tails...)
			path, unused, errs := Build(sent)
			if len(errs) > 0 || len(path) != 3 || len(unused) != 1 {
				t.Fatal("path not conserved")
			}
			if !bytes.Equal(path[1].DER, inter.der) || !bytes.Equal(path[2].DER, root.der) {
				t.Fatal("wrong order")
			}
			for j := 0; j < 2; j++ {
				if e := []*testCert{leaf, inter}[j].cert.CheckSignatureFrom([]*testCert{inter, root}[j].cert); e != nil {
					t.Fatal(e)
				}
			}
			n++
			return
		}
		for j := i; j < len(tails); j++ {
			tails[i], tails[j] = tails[j], tails[i]
			perm(i + 1)
			tails[i], tails[j] = tails[j], tails[i]
		}
	}
	perm(0)
	t.Logf("12 DER/PEM/PKCS7 controls and %d certificate bag permutations", n)
}
