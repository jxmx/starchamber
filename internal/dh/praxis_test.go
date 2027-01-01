package dh

import (
	"math/big"
	"testing"
)

func TestPraxisKnownPrimeAndNeighbor(t *testing.T) {
	for _, g := range listed {
		x := g.P()
		byN, ok := ByName(g.Name)
		if !ok || byN.P().Cmp(x) != 0 || x.BitLen() != g.Bits {
			t.Fatalf("group mismatch %s", g.Name)
		}
		if got, ok := Lookup(x); !ok || got.Name != g.Name {
			t.Fatalf("known %s not recognized", g.Name)
		}
		for _, d := range []int64{-2, -1, 1, 2} {
			near := new(big.Int).Add(x, big.NewInt(d))
			if _, ok := Lookup(near); ok {
				t.Fatalf("neighbor classified as known group %s %+d", g.Name, d)
			}
		}
		x.SetInt64(0)
		if g.P().BitLen() != g.Bits {
			t.Fatalf("group mutation leaked %s", g.Name)
		}
	}
	t.Logf("%d listed groups and %d unlisted neighbors", len(listed), 4*len(listed))
}
func TestPraxisNilLookup(t *testing.T) {
	// Prior hypothesis that nil would panic: Go big.Int.Text returns "<nil>"; verify actual contract.
	if _, ok := Lookup(nil); ok {
		t.Fatal("nil identified as prime")
	}
}
