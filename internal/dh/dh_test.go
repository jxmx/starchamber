package dh

import (
	"math/big"
	"testing"
)

// The embedded primes must be safe primes of the stated size.
func TestListedPrimes(t *testing.T) {
	for _, g := range listed {
		p := g.P()
		if p.BitLen() != g.Bits {
			t.Errorf("%s: %d bits, want %d", g.Name, p.BitLen(), g.Bits)
		}
		q := new(big.Int).Rsh(p, 1)
		if !p.ProbablyPrime(1) || !q.ProbablyPrime(1) {
			t.Errorf("%s: not a safe prime", g.Name)
		}
		if got, ok := Lookup(p); !ok || got.Name != g.Name {
			t.Errorf("%s: lookup failed", g.Name)
		}
	}
	if _, ok := Lookup(big.NewInt(23)); ok {
		t.Error("23 is not a listed group")
	}
}
