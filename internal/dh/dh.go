// Package dh identifies finite-field Diffie-Hellman primes as one of the
// safe-prime groups SP 800-56A lists (RFC 3526 MODP and RFC 7919 ffdhe).
package dh

import (
	"math/big"
	"sync"
)

// Group is a listed safe-prime group. All listed groups use generator 2.
type Group struct {
	Name        string
	Description string
	Bits        int
	PHex        string
}

// P returns the group's prime.
func (g Group) P() *big.Int {
	p, ok := new(big.Int).SetString(g.PHex, 16)
	if !ok {
		panic("dh: bad prime for " + g.Name)
	}
	return p
}

var (
	once   sync.Once
	byHex  map[string]Group
	byName map[string]Group
)

func index() {
	byHex = make(map[string]Group, len(listed))
	byName = make(map[string]Group, len(listed))
	for _, g := range listed {
		byHex[g.P().Text(16)] = g
		byName[g.Name] = g
	}
}

// Lookup reports whether p is a listed group's prime.
func Lookup(p *big.Int) (Group, bool) {
	once.Do(index)
	g, ok := byHex[p.Text(16)]
	return g, ok
}

// ByName returns a listed group by name, e.g. "modp_2048" or "ffdhe3072".
func ByName(name string) (Group, bool) {
	once.Do(index)
	g, ok := byName[name]
	return g, ok
}
