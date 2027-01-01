package policy

import (
	"math/rand"
	"slices"
	"testing"
	"time"
)

func campaignOracle(p *Policy, u string, on time.Time, bits int) string {
	pr, ok := p.Primitives[u]
	if !ok {
		return p.Unlisted().Status
	}
	if bits > 0 && pr.MinBits > 0 && bits < pr.MinBits {
		return pr.BelowMin
	}
	if bits > 0 && pr.MaxBits > 0 && bits > pr.MaxBits {
		return pr.AboveMax
	}
	for _, s := range p.Schedules[pr.Schedule] {
		if s.Until.IsZero() || on.Format(time.DateOnly) <= s.Until.Format(time.DateOnly) {
			return s.Status
		}
	}
	panic("unbounded schedule missing")
}
func TestCampaignPolicyModel(t *testing.T) {
	n := 0
	rng := rand.New(rand.NewSource(72931))
	for _, profile := range ProfileNames() {
		p, e := Profile(profile)
		if e != nil {
			t.Fatal(e)
		}
		rank := map[string]int{}
		for i, s := range p.Meta.Severity {
			rank[s] = i
		}
		for path, table := range p.Tables() {
			for _, name := range table.Names() {
				id := table[name]
				for trial := 0; trial < 30; trial++ {
					on := time.Date(2026+rng.Intn(10), time.Month(1+rng.Intn(12)), 1+rng.Intn(28), 0, 0, 0, 0, time.UTC)
					bits := []int{0, 1, 1024, 2047, 2048, 3071, 3072, 4096, 4097, 8192}[trial%10]
					effective := bits
					if bits == 0 {
						effective = id.Bits
					}
					want := Acceptable
					for _, u := range id.Uses {
						s := campaignOracle(p, u, on, effective)
						if rank[s] > rank[want] {
							want = s
						}
					}
					got := p.Rate(id, on, bits, nil, nil)
					if got.Status != want {
						t.Fatalf("%s %s %s %s bits=%d got=%s want=%s", profile, path, name, on, bits, got.Status, want)
					}
					if len(got.Components) != len(id.Uses) {
						t.Fatal("component loss")
					}
					for i, c := range got.Components {
						if c.Primitive != id.Uses[i] || c.Status != campaignOracle(p, c.Primitive, on, effective) {
							t.Fatal("component mismatch")
						}
					}
					// Rating must not mutate its identifier or caller-owned slices.
					before := slices.Clone(id.Uses)
					p.Rate(id, on, bits, []string{"campaign-unlisted"}, map[string][]string{})
					if !slices.Equal(before, id.Uses) {
						t.Fatal("mutated input")
					}
					n++
				}
			}
		}
	}
	t.Logf("%d seeded table/date/size model checks; seed 72931", n)
}
func TestCampaignSeverityAlgebra(t *testing.T) {
	n := 0
	for _, profile := range ProfileNames() {
		p, _ := Profile(profile)
		for _, a := range p.Meta.Severity {
			if p.Worse(a, a) != a {
				t.Fatal("not idempotent")
			}
			for _, b := range p.Meta.Severity {
				if p.Worse(a, b) != p.Worse(b, a) {
					t.Fatal("not commutative")
				}
				for _, c := range p.Meta.Severity {
					if p.Worse(p.Worse(a, b), c) != p.Worse(a, p.Worse(b, c)) {
						t.Fatal("not associative")
					}
					n++
				}
			}
		}
	}
	t.Logf("%d triples", n)
}

func TestCampaignCodeIdentity(t *testing.T) {
	n := 0
	for _, profile := range ProfileNames() {
		p, _ := Profile(profile)
		for _, table := range p.Tables() {
			for _, name := range table.Names() {
				id := table[name]
				if id.Code == 0 {
					continue
				}
				got, ok := table.ByCode(id.Code)
				if !ok || got.Name != name {
					t.Fatalf("%s code %d got %s want %s", profile, id.Code, got.Name, name)
				}
				n++
			}
		}
	}
	t.Logf("%d nonzero numeric identifier identities", n)
}
