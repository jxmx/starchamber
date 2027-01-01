package main

import (
	"math/rand"
	"slices"
	"starchamber/policy"
	"testing"
)

func TestCampaign2MergeModel(t *testing.T) {
	rng := rand.New(rand.NewSource(91517))
	for n := 0; n < 2000; n++ {
		var a, b []uint16
		for i := 0; i < 8; i++ {
			if rng.Intn(2) == 1 {
				a = append(a, uint16(i))
			}
			if rng.Intn(2) == 1 {
				b = append(b, uint16(i))
			}
		}
		want := slices.Clone(a)
		set := map[uint16]bool{}
		for _, x := range a {
			set[x] = true
		}
		for _, x := range b {
			if !set[x] {
				want = append(want, x)
				set[x] = true
			}
		}
		if got := merge(a, b); !slices.Equal(got, want) {
			t.Fatalf("seed 91517 trial %d a=%v b=%v got=%v want=%v", n, a, b, got, want)
		}
	}
	t.Log("2000 seeded stable code unions; seed 91517")
}
func TestCampaign2CodeFiltering(t *testing.T) {
	tab := policy.Table{"a": {Code: -1}, "b": {Code: 0}, "c": {Code: 1}, "d": {Code: 65535}, "e": {Code: 65536}}
	if got := codes(tab); !slices.Equal(got, []uint16{1, 65535}) {
		t.Fatalf("numeric domain filter %v", got)
	}
}
