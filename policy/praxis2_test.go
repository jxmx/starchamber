package policy

import (
	"strings"
	"testing"
	"time"
)

func TestPraxis2NegativeBoundChangesPolicy(t *testing.T) {
	original, e := Profile("cnsa2")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	control, e := original.PrimitiveStatus("ffdh-3072-4096", now, 2048)
	if e != nil || control != "not_approved" {
		t.Fatalf("known control: %s %v", control, e)
	}
	edited := strings.Replace(string(cnsa2Policy), "min_bits = 3072", "min_bits = -1", 1)
	p, e := Load([]byte(edited))
	if e != nil {
		return
	}
	changed, e := p.PrimitiveStatus("ffdh-3072-4096", now, 2048)
	if e != nil {
		t.Fatal(e)
	}
	if changed != control {
		t.Errorf("invalid negative bound admitted, 2048-bit group category %s→%s", control, changed)
	}
}
