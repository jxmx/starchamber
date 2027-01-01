package policy

import (
	"strings"
	"testing"
	"time"
)

func TestPraxisFixDiscretePolicyBounds(t *testing.T) {
	p, e := Profile("cnsa2")
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"rsa-sign", "rsa-kt", "ffdh-3072-4096"} {
		for bits := 3072; bits <= 4096; bits++ {
			got, e := p.PrimitiveStatus(name, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), bits)
			want := "not_approved"
			if bits == 3072 || bits == 4096 {
				want = "transitional"
			}
			if got != want || e != nil {
				t.Fatalf("%s %d: %s %v", name, bits, got, e)
			}
		}
	}
	for _, c := range []string{"[3072, 3072]", "[0, 4096]", "[3071, 4096]"} {
		bad := strings.Replace(string(cnsa2Policy), "[3072, 4096]", c, 1)
		if _, e := Load([]byte(bad)); e == nil {
			t.Fatalf("accepted invalid allowed bits %s", c)
		}
	}
}
