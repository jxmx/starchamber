package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPraxisCNSAExactRSA(t *testing.T) {
	p, err := Profile("cnsa2")
	if err != nil {
		t.Fatal(err)
	}
	on := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"rsa-sign", "rsa-kt"} {
		var bad []int
		for bits := 3000; bits <= 4200; bits++ {
			got, err := p.PrimitiveStatus(name, on, bits)
			if err != nil {
				t.Fatal(err)
			}
			want := "not_approved"
			if bits == 3072 || bits == 4096 {
				want = "transitional"
			}
			if got != want {
				bad = append(bad, bits)
			}
		}
		if len(bad) > 0 {
			t.Errorf("%s: %d nonconforming sizes accepted, min=%d max=%d", name, len(bad), bad[0], bad[len(bad)-1])
		}
	}
}

func TestPraxisScheduleBoundaries(t *testing.T) {
	// Independent oracle uses time comparisons and user-facing schedule description, not cached date strings.
	for _, profile := range ProfileNames() {
		p, err := Profile(profile)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for name, prim := range p.Primitives {
			steps := p.Schedules[prim.Schedule]
			for _, st := range steps {
				if st.Until.IsZero() {
					continue
				}
				for d := -2; d <= 2; d++ {
					on := st.Until.AddDate(0, 0, d)
					want := ""
					for _, s := range steps {
						if s.Until.IsZero() || !on.After(s.Until) {
							want = s.Status
							break
						}
					}
					actual, e := p.PrimitiveStatus(name, on, 0)
					if e != nil || actual != want {
						t.Fatalf("%s/%s %s got=%s err=%v want=%s", profile, name, on, actual, e, want)
					}
					count++
				}
			}
		}
		t.Logf("%s: %d schedule boundary comparisons", profile, count)
	}
}

func TestPraxisDuplicateCodeRejected(t *testing.T) {
	// A table carrying two distinct primitive mappings for the same wire code cannot be unambiguous.
	modified := string(cnsa2Policy) + "\n[tls.groups.praxis_duplicate]\ncode = 514\nuses = ['rsa-sign']\n"
	p, err := Load([]byte(modified))
	if err != nil {
		return
	}
	a, ok := p.TLS.Groups.ByCode(514)
	if !ok {
		t.Fatal("known code 514 missing")
	}
	labels := map[string]bool{a.Name: true}
	for i := 0; i < 500; i++ {
		id, _ := p.TLS.Groups.ByCode(514)
		labels[id.Name] = true
	}
	if len(labels) > 1 {
		t.Errorf("accepted ambiguous duplicate code 514, observed %v", labels)
	} else {
		t.Errorf("accepted duplicate code 514, selected %v", labels)
	}
}

func TestPraxisBadReportCategoriesRejected(t *testing.T) {
	changed := strings.Replace(string(cnsa2Policy), `not_approved = "forbidden"`, `not_approved = "permited"`, 1)
	if changed == string(cnsa2Policy) {
		t.Fatal("fixture mutation did not apply")
	}
	p, err := Load([]byte(changed))
	if err == nil {
		t.Fatalf("silently accepts misspelled category, %q", p.Category("not_approved"))
	}
}

func TestPraxisNegativeBitBoundRejected(t *testing.T) {
	changed := strings.Replace(string(cnsa2Policy), "min_bits = 3072", "min_bits = -1", 1)
	if changed == string(cnsa2Policy) {
		t.Fatal("fixture mutation did not apply")
	}
	p, err := Load([]byte(changed))
	if err == nil {
		t.Fatal(fmt.Errorf("policy accepts negative key size bound, primitive %+v", p.Primitives["ffdh-3072-4096"]))
	}
}
