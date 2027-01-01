package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"starchamber/policy"
	"testing"
	"time"
)

func TestCampaignReportHistory(t *testing.T) {
	n := 0
	for _, profile := range policy.ProfileNames() {
		p, _ := policy.Profile(profile)
		var visit func([]string, int)
		visit = func(h []string, depth int) {
			r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "TLS", "v1")
			observed := map[string]bool{policy.Acceptable: true}
			for i, s := range h {
				r.Add("history", s, "", policy.Rating{Status: s})
				observed[s] = true
				if !observed[r.Status] || r.Category != p.Category(r.Status) || len(r.Findings) != i+1 || r.Findings[i].Status != s {
					t.Fatalf("history %v state %+v", h, r)
				}
			}
			var b bytes.Buffer
			if e := r.WriteJSON(&b); e != nil {
				t.Fatal(e)
			}
			var decoded Report
			if e := json.Unmarshal(b.Bytes(), &decoded); e != nil {
				t.Fatal(e)
			}
			if decoded.Target != "fixture" || decoded.Version != "v1" || decoded.Protocol != "TLS" || decoded.Date != "2027-01-01" || decoded.Status != r.Status || !reflect.DeepEqual(decoded.Findings, r.Findings) {
				t.Fatal("JSON state loss")
			}
			n++
			if depth == 0 {
				return
			}
			for _, s := range p.Meta.Severity {
				visit(append(append([]string{}, h...), s), depth-1)
			}
		}
		visit(nil, 4)
	}
	t.Logf("%d histories through length 4, after-each-step and delayed JSON observations", n)
}
func TestCampaignExitHistoryContract(t *testing.T) {
	for _, profile := range policy.ProfileNames() {
		p, _ := policy.Profile(profile)
		for _, a := range p.Meta.Severity {
			for _, b := range p.Meta.Severity {
				r := New(p, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), "fixture", "TLS", "v1")
				want := 0
				for _, s := range []string{a, b} {
					r.Add("history", s, "", policy.Rating{Status: s})
					switch p.Category(s) {
					case "deprecated":
						if want < 1 {
							want = 1
						}
					case "forbidden":
						want = 2
					}
				}
				if r.ExitCode() != want {
					t.Errorf("%s history [%s,%s]: got %d want %d", profile, a, b, r.ExitCode(), want)
				}
			}
		}
	}
}
