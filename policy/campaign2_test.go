package policy

import (
	"sort"
	"testing"
	"time"
)

func TestCampaign2NextChangeMinimality(t *testing.T) {
	count := 0
	for _, profile := range ProfileNames() {
		p, _ := Profile(profile)
		rank := map[string]int{}
		for i, s := range p.Meta.Severity {
			rank[s] = i
		}
		model := func(id Ident, on time.Time) string {
			want := Acceptable
			for _, u := range id.Uses {
				pr := p.Primitives[u]
				st := ""
				if id.Bits > 0 && pr.MinBits > 0 && id.Bits < pr.MinBits {
					st = pr.BelowMin
				} else if id.Bits > 0 && pr.MaxBits > 0 && id.Bits > pr.MaxBits {
					st = pr.AboveMax
				} else {
					for _, step := range p.Schedules[pr.Schedule] {
						if step.Until.IsZero() || !on.After(step.Until) {
							st = step.Status
							break
						}
					}
				}
				if rank[st] > rank[want] {
					want = st
				}
			}
			return want
		}
		var paths []string
		for path := range p.Tables() {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		for _, path := range paths {
			table := p.Tables()[path]
			for _, name := range table.Names() {
				id := table[name]
				for _, d := range []string{"2027-01-01", "2027-12-31", "2028-01-01", "2028-12-31", "2030-12-31", "2031-12-31", "2032-12-31", "2040-01-01"} {
					on, _ := time.Parse(time.DateOnly, d)
					current := model(id, on)
					nextDate, nextStatus := "", ""
					for year := 2027; year <= 2040; year++ {
						date := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)
						if date.After(on) {
							status := model(id, date)
							if status != current {
								nextDate, nextStatus = date.Format(time.DateOnly), status
								break
							}
						}
					}
					got := p.Rate(id, on, 0, nil, nil)
					if got.Status != current {
						t.Fatal("current status oracle mismatch")
					}
					if nextDate == "" {
						if got.Next != nil {
							t.Fatalf("%s %s unexpected next %+v", profile, name, got.Next)
						}
					} else if got.Next == nil || got.Next.From != nextDate || got.Next.Status != nextStatus {
						t.Fatalf("%s %s on %s got %+v want %s/%s", profile, name, d, got.Next, nextDate, nextStatus)
					}
					count++
				}
			}
		}
	}
	t.Logf("%d identifier/date next-change controls; year-boundary domain 2027–2040", count)
}
