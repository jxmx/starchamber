package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"starchamber/policy"
)

// PolicyList prints every identifier in the policy for a date, grouped by
// category and by the next scheduled change, colored from good to bad. With
// asJSON it writes {table: {category: [names]}}.
func PolicyList(out io.Writer, pol *policy.Policy, on time.Time, asJSON bool, pal Palette) error {
	w := &errorWriter{out: out}
	tables := pol.Tables()
	paths := make([]string, 0, len(tables))
	for p, t := range tables {
		if len(t) > 0 {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	if asJSON {
		out := map[string]map[string][]string{}
		for _, path := range paths {
			t := tables[path]
			byCat := map[string][]string{}
			for _, name := range t.Names() {
				c := pol.Category(pol.Rate(t[name], on, 0, nil, nil).Status)
				byCat[c] = append(byCat[c], name)
			}
			out[path] = byCat
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"policy": pol.Meta.PolicyID, "evaluated_for": on.Format(time.DateOnly), "tables": out,
			"unlisted": pol.Category(pol.Unlisted().Status),
		})
	}

	type group struct {
		label string
		score float64
		names []string
	}
	fmt.Fprintf(w, "policy %s, evaluated for %s\n", pol.Meta.PolicyID, on.Format(time.DateOnly))
	for _, path := range paths {
		t := tables[path]
		groups := map[string]*group{}
		for _, name := range t.Names() {
			id := t[name]
			rating := pol.Rate(id, on, 0, nil, nil)
			label := pol.Category(rating.Status)
			if rating.Next != nil {
				label += fmt.Sprintf(", %s from %s", pol.Category(rating.Next.Status), rating.Next.From)
			}
			g := groups[label]
			if g == nil {
				g = &group{label: label, score: Score(pol, rating, on)}
				groups[label] = g
			}
			if id.Negotiated != "" || id.Auth != "" || id.CertificateCurve {
				name += "*"
			}
			g.names = append(g.names, name)
		}
		ordered := make([]*group, 0, len(groups))
		for _, g := range groups {
			ordered = append(ordered, g)
		}
		// Good to bad; unrated (negative score) last.
		sort.Slice(ordered, func(i, j int) bool {
			a, b := ordered[i].score, ordered[j].score
			if (a < 0) != (b < 0) {
				return b < 0
			}
			if a != b {
				return a < b
			}
			return ordered[i].label < ordered[j].label
		})
		fmt.Fprintf(w, "\n[%s]\n", path)
		for _, g := range ordered {
			fmt.Fprintf(w, "  %s\n      %s\n", pal.Paint(g.label+":", g.score), strings.Join(g.names, ", "))
		}
	}
	if u := pol.Unlisted(); u.Status != policy.NotCovered {
		fmt.Fprintf(w, "\n%s\n", pal.Paint("Anything not listed: "+pol.Category(u.Status), Score(pol, u, on)))
	}
	fmt.Fprintf(w, "\n* the final rating also depends on what is negotiated (group, prime or certificate)\n")
	if pal.Enabled() {
		fmt.Fprintf(w, "Scale: good %s bad   %s\n", pal.Bar(24), pal.Paint("unrated", -1))
	}
	return w.err
}
