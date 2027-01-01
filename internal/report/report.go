// Package report rates probe results against the policy and prints them.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"starchamber/internal/chain"
	"starchamber/policy"
)

// Finding is one rated item.
type Finding struct {
	Section    string             `json:"section"`
	Name       string             `json:"name"`
	Detail     string             `json:"detail,omitempty"`
	Status     string             `json:"status"`
	Category   string             `json:"category"`
	Score      *float64           `json:"score,omitempty"` // 0 good .. 1 bad; absent if unrated
	Next       *policy.Change     `json:"next_change,omitempty"`
	Components []policy.Component `json:"components,omitempty"`
	Unlisted   bool               `json:"unlisted,omitempty"` // the policy does not name it
}

func (f *Finding) score() float64 {
	if f.Score == nil {
		return -1
	}
	return *f.Score
}

// Report is the result for one target.
type Report struct {
	Target   string    `json:"target"`
	Protocol string    `json:"protocol"`
	Date     string    `json:"evaluated_for"`
	Policy   string    `json:"policy"`
	Version  string    `json:"starchamber_version,omitempty"`
	Status   string    `json:"status"`
	Category string    `json:"category"`
	Findings []Finding `json:"findings"`
	Notes    []string  `json:"notes,omitempty"`
	Data     any       `json:"probe_data,omitempty"`

	// FetchIssuers, when set, fetches certificates the server did not send
	// from their caIssuers URLs, to rate the chain up to the root.
	FetchIssuers chain.Fetcher `json:"-"`

	pol *policy.Policy
	on  time.Time
}

// New starts a report. version is the program's version, recorded in JSON.
func New(pol *policy.Policy, on time.Time, target, protocol, version string) *Report {
	return &Report{
		Target: target, Protocol: protocol, Date: on.Format(time.DateOnly),
		Policy: pol.Meta.PolicyID, Version: version, Status: policy.Acceptable,
		Category: pol.Category(policy.Acceptable), pol: pol, on: on,
	}
}

// Add records a finding from a rating.
func (r *Report) Add(section, name, detail string, rating policy.Rating) {
	f := Finding{
		Section: section, Name: name, Detail: detail,
		Status: rating.Status, Category: r.pol.Category(rating.Status),
		Next: rating.Next, Components: rating.Components,
	}
	if sc := Score(r.pol, rating, r.on); sc >= 0 {
		f.Score = &sc
	}
	r.Findings = append(r.Findings, f)
	r.Status = r.reportWorse(r.Status, rating.Status)
	for _, c := range rating.Components {
		r.Status = r.reportWorse(r.Status, c.Status)
	}
	r.Category = r.pol.Category(r.Status)
}

// reportWorse preserves actionable failures independently of the policy
// display ordering. An unrated observation must not erase a deprecated one.
func (r *Report) reportWorse(a, b string) string {
	rank := func(status string) int {
		switch r.pol.Category(status) {
		case "forbidden":
			return 3
		case "deprecated":
			return 2
		case "unrated":
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	if rank(a) > rank(b) {
		return a
	}
	return r.pol.Worse(a, b)
}

// AddUnlisted records an identifier the policy does not list.
func (r *Report) AddUnlisted(section, name, detail string) {
	r.Add(section, name, detail, r.pol.Unlisted())
	r.Findings[len(r.Findings)-1].Unlisted = true
}

// Rate looks an identifier up in a table and records the finding. A missing
// identifier is recorded as not covered.
func (r *Report) Rate(section string, table policy.Table, name, detail string, bits int, extra []string, subst map[string][]string) {
	r.RateAs(section, name, table, name, detail, bits, extra, subst)
}

// RateAs is Rate with a display name that differs from the table key.
func (r *Report) RateAs(section, display string, table policy.Table, key, detail string, bits int, extra []string, subst map[string][]string) {
	id, ok := table[key]
	if !ok {
		r.AddUnlisted(section, display, detail)
		return
	}
	if detail == "" {
		detail = id.Note
	}
	r.Add(section, display, detail, r.pol.Rate(id, r.on, bits, extra, subst))
}

// Note adds a free-text note.
func (r *Report) Note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// ExitCode: 0 nothing worse than permitted (or unrated), 1 deprecated, 2 forbidden.
func (r *Report) ExitCode() int {
	switch r.Category {
	case "forbidden":
		return 2
	case "deprecated":
		return 1
	}
	return 0
}

// errorWriter retains the first output error while keeping the rendering code simple.
type errorWriter struct {
	out io.Writer
	err error
}

func (w *errorWriter) Write(b []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, e := w.out.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	w.err = e
	return n, e
}

// WriteJSON writes the report as JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// displayText makes characters a terminal would act on or hide (controls,
// bidirectional overrides, invalid UTF-8) visible, because servers choose much
// of the text in a report. The stored evidence and JSON keep the original.
func displayText(s string) string {
	var out strings.Builder
	for len(s) > 0 {
		r, n := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&out, "\\x%02x", s[0])
		case unicode.IsPrint(r):
			out.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&out, "\\x%02x", r)
		case r < 0x10000:
			fmt.Fprintf(&out, "\\u%04x", r)
		default:
			fmt.Fprintf(&out, "\\U%08x", r)
		}
		s = s[n:]
	}
	return out.String()
}

// WriteText writes a human-readable report. verbose adds every component.
func (r *Report) WriteText(out io.Writer, verbose bool, pal Palette) error {
	w := &errorWriter{out: out}
	fmt.Fprintf(w, "%s %s\npolicy %s, evaluated for %s", displayText(r.Protocol), displayText(r.Target), displayText(r.Policy), displayText(r.Date))
	if r.Version != "" {
		fmt.Fprintf(w, ", starchamber %s", displayText(r.Version))
	}
	fmt.Fprintln(w)
	section := ""
	counts := map[string]int{}
	worst := -1.0
	for _, f := range r.Findings {
		if f.Section != section {
			section = f.Section
			fmt.Fprintf(w, "\n%s\n", displayText(section))
		}
		counts[f.Category]++
		worst = max(worst, f.score())
		label := f.Category
		if label != "permitted" {
			label = strings.ToUpper(label)
		}
		var extra []string
		if f.Detail != "" {
			extra = append(extra, displayText(f.Detail))
		}
		if f.Next != nil {
			extra = append(extra, fmt.Sprintf("%s from %s", displayText(r.pol.Category(f.Next.Status)), displayText(f.Next.From)))
		}
		line := "  " + pal.Paint(fmt.Sprintf("%-11s %s", displayText(label), displayText(f.Name)), f.score())
		if len(extra) > 0 {
			line += "  (" + strings.Join(extra, "; ") + ")"
		}
		fmt.Fprintln(w, line)
		for _, c := range f.Components {
			if !verbose && c.Status == policy.Acceptable {
				continue
			}
			text := displayText(c.Primitive) + ": " + pal.Paint(displayText(c.Status), componentScore(r.pol, c.Status))
			if c.Basis != "" && c.Basis != "nist" && c.Basis != "cnsa" {
				text += " [" + displayText(c.Basis) + "]"
			}
			if verbose && c.Note != "" {
				text += " - " + displayText(c.Note)
			}
			fmt.Fprintf(w, "              - %s\n", text)
		}
		if f.Unlisted {
			fmt.Fprintf(w, "              - not listed in the policy\n")
		}
	}
	if len(r.Notes) > 0 {
		fmt.Fprintf(w, "\nNotes\n")
		for _, n := range r.Notes {
			fmt.Fprintf(w, "  - %s\n", displayText(n))
		}
	}
	if len(r.Findings) == 0 || worst < 0 {
		worst = Score(r.pol, policy.Rating{Status: r.Status}, r.on)
	}
	fmt.Fprintf(w, "\nResult: %s (%d permitted, %d deprecated, %d forbidden, %d unrated)\n",
		pal.Paint(displayText(strings.ToUpper(r.Category)), worst),
		counts["permitted"], counts["deprecated"], counts["forbidden"], counts["unrated"])
	if pal.Enabled() {
		fmt.Fprintf(w, "Scale: good %s bad   %s\n", pal.Bar(24), pal.Paint("unrated", -1))
	}
	return w.err
}
