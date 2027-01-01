// Package policy loads the algorithm transition policy (a TOML file) and rates
// protocol identifiers against it for a given date.
package policy

import (
	_ "embed"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
)

//go:embed nist-transitions-2026-12-30.toml
var nistPolicy []byte

//go:embed cnsa-2.0.toml
var cnsa2Policy []byte

// DefaultProfile is the profile used when none is named.
const DefaultProfile = "nist"

// profiles are the policies compiled into the binary, by short name.
var profiles = map[string][]byte{
	"nist":  nistPolicy,
	"cnsa2": cnsa2Policy,
}

// ProfileNames lists the built-in profiles.
func ProfileNames() []string {
	names := make([]string, 0, len(profiles))
	for n := range profiles {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

var (
	knownOnce  sync.Once
	knownNames map[string]map[int64]string
)

// KnownName names a numeric code (a TLS group or signature scheme) from any
// built-in profile's table at path (e.g. "tls.groups"), so that a code the
// active policy does not list can still be shown by name.
func KnownName(path string, code int64) (string, bool) {
	knownOnce.Do(func() {
		knownNames = map[string]map[int64]string{}
		for _, data := range profiles {
			p, err := Load(data)
			if err != nil {
				continue
			}
			for tpath, t := range p.Tables() {
				for name, id := range t {
					if id.Code == 0 {
						continue
					}
					if knownNames[tpath] == nil {
						knownNames[tpath] = map[int64]string{}
					}
					knownNames[tpath][id.Code] = name
				}
			}
		}
	})
	name, ok := knownNames[path][code]
	return name, ok
}

// Profile loads a built-in policy by its short name (see ProfileNames).
func Profile(name string) (*Policy, error) {
	data, ok := profiles[name]
	if !ok {
		return nil, fmt.Errorf("unknown profile %q (have %s)", name, strings.Join(ProfileNames(), ", "))
	}
	return Load(data)
}

// Status values with special meaning to the program.
const (
	Acceptable = "acceptable"
	NotCovered = "not_covered"
)

// Step is one entry of a schedule. It applies through Until (inclusive); the
// last step has no Until and applies from then on.
type Step struct {
	Status string    `toml:"status"`
	Until  time.Time `toml:"until"`
	until  string
}

// Primitive is an algorithm as the policy rates it.
type Primitive struct {
	Schedule       string `toml:"schedule"`
	Basis          string `toml:"basis"`
	NIST           string `toml:"nist"`   // the NIST catalog row
	Source         string `toml:"source"` // other documents the row comes from
	Note           string `toml:"note"`
	MinBits        int    `toml:"min_bits"`
	BelowMin       string `toml:"below_min"`
	MaxBits        int    `toml:"max_bits"`
	AboveMax       string `toml:"above_max"`
	AllowedBits    []int  `toml:"allowed_bits"`
	OutsideAllowed string `toml:"outside_allowed"`
}

// outOfRange reports the status for a key or group size outside the
// primitive's limits, or "" when bits is within them (or unknown).
func (pr Primitive) outOfRange(bits int) string {
	switch {
	case bits <= 0:
		return ""
	case pr.MinBits > 0 && bits < pr.MinBits:
		return pr.BelowMin
	case pr.MaxBits > 0 && bits > pr.MaxBits:
		return pr.AboveMax
	case len(pr.AllowedBits) > 0 && !slices.Contains(pr.AllowedBits, bits):
		return pr.OutsideAllowed
	}
	return ""
}

// Ident is a protocol identifier (a cipher suite, group, SSH algorithm name...).
type Ident struct {
	Name             string   `toml:"-"`
	Code             int64    `toml:"code"`
	Uses             []string `toml:"uses"`
	Note             string   `toml:"note"`
	Bits             int      `toml:"bits"`
	Negotiated       string   `toml:"negotiated"`
	Auth             string   `toml:"auth"`
	CertificateCurve bool     `toml:"certificate_curve"`
}

// Table maps identifier names to identifiers.
type Table map[string]Ident

// ByCode finds an identifier by its numeric code.
func (t Table) ByCode(code int64) (Ident, bool) {
	if code == 0 {
		return Ident{}, false
	}
	for _, id := range t {
		if id.Code == code {
			return id, true
		}
	}
	return Ident{}, false
}

// Names returns the table's names in sorted order.
func (t Table) Names() []string {
	names := make([]string, 0, len(t))
	for n := range t {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Policy is a loaded, validated policy file.
type Policy struct {
	Meta struct {
		PolicyID           string            `toml:"policy_id"`
		NISTPageUpdated    time.Time         `toml:"nist_page_updated"`
		NISTDatasetVersion string            `toml:"nist_dataset_version"`
		NISTDatasetSHA256  string            `toml:"nist_dataset_sha256"`
		Created            time.Time         `toml:"created"`
		Severity           []string          `toml:"severity"`
		Unlisted           string            `toml:"unlisted"`
		ReportAs           map[string]string `toml:"report_as"`
		StatusDefinitions  map[string]string `toml:"status_definitions"`
	} `toml:"meta"`
	Schedules  map[string][]Step    `toml:"schedules"`
	Primitives map[string]Primitive `toml:"primitives"`
	TLS        struct {
		Ignore           []string `toml:"ignore"`
		Versions         Table    `toml:"versions"`
		Groups           Table    `toml:"groups"`
		DHEParams        Table    `toml:"dhe_params"`
		SignatureSchemes Table    `toml:"signature_schemes"`
	} `toml:"tls"`
	TLS12 struct {
		KeyExchange Table `toml:"key_exchange"`
		Ciphers     Table `toml:"ciphers"`
		MACs        Table `toml:"macs"`
	} `toml:"tls12"`
	TLS13 struct {
		CipherSuites Table `toml:"cipher_suites"`
	} `toml:"tls13"`
	X509 struct {
		PublicKeys          Table `toml:"public_keys"`
		ECDSACurves         Table `toml:"ecdsa_curves"`
		ECDHCurves          Table `toml:"ecdh_curves"`
		SignatureAlgorithms Table `toml:"signature_algorithms"`
	} `toml:"x509"`
	SSH struct {
		Ignore  []string `toml:"ignore"`
		Kex     Table    `toml:"kex"`
		HostKey Table    `toml:"host_key"`
		Ciphers Table    `toml:"ciphers"`
		MACs    Table    `toml:"macs"`
	} `toml:"ssh"`
}

// Default returns the default built-in profile.
func Default() (*Policy, error) { return Profile(DefaultProfile) }

// LoadFile reads a policy from disk.
func LoadFile(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(data)
}

// Load parses and validates a policy.
func Load(data []byte) (*Policy, error) {
	var p Policy
	md, err := toml.Decode(string(data), &p)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if extra := md.Undecoded(); len(extra) > 0 {
		keys := make([]string, len(extra))
		for i, k := range extra {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("policy: unknown keys: %s", strings.Join(keys, ", "))
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, nil
}

// Tables returns every identifier table, keyed by its TOML path.
func (p *Policy) Tables() map[string]Table {
	return map[string]Table{
		"tls.versions":              p.TLS.Versions,
		"tls.groups":                p.TLS.Groups,
		"tls.dhe_params":            p.TLS.DHEParams,
		"tls.signature_schemes":     p.TLS.SignatureSchemes,
		"tls12.key_exchange":        p.TLS12.KeyExchange,
		"tls12.ciphers":             p.TLS12.Ciphers,
		"tls12.macs":                p.TLS12.MACs,
		"tls13.cipher_suites":       p.TLS13.CipherSuites,
		"x509.public_keys":          p.X509.PublicKeys,
		"x509.ecdsa_curves":         p.X509.ECDSACurves,
		"x509.ecdh_curves":          p.X509.ECDHCurves,
		"x509.signature_algorithms": p.X509.SignatureAlgorithms,
		"ssh.kex":                   p.SSH.Kex,
		"ssh.host_key":              p.SSH.HostKey,
		"ssh.ciphers":               p.SSH.Ciphers,
		"ssh.macs":                  p.SSH.MACs,
	}
}

func (p *Policy) validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }

	if len(p.Meta.Severity) == 0 {
		bad("meta.severity is empty")
	}
	for _, s := range []string{Acceptable, NotCovered} {
		if !slices.Contains(p.Meta.Severity, s) {
			bad("meta.severity must include %q", s)
		}
	}
	if p.Meta.Unlisted != "" && !slices.Contains(p.Meta.Severity, p.Meta.Unlisted) {
		bad("meta.unlisted: unknown status %q", p.Meta.Unlisted)
	}
	for _, s := range p.Meta.Severity {
		if !slices.Contains([]string{"permitted", "deprecated", "forbidden", "unrated"}, p.Meta.ReportAs[s]) {
			bad("meta.report_as has invalid or missing category for %q", s)
		}
	}
	for name, steps := range p.Schedules {
		if len(steps) == 0 {
			bad("schedule %s is empty", name)
		}
		prev := ""
		for i := range steps {
			st := &steps[i]
			if !slices.Contains(p.Meta.Severity, st.Status) {
				bad("schedule %s: unknown status %q", name, st.Status)
			}
			last := i == len(steps)-1
			switch {
			case last && !st.Until.IsZero():
				bad("schedule %s: the last step must not have an until date", name)
			case !last && st.Until.IsZero():
				bad("schedule %s: step %d needs an until date", name, i+1)
			case !st.Until.IsZero():
				st.until = st.Until.Format(time.DateOnly)
				if prev != "" && st.until <= prev {
					bad("schedule %s: until dates must increase", name)
				}
				prev = st.until
			}
		}
	}
	for name, pr := range p.Primitives {
		if _, ok := p.Schedules[pr.Schedule]; !ok {
			bad("primitive %s: unknown schedule %q", name, pr.Schedule)
		}
		if !slices.Contains([]string{"nist", "cnsa", "derived", "local"}, pr.Basis) {
			bad("primitive %s: basis must be nist, cnsa, derived or local", name)
		}
		if pr.BelowMin != "" && !slices.Contains(p.Meta.Severity, pr.BelowMin) {
			bad("primitive %s: unknown below_min status %q", name, pr.BelowMin)
		}
		if (pr.MinBits == 0) != (pr.BelowMin == "") {
			bad("primitive %s: min_bits and below_min go together", name)
		}
		if pr.AboveMax != "" && !slices.Contains(p.Meta.Severity, pr.AboveMax) {
			bad("primitive %s: unknown above_max status %q", name, pr.AboveMax)
		}
		if (pr.MaxBits == 0) != (pr.AboveMax == "") {
			bad("primitive %s: max_bits and above_max go together", name)
		}
		if pr.MinBits < 0 || pr.MaxBits < 0 {
			bad("primitive %s: negative bit bound", name)
		}
		if (len(pr.AllowedBits) == 0) != (pr.OutsideAllowed == "") || pr.OutsideAllowed != "" && !slices.Contains(p.Meta.Severity, pr.OutsideAllowed) {
			bad("primitive %s: allowed_bits needs valid outside_allowed status", name)
		}
		seenSizes := map[int]bool{}
		for _, bits := range pr.AllowedBits {
			if bits <= 0 || seenSizes[bits] || pr.MinBits > 0 && bits < pr.MinBits || pr.MaxBits > 0 && bits > pr.MaxBits {
				bad("primitive %s: invalid allowed size %d", name, bits)
			}
			seenSizes[bits] = true
		}
		if pr.MaxBits > 0 && pr.MaxBits < pr.MinBits {
			bad("primitive %s: max_bits is below min_bits", name)
		}
	}
	for path, t := range p.Tables() {
		codes := map[int64]string{}
		for name, id := range t {
			if id.Code != 0 {
				if other, ok := codes[id.Code]; ok {
					bad("%s: duplicate code %d (%s, %s)", path, id.Code, other, name)
				}
				codes[id.Code] = name
			}
			if id.Bits < 0 {
				bad("%s.%q: negative bit size", path, name)
			}
			id.Name = name
			t[name] = id
			for _, u := range id.Uses {
				if _, ok := p.Primitives[u]; !ok {
					bad("%s.%q: unknown primitive %q", path, name, u)
				}
			}
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// Component is one primitive's contribution to a rating.
type Component struct {
	Primitive string `json:"primitive"`
	Status    string `json:"status"`
	Basis     string `json:"basis,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Rating is the result of rating an identifier on a date.
type Rating struct {
	Status     string      `json:"status"`
	Components []Component `json:"components,omitempty"`
	Next       *Change     `json:"next_change,omitempty"`
}

// Change is the next scheduled change of a rating's status.
type Change struct {
	Status string `json:"status"`
	From   string `json:"from"` // YYYY-MM-DD
}

// FromTime returns the change date as a time.
func (c *Change) FromTime() time.Time {
	t, _ := time.Parse(time.DateOnly, c.From)
	return t
}

// Severity returns a status's rank; higher is worse. Unknown statuses rank worst.
func (p *Policy) Severity(status string) int {
	if i := slices.Index(p.Meta.Severity, status); i >= 0 {
		return i
	}
	return len(p.Meta.Severity)
}

// Worse returns the worse of two statuses.
func (p *Policy) Worse(a, b string) string {
	if p.Severity(b) > p.Severity(a) {
		return b
	}
	return a
}

// Category maps a status to its report category (permitted, deprecated...).
func (p *Policy) Category(status string) string {
	if c := p.Meta.ReportAs[status]; c != "" {
		return c
	}
	return status
}

// PrimitiveStatus rates one primitive on a date. bits is the key or group size
// when known (0 if not), checked against the primitive's min_bits and max_bits.
func (p *Policy) PrimitiveStatus(name string, on time.Time, bits int) (string, error) {
	pr, ok := p.Primitives[name]
	if !ok {
		return "", fmt.Errorf("unknown primitive %q", name)
	}
	if st := pr.outOfRange(bits); st != "" {
		return st, nil
	}
	day := on.Format(time.DateOnly)
	steps := p.Schedules[pr.Schedule]
	for _, st := range steps {
		if st.until == "" || day <= st.until {
			return st.Status, nil
		}
	}
	return steps[len(steps)-1].Status, nil
}

// Rate rates an identifier on a date: the worst status among its primitives.
// bits overrides id.Bits when non-zero. extra adds primitives; subst replaces
// a primitive with one or more others (each is rated, the worst wins).
func (p *Policy) Rate(id Ident, on time.Time, bits int, extra []string, subst map[string][]string) Rating {
	if bits == 0 {
		bits = id.Bits
	}
	var uses []string
	for _, u := range append(slices.Clone(id.Uses), extra...) {
		if repl, ok := subst[u]; ok {
			uses = append(uses, repl...)
		} else {
			uses = append(uses, u)
		}
	}
	r := p.rateAt(uses, on, bits)

	// The next date on which the overall status changes: try each schedule
	// boundary after `on`, in order.
	day := on.Format(time.DateOnly)
	var dates []string
	for _, u := range uses {
		pr, ok := p.Primitives[u]
		if !ok || pr.outOfRange(bits) != "" {
			continue
		}
		for _, st := range p.Schedules[pr.Schedule] {
			if st.until == "" {
				continue
			}
			next := st.Until.AddDate(0, 0, 1).Format(time.DateOnly)
			if next > day && !slices.Contains(dates, next) {
				dates = append(dates, next)
			}
		}
	}
	slices.Sort(dates)
	for _, d := range dates {
		t, _ := time.Parse(time.DateOnly, d)
		if later := p.rateAt(uses, t, bits); later.Status != r.Status {
			r.Next = &Change{Status: later.Status, From: d}
			break
		}
	}
	return r
}

func (p *Policy) rateAt(uses []string, on time.Time, bits int) Rating {
	r := Rating{Status: Acceptable}
	for _, u := range uses {
		st, err := p.PrimitiveStatus(u, on, bits)
		pr := p.Primitives[u]
		note := pr.Note
		if err != nil {
			// Not a primitive of this policy: a placeholder such as "curve P-256"
			// for something the policy does not list.
			st, note = p.Unlisted().Status, "not listed in the policy"
		}
		r.Components = append(r.Components, Component{Primitive: u, Status: st, Basis: pr.Basis, Note: note})
		r.Status = p.Worse(r.Status, st)
	}
	return r
}

// Unlisted is the rating for an identifier the policy does not list: not
// covered, unless the policy (meta.unlisted) says otherwise. A closed list such
// as CNSA forbids everything it does not name.
func (p *Policy) Unlisted() Rating {
	if p.Meta.Unlisted != "" {
		return Rating{Status: p.Meta.Unlisted}
	}
	return Rating{Status: NotCovered}
}

// SplitTLS12Suite splits an IANA TLS 1.2-style cipher suite name into its key
// exchange, cipher and MAC tokens, as described in the policy file.
func (p *Policy) SplitTLS12Suite(name string) (kex, cipher, mac string, ok bool) {
	left, right, found := strings.Cut(name, "_WITH_")
	if !found {
		return "", "", "", false
	}
	kex = strings.TrimPrefix(strings.TrimPrefix(left, "TLS_"), "SSL_")
	for tok := range p.TLS12.Ciphers {
		if (right == tok || strings.HasPrefix(right, tok+"_")) && len(tok) > len(cipher) {
			cipher = tok
		}
	}
	if cipher == "" {
		return kex, "", "", false
	}
	mac = strings.TrimPrefix(strings.TrimPrefix(right, cipher), "_")
	return kex, cipher, mac, true
}
