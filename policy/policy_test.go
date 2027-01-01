package policy

import (
	"strings"
	"testing"
	"time"
)

func day(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestDefaultLoads(t *testing.T) {
	if _, err := Default(); err != nil {
		t.Fatal(err)
	}
}

func TestTransitions(t *testing.T) {
	p, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		table, name, date, want string
		bits                    int
	}{
		{"tls.groups", "secp256r1", "2027-12-31", "deprecated", 0},
		{"tls.groups", "secp256r1", "2028-01-01", "disallowed", 0},
		{"tls.groups", "secp384r1", "2028-12-31", "acceptable", 0},
		{"tls.groups", "secp384r1", "2029-01-01", "deprecated", 0},
		{"tls.groups", "secp384r1", "2033-01-01", "disallowed", 0},
		{"tls.groups", "sect409k1", "2032-12-31", "deprecated", 0},
		{"tls.groups", "sect409k1", "2033-01-01", "disallowed", 0},
		{"tls.groups", "X25519MLKEM768", "2040-01-01", "acceptable", 0},
		{"tls.groups", "x25519", "2026-12-31", "deprecated", 0},
		{"tls.groups", "x25519", "2028-01-01", "disallowed", 0},
		{"tls.groups", "x448", "2028-12-31", "acceptable", 0},
		{"tls.groups", "x448", "2033-01-01", "disallowed", 0},
		{"ssh.kex", "curve25519-sha256", "2026-12-31", "deprecated", 0},
		{"ssh.kex", "sntrup761x25519-sha512@openssh.com", "2026-12-31", "deprecated", 0},
		{"ssh.kex", "sntrup761x25519-sha512@openssh.com", "2028-01-01", "disallowed", 0},
		{"tls12.key_exchange", "DH_anon", "2026-12-31", "forbidden_by_policy", 0},
		{"tls12.key_exchange", "ECDH_anon", "2026-12-31", "forbidden_by_policy", 0},
		{"ssh.macs", "hmac-sha1", "2030-12-31", "deprecated", 0},
		{"ssh.macs", "hmac-sha1", "2031-01-01", "disallowed", 0},
		{"ssh.host_key", "rsa-sha2-256", "2026-12-31", "acceptable", 2048},
		{"ssh.host_key", "rsa-sha2-256", "2026-12-31", "disallowed", 1024},
		{"ssh.host_key", "ssh-rsa", "2026-12-31", "disallowed", 4096},
		{"ssh.ciphers", "chacha20-poly1305@openssh.com", "2026-12-31", "acceptable", 0},
		{"tls.versions", "TLSv1.0", "2026-12-31", "forbidden_by_policy", 0},
		{"tls13.cipher_suites", "TLS_AES_128_GCM_ASCONHASH256", "2026-12-31", "disallowed", 0},
	}
	for _, c := range cases {
		id, ok := p.Tables()[c.table][c.name]
		if !ok {
			t.Errorf("%s.%s missing", c.table, c.name)
			continue
		}
		if got := p.Rate(id, day(c.date), c.bits, nil, nil).Status; got != c.want {
			t.Errorf("%s.%s on %s (bits %d) = %s, want %s", c.table, c.name, c.date, c.bits, got, c.want)
		}
	}
}

func TestSplitTLS12Suite(t *testing.T) {
	p, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":       "ECDHE_RSA|AES_128_GCM|SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8":          "ECDHE_ECDSA|AES_256_CCM_8|",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":               "RSA|3DES_EDE_CBC|SHA",
		"TLS_RSA_EXPORT_WITH_DES40_CBC_SHA":           "RSA_EXPORT|DES40_CBC|SHA",
		"TLS_DH_anon_WITH_AES_128_CBC_SHA256":         "DH_anon|AES_128_CBC|SHA256",
		"TLS_NULL_WITH_NULL_NULL":                     "NULL|NULL|NULL",
		"TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256": "ECDHE_PSK|CHACHA20_POLY1305|SHA256",
	}
	for name, want := range cases {
		kex, cipher, mac, ok := p.SplitTLS12Suite(name)
		if got := strings.Join([]string{kex, cipher, mac}, "|"); !ok || got != want {
			t.Errorf("%s: got %s (ok=%v), want %s", name, got, ok, want)
		}
	}
	if _, _, _, ok := p.SplitTLS12Suite("TLS_AES_128_GCM_SHA256"); ok {
		t.Error("TLS 1.3 suite split as TLS 1.2")
	}
}

func TestValidationCatchesErrors(t *testing.T) {
	bad := `
[meta]
policy_id = "x"
severity = ["acceptable", "not_covered"]
[meta.report_as]
acceptable = "permitted"
not_covered = "unrated"
[schedules]
ok = [ { status = "acceptable" } ]
[primitives]
a = { schedule = "missing", basis = "nist" }
[ssh.kex]
"k" = { uses = ["nope"] }
`
	_, err := Load([]byte(bad))
	if err == nil || !strings.Contains(err.Error(), "unknown schedule") || !strings.Contains(err.Error(), "unknown primitive") {
		t.Fatalf("expected validation errors, got %v", err)
	}
	if _, err := Load([]byte(strings.Replace(bad, "[ssh.kex]", "[ssh.kexx]", 1))); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("expected unknown-key error, got %v", err)
	}
}

func TestNextChange(t *testing.T) {
	p, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	on := day("2026-12-31")
	cases := map[string]string{
		"secp384r1":      "deprecated 2029-01-01",
		"secp256r1":      "disallowed 2028-01-01",
		"X25519MLKEM768": "",
		"x25519":         "disallowed 2028-01-01",
	}
	for name, want := range cases {
		r := p.Rate(p.TLS.Groups[name], on, 0, nil, nil)
		got := ""
		if r.Next != nil {
			got = r.Next.Status + " " + r.Next.From
		}
		if got != want {
			t.Errorf("%s: next change %q, want %q", name, got, want)
		}
	}
	// After the first change, the next one is the 2033 cutoff.
	r := p.Rate(p.TLS.Groups["secp384r1"], day("2029-06-01"), 0, nil, nil)
	if r.Next == nil || r.Next.Status != "disallowed" || r.Next.From != "2033-01-01" {
		t.Errorf("secp384r1 in 2029: next change %+v", r.Next)
	}
}

func TestProfilesLoad(t *testing.T) {
	for _, name := range ProfileNames() {
		if _, err := Profile(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Profile("nope"); err == nil {
		t.Error("unknown profile loaded")
	}
}

func TestCNSA2(t *testing.T) {
	p, err := Profile("cnsa2")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		table, name, date, want string
		bits                    int
	}{
		{"tls.groups", "MLKEM1024", "2040-01-01", "acceptable", 0},
		{"tls.groups", "secp384r1", "2030-12-31", "transitional", 0},
		{"tls.groups", "secp384r1", "2031-01-01", "not_approved", 0},
		{"tls.versions", "TLSv1.2", "2031-01-01", "not_approved", 0},
		{"tls.groups", "SecP384r1MLKEM1024", "2031-12-31", "transitional", 0},
		{"tls.groups", "SecP384r1MLKEM1024", "2032-01-01", "not_approved", 0},
		{"tls.signature_schemes", "ecdsa_secp384r1_sha384", "2031-12-31", "transitional", 0},
		{"tls.signature_schemes", "ecdsa_secp384r1_sha384", "2032-01-01", "not_approved", 0},
		{"tls.groups", "ffdhe3072", "2026-12-31", "transitional", 0},
		{"tls.versions", "TLSv1.3", "2040-01-01", "acceptable", 0},
		{"tls.versions", "TLSv1.2", "2026-12-31", "transitional", 0},
		{"tls.signature_schemes", "mldsa87", "2026-12-31", "acceptable", 0},
		{"tls.signature_schemes", "rsa_pss_rsae_sha384", "2026-12-31", "transitional", 3072},
		{"tls.signature_schemes", "rsa_pss_rsae_sha384", "2026-12-31", "transitional", 4096},
		{"tls.signature_schemes", "rsa_pss_rsae_sha384", "2026-12-31", "not_approved", 2048},
		{"tls.signature_schemes", "rsa_pss_rsae_sha384", "2026-12-31", "not_approved", 8192},
		{"tls13.cipher_suites", "TLS_AES_256_GCM_SHA384", "2026-12-31", "acceptable", 0},
		{"ssh.kex", "mlkem1024-sha384", "2026-12-31", "acceptable", 0},
		{"ssh.kex", "diffie-hellman-group16-sha512", "2026-12-31", "transitional", 0},
		{"ssh.host_key", "ssh-mldsa-87", "2026-12-31", "acceptable", 0},
	}
	for _, c := range cases {
		id, ok := p.Tables()[c.table][c.name]
		if !ok {
			t.Errorf("%s.%s missing", c.table, c.name)
			continue
		}
		if got := p.Rate(id, day(c.date), c.bits, nil, nil).Status; got != c.want {
			t.Errorf("%s.%s on %s (bits %d) = %s, want %s", c.table, c.name, c.date, c.bits, got, c.want)
		}
	}
	// A closed list: what is not named is not approved.
	for table, name := range map[string]string{
		"tls.groups": "x25519", "tls13.cipher_suites": "TLS_AES_128_GCM_SHA256",
		"ssh.kex": "mlkem768x25519-sha256", "ssh.macs": "hmac-sha2-512", "tls.versions": "TLSv1.1",
	} {
		if _, ok := p.Tables()[table][name]; ok {
			t.Errorf("%s.%s should not be listed", table, name)
		}
	}
	if got := p.Unlisted().Status; got != "not_approved" {
		t.Errorf("unlisted = %s", got)
	}
	if got := p.Category(p.Unlisted().Status); got != "forbidden" {
		t.Errorf("unlisted category = %s", got)
	}
	// A primitive the policy does not have (e.g. an unlisted curve) rates as unlisted.
	if got := p.Rate(Ident{Uses: []string{"curve P-256"}}, day("2026-12-31"), 0, nil, nil).Status; got != "not_approved" {
		t.Errorf("unknown primitive = %s", got)
	}
	r := p.Rate(p.TLS.Groups["secp384r1"], day("2026-12-31"), 0, nil, nil)
	if r.Next == nil || r.Next.Status != "not_approved" || r.Next.From != "2031-01-01" {
		t.Errorf("secp384r1 next change %+v", r.Next)
	}
}

func TestMaxBitsValidation(t *testing.T) {
	bad := `
[meta]
policy_id = "x"
severity = ["acceptable", "not_covered"]
unlisted = "nope"
[meta.report_as]
acceptable = "permitted"
not_covered = "unrated"
[schedules]
ok = [ { status = "acceptable" } ]
[primitives]
a = { schedule = "ok", basis = "cnsa", min_bits = 3072, below_min = "not_covered", max_bits = 2048, above_max = "not_covered" }
b = { schedule = "ok", basis = "cnsa", max_bits = 2048 }
`
	_, err := Load([]byte(bad))
	for _, want := range []string{"meta.unlisted", "max_bits is below min_bits", "max_bits and above_max go together"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected %q in %v", want, err)
		}
	}
}
