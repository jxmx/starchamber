package report

import (
	"fmt"
	"slices"
	"strings"

	"starchamber/internal/sshprobe"
)

// SSH rates the results of an SSH probe.
func (r *Report) SSH(res *sshprobe.Results) {
	pol := r.pol
	r.Note("server banner: %s", res.Banner)

	gexSubst, gexBits, gexDetail := gexRating(res.GEXPrimes)
	for _, name := range res.Kex {
		if slices.Contains(pol.SSH.Ignore, name) {
			continue
		}
		id, ok := pol.SSH.Kex[name]
		if ok && id.Negotiated == "dh_gex_prime" {
			if gexSubst == nil {
				r.Rate("Key exchange", pol.SSH.Kex, name, "server primes not checked", 0, nil, nil)
			} else {
				r.Rate("Key exchange", pol.SSH.Kex, name, gexDetail, gexBits, nil, gexSubst)
			}
			continue
		}
		r.Rate("Key exchange", pol.SSH.Kex, name, "", 0, nil, nil)
	}

	for _, name := range res.HostKey {
		bits, detail := 0, ""
		if strings.Contains(name, "rsa") && res.RSAHostKeyBits > 0 {
			bits, detail = res.RSAHostKeyBits, fmt.Sprintf("RSA %d-bit host key", res.RSAHostKeyBits)
		}
		r.Rate("Host key algorithms", pol.SSH.HostKey, name, detail, bits, nil, nil)
	}

	for _, name := range union(res.CiphersC2S, res.CiphersS2C) {
		r.Rate("Ciphers", pol.SSH.Ciphers, name, "", 0, nil, nil)
	}
	for _, name := range union(res.MACsC2S, res.MACsS2C) {
		r.Rate("MACs", pol.SSH.MACs, name, "", 0, nil, nil)
	}
	if !slices.Equal(res.CiphersC2S, res.CiphersS2C) || !slices.Equal(res.MACsC2S, res.MACsS2C) {
		r.Note("the server offers different algorithms in each direction; both directions are listed together")
	}
	r.Notes = append(r.Notes, res.Notes...)
}

// gexRating turns the primes a server returned for group exchange into the
// primitives they should be rated as.
func gexRating(primes []sshprobe.GEXPrime) (map[string][]string, int, string) {
	if len(primes) == 0 {
		return nil, 0, ""
	}
	var uses, parts []string
	minBits := 0
	for _, p := range primes {
		prim := "ffdh-nonconforming"
		label := "unlisted"
		if p.Listed != "" {
			label = p.Listed
			prim = "ffdh-safe-prime"
			if p.Bits < 2048 {
				prim = "ffdh-under-2048"
			}
		}
		if !slices.Contains(uses, prim) {
			uses = append(uses, prim)
		}
		if minBits == 0 || p.Bits < minBits {
			minBits = p.Bits
		}
		parts = append(parts, fmt.Sprintf("asked %d, got %d-bit %s", p.Requested, p.Bits, label))
	}
	return map[string][]string{"ffdh-gex": uses}, minBits, "server primes: " + strings.Join(parts, "; ")
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}
