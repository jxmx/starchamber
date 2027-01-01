package report

import (
	"fmt"
	"slices"
	"strings"

	"starchamber/internal/sshprobe"
	"starchamber/policy"
)

// SSH rates the results of an SSH probe.
func (r *Report) SSH(res *sshprobe.Results) {
	pol := r.pol
	r.Note("server banner: %s", res.Banner)

	for _, name := range res.Kex {
		gexSubst, gexBits, gexDetail := gexRating(gexForMethod(res, name))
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
		if strings.Contains(name, "rsa") {
			bits = res.RSAHostKeySizes[name]
			if len(res.HostKey) == 1 && len(res.RSAHostKeySizes) == 0 {
				bits = res.RSAHostKeyBits
			}
			if bits > 0 {
				detail = fmt.Sprintf("RSA %d-bit host key", bits)
			} else {
				detail = "RSA host key size unknown"
			}
		}
		if strings.Contains(name, "rsa") && bits == 0 {
			if id, ok := pol.SSH.HostKey[name]; ok {
				rating := pol.Rate(id, r.on, 0, nil, nil)
				if pol.Category(rating.Status) != "forbidden" {
					rating.Status = policy.NotCovered
					rating.Next = nil
				}
				r.Add("Host key algorithms", name, detail, rating)
				continue
			}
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

// gexForMethod never reuses one negotiated method's prime for another.
func gexForMethod(res *sshprobe.Results, name string) []sshprobe.GEXPrime {
	var primes []sshprobe.GEXPrime
	count := 0
	for _, k := range res.Kex {
		if strings.HasPrefix(k, "diffie-hellman-group-exchange-") {
			count++
		}
	}
	for _, prime := range res.GEXPrimes {
		if prime.Method == name || prime.Method == "" && count == 1 {
			primes = append(primes, prime)
		}
	}
	return primes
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
