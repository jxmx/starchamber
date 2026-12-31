package report

import (
	"fmt"
	"slices"
	"strings"

	"starchamber/internal/certinfo"
	"starchamber/internal/dh"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

// TLS rates the results of a TLS probe.
func (r *Report) TLS(res *tlsprobe.Results) {
	pol := r.pol

	if len(res.Versions) == 0 {
		r.Note("the server accepted no SSL or TLS version")
	}
	for _, v := range res.Versions {
		r.Rate("Protocol versions", pol.TLS.Versions, tlsprobe.VersionName(v), "", 0, nil, nil)
	}

	for _, code := range res.TLS13Suites {
		name := suiteName(code)
		r.Rate("TLS 1.3 cipher suites", pol.TLS13.CipherSuites, name, "", 0, nil, nil)
	}

	for _, code := range res.TLS12Suites {
		name := suiteName(code)
		if slices.Contains(pol.TLS.Ignore, name) {
			continue
		}
		r.tls12Suite(name)
	}

	r.groups(res)

	for _, p := range res.DHPrimes {
		entry, label := "unlisted_prime", "unlisted prime"
		if g, ok := dh.Lookup(p); ok {
			label = g.Name
			entry = "listed_safe_prime"
			if g.Bits < 2048 {
				entry = "listed_under_2048"
			}
		}
		r.RateAs("TLS 1.2 DHE parameters", fmt.Sprintf("%s (%d bits)", label, p.BitLen()),
			pol.TLS.DHEParams, entry, "", p.BitLen(), nil, nil)
	}

	leaves := r.certificates(res.CertChains)

	for _, code := range res.TLS12SigAlgs {
		id, ok := pol.TLS.SignatureSchemes.ByCode(int64(code))
		if !ok {
			r.Add("TLS 1.2 signature schemes", fmt.Sprintf("0x%04x", code), "", pol.Unlisted())
			continue
		}
		bits, subst, detail := 0, map[string][]string(nil), ""
		if strings.HasPrefix(id.Name, "rsa_") {
			if c := firstKey(leaves, "RSA"); c != nil {
				bits, detail = c.KeyBits, c.KeyLabel()+" certificate"
			}
		}
		// In TLS 1.2 an ECDSA scheme only names the hash; the curve is the certificate's.
		var extra []string
		if strings.HasPrefix(id.Name, "ecdsa_") && !strings.Contains(id.Name, "brainpool") {
			if c := firstKey(leaves, "ECDSA"); c != nil {
				if cid, ok := pol.X509.ECDSACurves[c.Curve]; ok {
					subst = map[string][]string{"ecdsa-p256": cid.Uses, "ecdsa-p384": cid.Uses, "ecdsa-p521": cid.Uses}
					if !slices.ContainsFunc(id.Uses, func(u string) bool { return strings.HasPrefix(u, "ecdsa-") }) {
						extra = cid.Uses
					}
					detail = c.KeyLabel() + " certificate"
				}
			}
		}
		r.Rate("TLS 1.2 signature schemes", pol.TLS.SignatureSchemes, id.Name, detail, bits, extra, subst)
	}

	for _, code := range res.TLS13SigAlgs {
		id, ok := pol.TLS.SignatureSchemes.ByCode(int64(code))
		if !ok {
			r.Add("TLS 1.3 signature schemes", fmt.Sprintf("0x%04x", code), "", pol.Unlisted())
			continue
		}
		bits, detail := 0, ""
		if strings.HasPrefix(id.Name, "rsa_") {
			if c := firstKey(leaves, "RSA"); c != nil {
				bits, detail = c.KeyBits, c.KeyLabel()+" certificate"
			}
		}
		r.Rate("TLS 1.3 signature schemes", pol.TLS.SignatureSchemes, id.Name, detail, bits, nil, nil)
	}

	if len(res.Versions) > 0 && len(leaves) == 0 {
		r.Add("Certificates", "certificate not retrieved", "see notes", pol.Unlisted())
	}
	r.Notes = append(r.Notes, res.Notes...)
	r.Note("%d probes sent", res.Probes)
}

func suiteName(code uint16) string {
	if n, ok := tlsprobe.CipherSuiteNames[code]; ok {
		return n
	}
	return fmt.Sprintf("0x%04X", code)
}

func (r *Report) tls12Suite(name string) {
	pol := r.pol
	kex, cipher, mac, ok := pol.SplitTLS12Suite(name)
	if !ok {
		r.Add("TLS 1.2 cipher suites", name, "", pol.Unlisted())
		return
	}
	var uses []string
	var missing []policy.Component
	var notes []string
	for _, part := range []struct {
		table policy.Table
		label string
		tok   string
	}{
		{pol.TLS12.KeyExchange, "key exchange", kex},
		{pol.TLS12.Ciphers, "cipher", cipher},
		{pol.TLS12.MACs, "MAC", mac},
	} {
		id, ok := part.table[part.tok]
		if !ok {
			missing = append(missing, policy.Component{
				Primitive: fmt.Sprintf("%s %s (not listed)", part.label, part.tok), Status: policy.NotCovered,
			})
			continue
		}
		uses = append(uses, id.Uses...)
		if id.Note != "" && part.label == "key exchange" {
			notes = append(notes, id.Note)
		}
	}
	rating := pol.Rate(policy.Ident{Uses: uses}, r.on, 0, nil, nil)
	for _, m := range missing {
		rating.Components = append(rating.Components, m)
		rating.Status = pol.Worse(rating.Status, m.Status)
	}
	r.Add("TLS 1.2 cipher suites", name, strings.Join(notes, " "), rating)
}

func (r *Report) groups(res *tlsprobe.Results) {
	var order []uint16
	where := map[uint16][]string{}
	for _, g := range res.TLS13Groups {
		order = append(order, g)
		where[g] = append(where[g], "TLS 1.3")
	}
	for _, g := range res.TLS12Groups {
		if _, ok := where[g]; !ok {
			order = append(order, g)
		}
		where[g] = append(where[g], "TLS 1.2")
	}
	for _, g := range order {
		detail := strings.Join(where[g], ", ")
		id, ok := r.pol.TLS.Groups.ByCode(int64(g))
		if !ok {
			r.Add("Key exchange groups", fmt.Sprintf("group 0x%04x", g), detail, r.pol.Unlisted())
			continue
		}
		r.Rate("Key exchange groups", r.pol.TLS.Groups, id.Name, detail, 0, nil, nil)
	}
}

func firstKey(leaves []*certinfo.Info, keyType string) *certinfo.Info {
	for _, c := range leaves {
		if c.KeyType == keyType {
			return c
		}
	}
	return nil
}

// certificates rates each distinct leaf certificate and returns the leaves.
func (r *Report) certificates(chains [][][]byte) []*certinfo.Info {
	pol := r.pol
	const section = "Certificates"
	var leaves []*certinfo.Info
	for _, chain := range chains {
		leaf, err := certinfo.Parse(chain[0])
		if err != nil {
			r.Note("could not parse a certificate: %v", err)
			continue
		}
		leaves = append(leaves, leaf)
		var issuer *certinfo.Info
		if len(chain) > 1 {
			issuer, _ = certinfo.Parse(chain[1])
		} else if leaf.Subject == leaf.Issuer {
			issuer = leaf
		}
		who := fmt.Sprintf("%s, sha256 %s", leaf.Subject, leaf.SHA256[:16])

		keyName := "key " + leaf.KeyLabel()
		if leaf.KeyType == "ECDSA" {
			r.RateAs(section, keyName, pol.X509.ECDSACurves, leaf.Curve, who, 0, nil, nil)
		} else {
			r.RateAs(section, keyName, pol.X509.PublicKeys, leaf.KeyType, who, leaf.KeyBits, nil, nil)
		}

		var extra []string
		if leaf.SigHash != "" {
			extra = append(extra, leaf.SigHash)
		}
		var detail string
		bits := 0
		if issuer != nil {
			bits = issuer.KeyBits
			detail = fmt.Sprintf("issuer key %s; %s", issuer.KeyLabel(), who)
			if id, ok := pol.X509.SignatureAlgorithms[leaf.SigAlg]; ok && id.CertificateCurve && issuer.Curve != "" {
				if cid, ok := pol.X509.ECDSACurves[issuer.Curve]; ok {
					extra = append(extra, cid.Uses...)
				}
			}
		} else {
			detail = "issuer key not sent by the server; " + who
		}
		r.RateAs(section, "signature "+leaf.SigAlg, pol.X509.SignatureAlgorithms, leaf.SigAlg, detail, bits, extra, nil)
	}
	return leaves
}
