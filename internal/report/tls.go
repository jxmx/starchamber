package report

import (
	"fmt"
	"slices"
	"strings"

	"starchamber/internal/certinfo"
	"starchamber/internal/chain"
	"starchamber/internal/dh"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

// TLS rates the results of a TLS probe.
func (r *Report) TLS(res *tlsprobe.Results) {
	pol := r.pol

	if len(res.Versions) == 0 {
		r.Add("Protocol versions", "none accepted", "nothing to rate", policy.Rating{Status: policy.NotCovered})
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
			if _, named := pol.TLS.DHEParams[g.Name]; named {
				entry = g.Name // the policy rates this group by name
			}
		}
		r.RateAs("TLS 1.2 DHE parameters", fmt.Sprintf("%s (%d bits)", label, p.BitLen()),
			pol.TLS.DHEParams, entry, "", p.BitLen(), nil, nil)
	}

	leaves := r.certificates(res.CertChains)

	r.signatureSchemes("TLS 1.2 signature schemes", tlsprobe.VersionTLS12, res.TLS12SigAlgs, res.SignatureObservations)
	r.signatureSchemes("TLS 1.3 signature schemes", tlsprobe.VersionTLS13, res.TLS13SigAlgs, res.SignatureObservations)

	if len(res.Versions) > 0 && len(leaves) == 0 {
		r.Add("Certificates", "certificate not retrieved", "see notes", policy.Rating{Status: policy.NotCovered})
	}
	r.Notes = append(r.Notes, res.Notes...)
	r.Note("%d probes sent", res.Probes)
}

// codeName names a code the active policy does not list, from the built-in
// profiles if one of them knows it.
func codeName(table string, code uint16) string {
	if n, ok := policy.KnownName(table, int64(code)); ok {
		return n
	}
	return fmt.Sprintf("0x%04x", code)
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
		r.AddUnlisted("TLS 1.2 cipher suites", name, "")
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
				Primitive: fmt.Sprintf("%s %s (not listed)", part.label, part.tok), Status: pol.Unlisted().Status,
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
			r.AddUnlisted("Key exchange groups", codeName("tls.groups", g), detail)
			continue
		}
		r.Rate("Key exchange groups", r.pol.TLS.Groups, id.Name, detail, 0, nil, nil)
	}
}

// signatureSchemes associates only the leaf observed in that particular
// exchange. Missing associations remain explicit rather than guessing.
func (r *Report) signatureSchemes(section string, version uint16, codes []uint16, observations []tlsprobe.SignatureObservation) {
	for _, code := range codes {
		id, ok := r.pol.TLS.SignatureSchemes.ByCode(int64(code))
		if !ok {
			r.AddUnlisted(section, codeName("tls.signature_schemes", code), "")
			continue
		}
		associated := false
		rated := map[string]bool{} // by key type and size: servers may hold several like certificates
		for _, observed := range observations {
			if observed.Version != version || observed.Scheme != code {
				continue
			}
			associated = true
			key, _ := certinfo.Parse(observed.Leaf) // nil if it does not parse
			label := ""
			if key != nil {
				label = key.KeyLabel()
			}
			if !rated[label] {
				rated[label] = true
				r.rateSignature(section, version, id, key)
			}
		}
		if !associated {
			r.rateSignature(section, version, id, nil)
		}
	}
}

// rateSignature rates a signature scheme with the certificate key that used
// it, or as unrated if the rating depends on a key that is not known.
func (r *Report) rateSignature(section string, version uint16, id policy.Ident, key *certinfo.Info) {
	bits, detail := 0, ""
	var subst map[string][]string
	var extra []string
	needsRSA := strings.HasPrefix(id.Name, "rsa_")
	needsCurve := version == tlsprobe.VersionTLS12 && strings.HasPrefix(id.Name, "ecdsa_") && !strings.Contains(id.Name, "brainpool")
	unknown := false
	if needsRSA {
		if key != nil && key.KeyType == "RSA" && key.KeyBits > 0 {
			bits = key.KeyBits
			detail = key.KeyLabel() + " certificate"
		} else {
			unknown = true
			detail = "RSA certificate key size unknown"
		}
	}
	if needsCurve {
		if key != nil && key.KeyType == "ECDSA" && key.Curve != "" {
			subst, extra = r.curveSubst(id, key.Curve)
			detail = key.KeyLabel() + " certificate"
		} else {
			unknown = true
			detail = "TLS 1.2 certificate curve unknown"
			subst = map[string][]string{}
			for _, u := range id.Uses {
				if strings.HasPrefix(u, "ecdsa-") {
					subst[u] = nil
				}
			}
		}
	}
	rating := r.pol.Rate(id, r.on, bits, extra, subst)
	if unknown && r.pol.Category(rating.Status) != "forbidden" {
		rating.Status = policy.NotCovered
		rating.Next = nil
	}
	r.Add(section, id.Name, detail, rating)
}

// certificates rates every certificate on each chain the server sent, from
// the leaf towards the root: each certificate's key, and its signature using
// the issuer's key. A root's self-signature is not rated, because trust in a
// root comes from the trust store, not from its signature; its key is rated.
// With r.FetchIssuers set, issuers the server did not send are fetched from
// the caIssuers URLs. It returns the leaves.
func (r *Report) certificates(chains [][][]byte) []*certinfo.Info {
	type observed struct {
		cert   *chain.Cert
		index  int
		issuer *chain.Cert
	}
	// Chains that differ only in length name the same URLs: fetch each once.
	type fetched struct {
		ders [][]byte
		err  error
	}
	cache := map[string]fetched{}
	fetch := func(url string) ([][]byte, error) {
		f, ok := cache[url]
		if !ok {
			f.ders, f.err = r.FetchIssuers(url)
			cache[url] = f
		}
		return f.ders, f.err
	}
	var observations []observed
	indices := map[string]int{}
	var leaves []*certinfo.Info
	var unused, unresolved []*chain.Cert
	for _, sent := range chains {
		path, others, errs := chain.Build(sent)
		for _, err := range errs {
			r.Note("could not parse a certificate: %v", err)
		}
		if len(path) == 0 {
			continue
		}
		leaves = append(leaves, path[0].Info)
		if r.FetchIssuers != nil {
			var notes []string
			path, notes = chain.Complete(path, fetch, 5)
			for _, n := range notes {
				if !slices.Contains(r.Notes, n) {
					r.Notes = append(r.Notes, n)
				}
			}
		}
		for i, c := range path {
			var issuer *chain.Cert
			if i+1 < len(path) {
				issuer = path[i+1]
			} else if c.SelfSigned() {
				issuer = c
			}
			if pos, exists := indices[c.SHA256]; exists {
				// A later chain may have the issuer, or a verified one, that an
				// earlier chain lacked.
				old := &observations[pos]
				if issuer != nil && (old.issuer == nil || chain.Relation(c, old.issuer) != chain.SignatureVerified &&
					chain.Relation(c, issuer) == chain.SignatureVerified) {
					old.issuer = issuer
				}
				if i == 0 {
					old.index = 0
				}
			} else {
				indices[c.SHA256] = len(observations)
				observations = append(observations, observed{c, i, issuer})
			}
		}
		unused = append(unused, others...)
		if top := path[len(path)-1]; !top.SelfSigned() {
			unresolved = append(unresolved, top)
		}
	}
	for _, o := range observations {
		r.certificate(o.cert, o.index, o.issuer)
	}
	warned := map[string]bool{}
	for _, c := range unused {
		if _, known := indices[c.SHA256]; !known && !warned[c.SHA256] {
			r.Note("the server sent a certificate that is not on the leaf's chain: %s", c.Subject)
			warned[c.SHA256] = true
		}
	}
	for _, top := range unresolved {
		if observations[indices[top.SHA256]].issuer != nil || warned[top.SHA256] {
			continue
		}
		warned[top.SHA256] = true
		how := "was not sent by the server"
		if r.FetchIssuers == nil {
			how += " (-fetch-issuers fetches it from the caIssuers URL)"
		} else {
			how += " and could not be fetched"
		}
		r.Note("the chain ends at %s: its issuer, %s, %s, so that issuer's key is not rated", top.Subject, top.Issuer, how)
	}
	return leaves
}

// certificate rates one certificate at position i of its path (0 is the leaf).
func (r *Report) certificate(c *chain.Cert, i int, issuer *chain.Cert) {
	pol := r.pol
	const section = "Certificates"
	role := "CA"
	switch {
	case i == 0:
		role = "leaf"
	case c.SelfSigned():
		role = "root"
	}
	who := fmt.Sprintf("%s, sha256 %s", c.Subject, c.SHA256[:16])
	if c.From != "server" {
		who += ", fetched from " + c.From
	}

	keyName := role + " key " + c.KeyLabel()
	if c.KeyType == "ECDSA" {
		r.RateAs(section, keyName, pol.X509.ECDSACurves, c.Curve, who, 0, nil, nil)
	} else {
		r.RateAs(section, keyName, pol.X509.PublicKeys, c.KeyType, who, c.KeyBits, nil, nil)
	}

	if i > 0 && c.SelfSigned() {
		return // a root's self-signature
	}
	sigName := role + " signature " + c.SigAlg
	var detail string
	switch {
	case issuer == nil:
		detail = "issuer key unknown; " + who
	case issuer == c:
		detail = "self-signed; " + who
	default:
		detail = fmt.Sprintf("signed by %s key %s; %s", issuer.Subject, issuer.KeyLabel(), who)
		if chain.Relation(c, issuer) != chain.SignatureVerified {
			detail += "; issuer matched by name, signature not verified"
		}
	}
	id, ok := pol.X509.SignatureAlgorithms[c.SigAlg]
	if !ok {
		r.AddUnlisted(section, sigName, detail)
		return
	}
	var extra []string
	if c.SigHash != "" {
		extra = append(extra, c.SigHash)
	}
	var subst map[string][]string
	bits := 0
	if issuer != nil {
		bits = issuer.KeyBits
		if id.CertificateCurve && issuer.Curve != "" {
			var more []string
			subst, more = r.curveSubst(id, issuer.Curve)
			extra = append(extra, more...)
		}
	}
	r.Add(section, sigName, detail, pol.Rate(id, r.on, bits, extra, subst))
}

// curveSubst rates an ECDSA signature on the signing key's curve: it replaces
// the identifier's ecdsa-* primitives with the curve's, or returns the curve's
// primitives to add when the identifier names only a hash. A curve the policy
// does not list is rated as unlisted.
func (r *Report) curveSubst(id policy.Ident, curve string) (map[string][]string, []string) {
	uses := []string{"curve " + curve}
	if cid, ok := r.pol.X509.ECDSACurves[curve]; ok {
		uses = cid.Uses
	}
	subst := map[string][]string{}
	for _, u := range id.Uses {
		if strings.HasPrefix(u, "ecdsa-") {
			subst[u] = uses
		}
	}
	if len(subst) == 0 {
		return nil, uses
	}
	return subst, nil
}
