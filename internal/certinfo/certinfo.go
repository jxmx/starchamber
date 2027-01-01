// Package certinfo extracts the key and signature algorithm from an X.509
// certificate. It reads the ASN.1 directly so that it also works for keys the
// standard library does not support (brainpool, K/B curves, Ed448, ML-DSA).
package certinfo

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
)

// Info describes one certificate.
type Info struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	SHA256  string `json:"sha256"`
	KeyType string `json:"key_type"`                 // policy x509.public_keys name, or "ECDSA"
	KeyBits int    `json:"key_bits,omitempty"`       // RSA modulus or DSA prime size
	Curve   string `json:"curve,omitempty"`          // ECDSA curve name, as in x509.ecdsa_curves
	SigAlg  string `json:"signature_algorithm"`      // policy x509.signature_algorithms name
	SigHash string `json:"signature_hash,omitempty"` // hash primitive for RSASSA-PSS

	// CAIssuers are the Authority Information Access URLs for the issuer's certificate.
	CAIssuers []string `json:"ca_issuers,omitempty"`
}

// SelfIssued reports whether the subject and issuer names are the same, as for
// a root CA.
func (i *Info) SelfIssued() bool { return i.Subject == i.Issuer }

// KeyLabel is a short human description of the key.
func (i *Info) KeyLabel() string {
	switch {
	case i.Curve != "":
		return "ECDSA " + i.Curve
	case i.KeyBits > 0:
		return fmt.Sprintf("%s %d", i.KeyType, i.KeyBits)
	}
	return i.KeyType
}

type certificate struct {
	TBS    tbsCertificate
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

type tbsCertificate struct {
	Version    int `asn1:"optional,explicit,default:0,tag:0"`
	Serial     *big.Int
	SigAlg     pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	Validity   asn1.RawValue
	Subject    asn1.RawValue
	SPKI       spki
	IssuerUID  asn1.BitString `asn1:"optional,tag:1"`
	SubjectUID asn1.BitString `asn1:"optional,tag:2"`
	Extensions asn1.RawValue  `asn1:"optional,explicit,tag:3"`
}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

var sigAlgs = map[string]string{
	"1.2.840.113549.1.1.4":    "md5WithRSAEncryption",
	"1.2.840.113549.1.1.5":    "sha1WithRSAEncryption",
	"1.2.840.113549.1.1.14":   "sha224WithRSAEncryption",
	"1.2.840.113549.1.1.11":   "sha256WithRSAEncryption",
	"1.2.840.113549.1.1.12":   "sha384WithRSAEncryption",
	"1.2.840.113549.1.1.13":   "sha512WithRSAEncryption",
	"1.2.840.113549.1.1.10":   "rsassaPss",
	"1.2.840.10045.4.1":       "ecdsa-with-SHA1",
	"1.2.840.10045.4.3.1":     "ecdsa-with-SHA224",
	"1.2.840.10045.4.3.2":     "ecdsa-with-SHA256",
	"1.2.840.10045.4.3.3":     "ecdsa-with-SHA384",
	"1.2.840.10045.4.3.4":     "ecdsa-with-SHA512",
	"1.2.840.10040.4.3":       "dsaWithSHA1",
	"2.16.840.1.101.3.4.3.2":  "dsa_with_SHA256",
	"1.3.101.112":             "ED25519",
	"1.3.101.113":             "ED448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

var keyTypes = map[string]string{
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.113549.1.1.10":   "RSA",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.2.840.10040.4.1":       "DSA",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
}

// Curve OIDs. NIST curve OIDs match the NIST transition catalog.
var curves = map[string]string{
	"1.2.840.10045.3.1.1":   "P-192",
	"1.3.132.0.33":          "P-224",
	"1.2.840.10045.3.1.7":   "P-256",
	"1.3.132.0.34":          "P-384",
	"1.3.132.0.35":          "P-521",
	"1.3.132.0.1":           "K-163",
	"1.3.132.0.26":          "K-233",
	"1.3.132.0.16":          "K-283",
	"1.3.132.0.36":          "K-409",
	"1.3.132.0.38":          "K-571",
	"1.3.132.0.15":          "B-163",
	"1.3.132.0.27":          "B-233",
	"1.3.132.0.17":          "B-283",
	"1.3.132.0.37":          "B-409",
	"1.3.132.0.39":          "B-571",
	"1.3.36.3.3.2.8.1.1.7":  "brainpoolP256r1",
	"1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
	"1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}

var hashes = map[string]string{
	"1.3.14.3.2.26":          "sha1-sign",
	"2.16.840.1.101.3.4.2.4": "sha224",
	"2.16.840.1.101.3.4.2.1": "sha256",
	"2.16.840.1.101.3.4.2.2": "sha384",
	"2.16.840.1.101.3.4.2.3": "sha512",
}

func init() {
	// SLH-DSA: id-slh-dsa-sha2-128s (.20) through id-slh-dsa-shake-256f (.31).
	for i := 20; i <= 31; i++ {
		oid := fmt.Sprintf("2.16.840.1.101.3.4.3.%d", i)
		sigAlgs[oid] = "SLH-DSA"
		keyTypes[oid] = "SLH-DSA"
	}
}

// Parse decodes a DER certificate.
func Parse(der []byte) (*Info, error) {
	var c certificate
	if rest, err := asn1.Unmarshal(der, &c); err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	} else if len(rest) > 0 {
		return nil, fmt.Errorf("certificate: trailing data")
	}
	if !c.TBS.SigAlg.Algorithm.Equal(c.SigAlg.Algorithm) || !bytes.Equal(c.TBS.SigAlg.Parameters.FullBytes, c.SigAlg.Parameters.FullBytes) {
		return nil, fmt.Errorf("certificate: conflicting signature algorithm identifiers")
	}
	sum := sha256.Sum256(der)
	info := &Info{
		Subject: name(c.TBS.Subject.FullBytes),
		Issuer:  name(c.TBS.Issuer.FullBytes),
		SHA256:  hex.EncodeToString(sum[:]),
	}

	sigOID := c.SigAlg.Algorithm.String()
	info.SigAlg = sigAlgs[sigOID]
	if info.SigAlg == "" {
		info.SigAlg = "OID " + sigOID
	}
	if info.SigAlg == "rsassaPss" {
		info.SigHash = pssHash(c.SigAlg.Parameters.FullBytes)
	}

	keyOID := c.TBS.SPKI.Algorithm.Algorithm.String()
	info.KeyType = keyTypes[keyOID]
	switch info.KeyType {
	case "":
		info.KeyType = "OID " + keyOID
	case "RSA":
		var pub struct {
			N, E *big.Int
		}
		if rest, err := asn1.Unmarshal(c.TBS.SPKI.PublicKey.RightAlign(), &pub); err != nil || len(rest) != 0 || pub.N == nil || pub.N.Sign() <= 0 || pub.E.Sign() <= 0 {
			return nil, fmt.Errorf("certificate: malformed RSA public key")
		}
		info.KeyBits = pub.N.BitLen()
	case "ECDSA":
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(c.TBS.SPKI.Algorithm.Parameters.FullBytes, &curve); err == nil {
			info.Curve = curves[curve.String()]
			if info.Curve == "" {
				info.Curve = "OID " + curve.String()
			}
		} else {
			info.Curve = "explicit parameters"
		}
	case "DSA":
		var params struct{ P, Q, G *big.Int }
		if _, err := asn1.Unmarshal(c.TBS.SPKI.Algorithm.Parameters.FullBytes, &params); err == nil && params.P != nil {
			info.KeyBits = params.P.BitLen()
		}
	}
	info.CAIssuers = caIssuers(c.TBS.Extensions.Bytes)
	return info, nil
}

var (
	oidAIA       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidCAIssuers = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
)

// caIssuers returns the caIssuers URIs of the Authority Information Access
// extension (RFC 5280 4.2.2.1).
func caIssuers(exts []byte) []string {
	var list []pkix.Extension
	if len(exts) == 0 {
		return nil
	}
	if _, err := asn1.Unmarshal(exts, &list); err != nil {
		return nil
	}
	var urls []string
	for _, e := range list {
		if !e.Id.Equal(oidAIA) {
			continue
		}
		var ads []struct {
			Method   asn1.ObjectIdentifier
			Location asn1.RawValue
		}
		if _, err := asn1.Unmarshal(e.Value, &ads); err != nil {
			return nil
		}
		for _, ad := range ads {
			// GeneralName uniformResourceIdentifier: [6] IA5String.
			if ad.Method.Equal(oidCAIssuers) && ad.Location.Class == asn1.ClassContextSpecific && ad.Location.Tag == 6 {
				urls = append(urls, string(ad.Location.Bytes))
			}
		}
	}
	return urls
}

func name(der []byte) string {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(der, &rdn); err != nil {
		return ""
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	return n.String()
}

// pssHash returns the hash primitive named in RSASSA-PSS parameters.
func pssHash(params []byte) string {
	var p struct {
		Hash pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(params, &p); err != nil || len(p.Hash.Algorithm) == 0 {
		return "sha1-sign" // RFC 4055 default
	}
	if h := hashes[p.Hash.Algorithm.String()]; h != "" {
		return h
	}
	return "hash OID " + p.Hash.Algorithm.String() // not a primitive: rated not_covered
}
