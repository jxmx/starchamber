// Package chain orders the certificates a server sends into a path from the
// leaf to the root, and can complete the path from Authority Information
// Access (caIssuers) URLs.
package chain

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"starchamber/internal/certinfo"
)

// Cert is one certificate on a path.
type Cert struct {
	*certinfo.Info
	DER  []byte `json:"-"`
	From string `json:"from"` // "server", or the URL it was fetched from
}

// Fetcher returns the certificates published at a caIssuers URL.
type Fetcher func(url string) ([][]byte, error)

// Build orders the certificates a server sent. The first one is the leaf; each
// certificate on the path is followed by its issuer, found by name, until a
// self-issued certificate or one whose issuer was not sent. It also returns
// the sent certificates that are not on the path, and parse errors.
func Build(sent [][]byte) (path, unused []*Cert, errs []error) {
	var certs []*Cert
	for _, der := range sent {
		info, err := certinfo.Parse(der)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		certs = append(certs, &Cert{Info: info, DER: der, From: "server"})
	}
	if len(certs) == 0 || len(errs) > 0 && !bytes.Equal(certs[0].DER, sent[0]) {
		// No leaf to start from.
		return nil, certs, errs
	}
	path = []*Cert{certs[0]}
	on := map[string]bool{certs[0].SHA256: true}
	for {
		top := path[len(path)-1]
		if top.SelfIssued() {
			break
		}
		next := issuerOf(top, certs, on)
		if next == nil {
			break
		}
		path = append(path, next)
		on[next.SHA256] = true
	}
	for _, c := range certs {
		if !on[c.SHA256] {
			unused = append(unused, c)
			on[c.SHA256] = true // and list duplicates once
		}
	}
	return path, unused, errs
}

// issuerOf finds c's issuer among certs, skipping those already on the path.
// A self-issued candidate (a root) is preferred only if nothing else matches,
// so that a cross-signed intermediate is followed first.
func issuerOf(c *Cert, certs []*Cert, on map[string]bool) *Cert {
	var root *Cert
	for _, cand := range certs {
		if on[cand.SHA256] || cand.Subject != c.Issuer {
			continue
		}
		if !cand.SelfIssued() {
			return cand
		}
		if root == nil {
			root = cand
		}
	}
	return root
}

// Complete extends a path whose top certificate is not self-issued, by
// fetching its issuer from the caIssuers URLs, at most limit times. It returns
// the new path and notes on what was fetched or failed.
func Complete(path []*Cert, fetch Fetcher, limit int) ([]*Cert, []string) {
	var notes []string
	if len(path) == 0 {
		return path, nil
	}
	on := map[string]bool{}
	for _, c := range path {
		on[c.SHA256] = true
	}
	for range limit {
		top := path[len(path)-1]
		if top.SelfIssued() {
			break
		}
		if len(top.CAIssuers) == 0 {
			notes = append(notes, fmt.Sprintf("%s has no caIssuers URL to fetch its issuer from", top.Subject))
			break
		}
		var found *Cert
		for _, url := range top.CAIssuers {
			ders, err := fetch(url)
			if err != nil {
				notes = append(notes, fmt.Sprintf("fetching issuer of %s from %s: %v", top.Subject, url, err))
				continue
			}
			var certs []*Cert
			for _, der := range ders {
				if info, err := certinfo.Parse(der); err == nil {
					certs = append(certs, &Cert{Info: info, DER: der, From: url})
				}
			}
			if found = issuerOf(top, certs, on); found != nil {
				break
			}
			notes = append(notes, fmt.Sprintf("%s did not contain the issuer of %s", url, top.Subject))
		}
		if found == nil {
			break
		}
		notes = append(notes, fmt.Sprintf("fetched %s from %s", found.Subject, found.From))
		path = append(path, found)
		on[found.SHA256] = true
	}
	return path, notes
}

// HTTPFetcher fetches caIssuers URLs over HTTP or HTTPS (other schemes, such
// as ldap://, are refused).
func HTTPFetcher(timeout time.Duration) Fetcher {
	client := &http.Client{Timeout: timeout}
	return func(url string) ([][]byte, error) {
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			return nil, errors.New("only http and https URLs are fetched")
		}
		resp, err := client.Get(url)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %s", resp.Status)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
		return Decode(data)
	}
}

// Decode reads certificates published as DER, PEM, or a certs-only PKCS #7
// bundle (.p7c), in DER or PEM.
func Decode(data []byte) ([][]byte, error) {
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		var out [][]byte
		for {
			var block *pem.Block
			block, data = pem.Decode(data)
			if block == nil {
				break
			}
			switch block.Type {
			case "CERTIFICATE":
				out = append(out, block.Bytes)
			case "PKCS7":
				certs, err := pkcs7Certs(block.Bytes)
				if err != nil {
					return nil, err
				}
				out = append(out, certs...)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no certificates in PEM data")
		}
		return out, nil
	}
	if _, err := certinfo.Parse(data); err == nil {
		return [][]byte{data}, nil
	}
	return pkcs7Certs(data)
}

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// pkcs7Certs returns the certificates of a PKCS #7 SignedData (RFC 2315).
func pkcs7Certs(der []byte) ([][]byte, error) {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil || !ci.Type.Equal(oidSignedData) {
		return nil, errors.New("not a certificate or PKCS #7 bundle")
	}
	var sd struct {
		Version     int
		Digests     asn1.RawValue
		ContentInfo asn1.RawValue
		Certs       asn1.RawValue `asn1:"optional,tag:0"`
		CRLs        asn1.RawValue `asn1:"optional,tag:1"`
		SignerInfos asn1.RawValue
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("PKCS #7: %w", err)
	}
	var out [][]byte
	for rest := sd.Certs.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			return nil, fmt.Errorf("PKCS #7: %w", err)
		}
		out = append(out, raw.FullBytes)
	}
	if len(out) == 0 {
		return nil, errors.New("PKCS #7 bundle has no certificates")
	}
	return out, nil
}
