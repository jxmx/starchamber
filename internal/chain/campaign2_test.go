package chain

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCampaign2IssuerRequestBudget(t *testing.T) {
	for _, limit := range []int{0, 1, 2, 5} {
		root := issue(t, "budget root", nil)
		var urls []string
		for i := 0; i < limit+1; i++ {
			urls = append(urls, fmt.Sprintf("http://fixture.invalid/issuer-%d", i))
		}
		leaf := issue(t, "budget leaf", root, urls...)
		path, _, e := Build([][]byte{leaf.der})
		if len(e) > 0 {
			t.Fatal(e)
		}
		calls := 0
		out, notes := Complete(path, func(string) ([][]byte, error) { calls++; return nil, errors.New("fixture unavailable") }, limit)
		if len(out) != 1 {
			t.Fatal("failure fabricated certificate")
		}
		if calls > limit {
			t.Errorf("limit=%d made %d requests; expected total budget; notes=%d", limit, calls, len(notes))
		}
	}
}
func TestCampaign2IssuerFallback(t *testing.T) {
	root := issue(t, "fallback root", nil)
	leaf := issue(t, "fallback leaf", root, "http://fixture.invalid/missing", "http://fixture.invalid/root")
	path, _, _ := Build([][]byte{leaf.der})
	var urls []string
	out, notes := Complete(path, func(url string) ([][]byte, error) {
		urls = append(urls, url)
		if len(urls) == 1 {
			return nil, errors.New("fixture first URL unavailable")
		}
		return [][]byte{root.der}, nil
	}, 5)
	if len(urls) != 2 || len(out) != 2 || !bytes.Equal(out[1].DER, root.der) || out[1].From != "http://fixture.invalid/root" || len(notes) < 2 {
		t.Fatalf("fallback calls=%v path=%d notes=%v", urls, len(out), notes)
	}
}
func TestCampaign2HTTPRepresentations(t *testing.T) {
	cert := issue(t, "HTTP fixture", nil)
	forms := map[string][]byte{"/der": cert.der, "/pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.der}), "/p7c": p7c(t, cert.der)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/der", http.StatusFound)
			return
		}
		if v, ok := forms[r.URL.Path]; ok {
			w.Write(v)
			return
		}
		http.Error(w, "fixture missing", 404)
	}))
	defer srv.Close()
	fetch := HTTPFetcher(3 * time.Second)
	for _, path := range []string{"/der", "/pem", "/p7c", "/redirect"} {
		got, e := fetch(srv.URL + path)
		if e != nil || len(got) != 1 || !bytes.Equal(got[0], cert.der) {
			t.Errorf("%s representation changed: %v", path, e)
		}
	}
	for _, url := range []string{srv.URL + "/missing", "file:///fixture", "ldap://fixture.invalid/cert", "data:application/octet-stream,fixture"} {
		if _, e := fetch(url); e == nil {
			t.Errorf("unsupported or non-200 response accepted: %s", url)
		}
	}
}
