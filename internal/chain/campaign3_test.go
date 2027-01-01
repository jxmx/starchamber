package chain

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestCampaign3RedirectAccountingObservation(t *testing.T) {
	root := issue(t, "redirect root", nil)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		n, _ := strconv.Atoi(r.URL.Path[1:])
		if n < 5 {
			http.Redirect(w, r, fmt.Sprintf("/%d", n+1), 302)
			return
		}
		w.Write(root.der)
	}))
	defer srv.Close()
	leaf := issue(t, "redirect leaf", root, srv.URL+"/0")
	path, _, _ := Build([][]byte{leaf.der})
	calls := 0
	httpFetch := HTTPFetcher(3 * time.Second)
	out, notes := Complete(path, func(url string) ([][]byte, error) { calls++; return httpFetch(url) }, 5)
	if len(out) != 2 {
		t.Fatalf("redirect fixture did not complete: %v", notes)
	}
	t.Logf("OBSERVATION: logical fetch calls=%d physical HTTP requests=%d, default chain limit=5; redirect hops are outside the logical fetch budget", calls, requests.Load())
	if calls != 1 || requests.Load() != 6 {
		t.Fatal("unexpected fixture accounting")
	}
}
func TestCampaign3OversizeIssuerBody(t *testing.T) {
	a, b := issue(t, "first certificate", nil), issue(t, "later certificate", nil)
	body := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.der}), bytes.Repeat([]byte(" "), 1<<20)...)
	body = append(body, byte('\n'))
	body = append(body, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.der})...)
	oracle, e := Decode(body)
	if e != nil || len(oracle) != 2 {
		t.Fatal("complete PEM bundle oracle failed")
	}
	for _, fixedLength := range []bool{false, true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fixedLength {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			}
			w.Write(body)
		}))
		got, e := HTTPFetcher(3 * time.Second)(srv.URL)
		srv.Close()
		if e == nil && len(got) != len(oracle) {
			t.Errorf("Content-Length=%t: oversized complete two-certificate response silently reduced to %d certificate(s)", fixedLength, len(got))
		}
	}
}
func TestCampaign3HTTPResponseBoundaries(t *testing.T) {
	cert := issue(t, "boundary root", nil)
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.der})
	for _, size := range []int{len(p), (1 << 20) - 1, 1 << 20} {
		body := append(bytes.Clone(p), bytes.Repeat([]byte(" "), size-len(p))...)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
		got, e := HTTPFetcher(3 * time.Second)(srv.URL)
		srv.Close()
		if e != nil || len(got) != 1 || !bytes.Equal(got[0], cert.der) {
			t.Fatalf("within-limit body=%d err=%v count=%d", size, e, len(got))
		}
	}
	t.Log("valid PEM response controls at ordinary size, 1MiB-1 and exactly 1MiB")
}

func TestCampaign3LargeValidIssuerBundle(t *testing.T) {
	a, b := issue(t, "near-limit first", nil), issue(t, "near-limit second", nil)
	pa, pb := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.der})
	body := append(bytes.Clone(pa), bytes.Repeat([]byte(" "), (1<<20)-len(pa)-len(pb)-1)...)
	body = append(body, '\n')
	body = append(body, pb...)
	oracle, e := Decode(body)
	if e != nil || len(oracle) != 2 || len(body) != 1<<20 {
		t.Fatal("near-limit bundle control failed")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	got, e := HTTPFetcher(time.Second)(srv.URL)
	if e != nil || len(got) != 2 {
		t.Fatalf("valid complete 1MiB bundle changed to %d certificates, error %v", len(got), e)
	}
}
func TestCampaign3HTTPClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	start := time.Now()
	_, e := HTTPFetcher(70 * time.Millisecond)(srv.URL)
	elapsed := time.Since(start)
	if e == nil || elapsed > time.Second {
		t.Fatalf("HTTP timeout lost: elapsed=%s error=%v", elapsed, e)
	}
	t.Logf("70ms HTTP budget observed %s", elapsed)
}
