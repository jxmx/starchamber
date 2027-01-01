package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

type rejectingWriter struct{}

func (rejectingWriter) Write([]byte) (int, error) { return 0, errors.New("fixture write failed") }
func TestPraxisTextOutputFailure(t *testing.T) {
	for _, args := range [][]string{{"policy"}, {"version"}} {
		var err bytes.Buffer
		if code := run(args, rejectingWriter{}, &err); code != 3 {
			t.Errorf("%v lost all output, status %d stderr=%q", args, code, err.String())
		}
	}
}
func TestPraxisJSONOutputFailureControl(t *testing.T) {
	var err bytes.Buffer
	if code := run([]string{"policy", "-json"}, rejectingWriter{}, &err); code != 3 || !strings.Contains(err.String(), "fixture write failed") {
		t.Errorf("JSON error control status %d stderr=%s", code, err.String())
	}
}
func TestPraxisNonTLSNeverPermit(t *testing.T) {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	var out, stderr bytes.Buffer
	code := run([]string{"tls", "-json", "-timeout", "1s", ln.Addr().String()}, &out, &stderr)
	ln.Close()
	<-done
	if code != 3 {
		var data map[string]any
		if e := json.Unmarshal(out.Bytes(), &data); e != nil {
			t.Fatalf("status %d invalid JSON %s %v", code, out.String(), e)
		}
		t.Errorf("fixture accepted no TLS version, exit %d category=%v status=%v notes=%v", code, data["category"], data["status"], data["notes"])
	}
}
func TestPraxisPolicyListingNoNetwork(t *testing.T) {
	for _, profile := range []string{"nist", "cnsa2"} {
		var out bytes.Buffer
		for _, date := range []string{"2027-01-01", "2028-01-01", "2031-01-01", "2033-01-01"} {
			out.Reset()
			if code := run([]string{"policy", "-date", date, "-profile", profile, "-json"}, &out, io.Discard); code != 0 {
				t.Fatalf("%s %s: %d", profile, date, code)
			}
			data := map[string]any{}
			if e := json.Unmarshal(out.Bytes(), &data); e != nil {
				t.Fatal(e)
			}
			if data["evaluated_for"] != date {
				t.Fatal(data)
			}
		}
	}
}
