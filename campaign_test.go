package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"starchamber/policy"
	"testing"
)

func TestCampaignCLIListingModes(t *testing.T) {
	n := 0
	for _, profile := range policy.ProfileNames() {
		for _, date := range []string{"2027-01-01", "2028-01-01", "2029-01-01", "2031-01-01", "2032-01-01", "2033-01-01", "2040-01-01"} {
			var canonical any
			for _, args := range [][]string{{"policy", "-json", "-profile", profile, "-date", date}, {"policy", "--profile=" + profile, "--date=" + date, "--json=true"}} {
				var out, err bytes.Buffer
				if code := run(args, &out, &err); code != 0 {
					t.Fatalf("%v exit %d %s", args, code, err.String())
				}
				var got any
				if e := json.Unmarshal(out.Bytes(), &got); e != nil {
					t.Fatal(e)
				}
				if canonical == nil {
					canonical = got
				} else if !reflect.DeepEqual(got, canonical) {
					t.Fatal("flag syntax changes listing")
				}
				n++
			}
		}
	}
	t.Logf("%d JSON/CLI equivalence checks", n)
}
func TestCampaignCLISplitTargets(t *testing.T) {
	for _, c := range []struct{ in, port, host, addr string }{{"example.test", "443", "example.test", "example.test:443"}, {"example.test:8443", "443", "example.test", "example.test:8443"}, {"[::1]:8443", "443", "::1", "[::1]:8443"}, {"::1", "443", "::1", "[::1]:443"}} {
		host, addr := splitTarget(c.in, c.port)
		if host != c.host || addr != c.addr {
			t.Fatalf("%s => %s %s", c.in, host, addr)
		}
	}
}
