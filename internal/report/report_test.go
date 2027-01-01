package report

import (
	"testing"
	"time"

	"starchamber/internal/sshprobe"
	"starchamber/policy"
)

func find(r *Report, section, name string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].Section == section && r.Findings[i].Name == name {
			return &r.Findings[i]
		}
	}
	return nil
}

func TestSSHRating(t *testing.T) {
	pol, err := policy.Default()
	if err != nil {
		t.Fatal(err)
	}
	on := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	res := &sshprobe.Results{
		Banner:  "SSH-2.0-Test",
		Kex:     []string{"mlkem768x25519-sha256", "diffie-hellman-group-exchange-sha256", "ext-info-s", "made-up-kex"},
		HostKey: []string{"rsa-sha2-512"}, RSAHostKeyBits: 1024,
		CiphersC2S: []string{"aes256-ctr"}, CiphersS2C: []string{"aes256-ctr"},
		MACsC2S: []string{"hmac-sha2-256"}, MACsS2C: []string{"hmac-sha2-256"},
	}

	cases := []struct {
		primes []sshprobe.GEXPrime
		want   string
	}{
		{nil, "forbidden"},
		{[]sshprobe.GEXPrime{{Requested: 2048, Bits: 2048, Listed: "modp_2048"}}, "permitted"},
		{[]sshprobe.GEXPrime{{Requested: 2048, Bits: 2048, Listed: "modp_2048"}, {Requested: 4096, Bits: 4096}}, "forbidden"},
	}
	for i, c := range cases {
		res.GEXPrimes = c.primes
		r := New(pol, on, "x", "SSH", "test")
		r.SSH(res)
		f := find(r, "Key exchange", "diffie-hellman-group-exchange-sha256")
		if f == nil || f.Category != c.want {
			t.Errorf("case %d: gex = %+v, want %s", i, f, c.want)
		}
		if f := find(r, "Key exchange", "ext-info-s"); f != nil {
			t.Error("ext-info-s should be ignored")
		}
		if f := find(r, "Key exchange", "made-up-kex"); f == nil || f.Category != "unrated" {
			t.Errorf("unknown kex = %+v", f)
		}
		if f := find(r, "Host key algorithms", "rsa-sha2-512"); f == nil || f.Category != "forbidden" {
			t.Errorf("1024-bit RSA host key = %+v", f)
		}
		if r.ExitCode() != 2 {
			t.Errorf("exit code = %d", r.ExitCode())
		}
	}
}
