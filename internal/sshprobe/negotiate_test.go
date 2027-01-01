package sshprobe

import (
	"testing"
	"time"
)

// The JSON field rsa_host_key_bits stays filled in when a server offers its
// one RSA key under several algorithm names, as nearly all servers do.
func TestRSAHostKeyBitsWhenSizesAgree(t *testing.T) {
	server := baseKex2([]string{"curve25519-sha256"}, []string{"rsa-sha2-512", "rsa-sha2-256"})
	addr := startFixture2(t, server, false, func(s *conn, _ *kexInit, _ []byte) {
		s.writePacket(appendString([]byte{msgKexReply}, rsaBlob2(3072)))
	})
	res, err := Probe(addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.RSAHostKeyBits != 3072 || len(res.RSAHostKeySizes) != 2 {
		t.Errorf("bits %d, sizes %v", res.RSAHostKeyBits, res.RSAHostKeySizes)
	}
}

// RFC 4253 section 7: a guess is right only if both sides list the same
// algorithm first, even if negotiation then lands on the guessed one.
func TestGuessComparesFirstPreferences(t *testing.T) {
	server := &kexInit{kex: []string{"b", "c"}, hostKey: []string{"k"}, firstGuess: true}
	for _, tt := range []struct {
		kex, hostKey []string
		wrong        bool
	}{
		{[]string{"b"}, []string{"k"}, false},
		{[]string{"b", "c"}, []string{"k", "j"}, false},
		{[]string{"c"}, []string{"k"}, true},
		{[]string{"a", "b"}, []string{"k"}, true},
		{[]string{"b"}, []string{"j", "k"}, true},
	} {
		if got := server.guessedWrong(tt.kex, tt.hostKey); got != tt.wrong {
			t.Errorf("client %v/%v: wrong guess = %v, want %v", tt.kex, tt.hostKey, got, tt.wrong)
		}
	}
	server.firstGuess = false
	if server.guessedWrong([]string{"c"}, []string{"k"}) {
		t.Error("no guess was sent, but one would be skipped")
	}
}

// The reserved field is for future extensions, so its value is ignored.
func TestKexInitReservedIgnored(t *testing.T) {
	p := baseKex2([]string{"curve25519-sha256"}, []string{"ssh-ed25519"}).marshal()
	p[len(p)-1] = 1
	if _, err := parseKexInit(p); err != nil {
		t.Error(err)
	}
}
