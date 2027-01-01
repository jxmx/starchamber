package sshprobe

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"starchamber/internal/dh"
)

type recordedSSH2 struct {
	mu      sync.Mutex
	methods []string
}

func (r *recordedSSH2) add(s string) { r.mu.Lock(); r.methods = append(r.methods, s); r.mu.Unlock() }
func (r *recordedSSH2) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.methods)
}

func baseKex2(kex, host []string) *kexInit {
	return &kexInit{kex: kex, hostKey: host, encC2S: []string{"aes256-gcm@openssh.com"}, encS2C: []string{"aes256-gcm@openssh.com"}, macC2S: []string{"hmac-sha2-256"}, macS2C: []string{"hmac-sha2-256"}, compC2S: []string{"none"}, compS2C: []string{"none"}}
}

// All connections are confined to a private ephemeral loopback listener. The fake peers
// only emit/list protocol metadata, not actual key establishment or authentication.
func startFixture2(t *testing.T, server *kexInit, guess bool, reply func(*conn, *kexInit, []byte)) string {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var inFlight sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			inFlight.Add(1)
			go func() {
				defer inFlight.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				s := &conn{c: c, r: bufio.NewReader(c)}
				if _, e := fmt.Fprint(c, "SSH-2.0-PraxisFixture\r\n"); e != nil {
					return
				}
				if _, e := s.r.ReadString('\n'); e != nil {
					return
				}
				payload := server.marshal()
				if guess {
					payload[len(payload)-5] = 1
				}
				if e := s.writePacket(payload); e != nil {
					return
				}
				// If the server guesses RSA key exchange, its initial message uses type 30.
				// Our fixture only needs the message type to witness whether it is skipped.
				if guess {
					if e := s.writePacket(appendString(appendString([]byte{30}, rsaBlob2(2048)), rsaBlob2(2048))); e != nil {
						return
					}
				}
				raw, e := s.next()
				if e != nil {
					return
				}
				chosen, e := parseKexInit(raw)
				if e != nil {
					return
				}
				input, e := s.next()
				if e != nil {
					return
				}
				reply(s, chosen, input)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done; inFlight.Wait() })
	return ln.Addr().String()
}

func rsaBlob2(bits int) []byte {
	// Synthetic key metadata (not used for cryptography).
	modulus := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), big.NewInt(1))
	blob := appendString(nil, []byte("ssh-rsa"))
	blob = appendMpint(blob, big.NewInt(65537))
	return appendMpint(blob, modulus)
}

func TestPraxis2WrongOptimisticKexPacket(t *testing.T) {
	server := baseKex2([]string{"rsa2048-sha256", "curve25519-sha256"}, []string{"rsa-sha2-512"})
	for _, guess := range []bool{false, true} {
		addr := startFixture2(t, server, guess, func(s *conn, chosen *kexInit, input []byte) {
			if len(chosen.kex) != 1 || chosen.kex[0] != "curve25519-sha256" || input[0] != msgKexInitReply {
				return
			}
			s.writePacket(appendString([]byte{msgKexReply}, rsaBlob2(3072)))
		})
		result, e := Probe(addr, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		if result.RSAHostKeyBits != 3072 {
			t.Errorf("wrong server guess=%v: RSA bits=%d notes=%v; valid negotiated reply contains 3072", guess, result.RSAHostKeyBits, result.Notes)
		}
	}
}

func TestPraxis2GEXVariantsAreNotInterchangeable(t *testing.T) {
	server := baseKex2([]string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1"}, []string{"ssh-ed25519"})
	standard, _ := dh.ByName("modp_2048")
	unknown, err := rand.Prime(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, known := dh.Lookup(unknown); known {
		t.Fatal("fixture prime unexpectedly matches known group")
	}
	var observed recordedSSH2
	addr := startFixture2(t, server, false, func(s *conn, chosen *kexInit, input []byte) {
		if len(chosen.kex) != 1 || input[0] != msgGexRequest || len(input) < 13 {
			return
		}
		method := chosen.kex[0]
		observed.add(method)
		prime := standard.P()
		if method == "diffie-hellman-group-exchange-sha1" {
			prime = unknown
		}
		s.writePacket(appendMpint(appendMpint([]byte{msgKexReply}, prime), big.NewInt(2)))
	})
	// The explicit method probe proves independent fixtures differ; not merely assumed configuration.
	a, e := gexPrime(addr, time.Second, server, "diffie-hellman-group-exchange-sha256", 2048)
	if e != nil || a.Cmp(standard.P()) != 0 {
		t.Fatalf("sha256 control %v", e)
	}
	b, e := gexPrime(addr, time.Second, server, "diffie-hellman-group-exchange-sha1", 2048)
	if e != nil || b.Cmp(unknown) != 0 {
		t.Fatalf("sha1 control %v", e)
	}
	before := len(observed.all())
	res, e := Probe(addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	actual := observed.all()[before:]
	if !slices.Contains(actual, "diffie-hellman-group-exchange-sha1") {
		t.Errorf("advertises two distinct variants, actual Probe sent %v and retained %v", actual, res.GEXPrimes)
	}
}

type recorderConn2 struct{ bytes.Buffer }

func (*recorderConn2) Close() error                     { return nil }
func (*recorderConn2) LocalAddr() net.Addr              { return nil }
func (*recorderConn2) RemoteAddr() net.Addr             { return nil }
func (*recorderConn2) SetDeadline(time.Time) error      { return nil }
func (*recorderConn2) SetReadDeadline(time.Time) error  { return nil }
func (*recorderConn2) SetWriteDeadline(time.Time) error { return nil }

func TestPraxis2PacketFrameLengths(t *testing.T) {
	for n := 1; n <= 256; n++ {
		sink := &recorderConn2{}
		s := &conn{c: sink}
		payload := bytes.Repeat([]byte{byte(n)}, n)
		if e := s.writePacket(payload); e != nil {
			t.Fatal(e)
		}
		raw := sink.Bytes()
		declared := int(binary.BigEndian.Uint32(raw))
		padding := int(raw[4])
		if len(raw) != declared+4 || len(raw)%8 != 0 || padding < 4 || padding > 11 || !bytes.Equal(raw[5:len(raw)-padding], payload) {
			t.Fatalf("payload=%d declared=%d total=%d padding=%d", n, declared, len(raw), padding)
		}
	}
}

func TestPraxis2TruncatedGEXGroup(t *testing.T) {
	server := baseKex2([]string{"diffie-hellman-group-exchange-sha256"}, []string{"ssh-ed25519"})
	standard, _ := dh.ByName("modp_2048")
	for _, includeGenerator := range []bool{true, false} {
		addr := startFixture2(t, server, false, func(s *conn, chosen *kexInit, input []byte) {
			response := appendMpint([]byte{msgKexReply}, standard.P())
			if includeGenerator {
				response = appendMpint(response, big.NewInt(2))
			}
			s.writePacket(response)
		})
		prime, e := gexPrime(addr, time.Second, server, server.kex[0], 2048)
		if includeGenerator && (e != nil || prime.Cmp(standard.P()) != 0) {
			t.Fatalf("valid control: %v", e)
		}
		if !includeGenerator && e == nil {
			t.Errorf("GEX group missing mandatory generator accepted, prime bits=%d", prime.BitLen())
		}
	}
}
func TestPraxis2ExplicitCertKeySizeOmission(t *testing.T) {
	server := baseKex2([]string{"curve25519-sha256"}, []string{"rsa-sha2-512-cert-v01@openssh.com"})
	var observed recordedSSH2
	addr := startFixture2(t, server, false, func(s *conn, chosen *kexInit, input []byte) {
		observed.add("host-key query")
	})
	result, e := Probe(addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if len(result.Notes) == 0 && result.RSAHostKeyBits == 0 && len(observed.all()) == 0 {
		t.Errorf("advertised RSA certificate host key never measured, no omission note")
	}
}
