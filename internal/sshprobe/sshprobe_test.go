package sshprobe

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"

	"starchamber/internal/dh"
)

// fakeServer speaks just enough SSH to answer the probe: it sends KEXINIT,
// answers a key exchange init with an RSA host key, and answers group
// exchange requests with a listed prime for 2048 bits and an unlisted one
// otherwise.
func fakeServer(t *testing.T, rsaBits int) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	modp2048, _ := dh.ByName("modp_2048")
	unlisted, _ := rand.Prime(rand.Reader, 1024)
	n, _ := rand.Prime(rand.Reader, rsaBits/2)
	n.Mul(n, n)

	server := &kexInit{
		kex:     []string{"curve25519-sha256", "diffie-hellman-group-exchange-sha256", "ext-info-s"},
		hostKey: []string{"rsa-sha2-512", "ssh-ed25519"},
		encC2S:  []string{"aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"},
		encS2C:  []string{"aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"},
		macC2S:  []string{"hmac-sha2-256", "umac-64@openssh.com"},
		macS2C:  []string{"hmac-sha2-256", "umac-64@openssh.com"},
		compC2S: []string{"none"}, compS2C: []string{"none"},
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				s := &conn{c: c, r: bufio.NewReader(c)}
				c.Write([]byte("SSH-2.0-Fake_1.0\r\n"))
				if _, err := s.r.ReadString('\n'); err != nil {
					return
				}
				s.writePacket(server.marshal())
				if _, err := s.next(); err != nil { // client KEXINIT
					return
				}
				p, err := s.next()
				if err != nil {
					return
				}
				switch p[0] {
				case msgKexInitReply:
					blob := appendString(nil, []byte("ssh-rsa"))
					blob = appendMpint(blob, big.NewInt(65537))
					blob = appendMpint(blob, n)
					s.writePacket(appendString([]byte{msgKexReply}, blob))
				case msgGexRequest:
					want := binary.BigEndian.Uint32(p[5:9])
					prime := unlisted
					if want == 2048 {
						prime = modp2048.P()
					}
					s.writePacket(appendMpint(appendMpint([]byte{msgKexReply}, prime), big.NewInt(2)))
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestProbe(t *testing.T) {
	addr := fakeServer(t, 3072)
	res, err := Probe(addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Banner != "SSH-2.0-Fake_1.0" {
		t.Errorf("banner = %q", res.Banner)
	}
	if !slices.Equal(res.HostKey, []string{"rsa-sha2-512", "ssh-ed25519"}) {
		t.Errorf("host keys = %v", res.HostKey)
	}
	if res.RSAHostKeyBits < 3071 || res.RSAHostKeyBits > 3072 {
		t.Errorf("RSA host key bits = %d (notes %v)", res.RSAHostKeyBits, res.Notes)
	}
	if len(res.GEXPrimes) != 4 {
		t.Fatalf("gex primes = %+v (notes %v)", res.GEXPrimes, res.Notes)
	}
	if g := res.GEXPrimes[0]; g.Requested != 2048 || g.Listed != "modp_2048" || g.Bits != 2048 {
		t.Errorf("2048-bit request: %+v", g)
	}
	if g := res.GEXPrimes[1]; g.Listed != "" || g.Bits != 1024 {
		t.Errorf("3072-bit request: %+v", g)
	}
}
