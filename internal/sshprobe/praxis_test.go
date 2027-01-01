package sshprobe

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

func TestPraxisKexInitAllPrefixes(t *testing.T) {
	k := &kexInit{kex: []string{"curve25519-sha256"}, hostKey: []string{"ssh-ed25519"}, encC2S: []string{"aes128-ctr"}, encS2C: []string{"aes128-ctr"}, macC2S: []string{"hmac-sha2-256"}, macS2C: []string{"hmac-sha2-256"}, compC2S: []string{"none"}, compS2C: []string{"none"}}
	good := k.marshal()
	if _, e := parseKexInit(good); e != nil {
		t.Fatal(e)
	}
	first := -1
	accepted := 0
	for i := 1; i < len(good); i++ {
		if _, e := parseKexInit(good[:i]); e == nil {
			if first < 0 {
				first = i
			}
			accepted++
		}
	}
	if accepted > 0 {
		t.Errorf("%d truncated KEXINIT prefixes accepted, shortest=%d full=%d", accepted, first, len(good))
	}
}
func TestPraxisPacketPadding(t *testing.T) {
	for _, pad := range []byte{0, 1, 2, 3} {
		// 16 bytes total including header, malformed padding is the only variable.
		packet := []byte{0, 0, 0, 12, pad, msgKexInit, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		s := &conn{r: bufio.NewReader(bytes.NewReader(packet))}
		if _, e := s.readPacket(); e == nil {
			t.Errorf("accepted packet with %d padding; minimum 4", pad)
		}
	}
}
func TestPraxisKexInitFieldIndependence(t *testing.T) {
	for i := 0; i < 64; i++ {
		k := &kexInit{kex: []string{fmt.Sprint("k", i)}, hostKey: []string{"key"}, encC2S: []string{"clientCipher"}, encS2C: []string{"serverCipher"}, macC2S: []string{"clientMAC"}, macS2C: []string{"serverMAC"}, compC2S: []string{"none"}, compS2C: []string{"zlib"}}
		got, err := parseKexInit(k.marshal())
		if err != nil || !reflect.DeepEqual(got, k) {
			t.Fatalf("KEXINIT roundtrip fields got=%+v want=%+v err=%v", got, k, err)
		}
	}
}
func TestPraxisDirectedPacketCorpus(t *testing.T) {
	random := rand.New(rand.NewSource(4567))
	for i := 0; i < 5000; i++ {
		b := make([]byte, 1+random.Intn(512))
		random.Read(b)
		if i%2 == 0 {
			b[0] = msgKexInit
		}
		_, _ = parseKexInit(b)
		s := &conn{r: bufio.NewReader(bytes.NewReader(b))}
		got, err := s.readPacket()
		if err == nil && (len(got) == 0 || len(got) > len(b)) {
			t.Fatalf("bad packet payload size")
		}
	}
	t.Log("5000 seeded packet/KEXINIT inputs; no panic or impossible payload length")
}
