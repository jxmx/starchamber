package sshprobe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

func TestCampaignSSHPacketRoundTrips(t *testing.T) {
	rng := rand.New(rand.NewSource(72931))
	for size := 1; size <= 512; size++ {
		payload := make([]byte, size)
		rng.Read(payload)
		pad := 8 - (5+size)%8
		if pad < 4 {
			pad += 8
		}
		wire := binary.BigEndian.AppendUint32(nil, uint32(1+size+pad))
		wire = append(wire, byte(pad))
		wire = append(wire, payload...)
		wire = append(wire, make([]byte, pad)...)
		s := &conn{r: bufio.NewReader(bytes.NewReader(wire))}
		got, e := s.readPacket()
		if e != nil || !bytes.Equal(got, payload) {
			t.Fatalf("size %d %v", size, e)
		}
		for cut := 0; cut < len(wire); cut++ {
			s = &conn{r: bufio.NewReader(bytes.NewReader(wire[:cut]))}
			if _, e = s.readPacket(); e == nil {
				t.Fatalf("truncated frame %d/%d accepted", cut, len(wire))
			}
		}
	}
	t.Log("512 valid payloads and every truncated prefix")
}
func TestCampaignSSHPacketAlignment(t *testing.T) {
	// RFC 4253 section 6: cleartext packet total is a multiple of eight bytes.
	for total := 10; total <= 32; total++ {
		wire := make([]byte, total)
		binary.BigEndian.PutUint32(wire, uint32(total-4))
		wire[4] = 4
		wire[5] = msgKexInit
		s := &conn{r: bufio.NewReader(bytes.NewReader(wire))}
		_, e := s.readPacket()
		if (e == nil) != (total%8 == 0) {
			t.Errorf("total %d accepted=%t want=%t", total, e == nil, total%8 == 0)
		}
	}
}
