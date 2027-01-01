package sshprobe

import (
	"encoding/binary"
	"math/big"
	"testing"
	"time"
)

// Local structural host certificate metadata, not a signed/trusted certificate.
func rsaCertFixture(bits int) []byte {
	key := appendString(nil, []byte("ssh-rsa-cert-v01@openssh.com"))
	key = appendString(key, []byte("fixture nonce"))
	key = appendMpint(key, big.NewInt(65537))
	key = appendMpint(key, new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), big.NewInt(1)))
	key = binary.BigEndian.AppendUint64(key, 1) // serial
	key = binary.BigEndian.AppendUint32(key, 2) // host certificate
	key = appendString(key, []byte("fixture"))
	key = appendString(key, nil) // principal list
	key = binary.BigEndian.AppendUint64(key, 0)
	key = binary.BigEndian.AppendUint64(key, 1<<32)
	for range 3 {
		key = appendString(key, nil)
	} // options/extensions/reserved
	key = appendString(key, []byte("synthetic signature key"))
	key = appendString(key, []byte("synthetic signature"))
	return key
}
func TestPraxisFixRSACertMeasurements(t *testing.T) {
	const cert = "rsa-sha2-512-cert-v01@openssh.com"
	server := baseKex2([]string{"curve25519-sha256"}, []string{cert, "rsa-sha2-512"})
	addr := startFixture2(t, server, false, func(s *conn, chosen *kexInit, input []byte) {
		if len(chosen.hostKey) != 1 {
			return
		}
		var blob []byte
		switch chosen.hostKey[0] {
		case cert:
			blob = rsaCertFixture(3072)
		case "rsa-sha2-512":
			blob = rsaBlob2(2048)
		}
		if blob != nil {
			s.writePacket(appendString([]byte{msgKexReply}, blob))
		}
	})
	result, e := Probe(addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if result.RSAHostKeySizes[cert] != 3072 || result.RSAHostKeySizes["rsa-sha2-512"] != 2048 || result.RSAHostKeyBits != 0 {
		t.Fatalf("per-method sizes not retained: %+v", result)
	}
	correct := rsaCertFixture(3072)
	if bits, e := rsaBlobBits(correct, cert); e != nil || bits != 3072 {
		t.Fatalf("control bits=%d err=%v", bits, e)
	}
	for prefix := 0; prefix < len(correct); prefix++ {
		if _, e := rsaBlobBits(correct[:prefix], cert); e == nil {
			t.Fatalf("truncated cert metadata %d accepted", prefix)
		}
	}
}
