package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

func TestCampaignTLSRecordModel(t *testing.T) {
	rng := rand.New(rand.NewSource(72931))
	count := 0
	for _, version := range []uint16{VersionSSL3, VersionTLS10, VersionTLS12, VersionTLS13} {
		for _, size := range []int{0, 1, 2, 3, 255, 256, 511, 512, 16383, 16384, 16385, 32768, 65535} {
			input := make([]byte, size)
			rng.Read(input)
			wire := (&clientHello{version: version}).records(input)
			var got []byte
			for len(wire) > 0 {
				if len(wire) < 5 {
					t.Fatal("short record")
				}
				n := int(binary.BigEndian.Uint16(wire[3:5]))
				v := binary.BigEndian.Uint16(wire[1:3])
				wantV := uint16(VersionTLS10)
				if version == VersionSSL3 {
					wantV = VersionSSL3
				}
				if wire[0] != recordHandshake || v != wantV || n > 16384 || len(wire) < 5+n {
					t.Fatal("invalid record envelope")
				}
				got = append(got, wire[5:5+n]...)
				wire = wire[5+n:]
			}
			if !bytes.Equal(got, input) {
				t.Fatal("fragment lost or duplicated")
			}
			count++
		}
	}
	t.Logf("%d version/record-length cases; seed 72931", count)
}
