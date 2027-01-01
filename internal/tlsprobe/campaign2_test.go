package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"
	"time"
)

type campaign2Conn struct {
	*bytes.Reader
	step int
}

func (c campaign2Conn) Read(p []byte) (int, error) {
	if c.step > 0 && len(p) > c.step {
		p = p[:c.step]
	}
	return c.Reader.Read(p)
}
func (c campaign2Conn) Write(p []byte) (int, error)      { return len(p), nil }
func (c campaign2Conn) Close() error                     { return nil }
func (c campaign2Conn) LocalAddr() net.Addr              { return nil }
func (c campaign2Conn) RemoteAddr() net.Addr             { return nil }
func (c campaign2Conn) SetDeadline(time.Time) error      { return nil }
func (c campaign2Conn) SetReadDeadline(time.Time) error  { return nil }
func (c campaign2Conn) SetWriteDeadline(time.Time) error { return nil }
func campaign2Hello(v, suite uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, v)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, suite)
	body = append(body, 0)
	hs := append([]byte{hsServerHello, 0, 0, byte(len(body))}, body...)
	return append([]byte{recordHandshake, byte(v >> 8), byte(v), 0, byte(len(hs))}, hs...)
}
func TestCampaign2VersionChunkSearch(t *testing.T) {
	cs := chunks(legacySuites())
	if len(cs) < 2 {
		t.Fatal("fixture requires two real suite chunks")
	}
	if !slices.Contains(cs[0], uint16(0x002f)) || !slices.Contains(cs[1], uint16(0xc02c)) {
		t.Fatal("fixture suite partition changed")
	}
	calls := 0
	p := New(func() (net.Conn, error) {
		i := calls
		calls++
		v := uint16(VersionTLS11)
		if i > 0 {
			v = VersionTLS12
		}
		if i >= len(cs) {
			return nil, io.EOF
		}
		return campaign2Conn{bytes.NewReader(campaign2Hello(v, func() uint16 {
			if i == 0 {
				return 0x002f
			}
			return 0xc02c
		}())), 0}, nil
	}, Options{})
	// Independent control proves the later offered chunk yields the requested version.
	q := New(func() (net.Conn, error) {
		return campaign2Conn{bytes.NewReader(campaign2Hello(VersionTLS12, 0xc02c)), 0}, nil
	}, Options{})
	control, e := q.send(&clientHello{version: VersionTLS12, suites: cs[1]})
	if e != nil || !control.accepted() || control.hello.version != VersionTLS12 {
		t.Fatal("later-chunk control failed")
	}
	got, e := p.legacyVersion(VersionTLS12)
	if e != nil || !got {
		t.Errorf("earlier compatible lower-version response ended search: supported=%t calls=%d err=%v", got, calls, e)
	}
}
func campaign2Vec24(b []byte) []byte {
	n := len(b)
	return append([]byte{byte(n >> 16), byte(n >> 8), byte(n)}, b...)
}
func TestCampaign2CertificateVectorIntegrity(t *testing.T) {
	der := testCert(t).Certificate[0]
	entry := campaign2Vec24(der)
	entry13 := append(slices.Clone(entry), 0, 0)
	for _, version := range []int{12, 13} {
		pack := func(entries []byte) []byte {
			b := campaign2Vec24(entries)
			if version == 13 {
				return append([]byte{0}, b...)
			}
			return b
		}
		parse := parseCertificateList
		if version == 13 {
			parse = parseTLS13Certificate
		}
		good := entry
		if version == 13 {
			good = entry13
		}
		out := parse(pack(good))
		if len(out) != 1 || !bytes.Equal(out[0], der) {
			t.Fatalf("TLS%d valid control failed", version)
		}
		cases := map[string][]byte{"partial-next-entry": pack(append(slices.Clone(good), 0, 0, 5, 1)), "trailing-body-byte": append(pack(good), 0)}
		if version == 13 {
			cases["missing-entry-extensions"] = pack(entry)
			cases["short-entry-extensions"] = pack(append(slices.Clone(entry), 0, 2, 0))
		}
		for label, wire := range cases {
			if got := parse(wire); len(got) > 0 {
				t.Errorf("TLS%d %s yields %d certificate(s) despite incomplete declared structure", version, label, len(got))
			}
		}
	}
}
func TestCampaign2FragmentedRecordReads(t *testing.T) {
	n := 0
	for _, size := range []int{0, 1, 255, 256, 1024, 16384} {
		body := bytes.Repeat([]byte{91}, size)
		wire := append([]byte{22, 3, 3, byte(size >> 8), byte(size)}, body...)
		for _, step := range []int{1, 2, 3, 5, 13} {
			typ, hdr, got, e := readRecord(campaign2Conn{bytes.NewReader(wire), step})
			if e != nil || typ != 22 || len(hdr) != 5 || !bytes.Equal(got, body) {
				t.Fatalf("size=%d step=%d %v", size, step, e)
			}
			n++
		}
	}
	t.Logf("%d bounded fragmented reads", n)
}
func TestCampaign2ChunkConservation(t *testing.T) {
	for n := 0; n <= 513; n++ {
		in := make([]uint16, n)
		for i := range in {
			in[i] = uint16(i)
		}
		var got []uint16
		for _, c := range chunks(in) {
			if len(c) == 0 || len(c) > 128 {
				t.Fatalf("n=%d chunk length %d", n, len(c))
			}
			got = append(got, c...)
		}
		if !slices.Equal(got, in) {
			t.Fatal("partition changed order or content")
		}
	}
	t.Log("514 input lengths, 128-suite maximum and sequence conservation")
}

func TestCampaign2CertificateValidLists(t *testing.T) {
	der := testCert(t).Certificate[0]
	n := 0
	for count := 0; count <= 4; count++ {
		var entries []byte
		for i := 0; i < count; i++ {
			entries = append(entries, campaign2Vec24(der)...)
		}
		got := parseCertificateList(campaign2Vec24(entries))
		if len(got) != count {
			t.Fatalf("TLS12 count %d got %d", count, len(got))
		}
		n++
		for _, context := range [][]byte{nil, {1}, {1, 2, 3, 4, 5, 6, 7, 8}} {
			for _, ext := range [][]byte{nil, {0x12, 0x34, 0, 0}, {0x12, 0x34, 0, 3, 1, 2, 3}} {
				entries = nil
				for i := 0; i < count; i++ {
					entries = append(entries, campaign2Vec24(der)...)
					entries = binary.BigEndian.AppendUint16(entries, uint16(len(ext)))
					entries = append(entries, ext...)
				}
				wire := append([]byte{byte(len(context))}, context...)
				wire = append(wire, campaign2Vec24(entries)...)
				got = parseTLS13Certificate(wire)
				if len(got) != count {
					t.Fatalf("TLS13 count=%d ctx=%d ext=%d got=%d", count, len(context), len(ext), len(got))
				}
				for _, cert := range got {
					if !bytes.Equal(cert, der) {
						t.Fatal("certificate bytes changed")
					}
				}
				n++
			}
		}
	}
	t.Logf("%d valid list/context/entry-extension combinations", n)
}
