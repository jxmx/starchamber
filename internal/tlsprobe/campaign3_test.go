package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func campaign3Port(t *testing.T) string {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}
func campaign3OpenSSL(t *testing.T, args ...string) string {
	t.Helper()
	tool, e := exec.LookPath("openssl")
	if e != nil {
		t.Skip("OpenSSL not installed")
	}
	out, e := exec.Command(tool, args...).CombinedOutput()
	if e != nil {
		t.Fatalf("openssl %v: %v %s", args, e, out)
	}
	return string(out)
}
func TestCampaign3OpenSSLInteroperability(t *testing.T) {
	t.Log(strings.TrimSpace(campaign3OpenSSL(t, "version")))
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	campaign3OpenSSL(t, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost")
	for _, version := range []uint16{VersionTLS12, VersionTLS13} {
		func() {
			addr := campaign3Port(t)
			logname := filepath.Join(dir, fmt.Sprintf("server-%x.log", version))
			log, e := os.Create(logname)
			if e != nil {
				t.Fatal(e)
			}
			args := []string{"s_server", "-accept", addr, "-cert", cert, "-key", key, "-quiet", "-www"}
			wantSuites := []uint16{0xc02c}
			wantGroups := []uint16{24}
			if version == VersionTLS12 {
				args = append(args, "-tls1_2", "-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384", "-groups", "P-384")
			} else {
				args = append(args, "-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", "-groups", "X25519:P-384")
				wantSuites = []uint16{0x1301, 0x1302}
				wantGroups = []uint16{24, 29}
			}
			cmd := exec.Command("openssl", args...)
			cmd.Stdout = log
			cmd.Stderr = log
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait(); log.Close() }()
			ready := false
			for start := time.Now(); time.Since(start) < 3*time.Second; {
				c, e := net.DialTimeout("tcp", addr, 50*time.Millisecond)
				if e == nil {
					c.Close()
					ready = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !ready {
				log.Close()
				data, _ := os.ReadFile(logname)
				t.Fatalf("OpenSSL did not start: %s", data)
			}
			dial := func() (net.Conn, error) { return net.DialTimeout("tcp", addr, time.Second) }
			p := New(dial, Options{Timeout: time.Second, Groups: []uint16{24, 29}, SigAlgs: []uint16{0x0503, 0x0403, 0x0603}})
			got, e := p.Run()
			if e != nil {
				t.Fatal(e)
			}
			if !slices.Equal(got.Versions, []uint16{version}) {
				t.Fatalf("version %x got %x", version, got.Versions)
			}
			suites, groups := got.TLS12Suites, got.TLS12Groups
			if version == VersionTLS13 {
				suites, groups = got.TLS13Suites, got.TLS13Groups
			}
			slices.Sort(suites)
			slices.Sort(groups)
			if !slices.Equal(suites, wantSuites) || !slices.Equal(groups, wantGroups) {
				t.Fatalf("OpenSSL %x suites=%x groups=%v want=%x/%v", version, suites, groups, wantSuites, wantGroups)
			}
			if len(got.CertChains) == 0 {
				t.Fatal("real server certificate omitted")
			}
			t.Logf("OpenSSL %x: suites=%x groups=%v probes=%d", version, suites, groups, got.Probes)
		}()
	}
}
func TestCampaign3SlowPeerDeadline(t *testing.T) {
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		io.Copy(io.Discard, c)
	}()
	p := New(func() (net.Conn, error) { return net.DialTimeout("tcp", ln.Addr().String(), time.Second) }, Options{Timeout: 60 * time.Millisecond})
	start := time.Now()
	r, e := p.send(&clientHello{version: VersionTLS12, suites: []uint16{0xc02c}})
	elapsed := time.Since(start)
	if e != nil || r == nil || r.accepted() || elapsed > time.Second {
		t.Errorf("slow peer accepted=%t elapsed=%s err=%v", r != nil && r.accepted(), elapsed, e)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("probe did not close timed-out socket")
	}
	t.Logf("60ms configured deadline, observed %s; socket closed", elapsed)
}
func TestCampaign3DisconnectPrefixes(t *testing.T) {
	wire := campaign2Hello(VersionTLS12, 0xc02c)
	for cut := 0; cut < len(wire); cut++ {
		r, e := readResponse(campaign2Conn{Reader: bytes.NewReader(wire[:cut]), step: 1})
		if r != nil && r.accepted() {
			t.Fatalf("truncated record %d/%d accepted: %v", cut, len(wire), e)
		}
	}
	t.Logf("all %d proper prefixes of one real-format ServerHello record rejected", len(wire))
}
func campaign3VectorModel(b []byte, tls13 bool) ([][]byte, bool) {
	off := 0
	if tls13 {
		if len(b) < 1 {
			return nil, false
		}
		off = 1 + int(b[0])
	}
	if len(b)-off < 3 {
		return nil, false
	}
	n := int(b[off])<<16 | int(b[off+1])<<8 | int(b[off+2])
	off += 3
	if n != len(b)-off {
		return nil, false
	}
	var out [][]byte
	for off < len(b) {
		if len(b)-off < 3 {
			return nil, false
		}
		n = int(b[off])<<16 | int(b[off+1])<<8 | int(b[off+2])
		off += 3
		if n < 1 || n > len(b)-off {
			return nil, false
		}
		out = append(out, b[off:off+n])
		off += n
		if tls13 {
			if len(b)-off < 2 {
				return nil, false
			}
			n = int(binary.BigEndian.Uint16(b[off:]))
			off += 2
			if n > len(b)-off {
				return nil, false
			}
			off += n
		}
	}
	return out, true
}
func FuzzCampaign3CertificateFrames(f *testing.F) {
	for _, b := range [][]byte{nil, {0, 0, 0}, {0, 0, 4, 0, 0, 1, 42}, {0, 0, 0, 6, 0, 0, 1, 42, 0, 0}, {0, 0, 0, 4, 0, 0, 1, 42}} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			return
		}
		for _, tls13 := range []bool{false, true} {
			got := parseCertificateList(b)
			if tls13 {
				got = parseTLS13Certificate(b)
			}
			want, ok := campaign3VectorModel(b, tls13)
			if !ok {
				if len(got) > 0 {
					t.Fatalf("partial malformed vector accepted tls13=%t input=%x", tls13, b)
				}
				continue
			}
			if len(got) != len(want) {
				t.Fatalf("inventory length tls13=%t", tls13)
			}
			for i := range got {
				if !bytes.Equal(got[i], want[i]) {
					t.Fatal("certificate byte conservation")
				}
			}
		}
	})
}
