package sshprobe

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCampaign3OpenSSHInteroperability(t *testing.T) {
	sshd, e := exec.LookPath("sshd")
	if e != nil {
		t.Skip("OpenSSH server not installed")
	}
	keygen, e := exec.LookPath("ssh-keygen")
	if e != nil {
		t.Skip("ssh-keygen missing")
	}
	version, _ := exec.Command(sshd, "-V").CombinedOutput()
	t.Log(strings.TrimSpace(string(version)))
	for _, kind := range []string{"rsa", "ed25519"} {
		func() {
			dir := t.TempDir()
			key := filepath.Join(dir, "hostkey")
			args := []string{"-q", "-t", kind, "-N", "", "-f", key}
			algs := "ssh-ed25519"
			if kind == "rsa" {
				args = append(args, "-b", "3072")
				algs = "rsa-sha2-512,rsa-sha2-256"
			}
			if out, e := exec.Command(keygen, args...).CombinedOutput(); e != nil {
				t.Fatalf("keygen: %v %s", e, out)
			}
			ln, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			port := ln.Addr().(*net.TCPAddr).Port
			ln.Close()
			config := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms %s\nCiphers aes256-ctr,aes128-ctr\nMACs hmac-sha2-256\nLogLevel ERROR\n", port, key, filepath.Join(dir, "sshd.pid"), algs)
			cfg := filepath.Join(dir, "sshd_config")
			if e := os.WriteFile(cfg, []byte(config), 0600); e != nil {
				t.Fatal(e)
			}
			oracle, e := exec.Command(sshd, "-T", "-f", cfg).CombinedOutput()
			if e != nil {
				t.Fatalf("sshd config oracle: %v %s", e, oracle)
			}
			var ciphers []string
			for _, line := range strings.Split(string(oracle), "\n") {
				if strings.HasPrefix(line, "ciphers ") {
					ciphers = strings.Split(strings.TrimPrefix(line, "ciphers "), ",")
				}
			}
			if len(ciphers) != 2 {
				t.Fatalf("configuration oracle lost ciphers")
			}
			logname := filepath.Join(dir, "server.log")
			log, e := os.Create(logname)
			if e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(sshd, "-D", "-e", "-f", cfg)
			cmd.Stdout = log
			cmd.Stderr = log
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait(); log.Close() }()
			addr := fmt.Sprintf("127.0.0.1:%d", port)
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
				t.Fatalf("local sshd setup failed: %s", data)
			}
			got, e := Probe(addr, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			if !slices.Contains(got.Kex, "curve25519-sha256") || !slices.Equal(got.CiphersC2S, ciphers) || !slices.Equal(got.CiphersS2C, ciphers) {
				t.Fatalf("sshd inventory mismatch: %+v", got)
			}
			if kind == "rsa" {
				for _, alg := range []string{"rsa-sha2-512", "rsa-sha2-256"} {
					if got.RSAHostKeySizes[alg] != 3072 {
						t.Fatalf("%s measured %d want 3072; notes=%v", alg, got.RSAHostKeySizes[alg], got.Notes)
					}
				}
			} else if len(got.RSAHostKeySizes) != 0 || got.RSAHostKeyBits != 0 {
				t.Fatal("non-RSA server fabricated RSA size")
			}
			t.Logf("OpenSSH %s: ciphers=%v per-algorithm RSA sizes=%v", kind, ciphers, got.RSAHostKeySizes)

		}()
	}
}
