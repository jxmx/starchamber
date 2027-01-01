package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestPraxis2EndOfOptionsNotReparsed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"policy", "--", "extra", "-version"}, &stdout, &stderr)
	if code != 3 || !strings.Contains(stderr.String(), "takes no target") {
		t.Errorf("after -- flags should remain positional: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}
func TestPraxis2FlagsBeforeAndAfter(t *testing.T) {
	// Project explicitly supports flags after target; use version on a dummy
	// positional entry to exercise only parser, never contact a remote host.
	for _, args := range [][]string{{"tls", "-version", "dummy"}, {"tls", "dummy", "-version"}, {"tls", "-version=false", "dummy", "-version=true"}} {
		var stdout, stderr bytes.Buffer
		if got := run(args, &stdout, &stderr); got != 0 || !strings.HasPrefix(stdout.String(), "starchamber ") {
			t.Errorf("args=%v exit=%d out=%q err=%q", args, got, stdout.String(), stderr.String())
		}
	}
}
func TestPraxis2SubcommandHelpObservation(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"tls", "-h"}, io.Discard, &stderr)
	t.Logf("subcommand help exits %d, help printed=%t (UX, policy unspecified)", code, strings.Contains(stderr.String(), "usage:"))
}
