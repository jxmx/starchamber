// Command starchamber checks TLS, HTTP/3 (QUIC), SMTP and IMAP STARTTLS, and
// SSH servers against the
// NIST cryptographic algorithm transition schedule, or against NSA CNSA 2.0.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"starchamber/internal/chain"
	"starchamber/internal/report"
	"starchamber/internal/sshprobe"
	"starchamber/internal/starttls"
	"starchamber/internal/tlsprobe"
	"starchamber/policy"
)

const usage = `usage: starchamber <command> [flags] [target]

Commands:
  tls HOST[:PORT]    check a TLS server (default port 443)
  http3 HOST[:PORT]  check an HTTP/3 server's TLS over QUIC (default UDP port 443)
  smtp HOST[:PORT]   check an SMTP server's STARTTLS (default port 25)
  imap HOST[:PORT]   check an IMAP server's STARTTLS (default port 143)
  imaps HOST[:PORT]  check an IMAP server's implicit TLS (default port 993)
  ssh HOST[:PORT]    check an SSH server (default port 22)
  policy             list what the policy permits, deprecates and forbids
  version            print the version and the built-in policies

Flags:
  -date YYYY-MM-DD   evaluate the policy as of this date (default: today)
  -profile NAME      built-in policy: nist (NIST transition schedule, the
                     default) or cnsa2 (NSA CNSA 2.0, CNSA 1.0 transitional)
  -policy FILE       use this policy file instead of a built-in one
  -fetch-issuers     fetch CA certificates the server does not send (usually
                     the root) from the certificates' caIssuers URLs over
                     HTTP, to rate the whole chain
  -json              print JSON
  -v                 show every algorithm component and its notes
  -timeout DURATION  per-connection timeout (default 10s)
  -sni NAME          TLS server name to send (default: the target host)
  -ehlo NAME         SMTP EHLO name (default: this machine's host name)
  -color WHEN        color ratings from green (good) to red (bad):
                     auto, always or never (default auto; NO_COLOR disables)
  -version           print the version and exit

Exit status: 0 nothing worse than permitted, 1 something deprecated,
2 something forbidden, 3 error.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// version is the release number, set at build time with
// -ldflags "-X main.version=v1". Releases are v1, v2, v3...
var version = "dev"

func printVersion(w, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintf(stderr, "starchamber: %v\n", err); return 3 }
	if _, err := fmt.Fprintf(w, "starchamber %s\n", version); err != nil {
		return fail(err)
	}
	for _, name := range policy.ProfileNames() {
		id := "(does not load)"
		if p, err := policy.Profile(name); err == nil {
			id = p.Meta.PolicyID
		}
		if _, err := fmt.Fprintf(w, "  profile %-6s %s\n", name, id); err != nil {
			return fail(err)
		}
	}
	return 0
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "version" || args[0] == "-version" || args[0] == "--version") {
		return printVersion(stdout, stderr)
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return 3
		}
		return 0
	}
	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	dateFlag := fs.String("date", "", "")
	policyFlag := fs.String("policy", "", "")
	profileFlag := fs.String("profile", policy.DefaultProfile, "")
	fetchIssuers := fs.Bool("fetch-issuers", false, "")
	jsonFlag := fs.Bool("json", false, "")
	verbose := fs.Bool("v", false, "")
	timeout := fs.Duration("timeout", 10*time.Second, "")
	sni := fs.String("sni", "", "")
	ehlo := fs.String("ehlo", "", "")
	colorFlag := fs.String("color", "auto", "")
	versionFlag := fs.Bool("version", false, "")

	// Allow flags before and after the target.
	positional, parseErr := parseIntermixed(fs, rest)
	if parseErr != nil {
		return 3
	}

	if *versionFlag {
		return printVersion(stdout, stderr)
	}

	fail := func(err error) int {
		fmt.Fprintf(stderr, "starchamber: %v\n", err)
		return 3
	}

	pal, err := palette(*colorFlag, stdout)
	if err != nil {
		return fail(err)
	}
	pol, err := loadPolicy(*policyFlag, *profileFlag)
	if err != nil {
		return fail(err)
	}
	// Probe with every group and signature scheme any built-in profile knows,
	// so that a narrow policy (CNSA) still sees everything the server accepts.
	probeGroups, probeSigAlgs := codes(pol.TLS.Groups), codes(pol.TLS.SignatureSchemes)
	for _, name := range policy.ProfileNames() {
		p, err := policy.Profile(name)
		if err != nil {
			return fail(err)
		}
		probeGroups = merge(probeGroups, codes(p.TLS.Groups))
		probeSigAlgs = merge(probeSigAlgs, codes(p.TLS.SignatureSchemes))
	}
	on := time.Now()
	if *dateFlag != "" {
		if on, err = time.Parse(time.DateOnly, *dateFlag); err != nil {
			return fail(fmt.Errorf("bad -date: %w", err))
		}
	}

	if cmd == "policy" {
		if len(positional) > 0 {
			return fail(errors.New("policy takes no target"))
		}
		if err := report.PolicyList(stdout, pol, on, *jsonFlag, pal); err != nil {
			return fail(err)
		}
		return 0
	}

	ports := map[string]string{"tls": "443", "smtp": "25", "imap": "143", "imaps": "993", "ssh": "22", "http3": "443"}
	port, ok := ports[cmd]
	if !ok {
		fmt.Fprintf(stderr, "starchamber: unknown command %q\n\n%s", cmd, usage)
		return 3
	}
	if len(positional) != 1 {
		return fail(fmt.Errorf("%s needs exactly one target", cmd))
	}
	host, addr := splitTarget(positional[0], port)

	var rep *report.Report
	nothingRated := false // the target does not speak the protocol
	switch cmd {
	case "tls", "smtp", "imap", "imaps", "http3":
		dial := func() (net.Conn, error) { return net.DialTimeout("tcp", addr, *timeout) }
		protocol := "TLS"
		switch cmd {
		case "smtp":
			name := *ehlo
			if name == "" {
				name = ehloName()
			}
			dial = starttls.SMTP(addr, name, *timeout)
			protocol = "SMTP STARTTLS"
		case "imap":
			dial = starttls.IMAP(addr, *timeout)
			protocol = "IMAP STARTTLS"
		case "imaps":
			protocol = "IMAP TLS"
		case "http3":
			protocol = "HTTP/3 (QUIC)"
		}
		serverName := host
		if *sni != "" {
			serverName = *sni
		}
		opt := tlsprobe.Options{
			ServerName: serverName, Timeout: *timeout,
			Groups: probeGroups, SigAlgs: probeSigAlgs,
		}
		if *verbose {
			opt.Log = func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }
		}
		prober := tlsprobe.New(dial, opt)
		if cmd == "http3" {
			prober = tlsprobe.NewQUIC(addr, opt)
		}
		res, err := prober.Run()
		if err != nil {
			return fail(err)
		}
		rep = report.New(pol, on, addr, protocol, version)
		if *fetchIssuers {
			rep.FetchIssuers = chain.HTTPFetcher(*timeout)
		}
		rep.TLS(res)
		nothingRated = len(res.Versions) == 0
		rep.Data = res
	case "ssh":
		res, err := sshprobe.Probe(addr, *timeout)
		if err != nil {
			return fail(err)
		}
		rep = report.New(pol, on, addr, "SSH", version)
		rep.SSH(res)
		rep.Data = res
	}

	if *jsonFlag {
		if err := rep.WriteJSON(stdout); err != nil {
			return fail(err)
		}
	} else {
		if err := rep.WriteText(stdout, *verbose, pal); err != nil {
			return fail(err)
		}
	}
	if nothingRated {
		return fail(fmt.Errorf("%s accepted no SSL or TLS version, so nothing was rated", addr))
	}
	return rep.ExitCode()
}

// parseIntermixed permits flags on either side of a target while honoring the
// standard end-of-options delimiter. A non-boolean flag owns its next value,
// even when that value starts with a dash.
func parseIntermixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for len(args) > 0 {
		arg := args[0]
		if arg == "--" {
			return append(positional, args[1:]...), nil
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			args = args[1:]
			continue
		}
		name, _, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		n := 1
		if f := fs.Lookup(name); f != nil && !inline {
			boolean, ok := f.Value.(interface{ IsBoolFlag() bool })
			if (!ok || !boolean.IsBoolFlag()) && len(args) > 1 {
				n = 2
			}
		}
		if err := fs.Parse(args[:n]); err != nil {
			return nil, err
		}
		args = args[n:]
	}
	return positional, nil
}

// palette decides whether to color output: always, never, or (auto) when
// writing to a terminal, NO_COLOR is unset and TERM is not "dumb".
func palette(when string, out io.Writer) (report.Palette, error) {
	switch when {
	case "never":
		return report.NoColor, nil
	case "always":
		enableVT(out)
		return report.NewPalette(true), nil
	case "auto":
		f, ok := out.(*os.File)
		if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
			return report.NoColor, nil
		}
		if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return report.NoColor, nil
		}
		return report.NewPalette(enableVT(out)), nil
	}
	return report.NoColor, fmt.Errorf("bad -color %q: use auto, always or never", when)
}

func loadPolicy(path, profile string) (*policy.Policy, error) {
	if path == "" {
		return policy.Profile(profile)
	}
	return policy.LoadFile(path)
}

// splitTarget returns the host and host:port for a target with an optional port.
func splitTarget(target, defaultPort string) (string, string) {
	if host, port, err := net.SplitHostPort(target); err == nil {
		return host, net.JoinHostPort(host, port)
	}
	host := strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
	return host, net.JoinHostPort(host, defaultPort)
}

// codes returns a table's numeric codes in a stable order.
func codes(t policy.Table) []uint16 {
	var out []uint16
	for _, name := range t.Names() {
		if c := t[name].Code; c > 0 && c <= 0xFFFF {
			out = append(out, uint16(c))
		}
	}
	return out
}

// merge appends the codes of b that a does not have.
func merge(a, b []uint16) []uint16 {
	for _, c := range b {
		if !slices.Contains(a, c) {
			a = append(a, c)
		}
	}
	return a
}

func ehloName() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "localhost"
}
