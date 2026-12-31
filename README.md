# starchamber

Checks TLS, SMTP STARTTLS and SSH servers against the NIST cryptographic
algorithm transition schedule published 2026-12-30
(<https://csrc.nist.gov/projects/crypto-transitions/timelines>).

It is a single static binary with the policy built in. It talks to servers
directly with hand-built handshakes. It does not use the local OpenSSL or SSH
client, so what it can detect does not depend on how those were built. In
particular, it detects TLS 1.0, 3DES, RC4 and export suites, and ML-KEM groups.

## Build

```sh
make build        # ./starchamber for this machine
make dist         # static binaries for Linux, macOS, Windows and FreeBSD in dist/
make test
```

Requires Go 1.24 or newer to build. Nothing is needed to run it.

## Use

```sh
starchamber tls example.com            # port 443
starchamber smtp mail.example.com      # port 25, STARTTLS
starchamber ssh host.example.com:2222
starchamber policy                     # what the policy permits, deprecates, forbids
```

| Flag | Meaning |
|---|---|
| `-date 2028-01-01` | Evaluate the policy as of another date (default: today). |
| `-policy FILE` | Use another policy file instead of the built-in one. |
| `-json` | Print JSON, including the raw probe data. |
| `-v` | Show every algorithm component with its notes. |
| `-timeout 10s` | Set the per-connection timeout. |
| `-sni NAME` | TLS server name to send (default: the target host). |
| `-ehlo NAME` | SMTP EHLO name (default: this machine's host name). |
| `-color WHEN` | `auto` (default), `always` or `never`. `NO_COLOR` turns it off. |

Exit status: `0` if nothing is worse than permitted, `1` if anything is
deprecated, `2` if anything is forbidden, `3` on error.

## What is checked

- **TLS and STARTTLS**
  - Protocol versions, SSLv2 through TLS 1.3.
  - Every IANA-registered cipher suite.
  - Key exchange groups for TLS 1.2 and 1.3, including the ML-KEM groups and hybrids.
  - TLS 1.2 DHE primes, matched against the RFC 3526 and RFC 7919 groups.
  - Signature schemes for TLS 1.2 and TLS 1.3.
  - Each certificate's key and signature algorithm.
- **SSH**
  - Key exchange, host key, cipher and MAC lists.
  - The RSA host key size.
  - The primes served for `diffie-hellman-group-exchange-*`.

Each item's rating is the worst rating among the algorithms it uses.

## Colors

Ratings are colored on a gradient from green (good) to red (bad). The color
also reflects how soon an item's status gets worse, so items with the same
rating can differ in shade:

| Color | Meaning |
|---|---|
| Green | Permitted, with no scheduled change (e.g. ML-KEM). |
| Yellow-green | Permitted now but deprecated later (e.g. P-384, RSA); yellower as the date nears. |
| Yellow to deep orange | Deprecated; deeper as the forbidden date nears (e.g. P-256, forbidden in 2028). |
| Bold red | Forbidden. |
| Gray | Unrated: outside the policy. |

Each line also shows the next scheduled change, such as "deprecated from
2029-01-01", so the output reads the same without color. JSON findings carry a
`score` (0 = good, 1 = bad) and a `next_change`. Colors use 24-bit color when
the terminal advertises it (`COLORTERM=truecolor`) and the 256-color palette
otherwise. On Windows the console's ANSI support is turned on automatically.

## The policy file

[policy/nist-transitions-2026-12-30.toml](policy/nist-transitions-2026-12-30.toml)
is the single source of ratings, and its header explains the format. Every
algorithm records where its rating comes from:

- **`nist`**: taken directly from NIST's catalog.
- **`derived`**: NIST does not name the algorithm, so the rating is an
  interpretation of a NIST rule, explained in the entry's note.
- **`local`**: a local policy decision.

Edit the file and rebuild to change the built-in policy, or pass `-policy`.

## Limitations

- **TLS 1.3 handshakes need AES-GCM.** To read the certificate and
  signature scheme, the tool decrypts the server's handshake, which requires
  an AES-GCM suite and a group it can compute. It can compute every group
  except MLKEM512. If either is missing, it falls back to Go's TLS library,
  and the report shows any certificate it could not retrieve.
- **SMTP checks make many connections.** Each probe is a separate SMTP session
  (about 100 per server), which can trigger rate limits.
- **SMTP is the only STARTTLS protocol.**
- **ML-DSA SSH host key names are not in the policy yet.** They are reported
  as unrated.
- **CNSA 2.0 is not included.** NSA CNSA 2.0 and SP 800-52 are not encoded;
  TLS 1.0 and 1.1 are forbidden by local policy instead.
