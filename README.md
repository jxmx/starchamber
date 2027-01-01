# Starchamber
![GitHub License](https://img.shields.io/github/license/jxmx/Starchamber?style=for-the-badge)
![Go](https://img.shields.io/badge/go-%2300ADD8.svg?style=for-the-badge&logo=go&logoColor=white)



Somewhat like this historical [Star Chamber](https://www.britannica.com/topic/Star-Chamber), Starchamber is designed to help you continue to operate in secret. Starchamber is a scanner to efficiently check compliance with cryptographic standards, notably in the transition to "post quantium" algorithms.

## Basics

Checks TLS, HTTP/3 (QUIC), SMTP and IMAP STARTTLS, and SSH servers against one of two built-in policies:

- **`nist`** (default): the NIST cryptographic algorithm transition schedule
  published 2026-12-30
  (<https://csrc.nist.gov/projects/crypto-transitions/timelines>).
- **`cnsa2`**: NSA CNSA 2.0 for National Security Systems, with CNSA 1.0
  allowed as transitional (see [CNSA 2.0 profile](#the-cnsa-20-profile)).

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

## Releases

Prebuilt binaries for every platform, with a `SHA256SUMS` file, are on the
GitHub Releases page, named `starchamber-VERSION-OS-ARCH` (for example
`starchamber-v3-linux-amd64`). Versions are whole numbers that only go up:
`v1`, `v2`, `v3`, and so on.

```sh
make release              # tag and publish the next version
make release VERSION=v7   # or a given version, higher than every earlier one
make collect VERSION=v3   # download a release's builds into dist/v3
```

`make release` ([scripts/release.sh](scripts/release.sh)) runs the tests,
tags `HEAD` on `main`, pushes `main` and the tag, waits for the release
workflow, then downloads the builds into `dist/vN` and checks them against
`SHA256SUMS`. It needs an authenticated `gh`.

Pushing the tag is what publishes: the workflow
([.github/workflows/release.yml](.github/workflows/release.yml)) rejects any
tag that is not higher than every earlier version, builds every platform, and
creates the release. Its notes list the commits since the previous version.

`starchamber version` (or `-version`) prints the version and the built-in
policies. Reports print the version too, and JSON reports include it as
`starchamber_version`.

## Use

```sh
starchamber tls example.com            # port 443
starchamber http3 example.com          # UDP port 443, TLS over QUIC
starchamber smtp mail.example.com      # port 25, STARTTLS
starchamber imap mail.example.com      # port 143, STARTTLS
starchamber imaps mail.example.com     # port 993, implicit TLS
starchamber ssh host.example.com:2222
starchamber policy                     # what the policy permits, deprecates, forbids
starchamber tls -profile cnsa2 -fetch-issuers example.com
```

| Flag | Meaning |
|---|---|
| `-date 2028-01-01` | Evaluate the policy as of another date (default: today). |
| `-profile NAME` | Built-in policy: `nist` (default) or `cnsa2`. |
| `-policy FILE` | Use a policy file instead of a built-in one. |
| `-fetch-issuers` | Fetch CA certificates the server does not send (usually the root) from the caIssuers URLs, to rate the whole chain. |
| `-json` | Print JSON, including the raw probe data. |
| `-v` | Show every algorithm component with its notes. |
| `-timeout 10s` | Set the per-connection timeout. |
| `-sni NAME` | TLS server name to send (default: the target host). |
| `-ehlo NAME` | SMTP EHLO name (default: this machine's host name). |
| `-color WHEN` | `auto` (default), `always` or `never`. `NO_COLOR` turns it off. |
| `-version` | Print the version and the built-in policies, then exit. |

Exit status: `0` if nothing is worse than permitted, `1` if anything is
deprecated, `2` if anything is forbidden, `3` on error, including a server that
accepts no TLS version. Unrated items do not change the status, but they never
hide a deprecated or forbidden one.

## What is checked

- **TLS and STARTTLS**
  - Protocol versions, SSLv2 through TLS 1.3.
  - Every IANA-registered cipher suite, for TLS 1.2 and 1.3. Older versions are
    detected, not enumerated.
  - Key exchange groups for TLS 1.2 and 1.3, including the ML-KEM groups and hybrids.
  - TLS 1.2 DHE primes, matched against the RFC 3526 and RFC 7919 groups.
  - Signature schemes for TLS 1.2 and TLS 1.3.
  - Every certificate in the chain, from the leaf to the root: each one's key,
    and its signature rated with the issuer's key (RSA size, ECDSA curve).
    The chain is put in order by names and by which key verifies each
    signature, so the order the server sends it in does not matter. When the
    tool cannot verify a signature (such as ML-DSA), the issuer is matched by
    name and the report says so. This is not trust validation.
- **HTTP/3**
  - The same TLS 1.3 checks, carried over QUIC version 1 on UDP. The QUIC
    endpoint often runs on a different TLS stack from the TCP one, so it can
    offer different groups or serve a different certificate: check both.
- **SSH**
  - Key exchange, host key, cipher and MAC lists.
  - The RSA host key size, for each RSA algorithm, including OpenSSH host
    certificates.
  - The primes served for each `diffie-hellman-group-exchange-*` method.

Each item's rating is the worst rating among the algorithms it uses. An item
whose rating depends on a key size the tool could not read is unrated.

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

## The policy files

[policy/nist-transitions-2026-12-30.toml](policy/nist-transitions-2026-12-30.toml)
is the source of the `nist` profile's ratings, and its header explains the
format. Every algorithm records where its rating comes from:

- **`nist`**: taken directly from NIST's catalog.
- **`cnsa`**: taken directly from the CNSA documents (CNSA profile only).
- **`derived`**: NIST does not name the algorithm, so the rating is an
  interpretation of a NIST rule, explained in the entry's note.
- **`local`**: a local policy decision.

Edit the file and rebuild to change the built-in policy, or pass `-policy`.

## Certificate chains

Servers usually send the leaf and the intermediate CAs but not the root. The
last certificate sent is then signed by a key the tool does not have, so that
signature is rated by its algorithm and hash only, and a note says so. With
`-fetch-issuers` the tool downloads the missing issuers from each
certificate's Authority Information Access caIssuers URL (DER, PEM, or a
PKCS #7 `.p7c` bundle; `http` and `https` only, at most 5 fetches per chain, not
counting redirects) until it
reaches a self-signed root. This makes extra HTTP requests to the CA's
servers, so it is off by default.

A root's self-signature is not rated: a root is trusted because it is in the
trust store, not because of its signature. Its key is rated, because it signs
the next certificate down.

## The CNSA 2.0 profile

[policy/cnsa-2.0.toml](policy/cnsa-2.0.toml) is a closed list: anything it does
not name is forbidden.

| Rating | What |
|---|---|
| Permitted (CNSA 2.0) | TLS 1.3 with `TLS_AES_256_GCM_SHA384`, `MLKEM1024` and `mldsa87`. SSH `mlkem1024-sha384`, `ssh-mldsa-87` and AES-256-GCM. ML-DSA-87 on every certificate. |
| Deprecated until 2030-12-31 (CNSA 1.0 key establishment) | TLS 1.2, P-384 ECDH, ffdhe3072/4096 and SSH groups 15/16, RSA key transport. |
| Deprecated until 2031-12-31 (CNSA 1.0 signatures, interim hybrids) | P-384 ECDSA, RSA of exactly 3072 or 4096 bits, SHA-384 signatures, and ML-KEM-1024 + P-384 hybrids. |
| Forbidden | Everything else, including AES-128, SHA-256, P-256, X25519, ML-KEM-768 and its hybrids, ChaCha20-Poly1305, and SSH HMACs. |

The protocol rules come from the IETF CNSA 2.0 profiles:
[draft-becker-cnsa2-tls-profile-07](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile),
[draft-becker-cnsa2-ssh-profile-08](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-ssh-profile-08)
and [draft-jenkins-cnsa2-pkix-profile-08](https://datatracker.ietf.org/doc/html/draft-jenkins-cnsa2-pkix-profile).
The CNSA 1.0 rules come from [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151.html)
and [RFC 9212](https://www.rfc-editor.org/rfc/rfc9212.html).

The dates come from NSA's CNSA 2.0 and Quantum Computing FAQ (Ver. 2.2,
October 2026):

- **Key establishment, 2030-12-31.** NSA expects encryption to be quantum
  resistant by default by the end of 2030.
- **Everything else, 2031-12-31.** From the end of 2031, CNSA 2.0 algorithms
  are mandated.

The hybrid rating follows NSA advisory PP-26-4956 (December 2026), which allows
hybrid key exchange per RFC 10024 in the interim. It applies to
`SecP384r1MLKEM1024` and `mlkem1024nistp384-sha384`; the CNSA 2.0 drafts
themselves require ML-KEM-1024 alone. The profile is stricter than CNSS Policy
15 in two places, because it follows the TLS and SSH profiles:

- RSA must be exactly 3072 or 4096 bits. CNSS Policy 15 sets only a 3072-bit
  minimum, but RFC 9212 tells clients to reject any other size.
- In TLS, the DH groups must be ffdhe3072 or ffdhe4096.

A server that also offers non-CNSA algorithms to other clients is rated
forbidden, just as any other offered algorithm is rated. CNSA compliance is
judged per connection, so such a server can still complete CNSA-compliant
connections with CNSA clients.

## Limitations

- **TLS 1.3 handshakes need AES-GCM.** To read the certificate and
  signature scheme, the tool decrypts the server's handshake, which requires
  an AES-GCM suite and a group it can compute. It can compute every group
  except MLKEM512. If either is missing, it falls back to Go's TLS library,
  and the report shows any certificate it could not retrieve.
- **HTTP/3 has no fallback.** Over QUIC the certificate and signature scheme
  are read only with an AES-GCM suite and a group the tool computes; Go's TLS
  library cannot stand in as it does over TCP. Only QUIC version 1 is
  offered, with ALPN `h3`.
- **STARTTLS checks make many connections.** Each probe is a separate SMTP or
  IMAP session (about 100 per server), which can trigger rate limits.
- **SMTP and IMAP are the only STARTTLS protocols.**
- **ML-DSA-44 and ML-DSA-65 SSH host key names are not listed.** Only
  `ssh-mldsa-87`, named by the CNSA SSH draft, is listed. Other ML-DSA names
  are reported as unrated under `nist`.
- **SP 800-52 is not encoded.** TLS 1.0 and 1.1 are forbidden by local policy
  instead.
- **Only the chain is checked.** Certificate extensions, validity dates and
  revocation are not.
