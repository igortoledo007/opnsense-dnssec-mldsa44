# opnsense-dnssec-mldsa44

Two local patches that let an OPNsense firewall validate DNSSEC signatures made with **ML-DSA-44**
(DNSSEC algorithm 18, the post-quantum signature of FIPS 204) when Unbound forwards to dnscrypt-proxy.

This is an experiment, written down so others can reproduce it or learn from it. It is **not** an official
OPNsense, Unbound or dnscrypt-proxy feature, and I do not recommend running it in production.

## Read this first

- **AI disclosure.** Both patches were written with the help of Claude (Anthropic), a mix of the Fable 5.2 and
  Opus 5.5 models. I reviewed and tested them on my own firewall.
- **Not for upstream submission.** NLnet Labs does not accept LLM-generated code or documentation
  (<https://www.nlnetlabs.nl/llm-policy>). The Unbound patch has not been and must not be sent to them as a
  contribution. If you want this in Unbound, ask for the feature; BIND 9.21.28 and PowerDNS Recursor 5.5 show how
  it can be done.
- **No urgency.** No production zone uses algorithm 18 today, and a signature only has to hold while it is valid.
- **Updates undo it.** A firmware update that touches `unbound` or `dnscrypt-proxy2` replaces the binaries, and the
  firmware health check reports them as modified. Unbound keeps running the old binary from memory until it is
  restarted, so a DNS test alone does not show that the patch is gone: check the installed file too.
- **Use Unbound 1.26.3.** It is a security release (11 CVEs, 9 December 2026). The patch made for 1.26.2 applies to it
  unchanged, because the six source files it touches are identical in both versions.

## Pre-built Unbound

For OPNsense 26.7 (amd64) with the package `unbound-1.26.3`, as root on the firewall, one line:

```sh
fetch -o - https://raw.githubusercontent.com/igortoledo007/opnsense-dnssec-mldsa44/main/get.sh | sh
```

[get.sh](get.sh) downloads the release, checks it against the checksum written in the script and runs
[install.sh](install.sh), which refuses any other Unbound package version, keeps the original as
`/usr/local/sbin/unbound.orig`, restarts Unbound if it was running and puts the original back if it does not start. The
configuration is not changed. To undo, the same line ending in `| sh -s -- --remove`.

Check: `drill -D valid.mldsa44.dnstest.dev @127.0.0.1` must show the `ad` flag, and
`drill -D invalid.mldsa44.dnstest.dev @127.0.0.1` must return SERVFAIL.

The release holds the Unbound binary only. The dnscrypt-proxy side (large responses) is part of
[opnsense-dnscrypt-proxy-pq](https://github.com/igortoledo007/opnsense-dnscrypt-proxy-pq). The binary is not signed and
is not an official OPNsense or NLnet Labs build.

## What is here

| File | Applies to | What it does |
|---|---|---|
| `patches/unbound-1.26.2-mldsa44.patch` | Unbound 1.26.2 and 1.26.3 | Validates ML-DSA-44 signatures through OpenSSL 3.5 or newer. 57 lines in 6 files, plus a unit test. |
| `patches/dnscrypt-proxy-2.1.15-maxsize.patch` | dnscrypt-proxy 2.1.15 | Accepts responses up to 65535 bytes on stream transports. One new constant, six changed lines, 4 files. |

Each patch is licensed like the project it modifies: BSD 3-Clause for Unbound, ISC for dnscrypt-proxy.

## Specification

There is no RFC for ML-DSA in DNSSEC yet. The implementation follows an IETF Internet-Draft:

| Document | What it defines |
|---|---|
| [draft-westerbaan-dnssec-mldsa](https://datatracker.ietf.org/doc/draft-westerbaan-dnssec-mldsa/) | ML-DSA-44 in DNSKEY, DS and RRSIG records. Individual draft, not adopted by a working group. Written against revision 03; revision 04 (11 August 2026, expires 12 February 2027) states that it is compatible and records the assigned number. |
| DNSSEC algorithm number 18, mnemonic `MLDSA44` | The code point, as recorded in revision 04 of the draft for the IANA "DNS Security Algorithm Numbers" registry. |
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA itself: key generation, signing, verification and the byte encodings (sections 5 and 7.2). |
| [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034), section 3.1.8.1 | The data that an RRSIG signs. Unchanged. |
| [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033), [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035) | DNSSEC in general. |
| [RFC 8080](https://www.rfc-editor.org/rfc/rfc8080) | Ed25519 and Ed448 in DNSSEC, the closest precedent: a raw public key and a signature made without a separate digest. |

A draft can change or expire. If the encoding or the number changes before publication as an RFC, these patches
would need to follow.

## Implementation

### Unbound

Follows `draft-westerbaan-dnssec-mldsa` (see Specification above):

- DNSKEY public key: the raw 1312-byte FIPS 204 encoding. Signature: 2420 bytes.
- "Pure" ML-DSA with an empty context string, over the usual RRSIG data.

The code sits next to the Ed25519 and Ed448 handling:

- `sldns/rrdef.h`, `sldns/wire2str.c`: algorithm number 18 and the `MLDSA44` mnemonic.
- `sldns/keyraw.c`, `sldns/keyraw.h`: `sldns_mldsa442pkey_raw()` builds the key with
  `EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-44", ...)`, and the key size.
- `validator/val_secalgo.c`: reports the algorithm as supported, checks the signature length, and verifies with the
  existing `EVP_DigestVerify` path without a digest. Only the OpenSSL backend is covered.
- `testcode/unitverify.c`, `testdata/test_sigs.mldsa44`: the DNSKEY, MX RRset and RRSIG from section 6 of the
  draft, as a signature test.

Everything is behind `USE_MLDSA44`. There is no `configure` switch; pass it in `CPPFLAGS`.

### dnscrypt-proxy

dnscrypt-proxy drops any response larger than `MaxDNSPacketSize` (4096), even over TCP or DoH. A DNSKEY answer for an
ML-DSA-44 zone with two keys was 5171 bytes. With stock Unbound nobody notices, because it never asks for those keys.
Once Unbound validates, the query times out, Unbound backs off the forwarder, and unrelated signed domains can fail
for a while.

The patch adds `MaxDNSTCPPacketSize = 65535` and uses it where a response is read from a stream or checked before it
is returned (`ReadPrefixed`, `Decrypt`, and the three response size checks). EDNS sizes, UDP buffers and DNSCrypt
padding stay at 4096, and a UDP client still gets a truncated answer and retries over TCP.

## Build

Unbound, with the configure line printed by `unbound -V` on the firewall plus the define:

```sh
tar xzf unbound-1.26.3.tar.gz && cd unbound-1.26.3
patch -p1 < ../patches/unbound-1.26.2-mldsa44.patch
./configure <the arguments from "unbound -V"> CPPFLAGS="-DUSE_MLDSA44"
make unbound unittest && ./unittest
```

The OPNsense package is built with the Python module, which needs `swig` and `pkg-config` at build time. Neither is
installed on the firewall; build on a FreeBSD 15.1 machine that has them, or generate `pythonmod/interface.h` elsewhere.

dnscrypt-proxy, cross-compiled from any machine with Go:

```sh
tar xzf dnscrypt-proxy-2.1.15.tar.gz && cd dnscrypt-proxy-2.1.15
patch -p1 < ../patches/dnscrypt-proxy-2.1.15-maxsize.patch
cd dnscrypt-proxy && GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -mod=vendor -trimpath
```

Test both as second instances on other ports before touching the installed binaries, and keep copies of the originals.

## Validation

Unbound's own unit tests pass, including the new test from the draft. `go vet` and `go test` pass for dnscrypt-proxy.

On the firewall, first as parallel instances, then in place of the packaged binaries:

| Test | Stock | Patched |
|---|---|---|
| ECDSA and Ed25519 zones | AD | AD |
| `dnssec-failed.org` | SERVFAIL | SERVFAIL |
| `valid`, `dual-valid`, `downgrade.mldsa44.dnstest.dev` | no AD | AD |
| `mldsa.huque.com` | no AD | AD |
| `mldsan3.huque.com` (two keys, 5171-byte DNSKEY answer) | no answer through dnscrypt-proxy | AD |
| `mldsa44.frankenmodel.com` (signed with Loop) | no AD | AD |
| `invalid.mldsa44.dnstest.dev` | accepted | SERVFAIL, "signature crypto failed" |
| `expired.mldsa44.dnstest.dev` | accepted | SERVFAIL, "signature expired" |
| dnscheck.tools, MLDSA44 rows | FAIL | PASS |
| Per-network DNS blocklist, DoT on 853 | working | working |

The valid zones come from three independent signers (Cloudflare, Shumon Huque, Loop).

The table was first recorded with Unbound 1.26.2. With 1.26.3 (12 December 2026) the unit tests pass and the zones above
gave the same results, with one exception after the final restart: `dual-valid.mldsa44.dnstest.dev` returned SERVFAIL
("signature expired"), because the upstream resolver was still serving a DNSKEY whose signature had expired on
9 December. It validated in the parallel instance a few minutes earlier. dnscheck.tools was repeated with 1.26.3
and still passes.

dnscheck.tools from a browser on the network, after the patches (addresses and resolvers blurred):

<img alt="dnscheck.tools with the MLDSA44 rows passing" src="screenshots/dnscheck-mldsa44-pass.png" />

## Tested versions

| Component | Version |
|---|---|
| OPNsense | 26.7.11 and 26.7.11p1 (amd64), FreeBSD 15.1 |
| Unbound | 1.26.2 (package `unbound-1.26.2_1`) and 1.26.3 (package `unbound-1.26.3`) |
| dnscrypt-proxy | 2.1.15 (package `dnscrypt-proxy2-2.1.15_11`), built with Go 1.27.4 |
| OpenSSL | 3.5.10 |

Not tested on any other version or architecture. Not tested: Unbound as a full recursive resolver without a
forwarder, the NSS and Nettle crypto backends, and long-term operation.

## Signature

Every release file has a detached Ed25519 signature beside it (`<file>.sig`), made with the key in
[igortoledo-pkg.pub](igortoledo-pkg.pub). SHA-256 of the public key (DER): `f4b8106502ac77152453e15664e876e3e3490d6225cbb8d5ab3df3dc4b52c521`.
The one-line installer checks it before installing. By hand, with the OpenSSL that ships with OPNsense:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey igortoledo-pkg.pub -in <file> -sigfile <file>.sig
```

## Credits

Unbound is developed by NLnet Labs. dnscrypt-proxy is developed by Frank Denis and contributors. The test vector is
from `draft-westerbaan-dnssec-mldsa-03`. Public test zones by Cloudflare, Shumon Huque and the Loop project.
