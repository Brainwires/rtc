# Security policy

## Reporting a vulnerability

Please report security problems **privately**, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability** (https://github.com/Brainwires/rtci/security/advisories/new).
The report is visible only to the maintainers.

Include what you can of:

- the affected crate(s) and version or commit;
- the protocol layer (ICE, STUN/TURN, DTLS, SRTP/SRTCP, SCTP, data channels, RTP/RTCP, SDP, mDNS);
- what a remote peer or an on-path attacker can do (crash, memory or CPU exhaustion, authentication
  bypass, data disclosure) and whether it needs keys or a completed handshake;
- a proof of concept: a packet capture, a minimised fuzz input or a failing test.

## What to expect

- An acknowledgement within 3 working days.
- An assessment and a planned fix date within 10 working days.
- A fix released as a patch version, with a GitHub security advisory (and a CVE where it applies)
  that credits you unless you ask us not to.

Please give us time to release a fix before disclosing the issue publicly.

## Supported versions

Fixes are released on the active `1.x` line (backwards-compatible patch releases under Semantic
Versioning 2.0.0; see [docs/stability.md](docs/stability.md) and the README's "Semantic
Versioning"). Earlier `0.9.x` and `0.8.x` lines receive security fixes during transition.

| Version                                   | Supported |
| ----------------------------------------- | --------- |
| 1.1.x                                     | yes       |
| 1.0.x                                     | yes       |
| 0.9.x                                     | yes       |
| 0.8.x                                     | yes       |
| 0.7.x                                     | no (upgrade to 1.0.x) |
| 0.6.x, from 0.6.9                         | no (upgrade to 1.0.x) |
| 0.6.0 to 0.6.8                            | no (see the advisories below; upgrade to 1.0.x) |
| 0.5.x and older `0.x` minor releases      | no        |
| `0.22.0+brainwires.N` and earlier builds  | no        |

The `0.22.0+brainwires.N` and `0.21.1+brainwires.N` builds are git tags of this repository
under the earlier crate names; move to the current release line to receive fixes.

## Published advisories

| Advisory | Affected | Patched | Severity |
| -------- | -------- | ------- | -------- |
| [GHSA-xrh4-9crw-x4p9](https://github.com/Brainwires/rtci/security/advisories/GHSA-xrh4-9crw-x4p9): DTLS 1.2, a forged ChangeCipherSpec ends an established association without keys | `rtci-dtls`, `rtci` 0.1.0 to 0.4.0 | 0.4.1 | Medium (CVSS 3.1: 5.9) |
| [GHSA-qj4c-qcw2-j445](https://github.com/Brainwires/rtci/security/advisories/GHSA-qj4c-qcw2-j445): DTLS 1.3, forged unprotected handshake, alert and ACK records end or stall the handshake without keys | `rtci-dtls`, `rtci` 0.1.0 to 0.6.8 | 0.6.9 | Medium (CVSS 3.1: 5.9) |

All advisories are listed on the repository's
[Security advisories](https://github.com/Brainwires/rtci/security/advisories) page. Each one is
also submitted to the [RustSec advisory database](https://github.com/rustsec/advisory-db), so
that `cargo audit` and `cargo deny` report the affected versions once it is merged there.

## Upstream

This repository is a fork of [webrtc-rs/rtc](https://github.com/webrtc-rs/rtc). If an issue also
affects upstream, we will coordinate with the upstream maintainers before disclosure. You are welcome
to report it to both.

## Scope

In scope: every crate in this workspace, including how it handles untrusted network input from a
remote peer, a TURN server, an mDNS responder or a signalling channel, and the published
`rtci-stream-driver` crate, whose source is in `examples/stream-driver/`. Out of scope: the other
example programs in `examples/` and test-only dependencies, which are not part of a released
library.

For reviewers: [docs/security-review-brief.md](docs/security-review-brief.md) sets out the scope,
the threat model, the attack surface and what has already been checked.
