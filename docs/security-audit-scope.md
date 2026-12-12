# External Security Audit Scope (`Brainwires/rtci`, Issue `#114`)

This document defines the engagement scope, threat model, cryptographic surfaces, supply-chain
controls, test/fuzzing inventory, and concrete review checklist for an independent third-party
security audit of `Brainwires/rtci` targeting `0.9.0` / `1.0.0`. It complements the deep
implementation map in [docs/security-review-brief.md](security-review-brief.md) and updates it
for the `0.9.0` API stabilisation, FIPS 140-3 (`crypto-aws-lc-fips`), FIPS 204 `ML-DSA-87`,
CNSA 2.0 compliance profile, C11/C++17 FFI (`rtci-c`), and SLSA/SBOM release pipeline.

---

## 1. System Overview & Trust Boundaries

`rtci` is a sans-I/O WebRTC engine in Rust (`edition = "2024"`, MSRV `1.89`). The core library
opens no sockets, spawns no threads, and reads no ambient wall clock (`scripts/check-sans-io-deterministic-time.py`).
All network datagrams enter through `sansio::Protocol::handle_read`, and all cryptography flows
through the provider-neutral `rtci-crypto` crate (`scripts/check-crypto-boundary.py` enforces
that no other crate directly names a cryptographic implementation).

### Primary Attacker Classes

1. **Unauthenticated off-path UDP/TCP sender:** Can send arbitrary spoofed datagrams to ICE,
   STUN, TURN, mDNS, or DTLS sockets before any handshake completes. Targets: panics, memory/CPU
   exhaustion, amplification, DTLS fragment reassembly DoS, ICE/STUN state confusion.
2. **Active on-path network attacker (MITM without signalling control):** Can drop, delay,
   reorder, replay, forge, or truncate any datagram. Targets: protocol/cipher/KEX downgrade
   (DTLS 1.3 -> 1.2, `SecP384r1MLKEM1024` -> classical/768, `ML-DSA-87` -> classical, AES-256 -> AES-128),
   nonce reuse, record-number mask leakage, replay-window bypass.
3. **Malicious authenticated peer:** Holds a valid SDP-verified certificate. Targets: SCTP/DCEP
   reassembly bugs, RTP/RTCP header-extension / depacketizer parsing, SFrame (RFC 9605) decryption,
   post-handshake DTLS 1.3 `KeyUpdate` / `NewConnectionId` / `CertificateRequest` abuse.
4. **Local memory / post-compromise observer:** Inspects freed heap blocks or dead stack frames
   after session teardown or rekeying (RFC 7714 §13.1 key erasure).
5. **Hostile C/C++ caller or malformed FFI boundary (`rtci-c`):** Null pointers, invalid lengths,
   use-after-free across opaque handles, panic unwinding across `extern "C"` boundaries.

---

## 2. In-Scope Crates & Priority Audit Surfaces

### Priority 1 — Cryptographic Core & Protocol State Machines

| Area | Primary Source Paths | Key Properties to Audit |
|---|---|---|
| **DTLS 1.3 state machine (RFC 9147 / RFC 8446)** | `rtci-dtls/src/dtls13/` (`handshake.rs`, `hello.rs`, `key_schedule.rs`, `record.rs`, `messages.rs`, `conn.rs`, `certificate_checks.rs`) | Transcript hashing, HRR / stateless retry cookies, record-number encryption (RFC 9147 §4.2.3), epoch transitions, `KeyUpdate`, CID (RFC 9147 §9), fragment reassembly bounds (`MAX_REASSEMBLY_BYTES`, `MAX_UNPROTECTED_READINGS`), AEAD confidentiality/integrity limits. |
| **DTLS 1.2 state machine (RFC 6347)** | `rtci-dtls/src/flight/`, `rtci-dtls/src/conn/`, `rtci-dtls/src/fragment_buffer.rs`, `rtci-dtls/src/record_layer/` | Extended Master Secret enforcement (RFC 7627), downgrade sentinel checks (RFC 8446 §4.1.3), `HelloVerifyRequest`, CBC padding / encrypt-then-MAC / AEAD handling. |
| **Post-quantum hybrid KEX** | `rtci-crypto/src/providers/{aws_lc_rs,ring}.rs`, `rtci-dtls/src/rustls_provider.rs`, `rtci-dtls/src/dtls13/hello.rs` | `X25519MLKEM768` (`0x11EC`) and `SecP384r1MLKEM1024` (`0x11ED`, RFC 10024) share framing, secret concatenation order (ECDH-first for P-384/ML-KEM-1024 vs KEM-first for X25519/ML-KEM-768), point validation (`check_wire_share`), zeroizing concatenation without reallocation. |
| **FIPS 204 `ML-DSA-87` DTLS 1.3 auth** | `rtci-crypto/src/providers/aws_lc_rs.rs`, `rtci-dtls/src/signature_hash_algorithm/mod.rs`, `rtci-dtls/src/dtls13/handshake.rs`, `src/peer_connection/certificate/mod.rs` | Wire scheme `0x0906` codec non-collision with `rsa_pss_rsae_sha512` (`0x0806`), DTLS 1.3-only restriction (`tls12_schemes() == []`), RFC 9881 SPKI OID `2.16.840.1.101.3.4.3.19` with `parameters.is_none()`, MTU-1200 fragmentation/pacing of ~14 KB flights. |
| **CNSA 2.0 policy & FIPS 140-3 boundary** | `rtci-dtls/src/config.rs`, `rtci-crypto/src/providers/aws_lc_rs.rs`, `src/peer_connection/internal.rs`, `src/peer_connection/transport/dtls/`, `src/peer_connection/turn_tls.rs` | Downgrade-refusal completeness across DTLS, SRTP, TURN-over-TLS/DTLS, and SDP fingerprints; zero fallback to RustCrypto AES/HMAC/CSPRNG when `crypto-aws-lc-fips` / `is_fips_mode()` is active; `Cnsa20PolicyViolation` enforcement on misconfiguration. |
| **SRTP / SRTCP & Cryptex** | `rtci-srtp/src/` (`cipher/`, `context/`, `key_derivation.rs`, `header_extension.rs`) | RFC 3711 / RFC 6188 / RFC 7714 AES-GCM / RFC 9335 Cryptex, ROC/index wrap handling, replay protection (minimum 64-packet window), MKI handling, key lifetime enforcement & automatic rekeying. |
| **SFrame E2EE (RFC 9605)** | `rtci-sframe/src/` | Key derivation, KID/CTR encoding, nonce uniqueness, replay/truncation rejection, key zeroization. |
| **Key erasure & memory hygiene** | `rtci-crypto/src/{secret,erased_stack,common}.rs`, `rtci-crypto/src/providers/`, [docs/key-erasure.md](key-erasure.md) | `SecretVec`, `on_erased_stack`, `scrub_stack`, per-record `erased_record_call` depths, `rtci-ring` RSA limb erasure, AWS-LC `OPENSSL_cleanse` drop behavior. |

### Priority 2 — Transport, Signalling, and FFI Attack Surfaces

| Area | Primary Source Paths | Key Properties to Audit |
|---|---|---|
| **SCTP & DataChannels (RFC 9260 / 8831)** | `rtci-sctp/src/`, `rtci-datachannel/src/` | INIT/COOKIE-ECHO State Cookie MAC verification, TSN/SSN wrap, partial reliability, I-DATA message interleaving, inbound reassembly memory bounds. |
| **ICE / STUN / TURN** | `rtci-stun/src/`, `rtci-ice/src/`, `rtci-turn/src/` | STUN MESSAGE-INTEGRITY / FINGERPRINT, ICE role conflict & nomination, consent freshness (RFC 7675), TURN allocation/permission/channel authorization (client & `rtci_turn::server`), TURN-over-TLS certificate verification. |
| **SDP / JSEP & PeerConnection** | `rtci-sdp/src/`, `src/peer_connection/` | RFC 7983 demultiplexing, RFC 8122 fingerprint parsing/enforcement, RFC 8842 `a=tls-id` association renewal, W3C `[[DocumentOrigin]]` certificate checks, SDP rollback. |
| **C11 / C++17 FFI (`rtci-c`)** | `rtci-c/src/`, `rtci-c/include/rtci.h` | Pointer/length validation, `catch_unwind` at every FFI entry point, opaque handle ownership, ABI header parity (`scripts/check-c-header.sh`). |

### Out of Scope (or Separate Engagement)

- Upstream cryptographic primitive implementations themselves (`aws-lc`, `rtci-ring` internals other than our fork patch, RustCrypto crates, `rustls`, `rcgen`), except how `rtci` invokes, wraps, validates, and erases them.
- Optional video codec backends in `rtci-video` (`vp8`, `av1` / `rav1d` / `rav1e`), documented separately in [docs/video-pipeline.md](video-pipeline.md).
- Examples, benchmarks, and simulation harnesses (`rtci-simnet`, `examples/` except `examples/turn-server`).

---

## 3. Existing Automated Assurance Artifacts

Auditors should independently verify (rather than blindly trust) the repository's existing
self-checks:

- **Fuzzing:** 169 `cargo-fuzz` / libFuzzer targets across 16 fuzz crates,
  validated against `scripts/check-fuzz-registry.py` and integrated with OSS-Fuzz ([docs/oss-fuzz.md](oss-fuzz.md)).
- **Cryptographic test vectors:**
  - NIST ACVP `ML-KEM-1024` (FIPS 203) vectors (`rtci-crypto/tests/ring_p384_mlkem1024_kat.rs`, `scripts/acvp-ml-kem-1024.py`).
  - Project Wycheproof vectors (~4.7 MB under `rtci-crypto/tests/vectors/`, `rtci-crypto/tests/wycheproof.rs`).
  - RFC 3711 / RFC 6188 / RFC 6904 / RFC 7714 SRTP vectors (`rtci-srtp/src/rfc_vectors_test.rs`).
  - RFC 6979 deterministic ECDSA A.2.5 / A.2.6 vectors (`rtci-crypto/src/rfc6979_test.rs`).
  - OpenSSL 3 DTLS 1.3 transcript KATs (`rtci-dtls/src/dtls13/openssl_kat_test.rs`).
  - FIPS 197 / SP 800-38A AWS-LC FIPS cipher parity & ML-DSA-87 round-trip tests (`rtci-crypto/src/providers/aws_lc_rs.rs`).
- **Key erasure & memory safety:**
  - Heap/stack key residue tests: `rtci-srtp/tests/key_residue.rs`, `rtci-dtls/tests/key_residue.rs`,
    `rtci-crypto/tests/aws_lc_heap_erasure.rs`, `tests/dtls_secret_erasure.rs`, `tests/dtls_srtp_keying_material_erasure.rs`.
  - Unsafe inventory audit: `scripts/check-unsafe.py` (every `unsafe` site documented; unsafe-free library crates `#![forbid(unsafe_code)]`; tracked in [docs/memory-safety.md](memory-safety.md)).
  - Sanitizer & Miri CI: `.github/workflows/memory-safety.yml` (ASan, TSan, Miri).
- **Supply chain & release provenance:**
  - `cargo-deny` advisory, license, ban, and source gates (`deny.toml`, `.github/deny-library.toml`, `.github/workflows/audit.yml`).
  - Every GitHub Actions step pinned to a 40-hex commit SHA (`scripts/check-workflow-pins.py`).
  - Release workflow (`.github/workflows/release.yml`) emits a CycloneDX 1.5 JSON SBOM (`rtci-sbom.cdx.json`),
    deterministic source tarball + `SHA256SUMS`, SLSA v1 build provenance (`actions/attest-build-provenance`),
    and SBOM attestation (`actions/attest-sbom`).
- **Provider version pinning:** `scripts/check-provider-versions.py` verifies every provider version
  cited in [docs/key-erasure.md](key-erasure.md) against `cargo tree`.

---

## 4. Auditor Review Checklist

1. **DTLS 1.3 protocol & state machine:** Can any sequence of fragmented, out-of-order,
   replayed, or Epoch-0/Epoch-2/Epoch-3 records bypass `CertificateVerify`, `Finished`, or
   fingerprint verification, or trigger unbounded memory allocation?
2. **Post-quantum KEX & `ML-DSA-87`:** Are `SecP384r1MLKEM1024` and `X25519MLKEM768` shares,
   secrets, and error alerts strictly compliant with RFC 10024 and FIPS 203? Does `ML-DSA-87`
   (`0x0906`) properly reject malformed SPKI parameters (RFC 9881), non-matching keys, and any
   DTLS 1.2 usage?
3. **CNSA 2.0 downgrade resistance:** Is there any path (signalling, ICE restart, DTLS resumption,
   multi-transport unbundled sessions, TURN-over-TLS/DTLS, or Direct API) by which a peer
   configured with `Cnsa20Policy::strict()` or `Cnsa20Policy::transitional()` can negotiate a
   non-CNSA 2.0 version, KEX group, DTLS suite, SRTP profile, certificate key, or SDP fingerprint?
4. **FIPS 140-3 boundary:** When built with `--no-default-features --features crypto-aws-lc-fips`
   and configured with `Cnsa20Policy`, can any DTLS, SRTP, SFrame, ICE, STUN, or TURN crypto
   operation escape `aws-lc-fips-sys` into RustCrypto or `rand`?
5. **Key erasure:** Do `ML-DSA-87` private keys, `SecP384r1MLKEM1024` decapsulation keys and
   shared secrets, and `aws_lc_rs::cipher` keys erase cleanly on drop without leaving heap or
   stack residue beyond the documented bounds in [docs/key-erasure.md](key-erasure.md)?
6. **FFI soundness (`rtci-c`):** Are all `unsafe` blocks in `rtci-c` sound under adversarial C
   callers, and does `rtci-c/include/rtci.h` remain exact with respect to Rust struct layouts?
