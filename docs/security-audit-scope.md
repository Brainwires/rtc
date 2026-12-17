# External Security Audit Scope (`Brainwires/rtci`, Issue `#114`)

This document defines the engagement scope, threat model, attacker capabilities, trust boundaries,
exact crate/file/function entry points, formal verification & bounded model-checking coverage,
fuzzing & memory-safety inventory, and concrete review checklist for an independent third-party
security audit of `Brainwires/rtci` targeting `1.1.0` / `1.2.0` (Issue `#114`: *Independent security
audit of DTLS, the hybrid key exchange, SRTP and SCTP*). It complements the deep implementation map
in [docs/security-review-brief.md](security-review-brief.md) and updates it for `1.1.0`+, FIPS 140-3
(`crypto-aws-lc-fips`), FIPS 203/204 post-quantum cryptography (`X25519MLKEM768`,
`SecP384r1MLKEM1024`, `ML-DSA-87`), CNSA 2.0 compliance policy, Lean 4 formal proofs + differential
oracles (`formal/lean/`), Kani bounded model-checking harnesses (`scripts/run-kani.sh`), C11/C++17
FFI (`rtci-c`), and SLSA/SBOM release provenance.

---

## 1. System Overview, Threat Model & Trust Boundaries

`rtci` is a sans-I/O WebRTC engine in Rust (`edition = "2024"`, MSRV `1.89`). The core protocol
crates open no sockets, spawn no threads, and read no ambient wall clock
(`scripts/check-sans-io-deterministic-time.py`). All untrusted network bytes enter through
`sansio::Protocol::handle_read`, all timers are caller-driven via `handle_timeout`, and all
cryptography flows through the provider-neutral `rtci-crypto` trait boundary
(`scripts/check-crypto-boundary.py` verifies that no protocol crate directly names a cryptographic
implementation).

### Trust Boundaries

```text
  Untrusted Network (UDP/TCP)                 Untrusted Signalling Channel
  (STUN/ICE, DTLS, SRTP/SRTCP,                (SDP Offers/Answers, ICE Candidates,
   SCTP, TURN, mDNS, SFrame)                   DTLS Fingerprints, a=tls-id)
              |                                             |
              v                                             v
  +-----------------------+                     +-----------------------+
  | RFC 7983 Demuxer      |                     | rtci-sdp / JSEP       |
  | PeerConnection::      |                     | set_remote_description|
  | handle_read           |                     | fingerprint/origin    |
  +--+----+----+----+-----+                     +-----------+-----------+
     |    |    |    |                                       |
     v    v    v    v                                       |
  [STUN/ [DTLS [SRTP/ [SCTP/                                |
   ICE]   1.2/  SRTCP] DCEP]                                |
          1.3]    |                                         |
           |      v                                         |
           |   [RTP/RTCP -> SFrame E2EE]                    |
           +------------+-----------------------------------+
                        |
                        v
        +-----------------------------------+
        | Provider-Neutral Crypto Boundary  |  <-- scripts/check-crypto-boundary.py
        | rtci-crypto (RTCCryptoProvider)   |
        | ring | aws-lc-rs | aws-lc-fips    |
        +-----------------------------------+
                        |
                        v
        +-----------------------------------+
        | Optional FFI / OS / Kernel Edges  |  <-- docs/memory-safety.md
        | rtci-c | rtci-shared | rtci-video |      scripts/check-unsafe.py
        | rtci-capture | rtci-turn-ebpf     |
        +-----------------------------------+
```

1. **Network Ingress Boundary (`handle_read`):** Every datagram arriving over UDP/TCP is untrusted
   until parsed and cryptographically authenticated (STUN `MESSAGE-INTEGRITY`/`FINGERPRINT`, DTLS
   AEAD + `CertificateVerify` + `Finished` + SDP fingerprint match, SRTP/SRTCP AEAD/HMAC, SCTP
   CRC32C + State Cookie MAC, SFrame AEAD).
2. **Signalling Boundary (`set_remote_description` / `add_ice_candidate`):** SDP offers/answers
   come from an application signalling server that may be spoofed, reordered, downgraded, or
   compromised. Fingerprints, `a=setup`, `a=tls-id`, ICE ufrag/pwd, and SFrame key IDs are treated
   as adversarial inputs unless bound to an authenticated transport or E2EE key hierarchy.
3. **Cryptographic Provider Boundary (`rtci-crypto`):** Protocol crates (`rtci-dtls`, `rtci-srtp`,
   `rtci-sframe`, `rtci-sctp`, `rtci-ice`, `rtci-stun`, `rtci-turn`) are `#![forbid(unsafe_code)]`
   and call only `RTCCryptoProvider` / `RTCCrypto` trait methods. Under `crypto-aws-lc-fips`, no
   crypto or CSPRNG call may escape `aws-lc-fips-sys`.
4. **Post-Handshake / Memory Hygiene Boundary (`SecretVec`, `on_erased_stack`):** Session keys,
   ephemeral DH/ML-KEM shared secrets, and ML-DSA-87 signing keys must not leak across freed heap
   slabs or dead stack frames after rekeying or teardown ([docs/key-erasure.md](key-erasure.md)).
5. **FFI / OS / Kernel Boundary (`rtci-c`, `rtci-shared`, `rtci-video`, `rtci-capture`, `rtci-turn-ebpf`):**
   Explicitly isolated `unsafe` boundaries audited by `scripts/check-unsafe.py` and tracked in
   [docs/memory-safety.md](memory-safety.md).

### Attacker Capabilities & Threat Classes

1. **Untrusted off-path network peer (unauthenticated UDP/TCP sender):** Can inject arbitrary
   spoofed, truncated, fragmented, or malformed STUN, ICE, TURN, mDNS, DTLS, SRTP, or SCTP
   datagrams before or during a session.
   - *Goals:* panic/DoS in wire parsers, unbounded reassembly or epoch allocation, UDP
     amplification, ICE/STUN state confusion, SCTP cookie forgery or TSN desynchronization.
2. **Active on-path network attacker (MitM without signalling control):** Can observe, drop,
   delay, reorder, replay, truncate, or modify any datagram in flight.
   - *Goals:* protocol/cipher/KEX downgrade (DTLS 1.3 -> 1.2, `SecP384r1MLKEM1024` /
     `X25519MLKEM768` -> classical ECDHE, `ML-DSA-87` -> classical, AES-256 -> AES-128), cross-epoch
     key reuse, `KeyUpdateUnderOldKeys` memory exhaustion, SRTP/DTLS/SFrame replay-window bypass,
     nonce reuse via ROC wraparound or sequence reconstruction, ICE role-conflict livelock or
     consent spoofing.
3. **Spoofed / compromised signalling attacker:** Can inject malicious SDP (`a=fingerprint`,
   `a=tls-id`, `a=extmap`, `a=candidate`, `a=sctp-port`), replay offers/answers, or trigger
   malicious ICE restarts and SDP rollbacks.
   - *Goals:* bypass CNSA 2.0 policy, inject weak fingerprints/ciphers, bypass W3C
     `[[DocumentOrigin]]` certificate constraints, force unauthenticated media injection, or
     trigger parser panics in `rtci-sdp`.
4. **Malicious authenticated peer (holds SDP-verified certificate):** Can send arbitrary
   post-handshake DTLS 1.3 messages (`KeyUpdate`, `NewConnectionId`, `CertificateRequest`,
   `NewSessionTicket`), malicious SCTP/DCEP frames (overlapping TSN fragments, forged SACK gap
   blocks, stream resets, oversized messages), malformed RTP/RTCP header extensions, or forged
   SFrame frames.
   - *Goals:* OOM in SCTP reassembly or DTLS epoch tables, AEAD tag/limit exhaustion, SFrame
     header malleability or replay bypass, cross-track SSRC confusion.
5. **Post-compromise / local memory observer:** Inspects freed heap allocations or dead stack
   frames after session teardown or key rotation (RFC 7714 §13.1 key erasure).
6. **Hostile C/C++ caller (`rtci-c`):** Supplies NULL pointers, invalid lengths, aliased buffers,
   or use-after-free opaque handles across `extern "C"` boundaries.

---

## 2. Exact Crate, File & Function Entry-Point Map

### Priority 1 — Cryptographic Core & Protocol State Machines

#### 2.1 DTLS 1.3 & 1.2, Hybrid PQ KEX (`X25519MLKEM768`, `SecP384r1MLKEM1024`), and `ML-DSA-87`

| Surface | Crate & Files | Exact Entry Points / Functions | Key Security Properties |
|---|---|---|---|
| **DTLS 1.3 record layer & replay** | `rtci-dtls/src/dtls13/record.rs`, `rtci-dtls/src/dtls13/conn.rs` | `UnifiedHeader::parse`, `reconstruct_sequence_number`, `RecordKeys::open_in_place`, `RecordKeys::seal_any_length_into`, `Conn13::read_ciphertext_owned`, `Conn13::write_record` | RFC 9147 §4.2.2–4.2.3 sequence-number reconstruction & header masking; AEAD integrity/confidentiality limits; replay check strictly *after* AEAD open; 2-bit epoch disambiguation & stale-epoch pruning. |
| **DTLS 1.3 handshake & key schedule** | `rtci-dtls/src/dtls13/handshake.rs`, `rtci-dtls/src/dtls13/key_schedule.rs`, `rtci-dtls/src/dtls13/hello.rs`, `rtci-dtls/src/dtls13/certificate_checks.rs` | `Transcript::{add, replace_with_message_hash, hash}`, `KeySchedule::{new, with_psk, next_application_traffic_secret_for}`, `Conn13::send_key_update`, `Conn13::advance_write_keys`, `Conn13::advance_read_keys`, `Conn13::on_post_handshake_message`, `verify_certificate_signature` | Zero SRTP key export / app data before `Certificate` fingerprint + `CertificateVerify` + `Finished` MAC; strictly monotonic epochs (`<= MAX_SEND_EPOCH = 2^48 - 1`); F-2 `KeyUpdateUnderOldKeys` rejection; fragment reassembly caps (`MAX_REASSEMBLY_BYTES`, `MAX_UNPROTECTED_READINGS`). |
| **DTLS 1.2 state machine** | `rtci-dtls/src/flight/`, `rtci-dtls/src/conn/`, `rtci-dtls/src/fragment_buffer.rs`, `rtci-dtls/src/record_layer/` | `Endpoint::handle_read`, `DTLSConn::read_and_buffer`, `FragmentBuffer::push`, `verify_server_hello_downgrade` | RFC 7627 Extended Master Secret enforcement; RFC 8446 §4.1.3 downgrade sentinel detection; stateless `HelloVerifyRequest` cookie; AEAD & Encrypt-then-MAC handling. |
| **Hybrid PQ KEX (`X25519MLKEM768` & `SecP384r1MLKEM1024`)** | `rtci-crypto/src/providers/aws_lc_rs.rs`, `rtci-crypto/src/providers/ring.rs`, `rtci-dtls/src/rustls_provider.rs`, `rtci-dtls/src/dtls13/hello.rs` | `check_wire_share`, `X25519MlKem768KeyExchange`, `P384MlKem1024KeyExchange`, `RTCCrypto::generate_key_exchange`, `RTCCrypto::encapsulate_key_exchange` | Codepoints `0x11EC` (`X25519MLKEM768`, KEM-first share/secret order) vs `0x11ED` (`SecP384r1MLKEM1024`, RFC 10024 ECDH-first order); strict wire-share length & curve-point validation; zeroizing secret concatenation without reallocation; FIPS 203 ACVP parity. |
| **FIPS 204 `ML-DSA-87` auth & CNSA 2.0 / FIPS 140-3** | `rtci-crypto/src/providers/aws_lc_rs.rs`, `rtci-dtls/src/signature_hash_algorithm/mod.rs`, `rtci-dtls/src/config.rs`, `src/peer_connection/internal.rs`, `src/peer_connection/turn_tls.rs` | `AwsLcRsSigningKeyKind::MlDsa87`, `RTCCrypto::verify_signature`, `Cnsa20Policy::{strict, transitional}`, `SignatureAlgorithm::MlDsa87` | Wire scheme `0x0906` non-collision with `rsa_pss_rsae_sha512` (`0x0806`); DTLS 1.3-only restriction; RFC 9881 SPKI OID `2.16.840.1.101.3.4.3.19` with absent parameters; MTU-1200 fragmentation of ~14 KB flights; zero escape from `aws-lc-fips-sys` when `crypto-aws-lc-fips` is enabled. |
| **Key erasure & memory hygiene** | `rtci-crypto/src/{secret,erased_stack,common}.rs`, `rtci-crypto/src/providers/` | `SecretVec`, `on_erased_stack`, `scrub_stack` | Full drop-time zeroization of key schedules, DH/KEM secrets, and signing keys ([docs/key-erasure.md](key-erasure.md)). |

#### 2.2 SRTP / SRTCP (Replay Window, ROC Wraparound, AEAD, Cryptex)

| Surface | Crate & Files | Exact Entry Points / Functions | Key Security Properties |
|---|---|---|---|
| **SRTP/SRTCP encrypt & decrypt** | `rtci-srtp/src/context/{mod,srtp,srtcp}.rs` | `Context::{new, with_keying}`, `Context::{encrypt_rtp, encrypt_rtp_in_place, decrypt_rtp, decrypt_rtp_in_place, decrypt_rtp_with_header}`, `Context::{encrypt_rtcp, encrypt_rtcp_in_place, decrypt_rtcp, decrypt_rtcp_in_place}` | AEAD (`AES-128-GCM` / `AES-256-GCM`, RFC 7714) & AES-CM + HMAC-SHA1 (RFC 3711 / RFC 6188); tag verification strictly *before* replay window or ROC advancement; MKI lookup (`MAX_MASTER_KEYS = 64`) & key lifetime ceilings (`2^48` SRTP / `2^31` SRTCP). |
| **ROC wraparound & send-index nonce uniqueness** | `rtci-srtp/src/context/mod.rs`, `rtci-shared/src/replay_detector/mod.rs` | `SrtpSsrcState::{next_rollover_count, update_rollover_count}`, `SentIndexes::{check, record}`, `PackedSentSlot::pack`, `SlidingWindowDetector::{check, accept}` | Exact forward (`0xFFFF -> 0x0000`) & backward (`0x0000 -> 0xFFFF`) ROC estimation; `u32::MAX` ROC overflow detection; zero sender nonce reuse across retransmissions (`SRTP_SEND_INDEX_WINDOW = 1024`); minimum 64-packet replay window. |
| **KDF, Header Extensions & Cryptex** | `rtci-srtp/src/key_derivation.rs`, `rtci-srtp/src/header_extension.rs`, `rtci-srtp/src/cryptex.rs`, `rtci-srtp/src/cipher/{cipher_aead_aes_gcm,cipher_aes_cm_hmac_sha1}.rs` | `header_extension::{extension_data, encryption_mask}`, `cryptex::{received, sender_packet_in_place, restore_profile}`, `CipherAeadAesGcm::{encrypt_rtp, decrypt_rtp, encrypt_rtcp, decrypt_rtcp}` | RFC 3711 §4.3.1 KDR monotonicity; RFC 6904 & RFC 9335 Cryptex slice bounds & AAD construction; panic-free parsing on adversarial RTP headers. |

#### 2.3 SCTP & DataChannels (Cookie, TSN Arithmetic, Reassembly)

| Surface | Crate & Files | Exact Entry Points / Functions | Key Security Properties |
|---|---|---|---|
| **Packet & chunk framing** | `rtci-sctp/src/packet.rs`, `rtci-sctp/src/chunk/chunk_header.rs`, `rtci-sctp/src/chunk/*.rs` | `Packet::unmarshal`, `Packet::marshal_with`, `ChunkHeader::unmarshal`, `ChunkHeader::marshal_to`, `generate_packet_checksum` | RFC 9260 §3.1–3.2 CRC32C checksum enforcement, chunk length >= 4, 4-byte padding validation, panic-free TLV decoding. |
| **Stateless State Cookie MAC** | `rtci-sctp/src/cookie.rs`, `rtci-sctp/src/util.rs`, `rtci-sctp/src/endpoint.rs` | `CookieKey::{new, seal, open, age}`, `cookie_key_id`, `constant_time_eq`, `Endpoint::handle` | RFC 9260 §5.1.3–5.1.5 HMAC cookie authentication with constant-time comparison, key rotation, and tie-tag / lifetime validation preventing INIT floods & reflection. |
| **TSN/SSN serial arithmetic & reassembly** | `rtci-sctp/src/util.rs`, `rtci-sctp/src/queue/{reassembly_queue,payload_queue,pending_queue,tsn_ranges}.rs`, `rtci-sctp/src/association/` | `sna32lt`, `sna32lte`, `sna32gt`, `sna32gte`, `sna16lt`, `ReassemblyQueue::push`, `PayloadQueue::pop_duplicates`, `Association::handle_sack` | RFC 1982 wrap-safe 32-bit TSN and 16-bit SSN comparisons; SACK gap-ack block bounds; inbound reassembly & `max_message_size` memory caps; flight-size accounting across retransmissions and PR-SCTP (`FORWARD-TSN` / `I-FORWARD-TSN`). |
| **DCEP DataChannel framing** | `rtci-datachannel/src/` | `DataChannelMessage::unmarshal` | RFC 8831 DCEP open/ack parsing bounds and label/protocol UTF-8 validation. |

#### 2.4 ICE / STUN / TURN

| Surface | Crate & Files | Exact Entry Points / Functions | Key Security Properties |
|---|---|---|---|
| **STUN wire parser & auth** | `rtci-stun/src/message.rs`, `rtci-stun/src/attributes.rs`, `rtci-stun/src/validated.rs`, `rtci-stun/src/integrity.rs` | `Message::{decode, encode, unmarshal_binary, marshal_binary}`, `is_stun_message`, `nearest_padded_value_length`, `Validator::authenticate`, `MessageIntegrity::check` | RFC 8489 leading-zero bits, magic cookie, 4-byte length alignment, TLV bounds, `Validator` stripping attributes after `MESSAGE-INTEGRITY` / `MESSAGE-INTEGRITY-SHA256`, `FINGERPRINT` CRC-32. |
| **ICE role conflict, nomination & consent** | `rtci-ice/src/agent/{mod,agent_selector}.rs`, `rtci-ice/src/candidate/candidate_pair.rs` | `Agent::detect_role_conflict`, `Agent::accept_nomination`, `Agent::fall_back_to_another_nominated_pair`, `Agent::validate_selected_pair`, `CandidatePair::priority` | RFC 8445 §7.3.1.1 1-RTT conflict resolution & tie-breaker antisymmetry; §6.1.2.3 symmetric pair priority; §8.1.1 nomination finality; RFC 7675 §5.1 30-second consent hard-stop & permanent 5-tuple revocation (`consent_lost`), ignoring unauthenticated traffic and peer requests. |
| **TURN client & server** | `rtci-turn/src/`, `rtci-turn-ebpf/src/` | `Client::handle_read`, `Server::handle_read`, `Allocation::verify_permission` | Allocation/permission/channel authorization, nonce expiry, long-term credential verification, TURN-over-TLS certificate validation, Linux eBPF XDP/TC map ABI bounds. |

#### 2.5 SFrame End-to-End Media Encryption (RFC 9605)

| Surface | Crate & Files | Exact Entry Points / Functions | Key Security Properties |
|---|---|---|---|
| **SFrame header codec & replay** | `rtci-sframe/src/header.rs`, `rtci-sframe/src/replay.rs` | `Header::{encode, encode_to, decode, decode_lenient}`, `ReplayWindow::{new, is_fresh, accept}` | RFC 9605 §4.3 strict minimal-length canonical encoding (`1..=17` bytes, zero header malleability); monotonic replay rejection across arbitrary counter traces. |
| **SFrame KDF & AEAD** | `rtci-sframe/src/context.rs`, `rtci-sframe/src/kdf.rs`, `rtci-sframe/src/aead.rs` | `SFrameContext::{encrypt, encrypt_into, decrypt, decrypt_into, add_send_key, add_recv_key}`, `derive_key_salt`, `ratchet_base_key`, `derive_ssrc_key` | Nonce uniqueness (`CTR XOR salt`), AAD binding of header + metadata, key lifetime enforcement, zeroization on drop and key removal. |

#### 2.6 Priority 2 — Signalling, RTP/RTCP & C11/C++17 FFI

| Surface | Crate & Files | Exact Entry Points / Functions | Key Security Properties |
|---|---|---|---|
| **RTP / RTCP parsers** | `rtci-rtp/src/header/mod.rs`, `rtci-rtp/src/packet.rs`, `rtci-rtcp/src/` | `Header::{unmarshal, marshal, set_extension}`, `Packet::unmarshal`, `ExtensionForm::of_profile`, `rtcp::packet::unmarshal` | RFC 3550 & RFC 8285 one-byte/two-byte extension parsing bounds, CSRC count (`<= 15`), padding length validation, panic-freedom on arbitrary frames. |
| **SDP / JSEP & PeerConnection** | `rtci-sdp/src/`, `src/peer_connection/` | `SessionDescription::unmarshal`, `RTCPeerConnection::{set_remote_description, handle_read}` | RFC 7983 demultiplexing, RFC 8122 fingerprint enforcement, RFC 8842 `a=tls-id`, W3C `[[DocumentOrigin]]` certificate verification, SDP rollback. |
| **C11 / C++17 FFI** | `rtci-c/src/`, `rtci-c/include/rtci.h` | All `#[unsafe(no_mangle)] extern "C"` symbols | Pointer/length validation, `catch_unwind` at every entry point, opaque handle ownership, ABI header parity (`scripts/check-c-header.sh`). |

### Out of Scope (or Separate Engagement)

- Upstream cryptographic primitive implementations themselves (`aws-lc`, `rtci-ring` internals
  other than our RSA limb-erasure fork patch, RustCrypto crates, `rustls`, `rcgen`), except how
  `rtci` invokes, wraps, validates, and erases them.
- Optional video codec backends in `rtci-video` (`vp8`, `av1` / `rav1d` / `rav1e`), documented
  separately in [docs/video-pipeline.md](video-pipeline.md).
- Examples, benchmarks, and simulation harnesses (`rtci-simnet`, `examples/` except
  `examples/turn-server`).

---

## 3. Existing Automated Assurance, Formal Verification & Bounded Model Checking

Auditors should independently verify (rather than blindly trust) the repository's existing
machine-checked proofs, bounded model checks, fuzzers, and test suites:

### 3.1 Lean 4 Formal Verification & Rust Differential Oracles (`formal/lean/`)

`formal/lean/` contains **55 machine-checked headline theorems** in pure Lean 4 (`v4.20.0`, zero
Mathlib, zero `sorry`, zero custom axioms), verified by `bash formal/lean/verify.sh` and audited
via `formal/lean/check_axioms.lean`. The executable Lean specifications compile to `rtci-oracle`
and are cross-checked directly against the production Rust crates via `cargo test ... lean_oracle`:

| Crate | Lean Module | Proved Theorems | Differential Oracle Test |
|---|---|---:|---|
| `rtci-srtp` | `formal/lean/RtciFormal/Srtp.lean` | 11 | `rtci-srtp/src/context/lean_oracle_test.rs` (`PackedSentSlot`, `next_rollover_count` wraparound & `u32::MAX` overflow, KDR & key lifetime ceilings, sender nonce uniqueness) |
| `rtci-sframe` | `formal/lean/RtciFormal/Sframe.lean` | 6 | `rtci-sframe/src/lean_oracle_test.rs` (`Header::encode`/`decode` roundtrip & strict non-malleability, `ReplayWindow` non-replay) |
| `rtci-dtls` | `formal/lean/RtciFormal/Dtls.lean` | 16 | `rtci-dtls/src/lean_oracle_test.rs` (12-state handshake auth gate, CNSA 2.0 hybrid PQ transcript binding, strict write/read epoch monotonicity, traffic-key separation / zero cross-epoch reuse, F-2 `KeyUpdateUnderOldKeys` rejection, stale-epoch pruning, 2-bit epoch disambiguation, RFC 9147 §4.2.2 sequence-number reconstruction, per-epoch replay rejection) |
| `rtci-ice` | `formal/lean/RtciFormal/Ice.lean` | 13 | `rtci-ice/src/agent/lean_oracle_test.rs` (1-RTT role-conflict termination & tie-breaker antisymmetry, `Failed` absorbing state, RFC 7675 30s consent hard-stop & permanent 5-tuple revocation, RFC 8445 §6.1.2.3 pair-priority consensus & tie-breaking injectivity, §8.1.1 & `Latest` nomination finality/monotonicity) |
| `rtci-sctp` | `formal/lean/RtciFormal/Sctp.lean` | 9 | `rtci-sctp/src/lean_oracle_test.rs` (`bv_decide` proofs over full 32-bit/16-bit RFC 1982 serial arithmetic, SACK gap-ack validity, cumulative TSN monotonicity, flight-size conservation) |

### 3.2 Kani Bounded Model Checking (`#[cfg(kani)]` & `scripts/run-kani.sh`)

To prove panic-freedom, slice-bounds safety, and codec roundtrip invariants directly on the
production Rust wire parsers (beyond concrete fuzz inputs), **17 Kani proof harnesses** are
embedded under `#[cfg(kani)]` across four core parser crates and run via `./scripts/run-kani.sh`:

| Crate | Harness Module | Harnesses | Verified Properties |
|---|---|---:|---|
| `rtci-srtp` | `rtci-srtp/src/context/kani_proofs.rs` | 5 | `extension_data` & `encryption_mask` slice-bounds/panic-freedom, `cryptex::received` panic-freedom, `SrtpSsrcState` ROC monotonicity & `MAX_ROC` overflow flag, `PackedSentSlot` roundtrip & `SlidingWindowDetector` 64-packet bounds/no-duplicate |
| `rtci-sctp` | `rtci-sctp/src/kani_proofs.rs` | 5 | `ChunkHeader::unmarshal` panic-freedom & length bounds, `ChunkHeader` marshal/unmarshal roundtrip, `Packet::unmarshal` panic-freedom, `sna32*`/`sna16*` RFC 1982 invariants & 4-byte padding alignment |
| `rtci-stun` | `rtci-stun/src/kani_proofs.rs` | 3 | `Message::unmarshal_binary` panic-freedom & magic-cookie/alignment invariants, STUN TLV encode/decode roundtrip, `nearest_padded_value_length` 4-byte alignment |
| `rtci-rtp` | `rtci-rtp/src/kani_proofs.rs` | 4 | `Header::unmarshal` & `Packet::unmarshal` panic-freedom & `version == 2` / `csrc.len() <= 15` bounds, RTP header + one-byte extension roundtrip, `ExtensionForm::of_profile` total partition |

### 3.3 Fuzzing, Cryptographic Vectors, Memory Safety & Supply Chain

- **Fuzzing:** 169 `cargo-fuzz` / libFuzzer targets across 16 fuzz crates (`fuzz/fuzz_targets/` plus
  per-crate fuzz harnesses across `rtci-dtls`, `rtci-srtp`, `rtci-sctp`, `rtci-stun`, `rtci-ice`,
  `rtci-turn`, `rtci-rtp`, `rtci-rtcp`, `rtci-sdp`, `rtci-sframe`, `rtci-datachannel`, `rtci-mdns`,
  `rtci-media`, `rtci-audio`, `rtci-video`), validated by `scripts/check-fuzz-registry.py` and
  integrated with OSS-Fuzz ([docs/oss-fuzz.md](oss-fuzz.md)).
- **Memory safety & `unsafe` inventory:** Tracked in [docs/memory-safety.md](memory-safety.md) and
  enforced in CI by `scripts/check-unsafe.py` (every protocol crate carries `#![forbid(unsafe_code)]`;
  every `unsafe` site in `rtci-c`, `rtci-crypto`, `rtci-shared`, `rtci-capture`, `rtci-video`,
  `rtci-turn-ebpf`, and `rtci-stream-driver` requires a `// SAFETY:` justification). Miri,
  AddressSanitizer (+ LSan), and ThreadSanitizer run via `.github/workflows/memory-safety.yml`
  (`scripts/memory-safety.sh`).
- **Cryptographic test vectors:**
  - NIST ACVP `ML-KEM-1024` (FIPS 203) vectors (`rtci-crypto/tests/ring_p384_mlkem1024_kat.rs`,
    `scripts/acvp-ml-kem-1024.py`).
  - Project Wycheproof vectors (~4.7 MB under `rtci-crypto/tests/vectors/`,
    `rtci-crypto/tests/wycheproof.rs`).
  - RFC 3711 / RFC 6188 / RFC 6904 / RFC 7714 SRTP vectors (`rtci-srtp/src/rfc_vectors_test.rs`).
  - RFC 6979 deterministic ECDSA A.2.5 / A.2.6 vectors (`rtci-crypto/src/rfc6979_test.rs`).
  - OpenSSL 3 DTLS 1.3 transcript KATs (`rtci-dtls/src/dtls13/openssl_kat_test.rs`).
  - FIPS 197 / SP 800-38A AWS-LC FIPS cipher parity & `ML-DSA-87` round-trip tests
    (`rtci-crypto/src/providers/aws_lc_rs.rs`).
- **Key erasure verification:** Heap/stack key residue tests in `rtci-srtp/tests/key_residue.rs`,
  `rtci-dtls/tests/key_residue.rs`, `rtci-crypto/tests/aws_lc_heap_erasure.rs`,
  `tests/dtls_secret_erasure.rs`, and `tests/dtls_srtp_keying_material_erasure.rs`
  ([docs/key-erasure.md](key-erasure.md)).
- **Supply chain & release provenance:**
  - `cargo-deny` advisory, license, ban, and source gates (`deny.toml`, `.github/deny-library.toml`,
    `.github/workflows/audit.yml`).
  - Every GitHub Actions step pinned to a 40-hex commit SHA (`scripts/check-workflow-pins.py`).
  - Release workflow (`.github/workflows/release.yml`) emits CycloneDX 1.5 JSON SBOM
    (`rtci-sbom.cdx.json`), deterministic source tarball + `SHA256SUMS`, SLSA v1 build provenance,
    and SBOM attestation.
  - Provider version pinning verified by `scripts/check-provider-versions.py`.

---

## 4. Auditor Review Checklist

1. **DTLS 1.3 protocol, epoch & key-schedule progression:** Can any sequence of fragmented,
   out-of-order, replayed, or Epoch-0/Epoch-1/Epoch-2/Epoch-3+ records bypass `CertificateVerify`,
   `Finished`, or fingerprint verification, reuse a traffic key across epochs, bypass the F-2
   `KeyUpdateUnderOldKeys` guard, or trigger unbounded memory allocation? Does the Lean 4 model in
   `formal/lean/RtciFormal/Dtls.lean` faithfully capture every transition in `rtci-dtls/src/dtls13/conn.rs`?
2. **Post-quantum hybrid KEX & `ML-DSA-87`:** Are `SecP384r1MLKEM1024` (`0x11ED`) and
   `X25519MLKEM768` (`0x11EC`) wire share framing, secret concatenation order, curve-point checks,
   and error alerts strictly compliant with RFC 10024 and FIPS 203? Does `ML-DSA-87` (`0x0906`)
   properly reject malformed SPKI parameters (RFC 9881), non-matching keys, and any DTLS 1.2 usage?
3. **CNSA 2.0 downgrade resistance & FIPS 140-3 boundary:** Is there any path (signalling, ICE
   restart, DTLS resumption, multi-transport unbundled sessions, TURN-over-TLS/DTLS, or Direct API)
   where `Cnsa20Policy::{strict, transitional}` can negotiate a weaker version/KEX/suite/SRTP
   profile/fingerprint, or where `--no-default-features --features crypto-aws-lc-fips` allows any
   crypto or RNG call to escape `aws-lc-fips-sys`?
4. **SRTP / SRTCP & SFrame cryptographic integrity:** Can crafted RTP/RTCP packets or sequence
   jumps trigger ROC desynchronization, nonce reuse, replay-window bypass, Cryptex/header-extension
   OOB reads, or unauthenticated state mutation before tag verification? Does SFrame strictly reject
   non-minimal headers and replayed counters?
5. **SCTP cookie, TSN arithmetic & reassembly:** Can an unauthenticated sender forge or replay an
   INIT State Cookie, bypass CRC32C, or trigger memory exhaustion via overlapping TSN fragments,
   malicious SACK gap blocks, or PR-SCTP `FORWARD-TSN` chunks?
6. **ICE / STUN consent & nomination:** Can spoofed unauthenticated packets or peer Binding
   requests extend RFC 7675 consent past 30 seconds, resurrect a `consent_lost` 5-tuple, cause a
   role-conflict livelock, or override a higher-priority nominated pair?
7. **Key erasure & FFI soundness:** Do `ML-DSA-87` keys, `SecP384r1MLKEM1024` / `X25519MLKEM768`
   decapsulation keys and shared secrets, and AEAD key schedules erase cleanly on drop without
   exceeding [docs/key-erasure.md](key-erasure.md) bounds? Are all `unsafe` blocks in `rtci-c`
   sound under adversarial C callers, and does `rtci-c/include/rtci.h` match Rust ABI layouts?
