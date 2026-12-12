# Migrating from `rtci` 0.8 to 0.9

`rtci` `0.9.0` completes the pre-1.0 API stabilisation tracked in roadmap issue
[#110](https://github.com/Brainwires/rtci/issues/110) and [docs/stability.md](stability.md).
The goal of `0.9.0` is to land all remaining intentional breaking cleanups in one coordinated
release so the crate family can enter its final semver-clean release sequence toward `1.0.0`.

- **MSRV**: unchanged at Rust **1.89** (Edition 2024; `rtci-audio`'s optional `aec3` feature
  continues to require Rust 1.91+).
- **Wire / protocol behaviour**: unchanged. Every change in `0.9.0` is a Rust/C API ergonomics,
  type-safety, or forward-compatibility improvement.

---

## Summary of Breaking Changes

1. [Typed per-crate `#[non_exhaustive]` errors & removal of `Error::Other*`](#1-typed-per-crate-errors--removal-of-errorother)
2. [`SettingEngineBuilder` grouped into 9 typed sub-configuration structs](#2-settingenginebuilder-grouped-sub-configurations)
3. [`#[non_exhaustive]` sweep on public enums and structs](#3-non_exhaustive-enums-and-structs)
4. [Eliminated 0.x third-party leaks & sealed internal traits](#4-eliminated-0x-third-party-leaks--sealed-internal-traits)
5. [`rtci-c` C/C++ ABI v1 hardening](#5-rtci-c-c-abi-v1-hardening)
6. [Downstream migration checklist](#6-downstream-migration-checklist)

---

## 1. Typed Per-Crate Errors & Removal of `Error::Other*`

### What changed

In `0.8.x`, every protocol crate shared a monolithic ~750-variant `rtci_shared::error::Error` enum
with stringly-typed `Error::Other(String)` catch-all variants and erased `#[source]` chains.

In `0.9.0`:

- **`rtci::Error` and `rtci::Result<T>`** (`src/error.rs`, re-exported at the crate root) replace
  `rtci_shared::error::{Error, Result}` across `rtci`'s public API. `rtci::Error` is a
  `#[non_exhaustive]` `thiserror::Error` enum aggregating every subcrate error type via `#[from]`
  (`Shared`, `Crypto`, `Rtp`, `Rtcp`, `Sdp`, `Stun`, `Turn`, `Ice`, `Dtls`, `Srtp`, `Sctp`,
  `DataChannel`, `Interceptor`, `SFrame`, `Mdns`, `Media`, `EventLog`, `Io`, `Rcgen`, `Pem`,
  `Rustls`) alongside typed PeerConnection / JSEP / W3C DOM-error variants.
- **Every Tier-1 protocol subcrate** now defines its own focused, `#[non_exhaustive]`
  `pub enum Error` + `pub type Result<T> = std::result::Result<T, Error>;` with real `#[source]` /
  `#[from]` chains:
  - Leaf crates: `rtci-sframe`, `rtci-rtp`, `rtci-rtcp`, `rtci-sdp`, `rtci-mdns`, `rtci-stun`,
    `rtci-sctp`, `rtci-dtls`.
  - Composed crates: `rtci-turn`, `rtci-ice`, `rtci-datachannel`, `rtci-media` (unifying
    `audio::buffer::Error`), `rtci-srtp`, `rtci-interceptor`.
- **`rtci-shared::Error`** is slimmed down from 750 variants to **12** core wire/buffer/framing/
  time/I/O variants (`BufferFull`, `BufferTooSmall`, `PacketTooBig`, `MarshalSizeMismatch`,
  `InvalidAddress`, `Io`, `SystemTime`, `Stream`, etc.).
- **`rtci-shared::stream::StreamError`** (`#[non_exhaustive]`) replaces `shared::error::Error` on
  `StreamLayer` while keeping `Box<dyn StreamLayer>` dyn-compatible with a boxed `Layer(#[source]
  Box<dyn std::error::Error + Send + Sync>)` variant.
- **`rtci-shared::marshal::{Marshal, Unmarshal}`** now carry `type Error;`, letting each protocol
  crate return its own error type (`rtcp::Packet` pins `Marshal<Error = rtci_rtcp::Error>` so
  `Box<dyn rtcp::Packet>` remains dyn-compatible).
- **`rtci-interceptor::Interceptor`** pins its associated error to `rtci_interceptor::Error` (and
  `#[derive(Interceptor)]` in `rtci-interceptor-derive` now emits
  `type Error = rtci_interceptor::Error;`).
- **Tier-2 companion crates** adopt `#[non_exhaustive]`, `thiserror::Error`, and `#[from]
  rtci::Error`:
  - `rtci-stream-driver`: `SessionError` (`#[non_exhaustive]`, `#[from] rtci::Error`) and new
    `ShardError` (`Stopped`, `Rtc(#[from] rtci::Error)`, `Io(#[from] io::Error)`).
  - `rtci-sfu`: `rtci_sfu::Error` (`#[non_exhaustive]`, `Engine(#[from] rtci::Error)` + typed
    cascade/shard variants).
  - `rtci-video`: `engine::Error` (`Engine(#[from] rtci::Error)`), `EncodeError`, `DecodeError`.
  - `rtci-audio`: `MediaError`, `DuplexError` (with `#[source]` on `Source`/`Sink`).
  - `rtci-capture`: `MediaError`, `CaptureError`.
  - `rtci-whip`: `ClientError`, `SdpFragError`.
- **Zero `Error::Other*` catch-alls**: no public error enum in the workspace defines an
  `Other(String)` variant (enforced in CI by `scripts/check-no-other-errors.py`).

### Before & After

#### Handling `RTCPeerConnection` errors

```rust
// 0.8
use rtci::shared::error::{Error, Result};

fn run() -> Result<()> {
    match pc.set_remote_description(now, offer) {
        Err(Error::ErrInvalidSignalingState) => { /* ... */ }
        Err(Error::Other(msg)) => { /* string matching */ }
        Err(e) => return Err(e),
        Ok(()) => {}
    }
    Ok(())
}
```

```rust
// 0.9
use rtci::{Error, Result};

fn run() -> Result<()> {
    match pc.set_remote_description(now, offer) {
        Err(Error::InvalidSignalingState { .. }) => { /* ... */ }
        Err(Error::Sdp(sdp_err)) => {
            // Typed subcrate error with std::error::Error::source() intact
            tracing::warn!(error = %sdp_err, "SDP parse failed");
        }
        Err(e) => return Err(e),
        Ok(()) => {}
    }
    Ok(())
}
```

#### Implementing `Marshal` / `Unmarshal` or `Interceptor`

```rust
// 0.8
impl Marshal for MyPacket {
    fn marshal_to(&self, buf: &mut [u8]) -> rtci::shared::error::Result<usize> { /* ... */ }
}

// 0.9
impl Marshal for MyPacket {
    type Error = rtci::rtp::Error; // or your own error type
    fn marshal_to(&self, buf: &mut [u8]) -> Result<usize, Self::Error> { /* ... */ }
}
```

---

## 2. `SettingEngineBuilder` Grouped Sub-Configurations

### What changed

In `0.8.x`, `SettingEngineBuilder` exposed 165 flat `with_*` methods (plus 6 legacy public-field
structs `Timeout`, `DataChannel`, `MulticastDNS`, `Candidates`, `IceBehaviour`,
`ReplayProtection` and 3 deprecated no-op setters).

In `0.9.0`:

- **Removed 3 deprecated no-op setters**:
  - `with_include_loopback_candidate`
  - `with_disable_media_engine_copy`
  - `with_receive_mtu`
- **Encapsulated / removed the 6 legacy raw-pub-field structs** (`Timeout`, `DataChannel`,
  `MulticastDNS`, `Candidates`, `IceBehaviour`, `ReplayProtection`).
- **Top-level `SettingEngineBuilder`** keeps only 4 connection-wide setters plus
  `SettingEngine::builder()`, `SettingEngineBuilder::new()`, and `.build()`:
  - `.with_behaviour_profile(BehaviourProfile)`
  - `.with_crypto_provider(Arc<dyn RTCCryptoProvider>)`
  - `.with_wall_clock(Arc<dyn Fn() -> SystemTime + Send + Sync>)`
  - `.with_document_origin(impl Into<String>)`
- **All 159 active settings** are grouped into **9 `#[derive(Clone)]` sub-configuration structs**,
  each re-exported from `rtci::peer_connection::configuration::setting_engine::*` and
  `rtci::peer_connection::configuration::*`:

| Sub-config struct | Closure overlay (preserves `BehaviourProfile`) | Standalone wholesale setter | Former `0.8` setter families |
|---|---|---|---|
| `IceSettings` | `.ice(\|ice\| ...)` | `.with_ice(IceSettings)` | `with_ice_*`, `with_answering_dtls_role`, `with_nat_1to1_*`, `with_ephemeral_udp_port_range`, `with_interface_filter`, `with_ip_filter`, `with_candidate_types`, `with_host_acceptance_min_wait`, `with_srflx_*`, `with_prflx_*`, `with_relay_*`, `with_disconnected_timeout`, `with_failed_timeout`, `with_keepalive_interval`, `with_lite`, `with_renomination`, `with_candidate_selection_*` |
| `MdnsSettings` | `.mdns(\|m\| ...)` | `.with_mdns(MdnsSettings)` | `with_multicast_dns_*`, `with_mdns_*` |
| `TurnSettings` | `.turn(\|t\| ...)` | `.with_turn(TurnSettings)` | `with_turn_*` |
| `DtlsSettings` | `.dtls(\|d\| ...)` | `.with_dtls(DtlsSettings)` | `with_dtls_*`, `with_answering_dtls_role`, `with_insecure_skip_verify`, `with_deterministic_ecdsa`, `with_prefer_post_quantum_1024`, `with_require_post_quantum_key_exchange`, `with_replay_protection_window` |
| `SrtpSettings` | `.srtp(\|s\| ...)` | `.with_srtp(SrtpSettings)` | `with_srtp_*`, `with_srtcp_*` |
| `SctpSettings` | `.sctp(\|s\| ...)` | `.with_sctp(SctpSettings)` | `with_sctp_*`, `with_data_channel_*`, `with_dcep_*` |
| `SdpSettings` | `.sdp(\|s\| ...)` | `.with_sdp(SdpSettings)` | `with_sdp_*`, `with_rid_*`, `with_cname`, `with_media_line_*` |
| `MediaSettings` | `.media(\|m\| ...)` | `.with_media(MediaSettings)` | `with_rtcp_*`, `with_rtp_*`, `with_simulcast_*`, `with_nack_*`, `with_pli_*`, `with_fir_*`, `with_sframe_*`, `with_red_*`, `with_rtx_*` |
| `CongestionSettings` | `.congestion(\|c\| ...)` | `.with_congestion(CongestionSettings)` | `with_congestion_*`, `with_bwe_*`, `with_pacing_*`, `with_ecn_*`, `with_l4s_*`, `with_twcc_*` |

Within each sub-config, redundant group prefixes are dropped (for example,
`with_sctp_max_message_size` becomes `.sctp(|s| s.with_max_message_size(...))`, and
`with_dtls_retransmission_interval` becomes `.dtls(|d| d.with_retransmission_interval(...))`).

> **Tip — Closure overlay vs wholesale setter:**
> When using `.with_behaviour_profile(BehaviourProfile::Chrome)` (or `Performance` / `StrictRfc`),
> prefer the closure form (`.ice(|ice| ...)`) so only the settings you touch are overridden and
> the profile's remaining defaults in that group stay intact. Use `.with_ice(shared_ice)` when you
> want to construct a sub-config once and share/replace the entire group across connections.

### Before & After

```rust
// 0.8
let setting_engine = SettingEngineBuilder::new()
    .with_behaviour_profile(BehaviourProfile::Chrome)
    .with_ice_lite(true)
    .with_dtls_retransmission_interval(Duration::from_millis(100))
    .with_sctp_max_message_size(SctpMaxMessageSize::Bounded(262_144))
    .with_turn_tls(turn_tls_config)
    .build();
```

```rust
// 0.9
let setting_engine = SettingEngine::builder()
    .with_behaviour_profile(BehaviourProfile::Chrome)
    .ice(|ice| ice.with_lite(true))
    .dtls(|dtls| dtls.with_retransmission_interval(Duration::from_millis(100)))
    .sctp(|sctp| sctp.with_max_message_size(SctpMaxMessageSize::Bounded(262_144)))
    .turn(|turn| turn.with_tls(turn_tls_config))
    .build();
```

---

## 3. `#[non_exhaustive]` Enums and Structs

### What changed

To allow additive evolution after `1.0` without breaking callers, `0.9.0` completes the workspace
`#[non_exhaustive]` audit documented in [docs/semver.md](semver.md):

- **320 `pub enum`s** across all 26 published crates are now `#[non_exhaustive]` (leaving 51
  closed-by-construction exhaustive exceptions, including `rtci-c`'s 4 `#[repr(C)]` FFI enums).
  Newly marked enums include `RTCSFrameTransformErrorType`, `RTCEncodedVideoFrameType`,
  `RTCPriorityType`, `RTCConfigurationTargetLatency`, `rtci_sframe::ErrorKind`, and policy/state/
  event/error enums across `rtci-interceptor`, `rtci-sdp`, `rtci-stun`, `rtci-turn`, `rtci-sctp`,
  `rtci-rtcp`, `rtci-ice`, and all Tier-2 crates.
- **95 `pub struct`s** are now `#[non_exhaustive]`, including:
  - All 19 W3C `RTCStats` structs (`rtci::statistics::stats::*`)
  - All 9 `RTCPeerConnectionEvent` payload structs (`rtci::peer_connection::event::*`)
  - Public options/config structs: `RTCOfferOptions`, `RTCAnswerOptions`, `RTCDataChannelInit`,
    `RTCRtpTransceiverInit`, `RTCCertificateParams`, `TurnTlsConfig`, `DefaultInterceptorOptions`,
    and Tier-2 `*Config` / `*Stats` structs (`StreamSettings`, `SessionConfig`, `ShardPoolConfig`,
    etc.).

Every `#[non_exhaustive]` config/options struct provides `Default` plus ergonomic `new()` /
`with_*` constructors so external crates never need struct literals.

### Before & After

#### Matching `#[non_exhaustive]` enums

```rust
// 0.8
match priority {
    RTCPriorityType::VeryLow => 0,
    RTCPriorityType::Low => 1,
    RTCPriorityType::Medium => 2,
    RTCPriorityType::High => 3,
}

// 0.9
match priority {
    RTCPriorityType::VeryLow => 0,
    RTCPriorityType::Low => 1,
    RTCPriorityType::Medium => 2,
    RTCPriorityType::High => 3,
    _ => 1,
}
```

#### Constructing options & init structs

```rust
// 0.8 (struct literals fail with E0639 outside the defining crate)
let init = RTCDataChannelInit {
    ordered: false,
    max_retransmits: Some(0),
    negotiated: Some(1),
    ..Default::default()
};
let transceiver = RTCRtpTransceiverInit {
    direction: RTCRtpTransceiverDirection::Recvonly,
    streams: vec![],
    send_encodings: vec![],
};
let offer_opts = RTCOfferOptions { ice_restart: true, ..Default::default() };

// 0.9 (fluent constructors)
let init = RTCDataChannelInit::new()
    .with_ordered(false)
    .with_max_retransmits(0)
    .with_negotiated(1);
let transceiver = RTCRtpTransceiverInit::recvonly();
let offer_opts = RTCOfferOptions::new().with_ice_restart(true);
```

#### Destructuring stats and event structs

```rust
// 0.8
let RTCInboundRtpStreamStats { ssrc, packets_received, bytes_received, .. } = stats;

// 0.9 (ensure `..` is present when pattern-matching any #[non_exhaustive] struct)
let RTCInboundRtpStreamStats { ssrc, packets_received, bytes_received, .. } = stats;
```

---

## 4. Eliminated 0.x Third-Party Leaks & Sealed Internal Traits

### `rcgen` (0.14) removed from `rtci`'s public API

- Removed `pub use rcgen::CertificateParams;` from `rtci::peer_connection::certificate`.
- Removed `RTCCertificate::from_key_pair(rcgen::KeyPair)`.
- Added crate-owned `#[non_exhaustive] pub struct RTCCertificateParams` with `Default`,
  `RTCCertificateParams::new(subject_alt_names)`, `.with_common_name(...)`,
  `.with_not_before(...)`, `.with_not_after(...)`, and `.with_serial_number(...)`.

```rust
// 0.8
use rtci::peer_connection::certificate::{CertificateParams, RTCCertificate};

let params = CertificateParams::new(vec!["localhost".to_owned()])?;
let cert = RTCCertificate::generate(provider.crypto(), SignatureScheme::EcdsaP256Sha256, params)?;

// 0.9
use rtci::peer_connection::certificate::{RTCCertificate, RTCCertificateParams};

let params = RTCCertificateParams::new(vec!["localhost".to_owned()])
    .with_common_name("peer.example");
let cert = RTCCertificate::generate(provider.crypto(), SignatureScheme::EcdsaP256Sha256, params)?;
```

### `rustls` (0.23) isolated behind DER/PEM primary builders on `TurnTlsConfig`

- `TurnTlsConfig` now offers crate-owned builders that do not require downstream crates to depend
  on `rustls`:
  - `TurnTlsConfig::new()`
  - `.with_root_cert_der(Vec<u8>) -> Result<Self>`
  - `.with_root_certs_pem(&str) -> Result<Self>`
  - `.with_webpki_roots(bool) -> Self`
  - `.with_disable_tls12(bool) -> Self`
- Escape hatches `.with_rustls_roots(Arc<rustls::RootCertStore>)` and
  `.with_rustls_verifier(Arc<dyn ServerCertVerifier>)` remain available when custom `rustls`
  integration is needed.
- **Preserved intentional `rustls` interop surface:** `rtci_dtls::rustls_provider`
  (`ring_crypto_provider`, `aws_lc_rs_crypto_provider`, `HybridKeyShareSelector`,
  `X25519MLKEM768`, `is_post_quantum_hybrid`, etc.) remains public and supported for applications
  that build their own `rustls` TLS clients (such as `tokio-tungstenite` or `ureq`) sharing
  `rtci`'s post-quantum hybrid key exchange.

```rust
// 0.8
let mut roots = rustls::RootCertStore::empty();
roots.add(ca_der.into())?;
let tls = TurnTlsConfig {
    roots: Some(Arc::new(roots)),
    ..Default::default()
};

// 0.9
let tls = TurnTlsConfig::new().with_root_certs_pem(ca_pem)?;
// or: TurnTlsConfig::new().with_root_cert_der(ca_der)?
// or: TurnTlsConfig::new().with_webpki_roots(true)
```

### `socket2` (0.6) removed from `rtci-stream-driver::sockets`

`rtci_stream_driver::sockets::{set_traffic_class, traffic_class}` now accept `&impl AsFd` (Unix)
/ `&impl AsSocket` (Windows) directly instead of `socket2::SockRef<'_>`:

```rust
// 0.8
let sock_ref = socket2::SockRef::from(&udp_socket);
rtci_stream_driver::sockets::set_traffic_class(&sock_ref, dscp_ecn)?;

// 0.9
rtci_stream_driver::sockets::set_traffic_class(&udp_socket, dscp_ecn)?;
```

### Internal traits & test hooks

- Demoted internal buffer helper traits `rtci_rtp::BytesMutExt` and `rtci_sctp::BytesSource` to
  `pub(crate)`.
- Sealed workspace-only traits (`rtci_dtls::cipher_suite::CipherSuite`,
  `rtci_shared::replay_detector::ReplayDetector`, `rtci_sdp::attribute::TypedAttribute`,
  `rtci_media::audio::{FromBytes, ToByteBufferRef}`) so methods can evolve without breaking
  downstream implementations.
- Marked `rtci_crypto`'s internal stack-erasure / seeded conformance test hooks `#[doc(hidden)]`.
- Intentional stable (`1.x` / `2.x`) public dependency types (`bytes`, `sansio`, `http`, `url`)
  are explicitly documented in [docs/semver.md](semver.md).

---

## 5. `rtci-c` C ABI v1 Hardening

If you consume `rtci-c` (`rtci-c/include/rtci.h`) from C or C++:

- **ABI version check**: `RTCI_ABI_VERSION` (`#define RTCI_ABI_VERSION 1`) and
  `uint32_t rtci_abi_version(void);` are exported so C/C++ hosts can verify header/library
  compatibility at startup.
- **Panic safety at FFI**: `RtciStatus` adds `RTCI_ERR_PANIC = 8`. Every `extern "C"` entry point
  now wraps execution in `catch_unwind` and returns `RTCI_ERR_PANIC` rather than unwinding across
  the FFI boundary.
- **Forward-compatible `RtciEvent`**: `RtciEvent` now starts with `size_t struct_size;` (set to
  `sizeof(RtciEvent)` by `rtci_pc_poll_event`) and ends with `uint64_t reserved[4];` for
  ABI-compatible future fields. Zero-initialising `RtciEvent ev = {0};` continues to work cleanly;
  recompile against the updated `rtci.h` because `sizeof(RtciEvent)` increased.

```c
#include "rtci.h"
#include <assert.h>

assert(rtci_abi_version() == RTCI_ABI_VERSION);

RtciEvent ev = {0};
RtciStatus st = rtci_pc_poll_event(pc, &ev);
if (st == RTCI_ERR_PANIC) {
    /* Internal Rust panic caught cleanly at FFI boundary */
} else if (st == RTCI_OK) {
    assert(ev.struct_size == sizeof(RtciEvent));
    /* ... */
    rtci_event_free_payload(&ev);
}
```

---

## 6. Downstream Migration Checklist

1. Bump `rtci` (and any companion `rtci-*` crates) to `0.9` in `Cargo.toml`.
2. Replace `rtci::shared::error::{Error, Result}` imports with `rtci::{Error, Result}` (or the
   specific subcrate's `{Error, Result}` when calling subcrates directly) and remove any matches on
   `Error::Other*`.
3. Update `SettingEngineBuilder` call chains to the 9 grouped sub-configs (`.ice(...)`,
   `.mdns(...)`, `.turn(...)`, `.dtls(...)`, `.srtp(...)`, `.sctp(...)`, `.sdp(...)`,
   `.media(...)`, `.congestion(...)`) and delete any calls to the 3 removed deprecated no-op
   methods.
4. Replace external struct literals for `RTCDataChannelInit`, `RTCRtpTransceiverInit`,
   `RTCOfferOptions`, `RTCAnswerOptions`, `TurnTlsConfig`, and Tier-2 config structs with their
   `new()` / `with_*` constructors.
5. Add wildcard `_ => ...` arms to `match` statements over newly `#[non_exhaustive]` enums.
6. Replace `CertificateParams` / `RTCCertificate::from_key_pair` with `RTCCertificateParams`, and
   migrate `TurnTlsConfig` construction to `with_root_certs_pem` / `with_root_cert_der` /
   `with_webpki_roots` (note: `rtci_dtls::rustls_provider` requires no changes).
7. If using `rtci-stream-driver::sockets::set_traffic_class`, pass `&socket` directly instead of
   `&socket2::SockRef::from(&socket)`.
8. If using `rtci-c`, recompile against the regenerated `rtci-c/include/rtci.h`, handle
   `RTCI_ERR_PANIC`, and optionally assert `rtci_abi_version() == RTCI_ABI_VERSION`.
