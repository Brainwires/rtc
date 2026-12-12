# API stability policy (`#[non_exhaustive]` & enum inventory)

This document records the `#[non_exhaustive]` rule for public enums across `rtci` and the
workspace crates, along with the current `0.9.0` workspace inventory and the deliberate exhaustive
exceptions. It exists because `#[non_exhaustive]` and trait sealing **cannot be introduced after
1.0** — adding either is itself a breaking change, so the window closes when the major version
lands.

For the broader stability commitment — Semantic Versioning for `0.x` vs `1.0`, workspace crate
tiers, MSRV policy, deprecation window, and the pre-1.0 stabilisation checklist (roadmap issue
[#110](https://github.com/Brainwires/rtci/issues/110)) — see
[docs/stability.md](stability.md).

This repository holds the sans-I/O engine and its companion crates (the async wrapper that once
kept its own copy of this policy is not part of it).

## The rule

> Mark a public enum `#[non_exhaustive]` when the set of variants is defined by something
> outside this codebase and can grow — an IANA registry, a protocol state machine, an error
> taxonomy, an event stream. Leave it exhaustive when the set is closed by construction — a
> fixed-width wire field, a binary role, a mathematically complete set, or a `#[repr(C)]` FFI
> enum — and where losing exhaustiveness checking would cost callers more than a future variant
> would.

`#[non_exhaustive]` does **not** affect matches inside the defining crate, but it does affect
that crate's examples, integration tests, and benchmarks, which are separate compilation
units. It also blocks downstream struct-literal construction of a non-exhaustive variant or struct,
and makes an irrefutable `let` destructure of a single-variant enum illegal.

Because `rtci` re-exports all 16 workspace protocol subcrates wholesale alongside the external
`sansio` crate (`src/lib.rs`) —

```rust
pub use {crypto, datachannel, dtls, ice, interceptor, mdns, media, rtcp, rtp,
         sansio, sctp, sdp, sframe, shared, srtp, stun, turn};
```

— their entire public surface is part of `rtci`'s public API and is frozen at 1.0 alongside it.
The subcrates are in scope for this policy, not an afterthought.

## Inventory (`0.9.0`)

As of the `0.9.0` pre-1.0 stabilisation (`src/` library modules of all **26** published workspace
crates, excluding `#[cfg(test)]` modules): **371** `pub enum` declarations (**320**
`#[non_exhaustive]`, **51** deliberate exhaustive exceptions), plus **95** `#[non_exhaustive]`
`pub struct` declarations (including all 19 W3C `RTCStats` structs, all 9 event payload structs,
`RTCCertificateParams`, `TurnTlsConfig`, `StreamSettings`, `RTCOfferOptions`, `RTCAnswerOptions`,
`RTCDataChannelInit`, `RTCRtpTransceiverInit`, and Tier-2 config/stats structs).

The SemVer Check job (`.github/workflows/semver.yml`) compares every published crate present in
the latest `vX.Y.Z` release tag against `HEAD` on every pull request.

| Area | `#[non_exhaustive]` | Exhaustive | Total |
|---|---:|---:|---:|
| `rtci` `src/` | 56 | 9 | 65 |
| Re-exported workspace protocol subcrates (16 crates; `rtci-interceptor-derive` has 0) | 196 | 34\* | 230 |
| **Tier 1 subtotal** | **252** | **43** | **295** |
| Tier 2 companion crates (8 crates: `rtci-stream-driver`, `rtci-video`, `rtci-audio`, `rtci-capture`, `rtci-whip`, `rtci-sfu`, `rtci-simnet`, `rtci-c`) | 68 | 8† | 76 |
| **All 26 published crates total** | **320** | **51** | **371** |

*\* Includes 1 `#[doc(hidden)]` enum (`rtci_interceptor::WritePoll`).*
*† Includes 4 `#[repr(C)]` FFI enums in `rtci-c` (`RtciStatus`, `RtciSdpType`, `RtciConnectionState`, `RtciEventKind`), which must remain exhaustive for C ABI layout and discriminant stability.*

Per-crate breakdown across the 16 re-exported protocol subcrates:

| Crate | `#[non_exhaustive]` | Exhaustive | Total |
|---|---:|---:|---:|
| `rtci-crypto` | 12 | 0 | 12 |
| `rtci-datachannel` | 4 | 1 | 5 |
| `rtci-dtls` | 20 | 2 | 22 |
| `rtci-ice` | 19 | 2 | 21 |
| `rtci-interceptor` | 46 | 3\* | 49 |
| `rtci-mdns` | 3 | 0 | 3 |
| `rtci-media` | 8 | 2 | 10 |
| `rtci-rtcp` | 5 | 7 | 12 |
| `rtci-rtp` | 9 | 7 | 16 |
| `rtci-sctp` | 15 | 1 | 16 |
| `rtci-sdp` | 12 | 5 | 17 |
| `rtci-sframe` | 3 | 1 | 4 |
| `rtci-shared` | 20 | 1 | 21 |
| `rtci-srtp` | 4 | 1 | 5 |
| `rtci-stun` | 7 | 0 | 7 |
| `rtci-turn` | 9 | 1 | 10 |

Per-crate breakdown across the 8 Tier 2 companion crates:

| Crate | `#[non_exhaustive]` | Exhaustive | Total |
|---|---:|---:|---:|
| `rtci-stream-driver` | 13 | 1 | 14 |
| `rtci-video` | 25 | 0 | 25 |
| `rtci-audio` | 5 | 1 | 6 |
| `rtci-capture` | 7 | 0 | 7 |
| `rtci-whip` | 6 | 1 | 7 |
| `rtci-sfu` | 7 | 1 | 8 |
| `rtci-simnet` | 5 | 0 | 5 |
| `rtci-c` | 0 | 4† | 4 |

### `rtci` `src/` — 56 `#[non_exhaustive]`, 9 exhaustive exceptions

All W3C-facing state, error, configuration, transport, statistics, event, and message enums in
`rtci` (56 of 65, including `RTCSFrameTransformErrorType`, `RTCEncodedVideoFrameType`,
`RTCPriorityType`, and `RTCConfigurationTargetLatency`) are `#[non_exhaustive]`.

The 9 deliberate exhaustive exceptions in `rtci` `src/` are closed-by-construction partitions:

| Enum | Why it cannot grow |
|---|---|
| `MediaStreamTrackEventKind` | Track event kind partition (`Mute` / `Unmute` / `Ended`). |
| `Constrain<T>` | W3C `ConstrainULong` / `ConstrainDouble` / `ConstrainDOMString` binary union (`Exact` / `Range`). |
| `RTCCaptureDirection` | `Inbound` / `Outbound` packet capture direction. |
| `RTCRtpHeaderEncryptionPolicy` | Complete 3-way policy (`Negotiate` / `Require` / `Disable`). |
| `RTCFlowType` | Complete RFC 8837 flow partition (`Audio` / `InteractiveVideo` / `NonInteractiveVideo` / `Data`). |
| `RTCFecGroupSemantics` | Complete RFC 5109 / RFC 5956 FEC grouping pair (`Fec` / `FecFr`). |
| `RTCEncodedFrameMetadataKind` | Audio / Video encoded frame metadata partition. |
| `RTCRtpHeaderExtensionEncryption` | Clear / Encrypted header extension binary choice. |
| `RTCSFrameType` | Audio / Video SFrame payload partition. |

### Protocol subcrates — recorded deliberate exceptions (34)

Every remaining exhaustive enum in the 16 re-exported protocol subcrates is closed by construction
(plus 1 `#[doc(hidden)]` internal polling helper):

| Crate | Enum | Why it cannot grow |
|---|---|---|
| `rtci-dtls` | `ExtendedMasterSecretType` | Request / Require / Disable — a complete policy triple. |
| `rtci-dtls` | `CryptoCcmTagLen` | CCM tag is 8 or 16 bytes. |
| `rtci-ice` | `Role` | Controlling / Controlled (RFC 8445). |
| `rtci-ice` | `AddressDirection` | Local / Remote address direction binary partition. |
| `rtci-shared` | `EcnCodepoint` | Exactly four values in a two-bit field (RFC 3168). |
| `rtci-rtcp` | `ChunkType` | One-bit RLE discriminator. |
| `rtci-rtcp` | `TTLorHopLimitType` | Two-bit field. |
| `rtci-rtcp` | `Ecn` | Two-bit RFC 8888 ECN field (4 values). |
| `rtci-rtcp` | `StatusChunkTypeTcc` | One-bit field. |
| `rtci-rtcp` | `SymbolTypeTcc` | One-bit field. |
| `rtci-rtcp` | `SymbolSizeTypeTcc` | One-bit field. |
| `rtci-rtcp` | `PacketStatusChunk` | Closed by its one-bit discriminator. |
| `rtci-media` | `Deinterleaved`, `Interleaved` | Buffer-layout markers. |
| `rtci-sctp` | `Side` | Client / Server. |
| `rtci-datachannel` | `DataChannelThreshold` | Low / High. |
| `rtci-rtp` | `CameraDirection` | Front / Back. |
| `rtci-rtp` | `VideoRotation` | 0° / 90° / 180° / 270°. |
| `rtci-rtp` | `DecodeTargetIndication` | The four values of the Dependency Descriptor's two-bit DTI field. |
| `rtci-rtp` | `ExtensionForm` | One-byte / two-byte / anything else: a partition of the 16-bit "defined by profile" field (RFC 8285). |
| `rtci-rtp` | `MtapKind` | MTAP16 / MTAP24: the two NAL types RFC 6184 defines. |
| `rtci-rtp` | `SsrcForClockRate` | Keep / new / new after BYE: the three outcomes of RFC 7160 section 4.1. |
| `rtci-rtp` | `SFramePayloadOrigin` | Audio / Video SFrame RTP origin binary partition. |
| `rtci-sdp` | `Direction` | `sendrecv` / `sendonly` / `recvonly` / `inactive` (RFC 4566). |
| `rtci-sdp` | `ConnectionRole` | `active` / `passive` / `actpass` / `holdconn` (RFC 4145). |
| `rtci-sdp` | `RidDirection` | `send` / `recv` (RFC 8851). |
| `rtci-sdp` | `AttributeLevel` | Session / Media / Both (RFC 8859). |
| `rtci-sdp` | `RidIdGrammar` | Published / Corrected RFC 8851 erratum toggle. |
| `rtci-sframe` | `KeyUsage` | Encrypt / Decrypt binary key usage. |
| `rtci-srtp` | `PacketKind` | RTP / RTCP binary packet kind. |
| `rtci-turn` | `AddressFamily` | IPv4 / IPv6 address family pair (RFC 8656). |
| `rtci-interceptor` | `FlexFecProtected`, `FlexFecLayout` | Flexible mask or fixed L/D: the one F bit of the RFC 8627 FEC header. |
| `rtci-interceptor` | `WritePoll` | `#[doc(hidden)]` internal polling helper. |

### Tier 2 companion crates — recorded deliberate exceptions (8)

| Crate | Enum | Why it cannot grow |
|---|---|---|
| `rtci-stream-driver` | `Protocol` | UDP / TCP transport protocol pair. |
| `rtci-audio` | `DtmfDigit` | Fixed 16-symbol RFC 4733 DTMF keypad (`0`–`9`, `*`, `#`, `A`–`D`). |
| `rtci-whip` | `Protocol` | WHIP / WHEP binary signalling role (RFC 9725). |
| `rtci-sfu` | `Role` | Publisher / Subscriber binary SFU peer role. |
| `rtci-c` | `RtciStatus`, `RtciSdpType`, `RtciConnectionState`, `RtciEventKind` | `#[repr(C)]` FFI enums whose layout and discriminants are governed by the C ABI contract ([docs/stability.md](stability.md)). |

### Protocol & companion crates — marked `#[non_exhaustive]` (320)

All open-ended enums across the workspace fall into five families:

- **IANA / protocol registries**, which grow by design: `CipherSuiteId`, `NamedCurve`,
  `SignatureScheme`, `HashAlgorithm`, `SignatureAlgorithm`, `SrtpProtectionProfile`,
  `ExtensionValue`, `HandshakeType`, `ContentType`, `ClientCertificateType`,
  `CompressionMethodId`, `EllipticCurveType`, `PacketType`, `SdesType`, `BlockType`,
  `PayloadProtocolIdentifier`, `MessageType`, `ChannelType`, `ProtectionProfile`,
  `H264NalUnitType`, `H265NalUnitType`, `UnitType`, `CandidateType`, `NetworkType`,
  `TcpType`, `SchemeType`, `ProtoType`, `ScalabilityMode`, `SvcScalabilityMode`, `Codec`,
  `HwBackend`, `HwCodec`, …
- **State machines & policies**: `ConnectionState`, `GatheringState`, `CandidatePairState`,
  `RecvSendState`, `ReliabilityType`, `PathMtuState`, `PauseState`, `RemotePauseState`,
  `EcnState`, `EcnReaction`, `LossBasedState`, `RateControlState`, `DegradationPreference`, …
- **Event & outcome streams**: `Event` (ice, turn, sctp), `EndpointEvent`, `DatagramEvent`,
  `StunEvent`, `ClientAgent`, `MdnsEvent`, `StreamEvent`, `ReconfigEvent`, `DriverInput`,
  `RoomEvent`, `CascadeEvent`, `OfferOutcome`, `ServerRequest`, `DecodeOutcome`, `FrameOutcome`,
  `AqmOutcome`, …
- **Error taxonomies**: every crate's `Error` (`rtci`, `rtci-shared`, `rtci-rtp`, `rtci-rtcp`,
  `rtci-sdp`, `rtci-mdns`, `rtci-stun`, `rtci-turn`, `rtci-ice`, `rtci-dtls`, `rtci-srtp`,
  `rtci-sctp`, `rtci-datachannel`, `rtci-media`, `rtci-interceptor`), `StreamError`,
  `CryptoError`, `sframe::ErrorKind`, `SessionError`, `ShardError`, `SfuError`, `MediaError`,
  `DuplexError`, `CaptureError`, `EncodeError`, `DecodeError`, `ClientError`, `SdpFragError`, …
- **Wire sum types & parsers**: `Content`, `HandshakeMessage`, `Extension`, `Message`, `Payload`,
  `H265Payload`, `HeaderExtension`, `H26xNAL`, `Packet`, `CryptoPrivateKeyKind`, `NextHop`,
  `Kind`, `TransportProtocol`, `IvfCodec`, `OggHeaderType`, `MulticastDnsMode`, `ClientAuthType`,
  `CipherSuiteHash`, `FlexFecHeader`, `FlexFecProtection`, `MarkerRule`, `DataPath`,
  `ReadyMessagePart`, `PauseResumeType`, `IntegrityAlgorithm`, `LongTermResponse`,
  `RelayTransport`, and the SDP attribute parser enums (`RtcpFbKind`, `RtcpXrFormat`,
  `ImageAttrRange`, `ImageAttrList`, `BandwidthKind`, `Charset`, …).

## Intentional Public Dependencies & Interop Surfaces

To avoid leaking unstable 0.x third-party crates across `rtci`'s SemVer boundary:

- **Intentional public 1.x / 2.x dependencies**: `bytes` (1.x), `sansio` (1.x), `http` (1.x,
  used by `rtci-whip`), and `url` (2.x) are stable ecosystem types intentionally exposed in
  public signatures.
- **Eliminated 0.x leaks**:
  - `rcgen` (0.14): replaced with crate-owned `RTCCertificateParams`; `RTCCertificate::from_key_pair(rcgen::KeyPair)` removed.
  - `socket2` (0.6): `rtci_stream_driver::sockets::{set_traffic_class, traffic_class}` accept standard library `AsFd` (Unix) / `AsSocket` (Windows) instead of `socket2::SockRef<'_>`.
  - `rustls` (0.23): `TurnTlsConfig` exposes crate-owned DER/PEM root-certificate builders (`with_root_cert_der`, `with_root_certs_pem`, `with_webpki_roots`, `with_disable_tls12`) as its primary API, with `with_rustls_roots` / `with_rustls_verifier` documented as explicit escape hatches.
- **Documented `rustls` interop surface**: `rtci-dtls::rustls_provider` (`ring_crypto_provider`,
  `aws_lc_rs_crypto_provider`, `HybridKeyShareSelector`, `X25519MLKEM768`,
  `is_post_quantum_hybrid`) remains public and supported for downstream applications that share
  `rtci`'s post-quantum hybrid `rustls::crypto::CryptoProvider` with external TLS clients
  (such as `tokio-tungstenite` or `ureq`).
- **Sealed workspace-only traits**: `rtci_media::audio::buffer::{BufferLayout, FromBytes, ToByteBufferRef}`,
  `rtci_dtls::cipher_suite::CipherSuite`, `rtci_shared::replay_detector::ReplayDetector`, and
  `rtci_sdp::attribute::TypedAttribute` are sealed against external implementations.

## When adding a new public item

- **New public enum**: decide exhaustive-or-not *at the point of introduction* and record any
  deliberate exhaustive exception here. After 1.0 the decision is frozen.
- **New variant on a `#[non_exhaustive]` enum**: minor release, no breakage.
- **New variant on an exhaustive enum**: major release. Reconsider the classification first.
- Matching a `#[non_exhaustive]` enum from another crate in this workspace — including from
  `rtci` onto a subcrate enum — requires a `_` arm. Prefer a fallback that degrades safely
  (skip the packet, return `Unspecified`) over `unreachable!()`.
- For structs, traits, MSRV, deprecations, and the full pre-1.0 checklist, follow
  [docs/stability.md](stability.md).
