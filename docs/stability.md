# API Stability, MSRV, and Path to 1.0 Policy

This document defines the stability guarantees, workspace crate tiers, Minimum Supported Rust Version
(MSRV) policy, public API extensibility rules, and pre-1.0 stabilisation checklist for `rtci` and
its companion workspace crates (roadmap issue
[#110](https://github.com/Brainwires/rtci/issues/110)).

For the per-enum `#[non_exhaustive]` decision rule and workspace inventory, see
[docs/semver.md](semver.md). For release mechanics and publication order, see
[docs/releasing.md](releasing.md). For supported release lines and security fixes, see
[SECURITY.md](../SECURITY.md).

## Semantic Versioning Commitment

This workspace adheres to [Semantic Versioning 2.0.0](https://semver.org/) and follows Cargo's
compatibility rules for `0.x` vs `1.x`.

### Pre-1.0 (`0.x`, current line: `0.9.0-dev`)

- **Patch releases (`0.X.Y`)** are strictly backwards-compatible: bug fixes, performance
  improvements, and additive API changes (new methods, new types, new variants on
  `#[non_exhaustive]` enums, new default-off Cargo features). Breaking changes are prohibited.
- **Minor releases (`0.X.0`)** may contain breaking API changes when required by pre-1.0
  stabilisation work, and every breaking change must be documented under `### Breaking changes` in
  [CHANGELOG.md](../CHANGELOG.md) with a migration note. Additive-only minors (such as `0.8.0`,
  which shipped zero breaking changes relative to `0.7.0`) are preferred as `1.0` approaches.
- **Automated SemVer gate**: every pull request and push to `master` runs
  [`.github/workflows/semver.yml`](../.github/workflows/semver.yml), which executes
  `cargo semver-checks --baseline-rev <latest vX.Y.Z tag> --default-features` across every
  published crate present in the baseline release.
  - On a patch or additive line, any breaking change fails the required `Check SemVer` job.
  - When `master` carries a `-dev` version for a planned breaking minor (for example `0.9.0-dev`),
    a companion report-only step re-runs `cargo semver-checks --release-type minor` and prints every
    breaking item into the workflow summary so each one is tracked in `CHANGELOG.md`.

### Post-1.0 (`1.0.0` and later)

- **Patch releases (`X.Y.Z`)**: backwards-compatible bug fixes and security fixes only; no new
  public API items unless strictly necessary for a security fix.
- **Minor releases (`X.Y.0`)**: backwards-compatible additions and deprecations only.
- **Major releases (`X.0.0`)**: breaking API changes, removal of previously deprecated items, or
  fundamental protocol/architecture shifts.

### Pre-release Suffixes

Pre-release versions follow increasing stability:

- **`-alpha.N`**: early preview; API may still change substantially.
- **`-beta.N`**: feature-complete for the target release; minor API adjustments remain possible.
- **`-rc.N`**: release candidate; no further API changes unless critical issues are found.

### Graduation Bar for `1.0.0`

`rtci` will not cut `1.0.0` immediately after a breaking release. Consistent with roadmap issue
[#110](https://github.com/Brainwires/rtci/issues/110), `1.0.0` requires:

1. Completing the pre-1.0 breaking cleanups listed in the
   [Pre-1.0 Stabilisation Checklist](#pre-10-stabilisation-checklist) (including a migration guide
   and release candidate).
2. Shipping **three consecutive semver-clean minor releases** after `0.7` (verified by
   `cargo-semver-checks` with zero breaking findings) prior to cutting `1.0.0`.
   - `0.8.0` is already semver-clean relative to `0.7.0` (100% additive). Any planned breaking
     minor (e.g. `0.9.0` for typed errors and grouped settings) resets the streak of consecutive
     semver-clean minors, or alternatively breaking API freezes land first and are followed by
     three consecutive semver-clean minor releases before `1.0.0`.

## Workspace Crate Stability Tiers

As of `0.9.0-dev`, the workspace contains **33** packages: **26** published to crates.io (all
sharing the workspace version, including `rtci-c`) and **7** unpublished packages
(`publish = false`), alongside standalone fuzz, benchmark, and interop-peer packages outside the
workspace.

### Tier 1 — Core Engine & Re-exported Protocol Crates (18 published crates)

These crates form the core sans-I/O WebRTC stack. Because `rtci` re-exports all 16 workspace
protocol crates wholesale in `src/lib.rs` (alongside the external `sansio` 1.x crate), their public
surface is part of `rtci`'s own SemVer contract and freezes together at `1.0.0`:

| Role | Crates |
| --- | --- |
| Core engine | `rtci` |
| Re-exported protocol subcrates (16) | `rtci-crypto`, `rtci-datachannel`, `rtci-dtls`, `rtci-ice`, `rtci-interceptor`, `rtci-mdns`, `rtci-media`, `rtci-rtcp`, `rtci-rtp`, `rtci-sctp`, `rtci-sdp`, `rtci-sframe`, `rtci-shared`, `rtci-srtp`, `rtci-stun`, `rtci-turn` |
| Derive proc-macro | `rtci-interceptor-derive` |

Guarantees:

- Gated on every PR by `cargo-semver-checks` (`.github/workflows/semver.yml`), `rustdoc` with
  `RUSTDOCFLAGS=-D warnings`, and the full workspace CI matrix.
- `rtci-crypto`'s `Arc<dyn RTCCryptoProvider>` object safety is guarded at compile time by
  `assert_dyn_compatible` across default, `crypto-aws-lc-rs`, and combined feature sets.
- Security fixes follow [SECURITY.md](../SECURITY.md#supported-versions).

### Tier 2 — Companion Media, Driver, Signalling, SFU, Simulation & FFI Crates (8 published crates)

These published crates build on top of (or alongside) Tier 1 for applications that want batteries
included — async I/O drivers, native media/capture pipelines, HTTP signalling, SFU routing,
deterministic network simulation, or C/C++ bindings:

| Crate | Scope | Notes |
| --- | --- | --- |
| `rtci-stream-driver` | Async runtime / socket driver (`tokio`, `smol`, `mock`, `shard`), `PeerSession`, `ShardPool` | Published from `examples/stream-driver` |
| `rtci-video` | Video jitter buffer, rate allocators, adaptation, lip-sync, opt-in SW/HW codecs | Pure-Rust default; codec backends are opt-in features |
| `rtci-audio` | Sans-I/O PCM pipeline, resampling, jitter buffer, G.711/DTMF, opt-in Opus, AEC3/NS/AGC2, OS audio I/O | Optional `aec3` feature requires Rust 1.91+ (see [MSRV Policy](#msrv-policy)) |
| `rtci-capture` | Camera, cross-platform screen capture, synthetic sources, SIMD scaling & conversion | Pure-Rust default (`synthetic`); OS capture is opt-in |
| `rtci-whip` | Sans-I/O RFC 9725 WHIP/WHEP over `http` types | Zero engine coupling |
| `rtci-sfu` | Sans-I/O multi-room SFU, simulcast/SVC layer routing, BWE allocator, `DirectApi` cascading | `#![forbid(unsafe_code)]` |
| `rtci-simnet` | Deterministic virtual-time network simulator (NATs, AQM, L4S ECN, loss, roaming) | Optional `mock-runtime` feature integrates with `rtci-stream-driver` |
| `rtci-c` | C / C++ FFI (`staticlib` + `cdylib`, `cbindgen` header, CMake / pkg-config) | Carries its own C ABI policy (see below) |

Guarantees:

- Every published Tier 2 crate is checked by `cargo-semver-checks` on every PR and follows the same
  no-breakage rule within patch releases (`0.X.Y`).
- Tier 2 crates may evolve slightly faster than Tier 1 during `0.x` (for example as hardware codec
  backends or SFU/WHIP ergonomics mature) and may remain on `0.x` or decouple their major version
  at `1.0` if their APIs have not yet completed their own freeze cycle. Any decoupling will be
  announced in `CHANGELOG.md` before `1.0.0-rc.1`.

### Tier 3 — Examples, Benchmarks, Fuzz Targets & Test Infrastructure (unpublished, `publish = false`)

No public API stability guarantees apply to unpublished repository targets:

- Workspace example and interop packages (`publish = false`): `rtci-signal`,
  `rtci-custom-runtime-example`, `rtci-sfu-example`, `rtci-shard-pool-server-example`,
  `rtci-svc-av1-sfu-example`, `rtci-video-frame-browser-example`, `rtci-video-interop`.
- Root crate `[[example]]` binaries (`examples/`) and starter template (`templates/app/`).
- Benchmarks (`benches/peer_connection.rs`, `benchmarks/aead-gcm`, `benchmarks/compare`).
- Fuzz crates (`fuzz/`, `rtci-*/fuzz/`) and real-network test-environment peers
  (`scripts/test-env/peers/`).
- Items behind `#[cfg(fuzzing)]` (such as `rtci::fuzzing`) or `#[doc(hidden)]`.

## MSRV Policy

- **Current workspace MSRV**: **Rust 1.89** (`rust-version = "1.89"`, Rust Edition `2024`),
  declared in the root [`Cargo.toml`](../Cargo.toml) under `[workspace.package]` and inherited by
  all 32 workspace packages.
- **Documented feature exception (`rtci-audio/aec3`)**: enabling the optional `aec3` feature of
  `rtci-audio` pulls `sonora 0.3`, which requires **Rust 1.91 or newer**. Every other crate in the
  workspace and every other feature of `rtci-audio` (`default`, `opus`, `audio-io`, `engine`)
  builds on Rust `1.89`.
- **CI enforcement**:
  - [`.github/workflows/cargo.yml`](../.github/workflows/cargo.yml) runs the required `msrv` job
    (`MSRV (rust-version, all features)`) on every pull request and push using the toolchain read
    directly from `Cargo.toml` (`rust-version = "1.89"`) with
    `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback`:
    - `cargo check --workspace --exclude rtci-audio --all-features`
    - `cargo check --package rtci-audio --features opus,audio-io,engine`
  - The `key_residue` matrix in `cargo.yml` also runs SRTP and DTLS key-erasure tests on the
    declared `rust-version` (`1.89`) in both unoptimised and optimised builds.
- **How MSRV bumps are handled**:
  - **Patch releases (`0.X.Y`, and `1.Y.Z` after `1.0`)**: MSRV is **never** raised in a patch
    release, unless an upstream security fix leaves no viable alternative (in which case it is
    called out prominently in the advisory and release notes).
  - **Minor releases (`0.X.0`, and `1.Y.0` after `1.0`)**: MSRV may be raised in a minor release
    when required by security/dependency floors or substantial language/std improvements. An MSRV
    bump is **not** considered a SemVer-major breaking change (consistent with Rust ecosystem
    practice), but must:
    1. Update `rust-version` in `[workspace.package]` and the README badge / prerequisites;
    2. Be announced in `CHANGELOG.md` under the release's top-level notes; and
    3. Pass the `msrv` CI job on the new minimum toolchain before release.

## Public API Extensibility Rules

Because `#[non_exhaustive]` and trait sealing are breaking changes to add after `1.0`, these rules
apply to every new public item today and govern the pre-1.0 API audit:

1. **`#[non_exhaustive]` enums** — Mark a `pub enum` as `#[non_exhaustive]` whenever its variant
   set tracks something external or open-ended (IANA registries, W3C WebRTC enums, RFC state
   machines, event streams, error taxonomies, wire sum types). Leave an enum exhaustive only when
   its set is closed by construction (binary roles, fixed-width wire bitfields, complete
   mathematical partitions). See [docs/semver.md](semver.md) for the exact rule and current
   inventory.
2. **`#[non_exhaustive]` structs & builders** — Configuration, options, statistics, and event
   payload structs that may gain fields over time should either:
   - be marked `#[non_exhaustive]` and expose a `Default` / constructor / builder path (currently
     95 `pub struct` items across the published crates are marked `#[non_exhaustive]`, including
     all 19 W3C `RTCStats` structs, all 9 event payload structs, `RTCCertificateParams`,
     `TurnTlsConfig`, `RTCOfferOptions`, `RTCAnswerOptions`, `RTCDataChannelInit`,
     `RTCRtpTransceiverInit`, `DefaultInterceptorOptions`, and `rtci-stream-driver`'s config
     structs), or
   - keep fields private behind a builder or accessor methods (such as `SettingEngine` and
     `RTCConfiguration`).
   Avoid public plain-old-data structs with all-public fields for extensible configs, because adding
   a field to an exhaustive struct with public fields breaks struct-literal construction and
   destructuring.
3. **Sealed traits vs extension traits** —
   - Traits intended to be implemented **only inside this workspace** (marker traits, internal
     buffer layouts, protocol adapters whose method set must remain free to evolve) must be sealed
     via a private `sealed::Sealed` supertrait (for example `rtci_media::audio::BufferLayout`,
     `FromBytes`, `ToByteBufferRef`, `rtci_dtls::cipher_suite::CipherSuite`,
     `rtci_shared::replay_detector::ReplayDetector`, and `rtci_sdp::attribute::TypedAttribute`).
   - Traits intended to be implemented **by downstream users** (such as `RTCCryptoProvider`,
     `Interceptor`, `Runtime`, `Packetizer`, `Depacketizer`) must **never** add required methods
     without defaults after `1.0`; any new method on an open trait must provide a default
     implementation or live on an opt-in extension trait. Object-safe (`dyn`-compatible) traits like
     `RTCCryptoProvider` must preserve dyn-compatibility (guarded in CI).
4. **Feature additivity** — All Cargo features across the workspace must be strictly additive (never
   mutually exclusive). Enabling any combination of features — including both `crypto-ring` and
   `crypto-aws-lc-rs`, tested in `cargo.yml` — must compile cleanly.
5. **Deprecation window** —
   - Before removing or replacing any public API item in a breaking minor (`0.X.0`) or major
     (`X.0.0`), mark it with `#[deprecated(since = "0.X.Y", note = "...")]` pointing callers to the
     replacement for **at least one full minor release** whenever feasible.
   - Deprecated no-op options (such as legacy `SettingEngineBuilder` methods that have no effect in
     a sans-I/O engine) are already marked `#[deprecated]` with explanations and will be removed as
     part of the `0.9.0` / `1.0.0-rc` cleanup.
   - Once `1.0.0` is published, deprecated items remain functional for the remainder of the `1.x`
     line and may only be removed in `2.0.0`.

## Pre-1.0 Stabilisation Checklist

The remaining breaking API work tracked under roadmap issue
[#110](https://github.com/Brainwires/rtci/issues/110) (targeted for `0.9.0` / `1.0.0-rc`, before
starting the final semver-clean minor sequence into `1.0.0`):

### 1. Replace `rtci-shared::Error` & `Other*(String)` Catch-Alls with Typed Per-Crate Errors

Completed in `0.9.0`:

- [x] Give each protocol subcrate its own focused, `#[non_exhaustive]` error enum preserving
      underlying `#[source]` chains (`std::error::Error::source`); slim `rtci-shared::Error`
      from 750 variants to 12 core wire/buffer/framing/time/I/O variants plus `StreamError`.
- [x] Replace `rtci`'s top-level `Error` with a structured `#[non_exhaustive]` enum (`rtci::Error`,
      `rtci::Result`) wrapping all subcrate error types via `#[from]`, with zero `Other(String)` /
      `Other*Err(String)` catch-alls in any public error enum.
- [x] Eliminate all 395 workspace `Error::Other*` call sites and enforce zero regressions via
      `scripts/check-no-other-errors.py` in CI.

### 2. Group `SettingEngineBuilder` into Typed Sub-Configurations

Completed in `0.9.0`:

- [x] Group all 159 active settings into 9 cohesive sub-configuration structs (`IceSettings`,
      `MdnsSettings`, `TurnSettings`, `DtlsSettings`, `SrtpSettings`, `SctpSettings`,
      `SdpSettings`, `MediaSettings`, `CongestionSettings`) plus 4 top-level
      `SettingEngineBuilder` methods, with closure overlays preserving `BehaviourProfile` defaults
      and standalone `with_<group>` setters.
- [x] Remove the 3 deprecated no-op builder methods (`with_receive_mtu`,
      `with_include_loopback_candidate`, `with_disable_media_engine_copy`) and encapsulate the 6
      legacy raw-pub-field structs.

### 3. Final `#[non_exhaustive]`, Visibility, and Leaked-Internal Audit

Completed in `0.9.0` (full breakdown in [docs/semver.md](semver.md)):

- [x] Audit all `pub enum` declarations across all 26 published crates (**371** total: **320**
      `#[non_exhaustive]`, **51** recorded deliberate exhaustive exceptions including 4
      `#[repr(C)]` FFI enums in `rtci-c` and 1 `#[doc(hidden)]` helper).
- [x] Mark all 19 W3C `RTCStats` structs, all 9 event payload structs, and key public config /
      options structs (`TurnTlsConfig`, `StreamSettings`, `RTCOfferOptions`, `RTCAnswerOptions`,
      `RTCDataChannelInit`, `RTCRtpTransceiverInit`, `RTCCertificateParams`, Tier-2 stats)
      `#[non_exhaustive]` with ergonomic `Default` + builder constructors.
- [x] Eliminate 0.x third-party leaks (`rcgen` replaced by `RTCCertificateParams` + removal of
      `from_key_pair`; `TurnTlsConfig` DER/PEM primary API isolating `rustls` behind documented
      escape hatches while preserving `rtci-dtls::rustls_provider` as the intentional `rustls`
      interop surface; `socket2::SockRef` replaced by `AsFd`/`AsSocket` in `rtci-stream-driver::sockets`;
      intentional 1.x/2.x public deps `bytes`, `sansio`, `http`, `url` documented in `docs/semver.md`).
- [x] Demote internal helper traits (`BytesMutExt`, `BytesSource`) to `pub(crate)`, seal
      workspace-only traits (`CipherSuite`, `ReplayDetector`, `TypedAttribute`, `FromBytes`,
      `ToByteBufferRef`), and hide `rtci-crypto` test/conformance hooks (`#[doc(hidden)]`).

### 4. C ABI Stability Policy for `rtci-c`

Completed in `0.9.0`:

- [x] **Opaque handles & caller-owned buffers**: expose opaque pointer types (`RtciPeerConnection*`,
      `RtciConfig*`) rather than Rust struct layouts across FFI; keep memory ownership and
      thread-safety contracts explicit in `rtci-c/include/rtci.h`.
- [x] **Panic safety**: wrap every `extern "C"` entry point in `std::panic::catch_unwind` and
      translate panics into `RTCI_ERR_PANIC = 8` (never unwind across FFI).
- [x] **ABI versioning & header drift gate**: export `RTCI_ABI_VERSION` and `rtci_abi_version()`,
      generate `rtci-c/include/rtci.h` with `cbindgen`, and fail CI on uncommitted header drift.
- [x] **Binary compatibility**: add `struct_size` and trailing `reserved: [u64; 4]` fields to
      `RtciEvent` for forward-compatible extension; once `rtci-c` reaches `1.0`, treat symbol
      removals, signature changes, struct layout changes, or enum discriminant renumbering as
      ABI-breaking (requiring a new major version and SONAME bump).

### 5. Pre-1.0 Release Candidate & Verification Gate

- [x] Publish a migration guide covering the error-type, `SettingEngineBuilder`,
      `#[non_exhaustive]`, leaked-dependency, and `rtci-c` ABI changes
      ([docs/migration-0.9.md](migration-0.9.md)).
- [ ] Cut `1.0.0-rc.1` and validate against downstream consumers (including `ParolNet` and
      `ReachMyDevice`) and the full interop, fuzz, and key-erasure release gates.
- [ ] Confirm **three consecutive semver-clean minor releases** (`cargo-semver-checks` clean) prior
      to tagging `1.0.0`.
