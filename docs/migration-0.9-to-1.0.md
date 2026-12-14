# Migrating from `0.9.x` to `1.0.0`

**`rtci 1.0.0` is a drop-in upgrade from `0.9.0` with zero breaking API changes** across all 26
published workspace crates (verified by `cargo-semver-checks`).

> Upgrading from `0.8.x` or earlier? Follow [docs/migration-0.9.md](migration-0.9.md) first — all
> pre-1.0 API cleanups (typed per-crate `#[non_exhaustive]` errors, grouped `SettingEngineBuilder`
> sub-configurations, `#[non_exhaustive]` stats/events/options, and removal of leaked 0.x third-party
> types) landed in `0.9.0` and carry forward unchanged into `1.0.0`.

## Updating `Cargo.toml`

Update your dependency requirements from `0.9` to `1.0`:

```toml
[dependencies]
rtci = "1.0"
# Optional companion crates (all unified at 1.0.0):
rtci-stream-driver = "1.0"
rtci-sfu = "1.0"
rtci-whip = "1.0"
rtci-video = "1.0"
rtci-audio = "1.0"
rtci-capture = "1.0"
rtci-simnet = "1.0"
```

No source-code changes are required for crates already compiling against `0.9.0`.

## Additive APIs included in `1.0.0`

- **`rtci-video` (`videotoolbox` feature, previously previewed in `0.9.1`):**
  - `VideoToolboxH264Profile` (`ConstrainedBaseline`, `Main`, `High`)
  - `VideoToolboxEncoderConfig` (`with_input_format`, `with_h264_profile`, `with_max_frame_qp`,
    `with_quality`, `with_prioritize_encoding_speed_over_quality`)
  - `VideoToolboxEncoder::with_config` and live `VideoToolboxEncoder::set_max_frame_qp`

## Notable behavioural & performance improvements (automatic on upgrade)

- **ICE restart failover (`rtci-ice`):** initial check fires immediately without waiting for the
  50 ms `Ta` timer (`51.2 ms → 1.05 ms` p50).
- **WAN SCTP throughput (`rtci-sctp`):** RFC 9260 §7.2.1 slow-start `cwnd` growth now accounts for
  batched/delayed SACKs (`25.7 → 102.7 Mbit/s` on 50 ms RTT WAN links).
- **SFU `1→100` fanout & multi-peer room RSS (`rtci-sfu`, `rtci`, `rtci-stream-driver`):**
  `1→100` tail latency dropped from `60.0 ms` to `2.49 ms` p99, `Room 10p`/`20p` RSS dropped ~55%
  (`6.39 / 8.52 MiB`), and `PacerInterceptor` / `NackResponderInterceptor` immediately purge queued
  RTX packets when a local stream unbinds on RTCP `BYE` (RFC 3550 §6.6).
- **TURN server scaling (`rtci-turn`, `examples/turn-server`):** 1,000 concurrent allocations bring
  up in `79.4 ms` at `2.17 KiB/alloc` and saturate `1,622 Mbit/s` over UDP.

## Stability going forward

From `1.0.0` onward, `rtci` and all 26 published workspace crates follow strict Semantic Versioning
2.0.0 guarantees — see [docs/stability.md](stability.md) and [SECURITY.md](../SECURITY.md).
