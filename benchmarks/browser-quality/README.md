# Browser-in-the-Loop W3C `getStats()` Media Quality Benchmark

End-to-end WebRTC media quality benchmark launching real headless Chromium against a standalone
`rtci` peer / SFU echo server (`rtci-peer/`) and polling W3C `RTCPeerConnection.getStats()` every
500 ms.

## Media Modes

- **`send`** (`rtci -> browser`): `rtci-peer` streams live synthetic video (`rtci-video`
  `VideoSender` with `libvpx` VP8 or pure-Rust `vp8` fallback) and audio (`rtci-audio` `ToneSource`
  + G.711 PCMU), responding to GCC/BWE targets and PLI/FIR key-frame requests.
- **`echo`** (`browser -> rtci -> browser`): SFU loopback reflecting Chromium's fake-device video
  and audio back to Chromium with SSRC/PT rewriting, header-extension stripping, and rate-limited
  PLI/FIR forwarding.

## Network Profiles

1. **`clean`**: Loopback, no impairment (steady-state glass-to-glass baseline).
2. **`step-down`**: Linux `tc-netem` (`benchmarks/compare/netem.sh`) `2.5 Mbit/s -> 300 kbit/s (20s) -> 2.5 Mbit/s (20s)` with `50 ms` RTT (measures live GCC/BWE ramp-up & post-cap recovery).
3. **`lossy-wan`**: Linux `tc-netem` `50 ms` RTT, `2%` packet loss (measures NACK/RTX/PLI freeze resilience).

## Usage

```bash
cd benchmarks/browser-quality
npm install
npx playwright install chromium
cd ../..
CARGO_BUILD_JOBS=2 python3 benchmarks/browser-quality/run.py --quick --out ./browser-quality-results
```

Outputs `browser-quality-results.json`, `browser-quality-results.md`, and per-scenario 500 ms
`timelines/*.json`. Reproducible CI workflow: `.github/workflows/bench-browser-quality.yml`.
