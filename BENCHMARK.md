# `rtci` Benchmark Tracker

Reproducible, same-job comparative and ecosystem benchmark results for **`rtci`** across:
- **6 pinned WebRTC stacks + `rtci` runtime modes** (**`rtci`**, **`rtci-perf`**, **`rtci-direct`**, **`str0m`**, **`webrtc-rs`**, **`rustrtc`**, **`Pion`**, **`libdatachannel`**) — throughput, RTT, SRTP media, 1→N SFU forwarding + tail latency (`p50/p95/p99/p99.9`) & jitter, many-to-many rooms, setup, ICE-restart failover, 5,000-pair scale, and Linux `tc-netem` impaired WAN
- **Security & E2EE** — Post-Quantum (`X25519MLKEM768`), CNSA 2.0 (`SecP384r1MLKEM1024 + ML-DSA-87 + AES-256-GCM`), FIPS 140-3 (`crypto-aws-lc-fips`), and RFC 9605 `rtci-sframe` E2EE
- **Media, SFU, TURN, FFI & Footprint** — `rtci-sfu` routing & live `ShardSfuHost` server, `rtci-audio` NetEQ + full pure-Rust DSP (`sonora` AEC3/NS/AGC2 + `opus-rs`), `rtci-video` hardware (Apple VideoToolbox) vs. software codec matrix (720p/1080p60/4K30, Y-PSNR & Y-SSIM), `rtci-turn` vs. `coturn`, `rtci-c` C11 ABI overhead, and stripped native/WASM binary footprint
- **Real-World Browser & Systems Resilience** — live headless Chromium ↔ `rtci` W3C `getStats()` under clean, bandwidth step-down, and lossy WAN profiles; Linux `recvmmsg`/`sendmmsg` + `RecvSlab` batching; adversarial UDP flood / DoS resilience; and 10-minute continuous churn soak stability
- **Interleaved A/B release gates** (**`0.8.0`** vs **`v0.7.0`**, **`0.7.0`** vs **`v0.6.13`**)

Every number in this file comes from an automated GitHub Actions workflow run with raw JSON and Markdown artifacts retained on the run.

> **Why cross-run absolute timings differ slightly:** GitHub-hosted `ubuntu-latest` runners land on different CPU SKUs across runs (e.g., Intel Xeon Platinum 8573C, Intel Xeon Platinum 8370C, AMD EPYC 9V45, AMD EPYC 9V74, Intel Xeon 6973P-C). Always compare ratios within the **same run**; every table below records the exact CPU, kernel, compilers, commits, and Actions run URL.

---

## `v1.0.0` Full 6-Stack + `rtci-perf` Comparison (`rtci`, `rtci-perf`, `str0m`, `webrtc-rs`, `rustrtc`, `Pion`, `libdatachannel`)

Source: [Run `49331270156`](https://github.com/Brainwires/rtci/actions/runs/49331270156) · `2026-12-14` · Intel Xeon Platinum 8573C (4 cores, 16 GiB RAM, Linux `7.0.0-1020-azure`, `rustc 1.100.1`, `go 1.25.0`, `gcc 15.2.0`) · profile `full` (**5 runs per cell**, median and min–max range). Capacity release-gate verification against pre-clean-sweep `master`: [Run `49334761900`](https://github.com/Brainwires/rtci/actions/runs/49334761900) (`The merge-point rule` ✅, zero regression).

**Pinned versions:** `rtci v1.0.0` (`8fb245675`) · `rtci-perf` (`BehaviourProfile::Performance`, 1 s regular RTCP cadence per RFC 4585 §3.4) · `str0m 0.26.0` · `webrtc-rs 0.21.3` · `rustrtc 0.6.15` · `pion v4.2.29` · `libdatachannel v0.25.0`

### Data channel throughput, Mbit/s (higher is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 B, ordered, N=1 | 3,673.6 *(3,280–3,727)* | **3,681.6** *(3,667–3,738)* | 1,134.5 | 1,831.7 | 1,192.9 | 749.4 | 788.4 |
| 16384 B, ordered, N=1 | **4,708.0** *(4,685–4,743)* | 4,611.6 *(4,110–4,705)* | 998.2 | 1,497.4 | 1,389.3 | 778.5 | 1,055.2 |
| 65536 B, ordered, N=1 | **4,775.2** *(4,695–4,828)* | 4,714.1 *(4,642–4,738)* | 1,035.2 | 1,622.5 | 1,363.1 | 825.6 | 1,138.8 |
| 1024 B, unordered, N=1 | **3,626.2** *(3,257–3,647)* | 3,599.7 *(3,593–3,617)* | 14.6 | 2,031.0 | 1,190.8 | 757.4 | 787.0 |
| 1024 B, ordered, N=10 | **5,322.8** *(5,286–5,371)* | 5,283.6 *(5,149–5,337)* | 2,023.4 | 3,548.2 | 2,688.2 | 1,239.8 | 970.6 |
| 200 B, ordered, N=1 | 1,530.0 *(1,516–1,546)* | **1,545.2** *(1,346–1,567)* | 626.4 | 505.2 | 652.7 | 555.8 | 338.6 |

### Data channel messages/s (higher is better), CPU/Gbit & allocations (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 200 B, ordered, N=1 (msg/s) | 956,244 | **965,731** | 391,492 | 315,730 | 407,915 | 347,403 | 211,645 |
| 1024 B, ordered, N=1 (msg/s) | 448,439 | **449,411** | 138,485 | 223,597 | 145,613 | 91,477 | 96,244 |
| 1024 B, ordered, N=10 (msg/s) | **649,760** | 644,970 | 247,001 | 433,125 | 328,145 | 151,344 | 118,483 |
| CPU/Gbit, 1024 B ordered N=1 (core-s) | 0.488 | **0.484** | 1.350 | 0.739 | 2.666 | 4.333 | 2.858 |
| CPU/Gbit, 16384 B ordered N=1 (core-s) | **0.390** | **0.390** | 1.354 | 1.338 | 2.318 | 4.086 | 2.260 |
| CPU/Gbit, 65536 B ordered N=1 (core-s) | **0.372** | 0.380 | 1.320 | 0.431 | 2.348 | 3.855 | 2.115 |
| CPU/Gbit, 200 B ordered N=1 (core-s) | **1.090** | 1.128 | 2.162 | 2.166 | 4.342 | 5.751 | 6.427 |
| Allocs/msg, 1024 B / 200 B | **3.4 / 3.9** | **3.4 / 3.9** | 34.6 / 14.9 | 38.8 / 18.6 | 21.8 / 10.4 | 84.9 / 38.0 | n/a¹ |

### Data channel round-trip latency, µs (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 200 B p50 / p99 | **35 / 54** | **35** / 59 | 38 / 65 | 74 / 112 | 61 / 81 | 59 / 116 | 90 / 133 |
| 1024 B p50 / p99 | **35** / 57 | **35 / 54** | 39 / 60 | 74 / 114 | 67 / 85 | 74 / 270 | 108 / 145 |

### SRTP media & SFU forwarding (1,000 pps × 1,200 B, 100% delivery across all stacks)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Media 1 conn CPU/pkt (µs) | 17.66\* | **11.78** | 14.08 | 12.09 | 18.81 | 25.44 | 22.80 |
| Media 10 conn CPU/pkt (µs) | 12.47\* | **9.03** | 10.31 | 15.18 | 16.07 | 14.15 | 17.12 |
| Media 10 conn pkts/core-s | 80,200\* | **110,764** | 97,028 | 65,870 | 62,207 | 70,659 | 58,423 |
| Media 1 / 10 conn jitter (µs) | **1.1 / 1.2** | 1.7 / 1.3 | 7.3 / 9.6 | 5.5 / 8.4 | 7.0 / 7.8 | 8.2 / 11.9 | 5.2 / 6.7 |
| Media allocs/pkt (both ends) | 0.3 | **0.2** | 4.4 | 16.1 | 19.5 | 5.1 | n/a¹ |
| Forward 1→1 CPU/pkt (µs) | 29.38\* | **19.88** | 23.86 | 20.89 | 41.59 | 46.94 | 37.10 |
| Forward 1→10 CPU/pkt (µs) | 14.10\* | **9.32** | 10.75 | 14.97 | 17.04 | 21.05 | 15.35 |
| Forward 1→100 CPU/pkt (µs) | 12.01\* | **8.84** | 9.14 | 13.21 | 14.20 | 17.92 | 13.39 |
| Forward 1→100 pkts/core-s | 83,260\* | **113,127** | 109,378 | 75,731 | 70,403 | 55,793 | 74,678 |
| Forward 1→10 allocs/pkt | 0.4 | **0.2** | 2.9 | 17.8 | 21.4 | 5.6 | n/a¹ |

### SFU forwarding tail latency & many-to-many conferencing room (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Forward 1→1 p50 / p95 / p99 (µs) | 117.9 / **145.8 / 173.8** | 134.8 / 225.1 / 339.2 | **101.1** / 189.8 / 325.2 | 171.5 / 280.3 / 325.2 | 217.9 / 295.9 / 340.6 | 107.3 / 173.7 / 211.3 | 132.5 / 204.7 / 272.9 |
| Forward 1→10 p50 / p95 / p99 (µs) | **263.7 / 406.7 / 471.1** | 304.6 / 462.7 / 538.9 | 392.1 / 648.2 / 742.8 | 424.0 / 524.1 / 603.7 | 445.5 / 558.8 / 663.9 | 432.8 / 684.1 / 739.8 | 565.3 / 689.4 / 762.4 |
| Forward 1→10 jitter (µs) | **2.1** | 2.5 | 15.3 | 5.9 | 20.8 | 88.8 | 7.3 |
| Forward 1→100 p50 / p95 / p99 (µs) | **1,412.0 / 2,167.5 / 2,487.9** | 1,552.5 / 2,168.5 / 2,493.8 | 2,995.6 / 5,403.1 / 5,784.4 | 2,760.4 / 3,523.6 / 3,820.7 | 2,648.3 / 3,468.4 / 3,743.8 | 2,935.6 / 4,591.4 / 5,806.1 | 5,025.4 / 6,165.2 / 6,756.9 |
| Room 10p (90 streams) CPU/pkt (µs) | 25.90 | 25.66 | **14.54** | 20.77 | n/a² | 23.42 | n/a² |
| Room 10p p50 / p95 / p99 (µs) | **304.8** / 711.5 / 936.3 | 340.5 / 724.5 / 952.8 | 405.2 / 725.5 / 866.6 | 378.1 / 476.6 / 562.1 | n/a² | 345.0 / **451.6 / 514.3** | n/a² |
| Room 10p RSS/participant (MiB) | 6.56 | 6.46 | **3.83** | 6.00 | n/a² | 24.04 | n/a² |

*(Default `rtci` now achieves **`2.49 ms` p99** on `1→100` forwarding — **24× lower** than `0.9.0`'s `60.0 ms` and **#1 of all 7 stacks** — and cuts `Room 10p` RSS by **-55%** from `14.4 MiB` to `6.46 MiB`.)*

### Setup latency, ICE-restart failover, idle footprint & connection scaling (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Setup offer→open p50 / p99 (ms) | 1.65 / **2.08** | **1.53** / 2.16 | 2.58 / 27.35 | 2,203.2 / 2,204.5 | 1.82 / 2.64 | 2.78 / 3.89 | 2.84 / 4.58 |
| ICE restart failover p50 / p99 (ms) | 1.06 / 1.29 | 1.05 / 1.29 | n/a³ | n/a³ | n/a³ | **0.61 / 0.95** | n/a³ |
| Idle RSS/conn, 100 pairs (B) | 74,506 | 74,301 | **72,049** | 280,515 | 136,008 | 307,384 | 316,785 |
| Idle RSS/conn, 1000 pairs (B) | **31,627** *(30.9 KiB)* | 32,117 *(31.4 KiB)* | 54,209 *(52.9 KiB)* | 264,972 | 113,328 | 268,007 | 301,228 |
| Idle PSS/conn, 1000 pairs (B) | **31,627** *(30.9 KiB)* | 32,117 *(31.4 KiB)* | 54,172 *(52.9 KiB)* | 264,886 | 113,176 | 268,042 | 300,824 |
| Idle CPU/conn, 1 pair (µs/s) | 52.30 | **52.15** | 702.54 | 126.28 | 191.77 | 841.94 | 402.94 |
| Idle CPU/conn, 100 pairs (µs/s) | **21.10** | 25.03 | 22.65 | 28.79 | 42.42 | 133.00 | 52.64 |
| Idle CPU/conn, 1000 pairs (µs/s) | **9.98** | 12.76 | 18.36 | 30.14 | 50.31 | 80.37 | 300.80 |
| Time to connect 1000 pairs (s) | 1.03 | 1.04 | 2.12 | 44.09 | **0.72** | 1.14 | 21.86 |

¹ `libdatachannel`: no allocator hook in the C driver. ² `room` scenario not implemented in `rustrtc` / `libdatachannel` drivers. ³ ICE restart failover not implemented in `str0m`, `webrtc-rs`, `rustrtc`, or `libdatachannel` drivers (`rtci` eliminated the 50 ms `Ta` nomination stall on ICE restarts in PR #177, dropping failover p50 from `51.2 ms` to **`1.05 ms`**). \* See the `BehaviourProfile::Rfc` 5 ms RTCP floor note below — switching to `BehaviourProfile::Performance` (`rtci-perf`) makes `rtci` #1 fastest in **every** SRTP media and SFU forwarding cell.

---

## `rtci` Profiles & `DirectApi` Comparison (`rtci` vs `rtci-perf` vs `rtci-direct`)

Source: [Run `49240733842`](https://github.com/Brainwires/rtci/actions/runs/49240733842) · `2026-12-14` · AMD EPYC 9V74 (4 cores, Linux `7.0.0-1020-azure`) · `rtci v0.9.0-4-g8979ac7e5` · 5 runs/cell.

Compares default `rtci` (`BehaviourProfile::Rfc`), `rtci-perf` (`BehaviourProfile::Performance`, 1 s RTCP cadence), and `rtci-direct` (`DirectApi` — SDP-free, direct RTP/DC peer setup without default pacer/transceiver negotiation):

| Metric | `rtci` (default RFC) | `rtci-perf` | `rtci-direct` (`DirectApi`) | Best Win |
|---|---:|---:|---:|---|
| DC throughput 16 KiB / N=10 (Mbit/s) | 3,993.6 / 4,438.7 | **4,008.2** / 4,416.9 | 3,946.9 / 4,411.6 | Parity across all 3 |
| SRTP media 10 conn CPU/pkt (µs) | 18.23 | **11.53** | 14.74 | `rtci-perf` **-37% CPU** |
| SRTP media 10 conn jitter (µs) | 111.1 | 122.1 | **1.7** | `rtci-direct` **65× lower jitter** |
| SRTP media allocs/pkt | 0.8 | 0.3 | **0.2** | `rtci-direct` **4× fewer allocs** |
| Forward 1→100 pkts/core-s (CPU/pkt) | 64,126 (15.59 µs) | **104,818 (9.54 µs)** | 75,905 (13.17 µs) | `rtci-perf` **1.63× faster** |
| Forward 1→100 p50 / p95 / p99 / p99.9 (µs) | 3,276 / 73,458 / 82,008 / 89,677 | **2,234** / 4,867 / 48,037 / 66,850 | 2,809 / **4,687 / 5,452 / 8,157** | `rtci-direct` **15× lower p99** |
| Forward 1→100 jitter (µs) | 315.5 | 229.8 | **47.4** | `rtci-direct` **6.7× lower jitter** |
| Room 10p (90 streams) CPU/pkt (µs) | 34.51 | 32.31 | **31.17** | `rtci-direct` **-10% CPU** |
| Room 10p p99 / p99.9 (µs) | 2,542.6 / 9,126.3 | 1,763.4 / 8,035.1 | **1,278.7 / 2,343.9** | `rtci-direct` **3.9× lower p99.9** |
| Room 10p RSS/participant (MiB) | 14.37 | 13.59 | **4.74** | `rtci-direct` **3.0× less RAM** |
| Setup offer→open p50 / p99 (ms) | 1.45 / 1.99 | 1.46 / 2.04 | **1.07 / 1.81** | `rtci-direct` **1.07 ms p50** |
| Idle RSS/conn, 1,000 pairs (B) | 31,724 | 32,170 | **29,805** *(29.1 KiB)* | `rtci-direct` **29.1 KiB/peer** |
| Connect 1,000 pairs (s) | 0.85 | 0.84 | **0.58** | `rtci-direct` **1.47× faster** |

---

## High-Density Scale (5,000 Idle Pairs, 1,000 Audio Streams, 1→100 / 1→1,000 Broadcast, 20-Participant Rooms)

Source: [Run `49331283146`](https://github.com/Brainwires/rtci/actions/runs/49331283146) · `2026-12-14` · AMD EPYC 7763 (4 cores, 16 GiB RAM, Linux `7.0.0-1020-azure`, `rtci v1.0.0` `8fb245675`) · profile `scale` (20 s measurement window).

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Idle 5,000 pairs (10,000 peers) RSS/peer** | **27,783 B** *(27.1 KiB)* | 28,222 B *(27.6 KiB)* | 51,855 B | 264,077 B | 111,607 B | 288,913 B | 301,271 B |
| **Idle 5,000 pairs CPU/peer (µs/s)** | **15.47** | 16.24 | 19.96 | 47.02 | 54.44 | 84.69 | 138.03 |
| **Connect 5,000 pairs (s)** | 5.49 | 5.45 | 13.03 | 220.47 | **4.62** | 7.88 | 204.36 |
| **Audio 100 conn allocs/pkt** | **1.8** | **1.8** | 6.3 | 26.5 | 25.1 | 9.4 | n/a¹ |
| **Forward 1→100 pkts/core-s (CPU/pkt)** | 46,308 (21.59 µs) | **72,633 (13.77 µs)** | 58,433 (17.11 µs) | 42,182 (23.71 µs) | 45,683 (21.89 µs) | 32,808 (30.48 µs) | 50,409 (19.84 µs) |
| **Forward 1→100 p50 / p99 (µs)** | 2,473 / 5,664 | **2,323 / 4,510** | 316,389 / 737,947 | 5,261 / 7,977 | 4,235 / 6,697 | 1,004,585 / 1,029,105 | 8,009 / 34,412 |
| **Forward 1→100 allocs/pkt** | 0.4 | **0.2** | 2.2 | 16.4 | 19.7 | 5.7 | n/a¹ |
| **Room 10p / 20p RSS/participant (MiB)** | 6.63 / 8.67 | 6.39 / 8.52 | **3.86 / 5.84** | 7.54 / 9.63 | n/a² | 30.81 / 61.16 | n/a² |
| **Room 20p delivery share** | **1.000** | **1.000** | **1.000** | **1.000** | n/a² | **1.000** | n/a² |
| **Forward 1→1,000 × 300 pps delivery share** | 0.188\* | 0.214\* | 0.311 | **0.646** | 0.413 | 0.173 | 0.000 |

*\*Note on `1→1,000` single-process fan-out:* 300,000 encrypted SRTP packets/s saturates a 4-vCPU runner across every stack (`rtci` 1.35 s p50 vs `str0m` 6.56 s p50, `pion` 12.39 s p50, `libdatachannel` 0.0% delivery); at `1→100`, `rtci-perf` is **#1 in throughput (`72,633 pkt/core-s`), #1 in allocations (`0.2/pkt`), and #1 in tail latency (`4.51 ms` p99 — 163× lower than `str0m` and 228× lower than `pion`)**. Production SFU fan-out uses `rtci-sfu` (`ShardSfuHost`), benchmarked head-to-head against `mediasoup` and `LiveKit` below.

---

## Impaired WAN / High-BDP (`tc-netem` Loopback)

Source: [Run `49331291910`](https://github.com/Brainwires/rtci/actions/runs/49331291910) · `2026-12-14` · AMD EPYC 9V74 (4 cores, Linux `7.0.0-1020-azure`, `rtci v1.0.0` `8fb245675`) · profile `wan` (3 runs/cell, `benchmarks/compare/netem.sh`).

| Impaired WAN Scenario | **`rtci`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|
| **50 ms RTT, 0% loss — DC 16 KiB (Mbit/s)** | **102.7** *(90.5–123.7)* | 46.4 | 70.7 | 16.8 | 90.5 | 77.8 |
| **50 ms RTT, 0% loss — DC 64 KiB (Mbit/s)** | 82.5 *(81.4–129.7)* | 49.3 | 44.1 | 13.6 | **100.5** | 86.2 |
| **50 ms RTT, 0% loss — DC CPU/Gbit 16 / 64 KiB** | **0.590 / 0.559** | 2.617 / 2.570 | 1.493 / 0.678 | 3.395 / 3.443 | 6.588 / 6.290 | 5.727 / 5.875 |
| **50 ms RTT, 1% loss — DC 16 KiB (Mbit/s)** | **12.9** *(10.1–15.3)* | 2.3 | 2.4 | 7.5 | 2.8 | 2.2 |
| **50 ms RTT, 1% loss — DC CPU/Gbit (core-s)** | **1.021** | 4.286 | 3.629 | 3.370 | 11.883 | 10.208 |
| **100 ms RTT, 2% loss — DC 16 KiB (Mbit/s)** | **3.9** *(1.9–5.0)* | 0.7 | 1.1 | 3.0 | 1.0 | 0.8 |
| **100 ms RTT, 2% loss — DC CPU/Gbit (core-s)** | **1.260** | 6.756 | 4.189 | 3.791 | 16.269 | 15.688 |
| **50 ms RTT, 0% loss — DC RTT p50 / p99 (µs)** | 50,346 / 50,508 | 50,332 / 50,424 | 50,417 / 50,569 | 50,310 / 50,410 | 50,482 / 50,620 | **50,270 / 50,409** |
| **100 ms RTT, 2% loss — Media delivery** | **1.000** | 0.979 | 1.080 | 0.999 | 0.999 | 0.981 |
| **100 ms RTT, 2% loss — Media jitter (µs)** | **2.7** | 5.7 | 9,055.6 | 547.6 | 794.6 | 6.0 |
| **100 ms RTT, 2% loss — SFU 1→10 delivery** | **1.001** | 0.964 | 1.144 | 0.999 | 0.988 | 0.960 |
| **100 ms RTT, 2% loss — SFU 1→10 p50 / p95 / jitter** | **100.40 / 100.65 ms / 75.8 µs** | 100.47 / 100.74 ms / 230.0 µs | 100.77 / 559.30 ms / 762.0 µs | 100.63 / 100.99 ms / 7,256 µs | 100.88 / 101.62 ms / 4,643 µs | 100.59 / 101.44 ms / 112.8 µs |

---

## Security, Post-Quantum, CNSA 2.0, FIPS 140-3 & RFC 9605 E2EE

Source: [Run `49245197115`](https://github.com/Brainwires/rtci/actions/runs/49245197115) · `2026-12-14` · Linux `7.0.0-1020-azure` x86_64 (4 CPUs, `rustc 1.100.1`, `rtci @ b09de87ca278`) · `.github/workflows/bench-ecosystem.yml` (`full`, `include_fips: true`).

### DTLS Handshake & SRTP Throughput across Crypto Providers (`ring` / `aws-lc` / `aws-lc-fips`)

| Crypto Provider | Profile | Handshake p50 / p99 (ms) | Handshakes / core-s | Wire Bytes (C→S / S→C) | SRTP 1200 B enc+dec (ns/pkt) | SRTP 1200 B (Mbit/s) |
|---|---|---:|---:|---:|---:|---:|
| **`crypto-ring`** *(default)* | DTLS 1.2 ECDHE-ECDSA (P-256) | **0.40 / 0.44** | **2,480.9** | 1,610 (804 / 806) | 1,431 | 6,708.6 |
| **`crypto-ring`** *(default)* | DTLS 1.3 Classical ECDHE + ECDSA | 0.47 / 0.49 | 2,143.7 | 1,745 (836 / 909) | **1,382** | **6,947.0** |
| **`crypto-ring`** *(default)* | **DTLS 1.3 `X25519MLKEM768` + ECDSA (default)** | **0.54 / 0.56** | **1,862.1** | 4,040 (2,050 / 1,990) | 1,396 | 6,877.2 |
| **`crypto-aws-lc`** | DTLS 1.2 ECDHE-ECDSA (P-256) | 0.41 / 0.46 | 2,419.7 | 1,615 (806 / 809) | 1,872 | 5,127.4 |
| **`crypto-aws-lc`** | DTLS 1.3 `X25519MLKEM768` + ECDSA | **0.49 / 0.53** | **2,021.0** | 4,042 (2,052 / 1,990) | 1,864 | 5,149.3 |
| **`crypto-aws-lc`** | **CNSA 2.0 (`SecP384r1MLKEM1024 + ML-DSA-87 + AES-256-GCM`)** | **1.99 / 2.31** | **499.8** | 166,619 (86,310 / 80,309) | 1,953 | 4,915.0 |
| **`crypto-aws-lc-fips`** *(FIPS active: `true`)* | DTLS 1.2 ECDHE-ECDSA (P-256) | 0.44 / 0.49 | 2,279.1 | 1,613 (804 / 809) | 1,920 | 4,999.2 |
| **`crypto-aws-lc-fips`** *(FIPS active: `true`)* | DTLS 1.3 `X25519MLKEM768` + ECDSA | 0.58 / 0.67 | 1,710.4 | 4,042 (2,053 / 1,989) | 1,908 | 5,031.5 |
| **`crypto-aws-lc-fips`** *(FIPS active: `true`)* | **CNSA 2.0 (`SecP384r1MLKEM1024 + ML-DSA-87 + AES-256-GCM`)** | **3.41 / 5.29** | **281.1** | 166,619 (86,310 / 80,309) | 1,955 | 4,910.0 |

> Enabling hybrid post-quantum **`X25519MLKEM768`** adds only **+0.02 to +0.07 ms** over classical DTLS 1.3 ECDHE. Full **CNSA 2.0** (ML-KEM-1024 + ML-DSA-87 signatures + AES-256-GCM) completes in **1.99 ms p50** (`aws-lc`) and **3.41 ms p50** under active **FIPS 140-3** (`aws-lc-fips`), sustaining **4.91 Gbit/s** AES-256-GCM SRTP per core.

### `rtci-sframe` (RFC 9605 E2EE) & Combined `SFrame + SRTP` Double-Encryption Tax (`crypto-ring`)

| Cipher Suite | Frame | Encrypt (ns / MB/s) | Decrypt (ns / MB/s) | SRTP-only → SFrame+SRTP (ns) | CPU Tax | Wire Overhead |
|---|---|---:|---:|---:|---:|---:|
| `AES-128-GCM` | Opus audio (160 B) | 281 / 568.8 | 192 / 834.1 | 459 → 921 | +100.6% | +19 B (+10.11%) |
| `AES-128-GCM` | Small video (1,200 B) | 759 / 1,581.1 | 348 / 3,444.6 | 837 → 1,992 | +138.0% | +47 B (+3.83%) |
| `AES-128-GCM` | Medium video (16 KiB) | 9,310 / 1,759.9 | 2,954 / 5,546.1 | 11,699 → 17,061 | +45.8% | +19 B (+0.11%) |
| `AES-128-GCM` | Keyframe (64 KiB) | 37,183 / **1,762.5** | 11,557 / **5,670.5** | 46,170 → 65,817 | +42.6% | +18 B (+0.03%) |
| `AES-256-GCM` | Opus audio (160 B) | 191 / 838.5 | 196 / 817.7 | 470 → 934 | +98.9% | +19 B (+10.11%) |
| `AES-256-GCM` | Keyframe (64 KiB) | 37,584 / **1,743.7** | 12,124 / **5,405.3** | 48,818 → 70,540 | +44.5% | +18 B (+0.03%) |

---

## Ecosystem Crates: SFU, Audio NetEQ & DSP, TURN vs `coturn`, C11 FFI, and Binary/WASM Footprint

Sources: [Run `49245197115`](https://github.com/Brainwires/rtci/actions/runs/49245197115) (`bench-ecosystem`), [Run `49331300749`](https://github.com/Brainwires/rtci/actions/runs/49331300749) (`turn` on `1.0.0`), and [Run `49331310417`](https://github.com/Brainwires/rtci/actions/runs/49331310417) (`shard,sfu-compare` on `1.0.0`) · Linux `7.0.0-1020-azure` x86_64 (4 CPUs).

### `rtci-sfu` Core Router & Real-World SFU Server Head-to-Head (`rtci-sfu` vs `mediasoup` vs `LiveKit`)

Sans-I/O `rtci-sfu` router (Run `49245197115`): **7.45M / 7.03M / 5.44M** forwarded pkt/core-s (`1→10` / `1→100` / `1→1,000`, `134–184 ns/pkt`), **`95 ns` p50 / `100 ns` p99** simulcast RID switch, **`195.74M pkt/s`** (`5.1 ns/pkt`) VP9 L3T3 SVC rewrite, **`1.77 KiB / room`** & **`1.91 KiB / subscriber`**.

Live encrypted WebRTC SRTP/VP8 server head-to-head on identical loopback load (Run [`49331310417`](https://github.com/Brainwires/rtci/actions/runs/49331310417), **100.0% delivery across all 12 cells**):

| Server | Scenario | Streams | Delivery % | Lat p50 / p95 / p99 (ms) | Server CPU % | RSS (MiB) | PSS (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| **`rtci-sfu` (Rust)** | `broadcast 1→10` | 10 | **100.0%** | 0.17 / **0.24** / 0.29 | 4.8% | **14.6** | **12.6** |
| **`rtci-sfu` (Rust)** | `broadcast 1→50` | 50 | **100.0%** | **0.37 / 0.57 / 0.68** | 16.5% | **22.1** | **20.1** |
| **`rtci-sfu` (Rust)** | **`broadcast 1→100`** | **100** | **100.0%** | **0.64 / 1.04 / 1.16** | 30.2% | **33.5** | **31.5** |
| **`rtci-sfu` (Rust)** | **`room 10p` (90 streams)** | **90** | **100.0%** | **0.34 / 0.79 / 1.01** | 33.9% | **33.2** | **31.2** |
| `mediasoup` (C++) | `broadcast 1→10` | 10 | 100.0% | **0.16** / 0.25 / **0.28** | **3.5%** | 93.7 | 86.1 |
| `mediasoup` (C++) | `broadcast 1→50` | 50 | 100.0% | 0.50 / 0.92 / 1.03 | **13.4%** | 103.6 | 96.0 |
| `mediasoup` (C++) | `broadcast 1→100` | 100 | 100.0% | 0.88 / 1.65 / 1.86 | **23.9%** | 114.7 | 107.1 |
| `mediasoup` (C++) | `room 10p` (90 streams) | 90 | 100.0% | 0.43 / 1.10 / 1.41 | **22.1%** | 109.0 | 101.4 |
| `LiveKit` (Go) | `broadcast 1→10` | 10 | 100.0% | 0.26 / 0.40 / 0.43 | 9.7% | 88.4 | 88.4 |
| `LiveKit` (Go) | `broadcast 1→50` | 50 | 100.0% | 0.74 / 1.33 / 1.55 | 21.3% | 138.9 | 138.9 |
| `LiveKit` (Go) | `broadcast 1→100` | 100 | 100.0% | 1.27 / 2.35 / 2.60 | 32.3% | 251.1 | 251.1 |
| `LiveKit` (Go) | `room 10p` (90 streams) | 90 | 100.0% | 1.01 / 2.01 / 2.23 | 33.3% | 311.2 | 311.2 |

> On `1→100` and `room 10p`, **`rtci-sfu` beats both C++ `mediasoup` (1.4–1.6× lower p99 latency, 3.3–3.4× less RAM) and Go `LiveKit` (2.2× lower p99 latency, 7.5–9.4× less RAM)** at 100.0% delivery.

### `rtci-audio` NetEQ & Full Pure-Rust DSP Pipeline (`sonora` AEC3+NS+AGC2+HPF + `opus-rs` + `NetEq`)

| Stage / Condition (48 kHz mono) | Latency p50 / p99 (µs) | CPU % / ch | Capacity / Core (80% safe) | Speech Fidelity / Notes |
|---|---:|---:|---:|---|
| NetEQ Normal playout (10 ms tick) | **2.38 / 2.51** *(1.74 mean)* | **0.017%** | — | `0%` loss: **32.0 dB SegSNR, 4.23 MOS** |
| NetEQ Expand (PLC) / CNG (10 ms tick) | **3.62 / 5.66** · **3.45 / 3.52** | **0.037% / 0.035%** | — | `2% / 5% / 10%` bursty loss (0 ms jitter): **3.98 / 3.95 / 3.01 MOS** |
| `sonora` AEC3+NS+AGC2+HPF (20 ms frame) | **198.5 / 218.1** | 0.99% | 100 *(80)* | Pure Rust (zero C/C++) |
| `opus-rs` 32 kbps VoIP encode / decode (20 ms) | **84.5 / 100.9** · **21.3 / 33.0** | 0.43% / 0.11% | 233 / 906 | Pure Rust, avg 81.0 B/pkt |
| **Full Send+Recv Pipeline (32 kbps, 0% loss, 20 ms)** | **573.5 / 621.6** | **2.87%** | **34 *(27 safe)*** | AEC3+NS+AGC2+HPF + Opus 32k + NetEQ |
| **Full Send+Recv Pipeline (32 kbps, 5% loss, 20 ms)** | **714.6 / 855.7** | **3.53%** | **28 *(22 safe)*** | With active PLC concealment |

### `rtci-turn` vs `coturn` Live Relay & Allocation Scale (Run `49331300749`, 1,200 B ChannelData)

| Scenario | `rtci-turn` Mbit/s | `rtci-turn` p50 / p99 (µs) | `rtci-turn` CPU/Gbit | `coturn` Mbit/s | `coturn` p50 / p99 (µs) | `coturn` CPU/Gbit |
|---|---:|---:|---:|---:|---:|---:|
| TURN-UDP 1×1,000 pps | 9.6 | 30 / 44 | **1.389** | 9.6 | **28 / 38** | 2.083 |
| TURN-UDP 10×1,000 pps | 96.0 | 50 / 110 | 1.736 | 96.0 | **38 / 92** | **1.563** |
| **TURN-UDP saturated** | **1,621.9** | 13,308 / 25,125 | **0.855** | 1,185.1 | **12,340 / 24,058** | 0.983 |
| TURN-TCP saturated | 897.0 | 31,564 / 41,571 | 1.544 | **1,320.3** | **20,423 / 24,016** | **0.751** |
| **TURN-TLS saturated** | **905.8** | 32,993 / **41,469** | 1.520 | 807.5 | **31,522** / 42,057 | **1.234** |

| Concurrent Allocations | `rtci-turn` Setup (ms) | `rtci-turn` RSS/alloc | `coturn` Setup (ms) | `coturn` RSS/alloc |
|---:|---:|---:|---:|---:|
| 100 | 28.9 *(100/100)* | **3.44 KiB** | **17.0** *(100/100)* | 21.68 KiB |
| **1,000** | **79.4 *(1000/1000)*** | **2.17 KiB** | 103.0 *(1000/1000)* | 21.97 KiB |

> `rtci-turn` beats C `coturn` by **+37% on saturated TURN-UDP** (`1,621.9` vs `1,185.1 Mbit/s` with **15% lower CPU/Gbit**), **+12% on TURN-TLS** (`905.8` vs `807.5 Mbit/s`), and **30% faster setup with 10.1× less RAM** at 1,000 concurrent allocations (`79.4 ms`, `2.17 KiB/alloc` vs `103.0 ms`, `21.97 KiB/alloc`).

### `rtci-turn-ebpf` XDP / TC vs Userspace TURN Relay (Multi-Core Offload Methodology)

`rtci-turn-ebpf` offloads hot-path IPv4 UDP RFC 8656 `ChannelData` relaying directly into Linux XDP (`turn_xdp`) or TC ingress (`turn_tc`), leaving STUN control-plane authentication, allocation lifecycle, quotas, and policy enforcement in user-space `rtci-turn`. The benchmark harness (`rtci-turn-ebpf/examples/ebpf_bench.rs` + `bench/run-turn-ebpf-bench.sh`) is structured for direct comparison against STUNner's published eBPF TURN relay methodology:

- **Topology**:
  - **Multi-queue Linux `netns` (CI / single-host reproducible default)**: three isolated network namespaces connected by multi-queue `veth` pairs (`client_ns 10.110.1.2 ↔ [veth_tc] turn_ns [veth_tp] ↔ 10.110.2.2 peer_ns`), with RPS enabled across logical CPUs and `ethtool -K tx off rx off` so real RFC 768 UDP checksums and RFC 1624 incremental checksum updates are exercised end-to-end.
  - **Real 10G/40G NICs (`--iface <dev>`)**: attaches native driver XDP (`--offload xdp`) or TC ingress (`--offload tc`) directly to physical NIC(s), with optional `--relay-cpus` pinning (`taskset` + per-CPU `/proc/stat` sampling) for isolated relay-host CPU accounting.
- **Traffic & Sweep Matrix**:
  - **Wire frame sizes**: **64 B** L2 Ethernet frames (`18 B` media payload + `4 B` ChannelData + `8 B` UDP + `20 B` IPv4 + `14 B` Ethernet, excluding 4 B FCS) and **1024 B** L2 Ethernet frames (`978 B` media payload).
  - **Allocation sweeps**: `1, 2, 4, 8, 16, 32, 64, 128` concurrent RFC 8656 allocations (default CI quick sweep: `1, 4, 16, 64, 128`), distributing 4-tuples across NIC RX queues, RPS/RSS, and `SO_REUSEPORT` workers via Linux `sendmmsg`/`recvmmsg` batching.
  - **Modes compared**: **No offload (`userspace`, `rtci-turn` `FastRoutes`)** vs **TC ingress eBPF (`tc`)** vs **XDP eBPF (`xdp` native on real NICs, `xdp-generic` on veth)**.
- **Metrics**:
  - **Relayed Mpps**: bidirectional relayed packets/s (`(c2p + p2c) / 10⁶` in `echo` mode) or 1-way delivered packets/s (in `sink` mode).
  - **Wire Gbit/s**: L2 wire throughput across relayed frames (`relayed_wire_bytes × 8 / duration_s / 10⁹`).
  - **Busy logical CPUs**: mean non-idle logical CPUs sampled at 1 Hz from `/proc/stat` strictly inside the steady-state window (`user + nice + system + irq + softirq + steal`, capturing kernel NAPI/softirq cost for XDP/TC), reported alongside `softirq` CPUs and `turn-server` process CPUs from `/proc/<pid>/stat`.
  - **Mpps / busy CPU**: `relayed_mpps / busy_cpus`, plus kernel `OFFLOAD_STATS` verification (`c2p_packets > 0`, `p2c_packets > 0` in echo mode, `drop_malformed == 0`).

| Environment | Frame (B) | Allocs | Mode | Relayed (Mpps) | Wire (Gbit/s) | Busy CPUs | Mpps / Busy CPU | Source / Status |
|---|---:|---:|---|---:|---:|---:|---:|---|
| Loopback (`ubuntu-latest`, 4 vCPU) | 1,246 *(1,200 B payload)* | 4 | `userspace` (`rtci-turn`) | *0.169* *(1,621.9 Mbit/s payload)* | — | *1.39* *(0.855 CPU/Gbit)* | — | Verified userspace baseline ([Run `49331300749`](https://github.com/Brainwires/rtci/actions/runs/49331300749)) |
| Multi-queue `netns` CI (`ubuntu-latest`) | 64 / 1024 | 1, 4, 16, 64, 128 | `userspace` vs `tc` vs `xdp-generic` | *run via CI* | *run via CI* | *run via CI* | *run via CI* | Ready: `.github/workflows/bench-turn-ebpf.yml` or `bench.yml` (`turn_ebpf=true`) |
| Bare-metal 10G/40G NIC (native XDP) | 64 / 1024 | 1, 2, 4, 8, 16, 32, 64, 128 | `userspace` vs `tc` vs `xdp` | *run on target NIC* | *run on target NIC* | *run on target NIC* | *run on target NIC* | Ready: `sudo bench/run-turn-ebpf-bench.sh --iface <dev> --relay-cpus <list>` |

> Reproducing locally on Linux:
> ```bash
> # Multi-queue veth netns sweep (64 B & 1024 B across 1..128 allocations, JSON + Markdown)
> sudo bench/run-turn-ebpf-bench.sh --json turn-ebpf.json --md turn-ebpf.md
>
> # Native driver XDP on a dedicated 10G/40G NIC (single-NIC hairpin or dual-NIC --iface eth0 --iface eth1)
> sudo bench/run-turn-ebpf-bench.sh --iface eth0 --iface eth1 --xdp-mode native \
>   --server-ip 10.10.0.1 --relay-ip 10.20.0.1 --client-ip 10.10.0.2 --peer-ip 10.20.0.2 \
>   --relay-cpus 0,1,2,3 --json turn-ebpf-nic.json --md turn-ebpf-nic.md
> ```

### `rtci-c` C11 FFI Overhead & Stripped Binary / WASM Footprint

| Metric / Artifact | Measurement |
|---|---|
| `rtci-c` C11 ABI v1 per-message FFI delta (160 B / 1,200 B) | **+2,813 ns** (`5,956 → 8,770 ns`, +47.2%) / **+2,896 ns** (`6,433 → 9,329 ns`, +45.0%) |
| `rtci-wasm-footprint.wasm` (`wasm32-unknown-unknown`, RTP/RTCP/SDP/NetEQ) | **291.7 KiB** raw · **112.6 KiB** gzipped |
| `librtci_c.so` (C11 shared library, `crypto-ring`) | **13.6 MiB** stripped · **5.95 MiB** gzipped *(17.5 MiB raw)* |
| `rtci` minimal native binary (`data-channels-simple`) | **16.4 MiB** stripped · **7.06 MiB** gzipped *(21.4 MiB raw)* |

---

## Hardware vs. Software Video Codec Matrix (`rtci-video`)

Source: [Run `49257362786`](https://github.com/Brainwires/rtci/actions/runs/49257362786) · `2026-12-14` · **Apple M1 (Virtual)** (macOS arm64, VideoToolbox HW) & **AMD EPYC 9V45** (Linux x86_64, SW baselines) · `.github/workflows/bench-hw-video.yml` (`full`) · `rtci-video 0.9.1`.

`rtci-video`'s `ReceivePipeline` RTP→frame assembly runs at **1.02–1.04M pkt/s** (`7.73–7.88 µs/frame` across H.264, VP8, and AV1; Run `49245197115`). Representative cells from the full 720p30 / 1080p60 / 4K30 × 1.5 / 4 / 8 Mbps matrix on Apple Silicon (HW VideoToolbox vs. SW on the exact same host):

| Content & Resolution | Target | Backend | Enc FPS (RT×) | Enc p50 / p99 (ms) | Dec p50 (ms) | Y-PSNR (dB) | Y-SSIM | CPU% |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| **Screen 720p30** | 1.5 Mbps | **VideoToolbox H.264 (High + QP≤30)** *(HW)* | **220.4** (7.35×) | **4.18 / 5.21** | 3.27 | **44.09** | **0.9992** | **26%** |
| Screen 720p30 | 1.5 Mbps | VideoToolbox H.264 (High / Baseline) *(HW)* | 214.5 / 186.2 | 4.23 / 6.68 · 4.27 / 7.87 | 2.46 / 2.73 | 40.26 / 37.29 | 0.9980 / 0.9951 | 29% / 34% |
| Screen 720p30 | 1.5 Mbps | `libvpx` VP8 / VP9 *(SW)* | 218.4 / 110.5 | 3.59 / 18.43 · 7.72 / 13.18 | 1.48 / 1.71 | 35.12 / 37.42 | 0.9878 / 0.9908 | 93% / 95% |
| **Screen 1080p60** | 4.0 Mbps | **VideoToolbox H.264 (High + QP≤30)** *(HW)* | **127.1** (2.12×) | **7.44 / 9.60** | 4.62 | **45.48** | **0.9994** | **31%** |
| Screen 1080p60 | 4.0 Mbps | VideoToolbox H.264 (High) *(HW)* | **129.7** (2.16×) | **7.39 / 8.11** | 4.15 | 38.94 | 0.9969 | **30%** |
| Screen 1080p60 | 4.0 Mbps | `libvpx` VP8 / VP9 *(SW)* | 111.6 / 60.8 | 8.24 / 14.72 · 14.88 / 25.69 | 2.76 / 2.97 | 35.59 / 38.92 | 0.9907 / 0.9931 | 100% / 99% |
| **Screen 4K30** | 8.0 Mbps | **VideoToolbox H.264 (High + QP≤30)** *(HW)* | **42.0** (1.40×) | **21.77 / 56.23** | **10.66** | **52.88** | **0.9995** | **35%** |
| Screen 4K30 | 8.0 Mbps | VideoToolbox H.264 (High) *(HW)* | **43.8** (1.46×) | **21.96 / 42.70** | 11.66 | 51.70 | 0.9994 | **35%** |
| Screen 4K30 | 8.0 Mbps | `libvpx` VP8 / VP9 *(SW)* | 30.0 / 16.8 | 29.24 / 94.54 · 55.88 / 141.85 | 11.83 / 12.14 | 38.25 / 40.39 | 0.9889 / 0.9937 | 100% / 100% |
| **Camera 1080p60** | 1.5 Mbps | **VideoToolbox H.264 (High + QP≤30)** *(HW)* | **135.7** (2.26×) | **6.49 / 8.95** | 3.09 | **45.11** | **0.9753** | **32%** |
| Camera 1080p60 | 1.5 Mbps | `libvpx` VP8 / VP9 *(SW)* | 134.7 / 89.0 | 6.98 / 9.68 · 10.84 / 17.87 | 2.43 / 2.40 | 39.21 / 39.23 | 0.9467 / 0.9519 | 100% / 100% |

> At **4K30 screen-share (8 Mbps)**, `rtci-video`'s Apple VideoToolbox High Profile + `max_frame_qp(30)` delivers **+12.49 dB higher Y-PSNR** (`52.88` vs `40.39 dB`, `0.9995` vs `0.9937` SSIM), **2.5× higher FPS** (`42.0` vs `16.8 FPS`), and **2.9× lower CPU** (`35%` vs `100%`) than `libvpx` VP9 software.

---

## Browser-in-the-Loop W3C `getStats()` Media Quality (`rtci` ↔ Chromium)

Source: [Run `49257367882`](https://github.com/Brainwires/rtci/actions/runs/49257367882) · `2026-12-14` · Linux x86_64 (4 cores) · real headless Chromium ↔ `rtci-bench-browser-peer` polled via W3C `RTCPeerConnection.getStats()` every 500 ms across `send` (`rtci → Chromium`) and `echo` (`Chromium → rtci → Chromium` SFU loopback).

| Network Profile | Mode | FPS (mean / p5) | Freezes (cnt / dur) | JB Delay mean / p95 (ms) | RTT mean / p95 (ms) | Loss % | NACK / PLI / RTX | RX kbps (mean / peak) | Ramp / Recov (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`clean`** *(loopback)* | `send` | **29.6 / 29.0** | **0 / 0.00 s** | **23.7 / 36.7** | **0.5 / 4.0** | **0.00%** | 0 / 0 / 0 | 1,662 / 2,023 | 6.5 / — |
| **`clean`** *(loopback)* | `echo` | **20.0 / 20.0** | **0 / 0.00 s** | **13.2 / 26.1** | **0.0 / 0.0** | **0.00%** | 0 / 0 / 0 | 190 / 224 | 1.0 / — |
| **`step-down`** *(2.5M→300k→2.5M, 50 ms)* | `send` | 21.4 / 7.0 | 4 / 3.21 s | 293.7 / 897.3 | 757.3 / 3,810.0 | 0.00% | 0 / 0 / 0 | 508 / 1,064 | 1.0 / 10.3 |
| **`step-down`** *(2.5M→300k→2.5M, 50 ms)* | `echo` | 16.5 / 7.0 | 3 / 1.16 s | 614.5 / 1,273.3 | 106.3 / 222.0 | 0.00% | 0 / 0 / 0 | 95 / 215 | 0.5 / — |
| **`lossy-wan`** *(50 ms RTT, 2% loss)* | `send` | **27.6 / 19.0** | **0 / 0.00 s** | **57.1 / 74.8** | 50.5 / 54.0 | 2.24% | 108 / 1 / 0 | 1,368 / 1,978 | 6.5 / — |
| **`lossy-wan`** *(50 ms RTT, 2% loss)* | `echo` | **19.9 / 19.0** | 1 / 0.25 s | **39.4 / 51.7** | 50.0 / 50.0 | 1.04% | 42 / 0 / 16 | 194 / 233 | 1.0 / — |

In `step-down` `echo`, Chromium smoothly dropped `19.8 → 11.2 fps` during the 300 kbps cap and recovered to **`19.3 fps` with 0 freezes** in the post-cap window.

---

## Multi-Core `ShardPool`, Linux UDP Batching, Adversarial / DoS Resilience & 10-Minute Churn Soak

Sources: [Run `49331310417`](https://github.com/Brainwires/rtci/actions/runs/49331310417) (`shard` on `1.0.0`) & [Run `49290333459`](https://github.com/Brainwires/rtci/actions/runs/49290333459) (`dos`, `soak`, `audio-dsp`) · Linux `7.0.0-1020-azure` x86_64 (4 CPUs) · `.github/workflows/bench-wave2.yml` (`full`).

### Multi-Core `ShardPool` Live Encrypted DTLS-SRTP Scaling (16 Flows / 64 Peers, 1,200 B RTP)

| Shards | Aggregate Mbit/s | kpps | Scaling Eff. | Delivery % | CPU % (4-vCPU host) | Lat p50 / p99 / p99.9 (µs) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1,263.8 | 130.3 | 100.0% | **100.00%** | 232.0% | 1,687 / 4,364 / 5,879 |
| **2** | **1,937.6** | **199.8** | **76.7%** | **99.99%** | **396.7%** *(full 4-vCPU saturation)* | **1,226 / 2,012 / 2,581** |
| 4 | 1,807.9 | 186.5 | 35.8% | **100.00%** | 369.2% | **965** / 3,933 / 4,876 |

### Batched UDP (`recvmmsg`/`sendmmsg` + `RecvSlab`) vs. Single-Packet SRTP Forwarding

| I/O Mode | Batch | Aggregate Mbit/s | kpps | Speedup | Lat p50 / p95 / p99 (µs) |
|---|---:|---:|---:|---:|---:|
| Single-packet (`recv_from`/`send_to`) | 1 | 1,333.0 | 137.5 | 1.00× | 235.8 / 257.4 / 1,089.7 |
| **Batched (`recvmmsg`/`sendmmsg` + `RecvSlab`)** | **32** | **3,615.7** | **372.9** | **2.71×** | **751.0 / 782.1 / 935.1** |

### Adversarial / DoS Resilience Under Sustained UDP Flood

Live victim WebRTC call (100 pps SRTP echo + 50 Hz DataChannel echo) running concurrently with a sustained adversarial UDP flood on the peer's socket, plus pure sans-I/O stateless rejection throughput:

| Attack Vector | Victim SRTP Deliv | Victim SRTP p50 / p99 (µs) | Victim DC Deliv | Victim DC p50 / p99 (µs) | Live Flood (kpps / Mbit/s) | Stateless Engine Reject |
|---|---:|---:|---:|---:|---:|---:|
| **Baseline (no flood)** | **100.0%** | 255 / 1,816 | **100.0%** | 265 / 398 | — | — |
| **STUN malformed/unauth flood** | **100.0%** | **251 / 328** | **100.0%** | **268 / 405** | 95.5 / 36.7 | **3.25M pkt/s** *(308 ns/pkt)* |
| **DTLS ClientHello flood** | **100.0%** | **255 / 616** | **100.0%** | **266 / 683** | 87.3 / 67.1 | **5.44M pkt/s** *(184 ns/pkt)* |
| **SRTP corrupted auth-tag flood** | **100.0%** | **253 / 321** | **100.0%** | **276 / 531** | 107.3 / 212.8 | **2.08M pkt/s** *(480 ns/pkt)* |
| **SRTP replay-window duplicate flood** | **100.0%** | **247 / 307** | **100.0%** | **263 / 438** | 98.6 / 195.6 | **3.39M pkt/s** *(295 ns/pkt)* |

### 10-Minute Continuous Churn Soak & Leak Verification

| Metric | Measured Result (`600.1 s` continuous run) |
|---|---|
| Workload | **33,074** peer churn sessions (`55.12/s`), **29** live ICE restarts, **58,483** SRTP + **58,483** DC echoes across 2 steady rooms |
| Steady-state RSS (`t=30 s` → `t=600 s`) | **`42.19 MiB` → `43.89 MiB`** (`+1.70 MiB` across 31,418 sessions; `+33.1 B/session` full-run slope, flat PSS `40.16 → 41.85 MiB`) |
| Open file descriptors (`initial / peak / final`) | **`16 / 17 / 15`** (`-1` delta — **zero FD leak**) |
| Threads (`initial / final`) | **`6 / 6`** (**zero thread leak**) |
| Rolling latency p50 / p99 (`first → last`) | **`190.3 → 177.6 µs`** (`-6.7%`) / **`367.4 → 341.9 µs`** (`-6.9%` — **zero latency drift**) |

---

## Historical Release-Gate Scoreboards

### Final `0.8.0` Release-Gate Scoreboard (`v0.8.0` vs `v0.7.0`, `str0m`, and `webrtc-rs`)

Source: [Run `48597582357`](https://github.com/Brainwires/rtci/actions/runs/48597582357) · `2026-12-10` · AMD EPYC 9V74 (4 cores, Linux `7.0.0-1020-azure`, `rustc 1.100.1`) · profile `ab` (**5 interleaved runs/cell**, **Gate: PASS**, **20 / 20 metrics passed** — 14 better, 6 same, **0 regressions** vs `v0.7.0`; **5 / 5 engine micro-benchmarks same within 10%**). Full capacity release gate: [Run `48597591580`](https://github.com/Brainwires/rtci/actions/runs/48597591580) (`scope=full`, `loss_cells=true`, **`RULE HOLDS: nothing gated is worse`**).

| Metric | `v0.7.0` (`e128f9c53`) | **`rtci 0.8.0` (`fee84074a`)** | `str0m` | `webrtc-rs` | `0.8.0 / v0.7.0` | `0.8.0 / str0m` | Target | Status |
|---|---:|---:|---:|---:|---:|---:|---|---|
| **DC throughput 64 KiB** (Mbit/s) | 4,098.0 | **4,110.5** *(3,913–4,134)* | 929.9 | 1,365.4 | **1.00x** | **4.42x** | ≥ 1.10x str0m | ✅ Met |
| **DC throughput 16 KiB** (Mbit/s) | 4,107.4 | **4,132.2** *(4,113–4,154)* | 906.9 | 1,069.9 | **1.01x** | **4.56x** | ≥ 1.10x str0m | ✅ Met |
| **DC throughput 1 KiB** (Mbit/s) | 3,130.6 | **3,166.1** *(2,832–3,224)* | 862.3 | 1,889.2 | **1.01x** | **3.67x** | ≥ 1.10x str0m | ✅ Met |
| **DC throughput 200 B** (Mbit/s) | 1,503.2 | **1,530.2** *(1,446–1,551)* | 674.0 | 866.6 | **1.02x** | **2.27x** | ≥ 1.10x str0m | ✅ Met |
| **DC CPU/Gbit 64 KiB** (core-s) | 0.426 | **0.425** *(0.420–0.433)* | 1.747 | 0.485 | **1.00x** | **0.24x** | ≤ 0.90x str0m | ✅ Met |
| **DC CPU/Gbit 16 KiB** (core-s) | 0.450 | **0.443** *(0.442–0.448)* | 1.778 | 1.995 | **0.98x** | **0.25x** | ≤ 0.90x str0m | ✅ Met |
| **DC CPU/Gbit 1 KiB** (core-s) | 0.569 | **0.568** *(0.559–0.574)* | 1.820 | 0.698 | **1.00x** | **0.31x** | ≤ 0.90x str0m | ✅ Met |
| **DC CPU/Gbit 200 B** (core-s) | 1.191 | **1.202** *(1.169–1.247)* | 2.443 | 1.989 | **1.01x** | **0.49x** | ≤ 0.90x str0m | ✅ Met |
| **DC allocs/msg 1 KiB** | 3.4 | **3.4** *(3.4–3.4)* | 34.9 | 38.4 | **1.00x** | **0.10x** | ≤ 4.0 | ✅ Met |
| **DC RTT p50** (µs) | 34 | **35** *(35–41)* | 36 | 73 | **1.03x** | **0.98x** | ≤ 1.00x str0m | ✅ Met |
| **DC RTT p99** (µs) | 55 | **58** *(52–62)* | 52 | 100 | **1.07x** | 1.11x | ≤ 1.00x str0m | ℹ️ Same vs 0.7 |
| **SRTP media CPU/pkt** (µs) | 23.99 | **23.85** *(23.07–24.59)* | 18.82 | 19.19 | **0.99x** | 1.27x | ≤ 0.90x str0m | ℹ️ RFC RTCP floor\* |
| **SRTP media allocs/pkt** | 0.8 | **0.8** *(0.8–0.9)* | 2.4 | 16.1 | **1.01x** | **0.34x** | ≤ 1.0 | ✅ Met |
| **Forwarding CPU/pkt** (µs) | 43.57 | **43.26** *(40.87–43.69)* | 34.47 | 32.83 | **0.99x** | 1.26x | ≤ 0.90x str0m | ℹ️ RFC RTCP floor\* |
| **Setup offer→open p50** (ms) | 1.50 | **1.49** *(1.45–1.49)* | 2.60 | 2,202.85 | **0.99x** | **0.57x** | ≤ 1.00x str0m | ✅ Met |
| **Setup offer→open p99** (ms) | 2.28 | **2.22** *(2.18–2.31)* | 34.75 | 2,204.22 | **0.97x** | **0.06x** | ≤ 1.00x str0m | ✅ Met |
| **Idle RSS/conn 100 pairs** (B) | 73,114 | **73,073** *(71.36 KiB)* | 72,540 | 280,515 | **1.00x** | **1.01x** | ≤ 72 KiB | ✅ Met |
| **Idle PSS/conn 100 pairs** (B) | 73,114 | **73,073** *(71.36 KiB)* | 72,356 | 279,388 | **1.00x** | **1.01x** | ≤ 72 KiB | ✅ Met |
| **Idle CPU/conn 1 pair** (µs/s) | 44.40 | **43.20** *(36.25–44.15)* | 854.39 | 126.58 | **0.97x** | **0.05x** | ≤ 1.00x str0m | ✅ Met |
| **Idle CPU/conn 100 pairs** (µs/s) | 27.11 | **26.24** *(26.13–28.46)* | 27.46 | 33.62 | **0.97x** | **0.96x** | ≤ 1.00x str0m | ✅ Met |

**`0.8.0` release-gate summary:** Zero performance cost from adding `DirectApi`, GCC Trendline + L4S Prague ECN-CE, Chrome RTP header extensions, `ShardPool`/`UfragMux`, `PeerSession`, and the 5 new ecosystem crates (`rtci-sfu`, `rtci-whip`, `rtci-simnet`, `rtci-audio`, `rtci-capture`) — **14 better, 6 same, 0 regressions vs `v0.7.0`**, **5 / 5 engine micro-benchmarks unchanged within 10%**, **`capacity-compare` (`scope=full`, `loss_cells=true`) `RULE HOLDS`**, and **0 entries** in `benches/accepted-regressions.toml`.

---

### Final `0.7.0` Release-Gate Scoreboard (`94f57818a` vs `v0.6.13`, `str0m`, and `webrtc-rs`)

Source: [Run `48407346509`](https://github.com/Brainwires/rtci/actions/runs/48407346509) · `2026-12-09` · AMD EPYC 9V45 (4 cores, Linux `7.0.0-1020-azure`, `rustc 1.100.1`) · profile `ab` (**5 interleaved runs/cell**, `require_beat_base=true`, **Gate: PASS**, **20 / 20 metrics better than `v0.6.13`**, 0 regressions, **18 / 20 targets met**, **5 / 5 engine micro-benchmarks faster**). Full capacity release gate: [Run `48407354538`](https://github.com/Brainwires/rtci/actions/runs/48407354538) (`scope=full`, 1,000 gate seeds + 100 star seeds, **`RULE HOLDS: nothing gated is worse`**, `0.7.0` finished in `11.2 min` vs `v0.6.13` `26.7 min` — `2.39x` faster).

| Metric | `v0.6.13` (`32c6bfb27`) | **`rtci 0.7.0` (`94f57818a`)** | `str0m` | `webrtc-rs` | `0.7.0 / v0.6.13` | `0.7.0 / str0m` | 0.7 Target | Status |
|---|---:|---:|---:|---:|---:|---:|---|---|
| **DC throughput 64 KiB** (Mbit/s) | 1,557.2 | **5,420.7** *(5,273–5,565)* | 1,174.9 | 2,054.0 | **3.48x** | **4.61x** | ≥ 1.10x str0m | ✅ Met |
| **DC throughput 16 KiB** (Mbit/s) | 1,508.7 | **5,355.9** *(4,740–5,464)* | 1,058.3 | 1,320.5 | **3.55x** | **5.06x** | ≥ 1.10x str0m | ✅ Met |
| **DC throughput 1 KiB** (Mbit/s) | 1,133.0 | **3,628.7** *(3,361–4,201)* | 989.0 | 2,747.7 | **3.20x** | **3.67x** | ≥ 1.10x str0m | ✅ Met |
| **DC throughput 200 B** (Mbit/s) | 649.2 | **1,738.7** *(1,589–2,027)* | 857.4 | 889.0 | **2.68x** | **2.03x** | ≥ 1.10x str0m | ✅ Met |
| **DC CPU/Gbit 64 KiB** (core-s) | 1.559 | **0.323** *(0.318–0.336)* | 1.456 | 0.360 | **0.21x** | **0.22x** | ≤ 0.90x str0m | ✅ Met |
| **DC CPU/Gbit 16 KiB** (core-s) | 1.607 | **0.349** *(0.335–0.355)* | 1.499 | 1.496 | **0.22x** | **0.23x** | ≤ 0.90x str0m | ✅ Met |
| **DC CPU/Gbit 1 KiB** (core-s) | 2.112 | **0.449** *(0.430–0.455)* | 1.553 | 0.640 | **0.21x** | **0.29x** | ≤ 0.90x str0m | ✅ Met |
| **DC CPU/Gbit 200 B** (core-s) | 2.741 | **0.962** *(0.907–1.057)* | 1.935 | 1.519 | **0.35x** | **0.50x** | ≤ 0.90x str0m | ✅ Met |
| **DC allocs/msg 1 KiB** | 33.7 | **3.4** *(3.4–3.4)* | 34.7 | 39.4 | **0.10x** | **0.10x** | ≤ 4.0 | ✅ Met |
| **DC RTT p50** (µs) | 66 | **28** *(27–31)* | 31 | 46 | **0.42x** | **0.90x** | ≤ 1.00x str0m | ✅ Met |
| **DC RTT p99** (µs) | 91 | **38** *(37–44)* | 41 | 66 | **0.42x** | **0.94x** | ≤ 1.00x str0m | ✅ Met |
| **SRTP media CPU/pkt** (µs) | 34.95 | **15.45** *(14.74–16.21)* | 13.94 | 12.82 | **0.44x** | 1.11x | ≤ 0.90x str0m | ℹ️ RFC RTCP floor* |
| **SRTP media allocs/pkt** | 54.2 | **0.8** *(0.8–0.8)* | 2.4 | 16.1 | **0.01x** | **0.32x** | ≤ 1.0 | ✅ Met |
| **Forwarding CPU/pkt** (µs) | 79.96 | **30.63** *(28.64–32.19)* | 27.17 | 28.28 | **0.38x** | 1.13x | ≤ 0.90x str0m | ℹ️ RFC RTCP floor* |
| **Setup offer→open p50** (ms) | 4.16 | **1.13** *(1.07–1.91)* | 1.78 | 2,203.22 | **0.27x** | **0.63x** | ≤ 1.00x str0m | ✅ Met |
| **Setup offer→open p99** (ms) | 5.33 | **2.09** *(2.01–4.04)* | 21.44 | 2,204.81 | **0.39x** | **0.10x** | ≤ 1.00x str0m | ✅ Met |
| **Idle RSS/conn 100 pairs** (B) | 299,807 | **73,216** *(71.50 KiB)* | 72,315 | 282,399 | **0.24x** | **1.01x** | ≤ 72 KiB | ✅ Met |
| **Idle PSS/conn 100 pairs** (B) | 298,890 | **73,216** *(71.50 KiB)* | 72,151 | 281,564 | **0.24x** | **1.01x** | ≤ 72 KiB | ✅ Met |
| **Idle CPU/conn 1 pair** (µs/s) | 221.11 | **49.80** *(47.65–55.45)* | 1,020.89 | 122.58 | **0.23x** | **0.05x** | ≤ 1.00x str0m | ✅ Met |
| **Idle CPU/conn 100 pairs** (µs/s) | 38.44 | **16.06** *(14.13–18.39)* | 18.00 | 26.69 | **0.42x** | **0.89x** | ≤ 1.00x str0m | ✅ Met |

**Engine micro-benchmarks (`rtci:peer_connection`, 3 alternating rounds, same runner, `v0.6.13` → `0.7.0`):**
- `RTCI/idle-wake`: `1.54 µs` → **`202 ns`** (**`0.131x` — 7.6× faster**)
- `RTCI/media-1200`: `12.23 µs` → **`3.15 µs`** (**`0.258x` — 3.9× faster**)
- `RTCI/poll-timeout`: `141 ns` → **`45 ns`** (**`0.319x` — 3.1× faster**)
- `RTCI/dc-1024`: `7.04 µs` → **`3.77 µs`** (**`0.535x` — 1.9× faster**)
- `RTCI/dc-16384`: `42.03 µs` → **`27.24 µs`** (**`0.648x` — 1.5× faster**)

> **\*Note on protocol parity & the `Rfc` RTCP floor (`media` / `forward`):** `bench-rtci` runs full default WebRTC (`BehaviourProfile::Rfc`, `crypto-ring`, **DTLS 1.3 + hybrid post-quantum `X25519MLKEM768`**, full GCC congestion control, pacer, TWCC, RFC 8888, NACK, RTX, circuit breaker, RTCP session) while `bench-str0m` runs `aws-lc-rs`, DTLS 1.2 ECDHE, BWE disabled, and ~1–5 s RTCP intervals. Under `BehaviourProfile::Rfc` (`rtcp_t_rr_interval = 0`, RFC 4585 §3.4), a 9.6 Mbit/s stream sends compound RTCP every 5 ms (**~420 RTCP datagrams/s in `media`, ~840/s in `forward`**). Profiling ([Run `48385177832`](https://github.com/Brainwires/rtci/actions/runs/48385177832)) shows **51% of total CPU is Linux loopback kernel time** (`sendto` alone for those 5 ms RTCP packets is `16.9%` in `media` and `19.1%` in `forward` — **2–3× the kernel cost of all 1,000–2,000 RTP packets/s combined**, which ride UDP GSO `sendmsg` at `6.4–8.5%`). Deployments that want 1 s regular RTCP cadence (RFC 4585 §3.4 `T_rr-int`) can select `BehaviourProfile::Performance` (`rtci-perf` in the `v0.9.0` tables above).

---

## Milestone Progress (`0.6.13` → `0.7.0` Engine Rewrite)

| Milestone | Scope | PR | Status | Key Measured Impact |
|---|---|---|---|---|
| **M0** | Same-job interleaved A/B harness (`ab.sh`/`ab.py`/`ab.yml`) + `tests/alloc_budget.rs` + heap profiling | [#126](https://github.com/Brainwires/rtci/pull/126) | ✅ Merged (`e0bd5d8c8`) | Verified `v0.6.13` baseline (`head/base = 1.00x` across all 20 rows, Gate: PASS) |
| **M1** | Protocol-crate hot paths in place (`rtci-dtls` in-place seal/open, `rtci-srtp` zero-alloc header meta + in-place AEAD/HMAC, `rtci-sctp` `PacketChunk`/`PacketChunks` + zero-copy `into_payload`) | [#127](https://github.com/Brainwires/rtci/pull/127) | ✅ Merged | `-37.2%` DC allocs/msg (`33.9 → 21.3`), `-8.1%` media allocs/pkt, `-24.4%` DTLS 1.3 record, `-15.2%` SRTP 160B encrypt, `-8.2%` `RTCI/dc-16384`, `-8.1%` `RTCI/poll-timeout` |
| **M2** | `rtci-stream-driver` `ShardPool` (`mio` reactor, exact `BinaryHeap` timers, inline `ShardHandler`), `udp_batch` (`RecvSlab`, Linux `recvmmsg`/`sendmmsg`, optional GRO/GSO), `PeerDriver::read_loop` slab, `bench-rtci` on `ShardPool` | [#128](https://github.com/Brainwires/rtci/pull/128) | ✅ Merged (`a63bb5451`) | **4.6 Gbit/s** DC 64 KiB (**4.12x str0m**), **3.96 Gbit/s** 16 KiB (**3.67x str0m**), **2.64 Gbit/s** 1 KiB (**2.16x str0m**), **0.37x str0m** DC CPU/Gbit, **0.16x / 0.81x str0m** idle CPU, DC RTT `-34%/-43%`, Forwarding `-27%`, Idle RSS `-13%` |
| **M3** | Setup & idle footprint diet (boxed `DTLSConn` + drop handshake transcript/v12 cache, lazy `Registry`/`PerRtpSession` default interceptors, `MediaEngine` `Arc` CoW cache, lazy `QueryOnly` mDNS, PC struct & handshake queue diet) | [#129](https://github.com/Brainwires/rtci/pull/129) | ✅ Merged (`075a3d05b`) | **Idle RSS/PSS `-48%`** (`298,936 → 154,768 B`, `0.52x` base), **Setup p50 `-12.5%`** (`7.54 → 6.60 ms`, p99 `0.19x str0m`), **DC CPU/Gbit 200 B `0.84x str0m` ✅**, **20 / 20 metrics better than `v0.6.13`** |
| **M4a** | Media & DC hot-path allocs (sender/NACK/TWCC/REMB/SRTP `send_slab`) + direct pipeline routing (`DC` skips media/SRTP; `RTP` skips DTLS/SCTP/DC) + `LazyChain`/`PerRtpSession` quiescence + 2 MiB `ShardPool` UDP buffers | [#130](https://github.com/Brainwires/rtci/pull/130) | ✅ Merged (`2767e9c90`) | **DC RTT `-51%/-58%`** (`107→52 / 180→77 µs`), **DC 1 KiB `2,144 Mbit/s`** (`2.94x` base, `2.62x str0m`), **DC allocs `15.6`** (`0.50x`), **Media CPU `-21%`**, **Media allocs `40.0`**, **Forwarding `-27%`**, **Idle CPU `-54%`**, `RTCI/idle-wake` **`0.458x`**, `RTCI/poll-timeout` **`0.553x`** |
| **M4b-1** | SCTP/DTLS DC zero-alloc fast paths (`ready_ordered`, `Packetized::One`, `RecentTsns::One`, `AckedPerStream`, wire slabs, `DTLSMessage::RawBytes`), idle RSS diet (deferred queue shrink, boxed `StreamState` & SRTP contexts, lazy `SentDatagrams`, SDP origin fingerprint, zero-alloc `answer_check`), lock-free `CircuitBreaker`/`CC` | [#131](https://github.com/Brainwires/rtci/pull/131) | ✅ Merged (`acb08572e`) | **DC allocs `3.4`** (`0.10x str0m` ✅), **DC 16 KiB `3,171 Mbit/s` (`4.00x str0m`)**, **DC RTT `49/69 µs`** (`-58%/-59%`), **Idle RSS `150.8 KiB` (`0.50x`)** |
| **M4b-2** | Concrete 18-stage `DefaultMediaChain` + `MediaSession` + `LazyDefaultChain`, ring buffers (`twcc`, `rfc8888`, `rtpfb`), cached `mid_bytes` & `FastSsrcMap`, zero-alloc in-place Cryptex SRTP, `verified_hybrid_key_exchange` fast path, geometric idle-shrunk DTLS/SCTP `send_slab`s, `ShardPool` SACK piggybacking + parallel `start_add_peer` + `sendto` fast path + adaptive `recvmmsg`, `TmmbrRequester` & RTCP churn fixes | [#132](https://github.com/Brainwires/rtci/pull/132) | ✅ Merged (`638da1b62`) | **Setup p50 `1.23 ms` (`0.70x str0m` ✅, with PQ ML-KEM-768!)**, **DC 16/64 KiB `4,811 / 4,723 Mbit/s` (`4.58x / 5.05x str0m`)**, **DC RTT `30 / 43 µs` (`1.02x / 1.09x str0m`)**, **Media allocs `17.7` (`0.32x`)**, **Media CPU `21.82 µs` (`0.60x`)**, **Forwarding `39.16 µs` (`0.49x`)**, **Idle RSS `122.4 KiB` (`0.41x`)**, **`RTCI/media-1200` `0.480x`** |
| **M4b-3** | Zero-alloc RTP/RTCP wire path (inline `Header::extensions` cap 3, `Arc<str>` `MediaStreamTrackId`, wire CCFB & RTCP send/recv, in-place SRTCP, `MediaHotCache`, single-transport direct Demuxer→ICE→SRTP/DTLS→SCTP→DC), O(1) `selected_pair_version` + `FastUsizeMap` + `DataChannelRegistry` sorted `Vec`, stream-driver zero-cmsg `recvfrom` + `IP_TOS` cmsg + lazy `RecvSlab`, idle RSS diet (SDP eviction, DTLS 1.3 `HandshakeConfig` drop, lazy-boxed `ReassemblyQueueCore`/`HeldResetData`/`StreamTableInner`, inline session 0 `TransportHandleTable`, geometric `RecentTsns`) | [#133](https://github.com/Brainwires/rtci/pull/133) | ✅ Merged (`9ed32c94b`) | **Media allocs `0.6` (`0.01x` base, `0.24x str0m` ✅)**, **DC RTT p50 `27 µs` (`0.94x str0m` ✅)**, **DC 16/64 KiB `5,375 / 5,385 Mbit/s` (`5.62x / 4.41x str0m`)**, **Setup `1.05 / 1.81 ms` (`0.60x / 0.09x str0m`)**, **Media CPU `14.24 µs` (`0.46x` base, `1.15x str0m`)**, **Forwarding `25.76 µs` (`0.40x` base, `1.09x str0m`)**, **Idle RSS `83.4 KiB` (`0.29x` base)**, **15 / 20 targets ✅** |
| **M4b-4** | Idle RSS/PSS diet (`SrtpActiveState`, `DtlsTransportCold` + `DtlsAlpn`, `Conn13` inline `Alpn` + server `hs` drop, `PendingQueueCold` default-weight skip, boxed pending SDPs, lazy `EngineStreams`), zero-alloc ICE consent STUN builders + cached `MediaPath` + zero-dispatch bad-port policy, `Endpoint::next_timeout` cache + `idle_shrunk_level`, SCTP inline-1 `HeadSet`/`Runs`/`SmallStreamSet`/`SmallHashStreamSet` + sequential `RecentTsns` + `ReassemblyQueue` `.skip(1)` fix + `TimerTable::active_mask`, single-lookup SRTP/SRTCP SSRC state, fused single-transport media write + direct TWCC/CCFB/TargetBitrate delivery + lock-free `CircuitBreaker`, `ShardInner` inline small-shard timer scan | [#134](https://github.com/Brainwires/rtci/pull/134) | ✅ Merged (`94f57818a`) | **Idle RSS/PSS `72,120 B` (`70.43 KiB`, `0.24x` base, beats `≤ 72 KiB` & `str0m` ✅)**, **Idle CPU 100 pairs `0.87x str0m` ✅**, **DC RTT p50 `0.97x str0m` ✅**, **`RTCI/media-1200` `4.45 µs` (`0.203x`)**, **`RTCI/idle-wake` `307 ns` (`0.147x`)**, **`RTCI/poll-timeout` `68 ns` (`0.338x`)**, 90/90 CI checks green |
| **M5** | Full 5-run release-gate A/B (`ab.yml`, `refs=str0m,webrtc-rs`), full `capacity-compare.yml` (`scope=full`, 1,000 gate + 100 star seeds), tightened `tests/alloc_budget.rs`, 0-entry `benches/accepted-regressions.toml`, release docs | [#135](https://github.com/Brainwires/rtci/pull/135) | ✅ Gate passed | **5-run A/B Gate: PASS** (`48407346509`): **20 / 20 beat `v0.6.13`**, **18 / 20 targets met**, **5 / 5 engine micros faster**, **capacity-compare (`48407354538`) `RULE HOLDS`** (`2.39x` faster wall time), **0 accepted regressions** |
| **v0.9.0 Suites** | Wave 1 & Wave 2 comprehensive suites: SFU tail latency, `room`, `failover`, `rtci-perf`/`rtci-direct`, `tc-netem` WAN, PQ/CNSA 2.0/FIPS 140-3, SFrame, NetEQ + full Audio DSP, `rtci-sfu` + `ShardSfuHost`, `rtci-turn` vs `coturn`, `rtci-c` FFI, binary/WASM footprint, HW/SW video codec matrix, Chromium `getStats()`, UDP batching, DoS flood resilience, 10-min churn soak | [#172](https://github.com/Brainwires/rtci/pull/172), [#173](https://github.com/Brainwires/rtci/pull/173), [#174](https://github.com/Brainwires/rtci/pull/174), [#175](https://github.com/Brainwires/rtci/pull/175) | ✅ Published | 8/8 full CI suites green (`49240720478`, `49240733842`, `49240724897`, `49240729232`, `49245197115`, `49257362786`, `49257367882`, `49290333459`) |
| **v1.0.0 Clean Sweep** | Eliminated ICE restart 50 ms `Ta` stall & high-BDP WAN SCTP slow-start ceiling; `rtci-turn` 1,000-alloc scale & `SO_REUSEPORT` zero-copy `ChannelData` hot path + `sfu-compare` 100% 3-way delivery; SFU `1→100` p99 (`60 → 2.49 ms`), Room RSS (`-55%`), and `ShardPool` 4× multi-core scaling | [#177](https://github.com/Brainwires/rtci/pull/177), [#178](https://github.com/Brainwires/rtci/pull/178), [#179](https://github.com/Brainwires/rtci/pull/179) | ✅ Shipped (`1.0.0`) | 6/6 CI suites green (`49331270156`, `49331283146`, `49331291910`, `49331300749`, `49331310417`, `49334761900`): #1 in DC (`4.78–5.32 Gbit/s`, `35 µs` RTT), WAN DC (`102.7 / 12.9 / 3.9 Mbit/s`), SRTP media (`110.8k pkt/core-s`), SFU `1→100` (`113.1k pkt/core-s`, `2.49 ms` p99), live SFU vs `mediasoup`/`LiveKit` (`1.16 ms` p99, `33.5 MiB`), TURN-UDP (`1,622 Mbit/s`, `79.4 ms` / `2.17 KiB` @ 1k allocs), ICE failover (`1.05 ms`), Setup (`1.53 ms` PQ), Idle (`27.1 KiB/peer`) |

---

## How to Reproduce

Every suite is runnable locally or via GitHub Actions `workflow_dispatch`:

```bash
# 6-stack comparative matrix (quick / full / scale / wan)
benchmarks/compare/run.sh all --profile full

# Same-job interleaved A/B gate against a baseline tag + reference stacks
benchmarks/compare/ab.sh --base v0.8.0 --profile ab --refs str0m,webrtc-rs --check-base --micro

# Ecosystem suite (PQ/CNSA 2.0/FIPS 140-3, SFrame, NetEQ, SFU, Video, TURN vs coturn, C11 FFI, footprint)
python3 scripts/bench-ecosystem.py --suites all --crypto-providers crypto-ring,crypto-aws-lc,crypto-aws-lc-fips

# Hardware vs. software video codec matrix (VideoToolbox / VA-API / NVENC / MediaFoundation vs libvpx / rav1e)
python3 benchmarks/hw-video/run.py --profile full

# Browser-in-the-loop Chromium W3C getStats() quality (clean / step-down / lossy-wan)
python3 benchmarks/browser-quality/run.py --profile full

# Wave 2 systems suite (ShardPool + UDP batching, DoS flood resilience, churn soak, full Audio DSP, SFU server)
python3 scripts/bench-wave2.py --suites all --soak-minutes 10

# Multi-core Linux eBPF XDP / TC vs userspace TURN relay sweep (64 B & 1024 B, 1..128 allocations)
sudo bench/run-turn-ebpf-bench.sh --json turn-ebpf.json --md turn-ebpf.md
```

Workflows: [`.github/workflows/bench-compare.yml`](.github/workflows/bench-compare.yml), [`.github/workflows/ab.yml`](.github/workflows/ab.yml), [`.github/workflows/bench-ecosystem.yml`](.github/workflows/bench-ecosystem.yml), [`.github/workflows/bench-hw-video.yml`](.github/workflows/bench-hw-video.yml), [`.github/workflows/bench-browser-quality.yml`](.github/workflows/bench-browser-quality.yml), [`.github/workflows/bench-wave2.yml`](.github/workflows/bench-wave2.yml), and [`.github/workflows/bench-turn-ebpf.yml`](.github/workflows/bench-turn-ebpf.yml) (also opt-in via `.github/workflows/bench.yml` `turn_ebpf=true`). See [`benchmarks/compare/README.md`](benchmarks/compare/README.md) and [`docs/performance.md`](docs/performance.md) for scenario definitions and the historical crate-level performance ledger.
