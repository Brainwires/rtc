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

## `v0.9.0` Full 6-Stack + `rtci-perf` Comparison (`rtci`, `rtci-perf`, `str0m`, `webrtc-rs`, `rustrtc`, `Pion`, `libdatachannel`)

Source: [Run `49240720478`](https://github.com/Brainwires/rtci/actions/runs/49240720478) · `2026-12-14` · AMD EPYC 9V74 80-Core Processor (4 cores, 16 GiB RAM, Linux `7.0.0-1020-azure`, `rustc 1.100.1`, `go 1.25.0`, `gcc 15.2.0`) · profile `full` (**5 runs per cell**, median and min–max range).

**Pinned versions:** `rtci v0.9.0-4-g8979ac7e5` · `rtci-perf` (`BehaviourProfile::Performance`, 1 s regular RTCP cadence per RFC 4585 §3.4) · `str0m 0.26.0` · `webrtc-rs 0.21.3` · `rustrtc 0.6.15` · `pion v4.2.29` · `libdatachannel v0.25.0`

### Data channel throughput, Mbit/s (higher is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1024 B, ordered, N=1 | 3,051.4 *(2,940–3,068)* | **3,074.8** *(3,056–3,162)* | 863.8 | 2,098.5 | 820.7 | 667.7 | 720.9 |
| 16384 B, ordered, N=1 | 3,941.3 *(3,800–3,989)* | **3,975.8** *(3,971–4,002)* | 897.8 | 1,096.1 | 937.8 | 691.1 | 867.1 |
| 65536 B, ordered, N=1 | 3,898.0 *(3,430–3,963)* | **3,939.7** *(3,902–3,976)* | 929.0 | 1,452.9 | 935.2 | 722.4 | 926.5 |
| 1024 B, unordered, N=1 | **3,004.7** *(2,655–3,029)* | 2,985.3 *(2,823–3,012)* | 17.3 | 1,998.6 | 820.9 | 659.5 | 738.3 |
| 1024 B, ordered, N=10 | 4,381.6 *(4,335–4,406)* | **4,410.2** *(4,393–4,451)* | 1,429.7 | 3,652.7 | 2,413.2 | 1,036.8 | 890.2 |
| 200 B, ordered, N=1 | **1,514.4** *(1,478–1,520)* | 1,505.3 *(1,487–1,511)* | 727.1 | 863.5 | 346.0 | 535.9 | 382.4 |

### Data channel messages/s (higher is better), CPU/Gbit & allocations (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 200 B, ordered, N=1 (msg/s) | **946,486** | 940,831 | 454,420 | 539,695 | 216,262 | 334,914 | 238,995 |
| 1024 B, ordered, N=1 (msg/s) | 372,485 | **375,344** | 105,449 | 256,161 | 100,180 | 81,508 | 87,998 |
| 1024 B, ordered, N=10 (msg/s) | 534,857 | **538,360** | 174,524 | 445,884 | 294,587 | 126,563 | 108,662 |
| CPU/Gbit, 1024 B ordered N=1 (core-s) | 0.579 | **0.576** | 1.812 | 0.680 | 3.996 | 4.661 | 3.238 |
| CPU/Gbit, 16384 B ordered N=1 (core-s) | **0.455** | **0.455** | 1.792 | 1.945 | 3.478 | 4.381 | 2.765 |
| CPU/Gbit, 65536 B ordered N=1 (core-s) | 0.444 | **0.434** | 1.750 | 0.481 | 3.496 | 4.194 | 2.589 |
| CPU/Gbit, 200 B ordered N=1 (core-s) | **1.190** | 1.191 | 2.378 | 1.966 | 9.182 | 5.997 | 6.110 |
| Allocs/msg, 1024 B / 200 B | **3.4 / 3.9** | **3.4 / 3.9** | 34.8 / 14.1 | 38.5 / 18.7 | 24.6 / 13.8 | 88.1 / 38.8 | n/a¹ |

### Data channel round-trip latency, µs (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| 200 B p50 / p99 | 43 / 63 | 42 / 60 | **37 / 56** | 72 / 104 | 65 / 90 | 72 / 130 | 81 / 103 |
| 1024 B p50 / p99 | **37** / 58 | **37** / 61 | 39 / **57** | 74 / 106 | 76 / 99 | 79 / 244 | 83 / 107 |

### SRTP media & SFU forwarding (1,000 pps × 1,200 B, 100% delivery across all stacks)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Media 1 conn CPU/pkt (µs) | 27.54\* | **17.84** | 20.57 | 19.64 | 23.89 | 35.07 | 30.31 |
| Media 10 conn CPU/pkt (µs) | 17.91\* | **11.39** | 16.26 | 18.91 | 18.62 | 17.41 | 25.04 |
| Media 10 conn pkts/core-s | 55,842\* | **87,824** | 61,501 | 52,870 | 53,696 | 57,422 | 39,931 |
| Media allocs/pkt (both ends) | 0.8 | **0.3** | 4.4 | 16.1 | 19.5 | 5.1 | n/a¹ |
| Forward 1→1 CPU/pkt (µs) | 46.12\* | **28.81** | 35.47 | 32.89 | 53.84 | 56.54 | 46.36 |
| Forward 1→10 CPU/pkt (µs) | 19.18\* | **12.10** | 15.38 | 19.20 | 19.15 | 24.80 | 19.15 |
| Forward 1→100 CPU/pkt (µs) | 14.88\* | **9.56** | 13.70 | 16.87 | 16.27 | 21.38 | 15.82 |
| Forward 1→100 pkts/core-s | 67,209\* | **104,573** | 73,019 | 59,275 | 61,471 | 46,776 | 63,214 |
| Forward 1→10 allocs/pkt | 0.6 | **0.3** | 2.9 | 17.8 | 21.4 | 5.6 | n/a¹ |

### SFU forwarding tail latency & many-to-many conferencing room (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Forward 1→10 p50 / p95 / p99 (µs) | **317.6 / 492.8** / 701.8 | 344.7 / 565.1 / 888.8 | 522.4 / 890.2 / 962.6 | 562.7 / 661.1 / 710.7 | 515.5 / 627.7 / **675.1** | 515.6 / 871.7 / 930.4 | 744.4 / 926.2 / 984.7 |
| Forward 1→10 jitter (µs) | 11.4 | 28.2 | 23.6 | **7.4** | 38.8 | 121.3 | 11.9 |
| Forward 1→100 p50 / p95 / p99 (µs) | 2,838.7 / 52,512.6 / 60,027.7 | **2,245.4** / 4,893.0 / 48,064.5 | 4,341.9 / 7,950.9 / 8,545.8 | 3,586.5 / 4,530.9 / 4,851.7 | 3,037.7 / **4,078.9 / 4,364.0** | 3,967.2 / 5,770.5 / 7,243.4 | 6,481.9 / 8,401.5 / 8,948.6 |
| Room 10p (90 streams) CPU/pkt (µs) | 34.27 | 31.77 | **19.84** | 25.38 | n/a² | 27.13 | n/a² |
| Room 10p p50 / p95 / p99 (µs) | 665.4 / 1,372.4 / 2,648.2 | **367.1** / 733.7 / 2,414.0 | 492.1 / 899.6 / 1,083.1 | 457.6 / 557.8 / 652.1 | n/a² | 396.6 / **532.2 / 607.8** | n/a² |
| Room 10p RSS/participant (MiB) | 14.40 | 13.58 | **3.80** | 6.00 | n/a² | 24.02 | n/a² |

*(See [`rtci-direct` (`DirectApi`) below](#rtci-profiles--directapi-comparison-rtci-vs-rtci-perf-vs-rtci-direct) for the low-tail-latency SFU path: `rtci-direct` cuts 1→100 p99 from `60.0 ms` to **`5.45 ms`** and 10p room RSS from `14.4 MiB` to **`4.74 MiB`**.)*

### Setup latency, ICE-restart failover, idle footprint & connection scaling (lower is better)

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Setup offer→open p50 / p99 (ms) | **1.41 / 1.98** | 1.43 / 2.13 | 2.60 / 34.59 | 2,202.8 / 2,204.7 | 1.89 / 2.71 | 2.68 / 3.84 | 2.50 / 4.45 |
| ICE restart failover p50 / p99 (ms) | 51.15 / 51.25 | 51.16 / 51.29 | n/a³ | n/a³ | n/a³ | **0.53 / 0.93** | n/a³ |
| Idle RSS/conn, 100 pairs (B) | 74,383 | 74,957 | **72,294** | 281,416 | 135,885 | 292,434 | 316,436 |
| Idle RSS/conn, 1000 pairs (B) | **31,687** *(30.9 KiB)* | 32,094 *(31.3 KiB)* | 54,182 *(52.9 KiB)* | 264,960 | 113,365 | 280,764 | 301,947 |
| Idle PSS/conn, 1000 pairs (B) | **31,672** *(30.9 KiB)* | 32,094 *(31.3 KiB)* | 54,140 *(52.9 KiB)* | 264,875 | 113,211 | 280,795 | 301,550 |
| Idle CPU/conn, 1 pair (µs/s) | 48.35 | **45.35** | 846.89 | 130.83 | 190.33 | 799.82 | 782.74 |
| Idle CPU/conn, 100 pairs (µs/s) | **26.37** | 26.45 | 27.34 | 33.45 | 44.50 | 155.17 | 77.54 |
| Idle CPU/conn, 1000 pairs (µs/s) | **13.57** | 13.62 | 20.70 | 35.36 | 51.28 | 87.75 | 272.75 |
| Time to connect 1000 pairs (s) | 0.84 | 0.85 | 2.17 | 44.10 | **0.71** | 1.12 | 21.10 |

¹ `libdatachannel`: no allocator hook in the C driver. ² `room` scenario not implemented in `rustrtc` / `libdatachannel` drivers. ³ ICE restart failover not implemented in `str0m`, `webrtc-rs`, `rustrtc`, or `libdatachannel` drivers (note: `rtci`'s 51 ms failover reflects its RFC 8445 50 ms ICE pacing interval before sending the restarted connectivity check). \* See the `BehaviourProfile::Rfc` 5 ms RTCP floor note below — switching to `BehaviourProfile::Performance` (`rtci-perf`) makes `rtci` #1 fastest in **every** SRTP media and SFU forwarding cell.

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

## High-Density Scale (5,000 Idle Pairs, 1,000 Audio Streams, 1→1,000 Broadcast, 20-Participant Rooms)

Source: [Run `49240724897`](https://github.com/Brainwires/rtci/actions/runs/49240724897) · `2026-12-14` · Intel Xeon 6973P-C (4 cores, 16 GiB RAM, Linux `7.0.0-1020-azure`) · profile `scale` (20 s measurement window).

| Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Idle 5,000 pairs (10,000 peers) RSS/peer** | **27,783 B** *(27.1 KiB)* | 28,214 B *(27.6 KiB)* | 51,934 B | 264,000 B | 111,646 B | 277,725 B | 299,649 B |
| **Idle 5,000 pairs CPU/peer (µs/s)** | 7.46 | **7.38** | 10.40 | 25.46 | 35.52 | 53.62 | 118.88 |
| **Connect 5,000 pairs (s)** | 4.33 | 4.73 | 8.83 | 220.46 | **2.75** | 5.39 | 168.63 |
| **Audio 1,000 conn × 50 pps × 160 B CPU/pkt (µs)** | 22.60 | 21.01 | **15.75** | 25.98 | 23.11 | 25.69 | 27.85 |
| **Audio 100 conn allocs/pkt** | 2.1 | **2.0** | 6.2 | 26.5 | 25.1 | 9.4 | n/a¹ |
| **Forward 1→100 pkts/core-s (CPU/pkt)** | 91,439 (10.94 µs) | **140,627 (7.11 µs)** | 134,840 (7.42 µs) | 91,539 (10.92 µs) | 89,261 (11.20 µs) | 62,739 (15.94 µs) | 76,358 (13.10 µs) |
| **Forward 1→100 allocs/pkt** | 0.8 | **0.3** | 2.4 | 16.4 | 19.7 | 5.2 | n/a¹ |
| **Room 20p (380 streams) CPU/pkt (µs)** | 24.43 | 24.09 | **10.19** | 13.94 | n/a² | 15.78 | n/a² |
| **Room 20p delivery share** | **1.000** | **1.000** | **1.000** | **1.000** | n/a² | **1.000** | n/a² |
| **Forward 1→1,000 × 300 pps delivery share** | 0.137\* | 0.153\* | 0.677 | **1.000** | **1.001** | 0.498 | 0.000 |

*\*Honest finding on `1→1,000` single-process fan-out:* `bench-rtci`'s single-process `forward` driver runs the full default `PeerTask` interceptor/pacer chain on 1,000 subscribers concurrently on 4 vCPUs, saturating pacer timers at `0.137–0.153` delivery (while `rtci-perf` at `1→100` beats every stack at `140,627 pkt/core-s` and `1.000` delivery). Production SFU fan-out uses `rtci-sfu` (`ShardSfuHost`), measured separately below.

---

## Impaired WAN / High-BDP (`tc-netem` Loopback)

Source: [Run `49240729232`](https://github.com/Brainwires/rtci/actions/runs/49240729232) · `2026-12-14` · Intel Xeon 6973P-C (4 cores, Linux `7.0.0-1020-azure`) · profile `wan` (3 runs/cell, `benchmarks/compare/netem.sh`).

| Impaired WAN Scenario | **`rtci`** | **`rtci-perf`** | `str0m` | `webrtc-rs` | `rustrtc` | `pion` | `libdatachannel` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **50 ms RTT, 0% loss — DC 16 KiB (Mbit/s)** | 45.9 | 64.0 | 58.9 | **105.1** | 20.6 | 92.3 | 33.1 |
| **50 ms RTT, 0% loss — DC 64 KiB (Mbit/s)** | 57.5 | 69.1 | 27.3 | 48.3 | 20.1 | **96.6** | 43.8 |
| **50 ms RTT, 1% loss — DC 16 KiB (Mbit/s)** | 4.5 | 3.9 | 2.0 | 1.7 | **8.4** | 2.1 | 2.3 |
| **50 ms RTT, 1% loss — DC CPU/Gbit (core-s)** | **1.070** | 1.208 | 2.254 | 1.835 | 2.300 | 10.305 | 9.308 |
| **100 ms RTT, 2% loss — DC 16 KiB (Mbit/s)** | 1.0 | 1.9 | 0.6 | 1.0 | **3.1** | 1.1 | 0.7 |
| **100 ms RTT, 2% loss — DC CPU/Gbit (core-s)** | 2.788 | **1.620** | 4.390 | 2.809 | 2.514 | 12.967 | 15.089 |
| **50 ms RTT, 0% loss — DC RTT p50 / p99 (µs)** | 50,301 / 50,606 | 50,307 / 50,601 | **50,118 / 50,270** | 50,198 / 50,470 | 50,162 / 50,382 | 50,318 / 50,593 | 50,354 / 50,564 |
| **50 ms RTT, 1% loss — DC RTT p50 (µs)** | 50,216 | 50,238 | *error*¹ | 50,221 | **50,200** | 50,351 | 50,348 |
| **50 ms RTT, 1% loss — Media delivery** | **1.000** | **1.000** | **1.000** | 1.041 | **1.000** | **1.000** | 0.989 |
| **100 ms RTT, 2% loss — Media delivery** | 0.000² | 0.189² | 0.980 | 1.071 | **1.000** | **1.000** | 0.980 |

¹ `str0m` timed out and did not complete DC RTT under 50 ms / 1% loss. ² *Honest finding:* under 100 ms RTT + 2% loss, `rtci`'s default GCC/pacer/circuit-breaker actively throttled the unpaced 9.6 Mbit/s synthetic RTP generator (whereas the other stacks disable sending-side congestion control in the synthetic driver); see the [Browser-in-the-Loop `getStats()` section](#browser-in-the-loop-w3c-getstats-media-quality-rtci--chromium) below for real adaptive video under 50 ms RTT + 2% loss (**27.6 fps, 0 freezes**).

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

Sources: [Run `49245197115`](https://github.com/Brainwires/rtci/actions/runs/49245197115) (`bench-ecosystem`) & [Run `49290333459`](https://github.com/Brainwires/rtci/actions/runs/49290333459) (`bench-wave2`) · Linux `7.0.0-1020-azure` x86_64 (4 CPUs).

### `rtci-sfu` Core Router & Live `ShardSfuHost` Server

| Benchmark | Workload | Throughput / Latency | Resource / Footprint |
|---|---|---:|---:|
| Pure router fan-out (`1→10` / `1→100` / `1→1000`, 1,200 B RTP) | `rtci-sfu` sans-I/O | **7.45M / 7.03M / 5.44M** fwd pkt/core-s *(134 / 142 / 184 ns/pkt)* | **1.77 KiB / room**, **1.91 KiB / subscriber** |
| Simulcast RID switch / VP9 L3T3 SVC rewrite | `rtci-sfu` sans-I/O | **95 ns p50 / 100 ns p99** RID switch · **195.74M pkt/s** *(5.1 ns/pkt)* SVC | Zero-copy rewrite |
| Live `rtci-sfu` (`ShardSfuHost`, 4 shards) — `broadcast 1→10` | 10 streams, 9.1 Mbps | **100.0% deliv**, **0.19 ms p50 / 0.35 ms p99** | **6.5% CPU**, **22.2 MiB PSS** *(24.3 MiB RSS)* |
| Live `rtci-sfu` (`ShardSfuHost`, 4 shards) — `broadcast 1→50` | 50 streams, 46.7 Mbps | **100.0% deliv**, **0.42 ms p50 / 0.91 ms p99** | **22.5% CPU**, **54.7 MiB PSS** *(56.8 MiB RSS)* |
| Live `rtci-sfu` (`ShardSfuHost`, 4 shards) — `broadcast 1→100` | 100 streams, 93.1 Mbps | **100.0% deliv**, **0.75 ms p50 / 1.50 ms p99** | **40.4% CPU**, **101.3 MiB PSS** *(103.4 MiB RSS)* |
| Live `rtci-sfu` (`ShardSfuHost`, 4 shards) — `room 10p` | 90 streams, 84.0 Mbps | **100.0% deliv**, **0.41 ms p50 / 1.09 ms p99** | **44.3% CPU**, **129.3 MiB PSS** *(131.4 MiB RSS)* |

### `rtci-audio` NetEQ & Full Pure-Rust DSP Pipeline (`sonora` AEC3+NS+AGC2+HPF + `opus-rs` + `NetEq`)

| Stage / Condition (48 kHz mono) | Latency p50 / p99 (µs) | CPU % / ch | Capacity / Core (80% safe) | Speech Fidelity / Notes |
|---|---:|---:|---:|---|
| NetEQ Normal playout (10 ms tick) | **2.38 / 2.51** *(1.74 mean)* | **0.017%** | — | `0%` loss: **32.0 dB SegSNR, 4.23 MOS** |
| NetEQ Expand (PLC) / CNG (10 ms tick) | **3.62 / 5.66** · **3.45 / 3.52** | **0.037% / 0.035%** | — | `2% / 5% / 10%` bursty loss (0 ms jitter): **3.98 / 3.95 / 3.01 MOS** |
| `sonora` AEC3+NS+AGC2+HPF (20 ms frame) | **198.5 / 218.1** | 0.99% | 100 *(80)* | Pure Rust (zero C/C++) |
| `opus-rs` 32 kbps VoIP encode / decode (20 ms) | **84.5 / 100.9** · **21.3 / 33.0** | 0.43% / 0.11% | 233 / 906 | Pure Rust, avg 81.0 B/pkt |
| **Full Send+Recv Pipeline (32 kbps, 0% loss, 20 ms)** | **573.5 / 621.6** | **2.87%** | **34 *(27 safe)*** | AEC3+NS+AGC2+HPF + Opus 32k + NetEQ |
| **Full Send+Recv Pipeline (32 kbps, 5% loss, 20 ms)** | **714.6 / 855.7** | **3.53%** | **28 *(22 safe)*** | With active PLC concealment |

### `rtci-turn` vs `coturn` Live Relay (1,200 B ChannelData)

| Scenario | `rtci-turn` Mbit/s | `rtci-turn` p50 / p99 (µs) | `rtci-turn` CPU/Gbit | `coturn` Mbit/s | `coturn` p50 / p99 (µs) | `coturn` CPU/Gbit |
|---|---:|---:|---:|---:|---:|---:|
| TURN-UDP 1×1,000 pps | 9.6 | 59 / 86 | 4.859 | 9.6 | **46 / 60** | **3.124** |
| TURN-UDP 10×1,000 pps | 96.1 | 59 / **81** | 4.648 | 96.2 | **40** / 154 | **2.495** |
| TURN-UDP saturated | 777.6 | 111,203 / 232,674 | 2.443 | **1,191.1** | **17,486 / 32,283** | **1.279** |
| TURN-TCP saturated | 628.5 | 31,001 / 76,878 | 3.036 | **1,014.2** | **25,939 / 30,642** | **0.983** |
| **TURN-TLS saturated** | **596.7** | **90 / 19,563** | 3.109 | 588.1 | 26,357 / 51,120 | **1.695** |

*Note:* `rtci-turn` beats `coturn` on **TURN-TLS throughput** (`596.7` vs `588.1 Mbit/s`) with **293× lower median latency (`90 µs` vs `26.4 ms`)**; at 100 concurrent UDP allocations both achieve 100/100 setup (`165.4 ms` vs `19.4 ms`), while 1,000 concurrent sequential allocations flagged a setup contention target (`404/1000` vs `995/1000` in `rtci-turn`).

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

## Linux UDP Batching, Adversarial / DoS Resilience & 10-Minute Churn Soak

Source: [Run `49290333459`](https://github.com/Brainwires/rtci/actions/runs/49290333459) · `2026-12-14` · Linux `7.0.0-1020-azure` x86_64 (4 CPUs, `rtci @ e28284073ea5`) · `.github/workflows/bench-wave2.yml` (`full`).

### Batched UDP (`recvmmsg`/`sendmmsg` + `RecvSlab`) vs. Single-Packet SRTP Forwarding

| I/O Mode | Batch | Aggregate Mbit/s | kpps | Speedup | Lat p50 / p95 / p99 (µs) |
|---|---:|---:|---:|---:|---:|
| Single-packet (`recv_from`/`send_to`) | 1 | 1,123.6 | 115.9 | 1.00× | 2,490.5 / 2,645.2 / 2,676.4 |
| **Batched (`recvmmsg`/`sendmmsg` + `RecvSlab`)** | **32** | **3,578.8** | **369.1** | **3.19×** | **756.8 / 789.3 / 1,018.4** |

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
```

Workflows: [`.github/workflows/bench-compare.yml`](.github/workflows/bench-compare.yml), [`.github/workflows/ab.yml`](.github/workflows/ab.yml), [`.github/workflows/bench-ecosystem.yml`](.github/workflows/bench-ecosystem.yml), [`.github/workflows/bench-hw-video.yml`](.github/workflows/bench-hw-video.yml), [`.github/workflows/bench-browser-quality.yml`](.github/workflows/bench-browser-quality.yml), and [`.github/workflows/bench-wave2.yml`](.github/workflows/bench-wave2.yml). See [`benchmarks/compare/README.md`](benchmarks/compare/README.md) and [`docs/performance.md`](docs/performance.md) for scenario definitions and the historical crate-level performance ledger.
