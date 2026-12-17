# rtci-turn-ebpf

Opt-in Linux eBPF XDP & TC kernel fast-path offload for `rtci-turn` UDP `ChannelData` relaying.

## Design

- **Permissive licensing (`MIT OR Apache-2.0`)**: the Rust crate is dual-licensed `MIT OR Apache-2.0`, and `bpf/turn_offload.c` uses `SPDX-License-Identifier: MIT OR Apache-2.0 OR GPL-2.0-only` with `SEC("license") = "Dual MIT/GPL"` so the Linux kernel allows `bpf_fib_lookup` for in-kernel route/ARP resolution while downstream users remain under MIT/Apache-2.0.
- **Control-plane separation**: STUN control messages (`Allocate`, `Refresh`, `CreatePermission`, `ChannelBind`), IPv6, TCP/TLS, fragmented packets, expired routes, and FIB misses always return `XDP_PASS` / `TC_ACT_OK` to user space (`rtci-turn`).
- **Zero impact on non-Linux targets**: `aya` is compiled only on `#[cfg(target_os = "linux")]`. macOS, Windows, WASM, iOS, Android, and FreeBSD compile a lightweight stub returning `OffloadError::UnsupportedPlatform`.

## Building the BPF object (Linux)

```bash
clang -target bpf -O2 -g -Wall -Werror -Wframe-larger-than=448 \
  -I/usr/include/$(uname -m)-linux-gnu \
  -c rtci-turn-ebpf/bpf/turn_offload.c \
  -o rtci-turn-ebpf/bpf/turn_offload.o
```

## Running `turn-server` with kernel offload

```bash
sudo cargo run --release --example turn-server -- \
  --listening-ip 10.0.0.1 \
  --relay-ip 10.0.1.1 \
  --realm example.org \
  --user alice:secret \
  --offload auto \
  --offload-iface eth0 \
  --offload-bpf rtci-turn-ebpf/bpf/turn_offload.o
```

Modes: `none` (default), `auto` (tries native XDP, falls back to TC ingress), `xdp`, `xdp-generic`, `tc`.

## Multi-Core XDP / TC vs Userspace Benchmark Suite

The crate ships a multi-core load generator and echo/sink peer (`examples/ebpf_bench.rs`) paired with a reproducible Linux harness (`bench/run-turn-ebpf-bench.sh`) directly comparable to STUNner's published eBPF TURN relay methodology:

```text
client_ns (10.110.1.2) <--- multi-queue veth ---> (10.110.1.1) turn_ns (10.110.2.1) <--- multi-queue veth ---> (10.110.2.2) peer_ns
   ebpf_bench client                                  turn-server (userspace / tc / xdp)                         ebpf_bench peer
  (sendmmsg/recvmmsg)                                  + 1 Hz /proc/stat CPU sampler                          (SO_REUSEPORT echo/sink)
```

### Methodology & Metrics

- **Frame sizes**: `64 B` L2 Ethernet frames (`18 B` media payload) and `1024 B` L2 Ethernet frames (`978 B` media payload), measured on the client→TURN leg (excluding 4 B FCS).
- **Allocation sweep**: `1, 2, 4, 8, 16, 32, 64, 128` concurrent RFC 8656 UDP allocations to exercise RSS/RPS multi-queue scaling across logical CPUs.
- **Modes**: `userspace` (`--offload none`), `tc` (`--offload tc`), and `xdp` (`--offload xdp` native on real NICs, `--offload xdp-generic` on `veth`).
- **Reported metrics** (structured JSON + Markdown table):
  - **Relayed Mpps** and **Wire Gbit/s**
  - **Busy logical CPUs** sampled at 1 Hz from `/proc/stat` during the steady-state window (including `softirq` + `irq` so kernel XDP/TC CPU cost is fully accounted for), alongside `turn-server` process CPUs from `/proc/<pid>/stat`
  - **Mpps / busy CPU** efficiency ratio and speedup over userspace `rtci-turn`
  - Kernel `OFFLOAD_STATS` counters (`c2p_packets`, `p2c_packets`, `pass_fib`, `drop_malformed`)

### Running Locally

```bash
# 1. Linux multi-queue veth netns sweep (default: 64 B & 1024 B, 1..128 allocs)
sudo bench/run-turn-ebpf-bench.sh --json turn-ebpf.json --md turn-ebpf.md

# Quick CI-style sweep (1, 4, 16, 64, 128 allocs, 2 s steady-state per cell)
sudo bench/run-turn-ebpf-bench.sh --quick --json turn-ebpf-quick.json --md turn-ebpf-quick.md

# 2. Bare-metal 10G/40G NIC with native driver XDP and pinned relay CPUs
sudo bench/run-turn-ebpf-bench.sh \
  --iface eth0 --iface eth1 --xdp-mode native \
  --server-ip 10.10.0.1 --relay-ip 10.20.0.1 \
  --client-ip 10.10.0.2 --peer-ip 10.20.0.2 \
  --relay-cpus 0,1,2,3 \
  --json turn-ebpf-nic.json --md turn-ebpf-nic.md

# 3. Cross-platform (macOS / Windows / Linux) pure-Rust packet-rewrite microbenchmark
cargo run --release -p rtci-turn-ebpf --example ebpf_bench -- rewrite-bench --iterations 200000
```

### Triggering in GitHub Actions CI

- Dedicated workflow: **`.github/workflows/bench-turn-ebpf.yml`** (`workflow_dispatch`, runs kernel BPF verifier `bpftool prog loadall`, 3-netns functional verification, and the multi-core `64 B / 1024 B` sweep, publishing JSON + Markdown artifacts and `$GITHUB_STEP_SUMMARY`).
- Opt-in from the main benchmarks workflow: **`.github/workflows/bench.yml`** (`workflow_dispatch` with `turn_ebpf=true`).

See [`BENCHMARK.md`](../BENCHMARK.md#rtci-turn-ebpf-xdp--tc-vs-userspace-turn-relay-multi-core-offload-methodology) for the full benchmark matrix and verified `rtci-turn` userspace baselines.
