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
