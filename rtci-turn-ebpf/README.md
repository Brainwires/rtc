# rtci-turn-ebpf

Opt-in Linux eBPF XDP & TC kernel fast-path offload for `rtci-turn` UDP `ChannelData` relaying.

## Design

- **Zero GPL**: `bpf/turn_offload.c` declares `SEC("license") = "MIT"` and calls only non-GPL Linux BPF helpers (`bpf_map_lookup_elem`, `bpf_ktime_get_ns`, `bpf_xdp_adjust_head`, `bpf_skb_adjust_room`, `bpf_redirect`, `bpf_fib_lookup`, `bpf_l3_csum_replace`, `bpf_l4_csum_replace`, `bpf_csum_diff`).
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
