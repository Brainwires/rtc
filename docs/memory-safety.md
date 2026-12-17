# Memory safety

rtci is Rust, and most of it is safe Rust: sixteen of the twenty library crates contain no
`unsafe` at all and say so with `#![forbid(unsafe_code)]`, so the compiler refuses any that is
added. The protocol stacks (SDP, RTP, RTCP, SCTP, STUN, TURN, ICE, DTLS, SRTP, SFrame, the data
channel, the interceptors, the peer connection itself) are among them. The `unsafe` that remains
is at four kinds of boundary:

- **rtci-c**: the C11 / C++ FFI boundary (`#[unsafe(no_mangle)]` `extern "C"` entry points and
  raw-pointer marshaling for opaque handles, byte buffers, and NUL-terminated strings).
- **rtci-crypto**: the key erasure helpers (volatile writes that overwrite key schedules and
  dead stack frames, [key-erasure.md](key-erasure.md)) and the ring provider's in-place key slot.
- **rtci-shared**: the operating system's interface tables (the `SIOCGIFAFLAG_IN6` ioctl on
  Apple systems, beside nix's safe `getifaddrs`; `GetAdaptersAddresses` on Windows).
- **rtci-video**: the codec libraries it binds (libvpx and libdav1d loaded at run time, rav1d's
  C-compatible interface), each behind an opt-in feature (`libvpx`, `dav1d`, `av1`); the
  default build compiles none of it.
- **rtci-stream-driver**: socket options and batched UDP syscalls the standard library does not
  expose (`recvmsg` / `recvmmsg` / `sendmmsg` with ancillary data, Linux `UDP_GRO` / `UDP_SEGMENT`,
  `if_nametoindex`).
- **rtci-turn-ebpf**: opt-in Linux eBPF loader (`aya::Pod` marker impls for explicitly padded
  `#[repr(C)]` map ABI structs and `clock_gettime(CLOCK_MONOTONIC)` for kernel expiry sync),
  compiled only on `target_os = "linux"`; `rtci-turn` itself remains `#![forbid(unsafe_code)]`.

The tests use more (custom global allocators that look for key bytes in freed memory, threads
on stacks they own to read dead frames), as does the benchmark harness's allocation counter;
none of it is compiled into the libraries.

Every `unsafe` block, `unsafe impl`, `unsafe extern` block and `#[unsafe(...)]` attribute carries
a `// SAFETY:` comment saying why it is sound, and every `unsafe fn` a `# Safety` section; the
crates with unsafe code `#![deny(unsafe_op_in_unsafe_fn)]`. `scripts/check-unsafe.py` checks all
of this on every pull request (cargo.yml, `test_inventory`), and fails as well when a library
crate without unsafe code does not forbid it, or when the table below is out of date
(`python3 scripts/check-unsafe.py --write` rewrites it). Counts are `unsafe` keywords in code
(not in comments or strings, not function pointer types).

<!-- unsafe-inventory:start (scripts/check-unsafe.py --write) -->
| Crate | `unsafe` in the library | in tests, benches, examples | Library lint |
|---|---:|---:|---|
| `rtci` (root) | 0 | 25 | `forbid(unsafe_code)` |
| `benchmarks/compare/common` | 0 | 10 | not a library |
| `benchmarks/ecosystem` | 0 | 30 | not a library |
| `benchmarks/ecosystem/wasm-footprint` | 0 | 7 | not a library |
| `benchmarks/hw-video` | 0 | 2 | not a library |
| `rtci-stream-driver` (examples/stream-driver) | 39 | 0 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-audio` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-c` | 102 | 0 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-capture` | 46 | 0 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-crypto` | 16 | 21 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-datachannel` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-dtls` | 0 | 11 | `forbid(unsafe_code)` |
| `rtci-ice` | 0 | 6 | `forbid(unsafe_code)` |
| `rtci-ingest` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-interceptor` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-interceptor-derive` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-mdns` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-media` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-moq` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-record` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-rtcp` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-rtp` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-sctp` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-sdp` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-sframe` | 0 | 6 | `forbid(unsafe_code)` |
| `rtci-sfu` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-shared` | 22 | 0 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-simnet` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-srtp` | 0 | 45 | `forbid(unsafe_code)` |
| `rtci-stun` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-turn` | 0 | 0 | `forbid(unsafe_code)` |
| `rtci-turn-ebpf` | 6 | 18 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-video` | 231 | 0 | `deny(unsafe_op_in_unsafe_fn)` |
| `rtci-whip` | 0 | 0 | `forbid(unsafe_code)` |
| **Total** | **462** | **181** | |
<!-- unsafe-inventory:end -->

## Miri and the sanitizers

`.github/workflows/memory-safety.yml` runs on the release gate (a push to a `train/`, `rel/` or
`release/` branch that changes Rust code or a manifest, or a dispatch), on a nightly toolchain
pinned by date; `scripts/memory-safety.sh` holds the commands, which run the same locally.

| Tool | What it runs | What it finds |
|---|---|---|
| Miri | the unit tests of rtci-sdp, rtci-rtp, rtci-rtcp, rtci-media, rtci-shared (not its interface tables), the codecs of rtci-sctp (chunks, parameters, packets) and rtci-stun (attributes), rtci-sframe's header codec, rtci-crypto's provider-neutral types | undefined behaviour in Rust code: out-of-bounds or misaligned access, use after free, invalid values, data races, leaks |
| AddressSanitizer (+ LeakSanitizer) | every library crate's unit tests, the stream driver's included (x86_64 Linux) | out-of-bounds access, use after free, leaks, in Rust code and in what it hands the C it links |
| ThreadSanitizer | the stream driver's unit tests and its `task`, `runtimes` and `loopback` tests, with the standard library rebuilt instrumented | data races between the driver's threads and tasks; `scripts/tsan-suppressions.txt` names the races TSan reports that the kernel orders (tokio's epoll handoff), none in rtci's code |

What they do not cover:

- **Miri cannot run foreign code.** Tests that reach ring or aws-lc-rs (C and assembly), the
  operating system's interface tables or real sockets are filtered out; that is most of the
  DTLS, SRTP, ICE, TURN and SFrame tests. The C of the crypto providers is upstream's to check
  (ring and AWS-LC run their own sanitizers and fuzzing); rtci's code around them runs under
  AddressSanitizer.
- **Miri runs smaller loops.** Miri is some 50 to 100 times slower than an unoptimised build, so
  tests with large loops run fewer rounds under `cfg!(miri)` with the same assertions, and the
  four rtci-rtp tests that fill the H.264 and H.265 reordering buffers to the library's bounds
  are left out (`scripts/memory-safety.sh` names them). nextest's `miri` profile stops a test
  at ten minutes.
- **The integration tests are not run under AddressSanitizer.** The key residue and erasure
  tests measure the stack and the heap, which the sanitizer reshapes; they run in cargo.yml and
  the key residue matrices instead. rtci-crypto's measurement of the record paths' stack depth
  is skipped under AddressSanitizer for the same reason.
- **MemorySanitizer is not run**: it needs every C dependency instrumented too, ring included.
- **rtci-video's codec bindings** need the system libraries; they run in cargo.yml's
  `video_codecs` job, not under the sanitizers.

Fuzzing (fuzz.yml, [oss-fuzz.md](oss-fuzz.md)) runs every fuzz target under AddressSanitizer as
well, with debug assertions and overflow checks on.

## Bounded model checking (Kani)

Core wire parsers in `rtci-srtp`, `rtci-sctp`, `rtci-stun`, and `rtci-rtp` also carry `#[cfg(kani)]`
bounded model-checking proof harnesses (`scripts/run-kani.sh`) verifying panic-freedom, slice-bounds
safety, serial-number arithmetic, replay-window bounds, and marshal/unmarshal roundtrips directly on
the production Rust code. See [security-audit-scope.md](security-audit-scope.md) for the complete
harness inventory alongside the Lean 4 formal proofs (`formal/lean/`).
