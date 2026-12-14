#!/usr/bin/env bash
# Platform builds and tests (roadmap #109, docs/platforms.md): `cargo check --lib` across target
# platforms, plus real unit/lib/bin/doc tests where a runner can execute them. platforms.yml runs
# this script; it runs the same on a developer's machine once the target is installed
# (`rustup target add <target>`).
#
#   scripts/check-platforms.sh wasm32            wasm32-unknown-unknown, the crates that build there
#   scripts/check-platforms.sh wasi-test         wasm32-wasip1, unit tests under wasmtime
#   scripts/check-platforms.sh freebsd           x86_64-unknown-freebsd, every crate's own code
#   scripts/check-platforms.sh android           aarch64-linux-android, every crate's own code
#   scripts/check-platforms.sh ios               aarch64-apple-ios and x86_64-apple-ios, the workspace
#   scripts/check-platforms.sh native            the host (aarch64 Linux in CI), workspace check
#   scripts/check-platforms.sh native-test       the host (aarch64 Linux in CI), check + lib/bin/doc tests
#
# "Every crate's own code" is each library crate with its default features off, which leaves
# out the built-in crypto providers (ring and aws-lc-rs compile C, and cross-compiling C for
# FreeBSD or Android needs a sysroot or the NDK the runner does not have). That still checks
# every `target_os` branch of rtci's Rust code (rtci-shared's interface enumeration, the stream
# driver's sockets); ring and aws-lc-rs build for these targets upstream. The iOS check is the
# whole workspace with its default features (ring included): Xcode's iOS SDK is on macOS
# runners. Without the SDK it falls back to the crates' own code and says so.
#
# wasm32-unknown-unknown: getrandom has no default source there; an application picks one
# (getrandom's `wasm_js` feature in a browser, or a custom source). The check selects
# getrandom's custom backend, which a library check accepts without linking one.
#
# wasm32-wasip1: runs `--lib` unit tests of the pure-Rust crates under wasmtime (or a custom
# `CARGO_TARGET_WASM32_WASIP1_RUNNER`). The workspace root is preopened at its own path so
# fuzz-regression tests reading from `CARGO_MANIFEST_DIR` can open their committed fixtures.
set -euo pipefail

cd "$(dirname "$0")/.."

# The library crates (rtci-video is added where it builds: without default features it compiles no C).
LIBS=(
    -p rtci -p rtci-audio -p rtci-c -p rtci-capture -p rtci-crypto -p rtci-datachannel -p rtci-dtls -p rtci-ice -p rtci-interceptor
    -p rtci-interceptor-derive -p rtci-mdns -p rtci-media -p rtci-rtcp -p rtci-rtp -p rtci-sctp
    -p rtci-sdp -p rtci-sframe -p rtci-sfu -p rtci-shared -p rtci-simnet -p rtci-srtp -p rtci-stun -p rtci-turn -p rtci-turn-ebpf -p rtci-whip
)

# The crates that build for wasm32-unknown-unknown (docs/platforms.md lists the others and why).
WASM_DEFAULT=(-p rtci-sdp -p rtci-rtp -p rtci-rtcp -p rtci-sctp -p rtci-shared -p rtci-simnet -p rtci-media -p rtci-interceptor -p rtci-datachannel -p rtci-turn-ebpf -p rtci-whip -p rtci-audio -p rtci-capture)
# These depend on a crypto provider: checked without a built-in one (the application brings its
# own `CryptoProvider`, rtci-crypto's `custom` path).
WASM_NO_PROVIDER=(-p rtci-crypto -p rtci-stun -p rtci-srtp -p rtci-sframe -p rtci-turn)
# Pure-Rust crates whose `--lib` unit tests run unmodified under wasm32-wasip1 (wasmtime).
# Excluded: `rtci-sctp` (its dev-dependency `rtci-crypto/crypto-ring` compiles C/asm) and
# `rtci-capture` (`SyntheticScreen` spawns an OS worker thread, unsupported in single-threaded WASI).
WASM_WASI_TESTS=(-p rtci-sdp -p rtci-rtp -p rtci-rtcp -p rtci-shared -p rtci-simnet -p rtci-media -p rtci-interceptor -p rtci-datachannel -p rtci-turn-ebpf -p rtci-whip -p rtci-audio)

run() {
    echo "==> $*"
    "$@"
}

own_code() {
    local target=$1
    run cargo check --lib --target "$target" --no-default-features "${LIBS[@]}" -p rtci-video
    # The stream driver's sockets and runtimes (its `peer` feature needs rtci's default provider).
    run cargo check --lib --target "$target" -p rtci-stream-driver --no-default-features --features runtime-tokio,runtime-smol
}

case "${1:-}" in
    wasm32)
        export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="custom"'
        run cargo check --lib --target wasm32-unknown-unknown "${WASM_DEFAULT[@]}"
        run cargo check --lib --target wasm32-unknown-unknown --no-default-features "${WASM_NO_PROVIDER[@]}"
        ;;
    wasi-test)
        if [[ -z "${CARGO_TARGET_WASM32_WASIP1_RUNNER:-}" ]]; then
            if ! command -v wasmtime >/dev/null 2>&1; then
                echo "error: wasmtime is required for wasi-test (or set CARGO_TARGET_WASM32_WASIP1_RUNNER)" >&2
                exit 1
            fi
            export CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run --dir=${PWD}::${PWD} --dir=."
        fi
        run cargo test --target wasm32-wasip1 --lib --no-fail-fast "${WASM_WASI_TESTS[@]}"
        ;;
    freebsd)
        own_code x86_64-unknown-freebsd
        ;;
    android)
        own_code aarch64-linux-android
        ;;
    ios)
        if xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
            for target in aarch64-apple-ios x86_64-apple-ios; do
                run cargo check --workspace --lib --target "$target"
            done
        else
            echo "::warning::no iOS SDK (xcrun --sdk iphoneos): checking the crates' own code only, without ring"
            for target in aarch64-apple-ios x86_64-apple-ios; do
                own_code "$target"
            done
        fi
        ;;
    native)
        run cargo check --workspace --lib
        ;;
    native-test)
        export RTCI_EXPECT_HOST_MULTICAST="${RTCI_EXPECT_HOST_MULTICAST:-linux}"
        run cargo check --workspace --lib
        run cargo test --workspace --no-fail-fast --lib --bins
        run cargo test --workspace --doc
        ;;
    *)
        awk 'NR==1{next} /^#/{sub(/^# ?/,""); print; next} {exit}' "$0"
        exit 2
        ;;
esac
