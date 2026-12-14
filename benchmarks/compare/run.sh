#!/usr/bin/env bash
# The comparison harness in one command (benchmarks/compare/README.md).
#
#   run.sh build [stack ...]          build the drivers into build/bin (all six by default;
#                                     building rtci also installs bench-rtci-perf and
#                                     bench-rtci-direct wrappers with zero extra compile time)
#   run.sh run [harness.py options]   run the matrix (harness.py --help), then write results.md
#   run.sh all [harness.py options]   both, for the stacks named by --stacks (all by default)
#
# Needs: a Rust toolchain (stable), Go (the version pion/go.mod names), CMake, a C/C++ compiler
# and OpenSSL headers (libdatachannel), Python 3.11+. Linux for the memory figures (they read
# /proc) and for the wan profile (tc-netem via netem.sh). Results: results/<UTC stamp>/results.json
# and results.md, or --out.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
BIN="$HERE/build/bin"
ALL_STACKS=(rtci str0m webrtc-rs rustrtc pion libdatachannel)
JOBS=${CARGO_BUILD_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu)}
RTCI_BUILT=0

write_rtci_wrappers() {
	cat >"$BIN/bench-rtci-perf" <<'EOF'
#!/usr/bin/env bash
exec "$(dirname "$0")/bench-rtci" --profile performance "$@"
EOF
	chmod +x "$BIN/bench-rtci-perf"

	cat >"$BIN/bench-rtci-direct" <<'EOF'
#!/usr/bin/env bash
exec "$(dirname "$0")/bench-rtci" --direct-api "$@"
EOF
	chmod +x "$BIN/bench-rtci-direct"
}

ensure_rtci() {
	if [ "$RTCI_BUILT" -eq 0 ]; then
		echo "== building bench-rtci" >&2
		# The tree this script sits in, by path; its revision goes into the results.
		RTCI_BENCH_REV=$(git -C "$HERE" describe --always --dirty --tags) \
			cargo build --release --manifest-path "$HERE/rtci/Cargo.toml"
		cp "$HERE/rtci/target/release/bench-rtci" "$BIN/"
		write_rtci_wrappers
		RTCI_BUILT=1
	fi
}

build_one() {
	local stack=$1
	case "$stack" in
	rtci | rtci-perf | rtci-direct)
		ensure_rtci
		;;
	str0m | webrtc-rs | rustrtc)
		echo "== building bench-$stack" >&2
		# Pinned by Cargo.toml (=version) and the committed Cargo.lock.
		cargo build --release --locked --manifest-path "$HERE/$stack/Cargo.toml"
		cp "$HERE/$stack/target/release/bench-$stack" "$BIN/"
		;;
	pion)
		echo "== building bench-$stack" >&2
		(cd "$HERE/pion" && GOFLAGS=-mod=readonly go build -trimpath -o "$BIN/bench-pion" .)
		;;
	libdatachannel)
		echo "== building bench-$stack" >&2
		cmake -S "$HERE/libdatachannel" -B "$HERE/build/libdatachannel" -DCMAKE_BUILD_TYPE=Release >&2
		cmake --build "$HERE/build/libdatachannel" --parallel "$JOBS" >&2
		cp "$HERE/build/libdatachannel/bench-libdatachannel" "$BIN/"
		;;
	*)
		echo "unknown stack $stack (one of ${ALL_STACKS[*]} rtci-perf rtci-direct)" >&2
		return 2
		;;
	esac
}

build() {
	mkdir -p "$BIN"
	local stacks=("$@")
	[ ${#stacks[@]} -gt 0 ] || stacks=("${ALL_STACKS[@]}")
	for s in "${stacks[@]}"; do
		build_one "$s"
	done
}

run() {
	local out=""
	local args=("$@")
	for ((i = 0; i < ${#args[@]}; i++)); do
		[ "${args[$i]}" = "--out" ] && out=${args[$((i + 1))]}
	done
	if [ -z "$out" ]; then
		out="$HERE/results/$(date -u +%Y%m%dT%H%M%SZ)"
		args+=(--out "$out")
	fi
	python3 "$HERE/harness.py" --bin-dir "$BIN" "${args[@]}"
	python3 "$HERE/report.py" "$out/results.json" --out "$out/results.md"
	echo "$out/results.md"
}

# The stacks named by --stacks a,b (all by default).
stacks_of() {
	local list
	list=$(printf '%s\n' "$@" | awk 'prev == "--stacks" { print; exit } { prev = $0 }')
	if [ -n "$list" ]; then
		tr ',' ' ' <<<"$list"
	else
		echo "${ALL_STACKS[*]}"
	fi
}

cmd=${1:-}
shift || true
case "$cmd" in
build) build "$@" ;;
run) run "$@" ;;
all)
	# shellcheck disable=SC2046
	build $(stacks_of "$@")
	run "$@"
	;;
*)
	sed -n '2,14p' "$0"
	exit 2
	;;
esac
