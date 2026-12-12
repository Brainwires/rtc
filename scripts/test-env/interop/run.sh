#!/usr/bin/env bash
# Browser interop stage (entry.sh calls it inside the test container): builds and starts
# examples/interop-peer (as interop-peer-video) in the "open-b" namespace (203.0.113.51), runs the Playwright suite in
# "open-a" (203.0.113.50) against it, and writes /artifacts/interop-matrix.md,
# interop-summary.json and interop-gate.txt (gate.mjs: a failure or an uncited n/a fails it).
# The "-mdns" projects run apart, with a second peer in "lan-b" (10.99.0.51) and the browsers
# in "lan-a" (10.99.0.50): mDNS resolves names on a link, and the Rust side believes an mDNS
# answer only from an on-link (private) sender, which the TEST-NET WAN is not.
# Then the non-browser peers (scripts/test-env/peers/<name>/): each is built offline from what
# the image holds and runs peers.spec.mjs as a Playwright project of its own, in "open-a" like
# the browsers (its mDNS cell in "lan-a").
# RTC_INTEROP_SHARD (default "chromium,firefox,webkit,peers,sfus") runs only those parts of the
# matrix, for CI's parallel jobs (test-env.yml): a browser with its "-mdns" project, "peers"
# every non-browser peer, and "sfus" the external SFU publish/subscribe servers (mediasoup,
# Janus VideoRoom, LiveKit). The gate then asks only those parts to have run; CI's interop-gate
# job merges the shards' interop-results.json (merge.mjs) and gates the whole matrix.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
A=${RTC_TESTENV_ARTIFACTS_DIR:-/artifacts}
export RTC_INTEROP_PEERS_DIR=$(cd "$HERE/../peers" && pwd)
export RTC_INTEROP_PEER_BIN=/run/rtc-env/peers

BROWSERS=()
RUN_PEERS=0
RUN_SFUS=0
IFS=, read -r -a SHARD_PARTS <<< "${RTC_INTEROP_SHARD:-chromium,firefox,webkit,peers,sfus}"
for part in "${SHARD_PARTS[@]}"; do
  case "$part" in
    chromium|firefox|webkit) BROWSERS+=("$part") ;;
    peers) RUN_PEERS=1 ;;
    sfus) RUN_SFUS=1 ;;
    *) echo "unknown RTC_INTEROP_SHARD part: $part (expected chromium, firefox, webkit, peers or sfus)"; exit 1 ;;
  esac
done
if [ ${#BROWSERS[@]} -eq 0 ] && [ $RUN_PEERS = 0 ] && [ $RUN_SFUS = 0 ]; then echo "RTC_INTEROP_SHARD names nothing to run"; exit 1; fi
echo "interop parts: ${BROWSERS[*]}$([ $RUN_PEERS = 1 ] && echo ' peers')$([ $RUN_SFUS = 1 ] && echo ' sfus')"
# A part this run leaves out must not bring an earlier run's results into the report.
rm -f "$A/interop-results-wan.json" "$A/interop-results-mdns.json" "$A/interop-results-peers.json" "$A/interop-results-sfus.json"

TARGET_DIR=${CARGO_TARGET_DIR:-/src/target}
TARGET_DEBUG="$TARGET_DIR/debug"
PEER="$TARGET_DEBUG/interop-peer-video"
export RTC_INTEROP_SFU_BIN="$TARGET_DEBUG/sfu"
export RTC_INTEROP_WHIP_CLIENT_BIN="$TARGET_DEBUG/examples/whip-client"
export RTC_INTEROP_SFU_CLIENT_BIN="$TARGET_DEBUG/examples/sfu-interop-client"
REPO_ROOT=$(cd "$HERE/../../.." && pwd)

: > "$A/interop-build.log"
if [ ${#BROWSERS[@]} -gt 0 ] || [ $RUN_PEERS = 1 ]; then
  # examples/interop-peer built by the rtci-video-interop package with its `pipeline` feature: the
  # same peer plus the video pipeline scenario (the browser's video through rtci-video and its
  # pure-Rust codecs), which the `rtci` crate's own build of the example leaves out (rtc does not
  # depend on rtci-video).
  cargo build -p rtci-video-interop --features pipeline --bin interop-peer-video >> "$A/interop-build.log" 2>&1 \
    || { echo "interop-peer-video build failed"; tail -30 "$A/interop-build.log"; exit 1; }
fi
if [ ${#BROWSERS[@]} -gt 0 ]; then
  cargo build -p rtci-sfu-example --bin sfu >> "$A/interop-build.log" 2>&1 \
    && cargo build -p rtci-whip --example whip-client >> "$A/interop-build.log" 2>&1 \
    || { echo "sfu/whip binaries build failed"; tail -30 "$A/interop-build.log"; exit 1; }
fi
if [ $RUN_SFUS = 1 ]; then
  cargo build --example sfu-interop-client >> "$A/interop-build.log" 2>&1 \
    || { echo "sfu-interop-client build failed"; tail -30 "$A/interop-build.log"; exit 1; }
fi

C_PEER_PID=""
PEER_PID=""
MDNS_PEER_PID=""
PULSE_STARTED=0
cleanup_interop() {
  [ -n "$PEER_PID" ] && kill "$PEER_PID" 2>/dev/null || true
  [ -n "$MDNS_PEER_PID" ] && kill "$MDNS_PEER_PID" 2>/dev/null || true
  [ -n "$C_PEER_PID" ] && kill "$C_PEER_PID" 2>/dev/null || true
  [ -n "$PEER_PID$MDNS_PEER_PID$C_PEER_PID" ] && wait $PEER_PID $MDNS_PEER_PID $C_PEER_PID 2>/dev/null || true
  if [ "$PULSE_STARTED" = 1 ]; then
    PULSE_RUNTIME_PATH=/run/rtc-env/pulse pulseaudio --kill 2>/dev/null || true
  fi
}
trap cleanup_interop EXIT

if [ ${#BROWSERS[@]} -gt 0 ]; then
  cargo build -p rtci-c > "$A/c-api-build.log" 2>&1 || { echo "rtci-c build failed"; tail -30 "$A/c-api-build.log"; exit 1; }
  C_PEER="$TARGET_DEBUG/c-browser-peer"
  cc -std=c11 -Wall -Wextra -Werror \
    -I"$REPO_ROOT/rtci-c/include" \
    "$REPO_ROOT/rtci-c/examples/c_browser_peer.c" \
    -L"$TARGET_DEBUG" -lrtci_c -Wl,-rpath,"$TARGET_DEBUG" \
    -o "$C_PEER" >> "$A/c-api-build.log" 2>&1 || { echo "c_browser_peer compile failed"; tail -30 "$A/c-api-build.log"; exit 1; }
  ip netns exec open-b "$C_PEER" --listen 203.0.113.51:8081 --ice-ip 203.0.113.51 > "$A/c-browser-peer.log" 2>&1 &
  C_PEER_PID=$!
fi

if [ ${#BROWSERS[@]} -gt 0 ] || [ $RUN_PEERS = 1 ]; then
  ip netns exec open-b "$PEER" --listen 203.0.113.51:8080 --ice-ip 203.0.113.51 \
    --media-dir "${RTC_TESTENV_MEDIA:-/run/rtc-env/media}" > "$A/interop-peer.log" 2>&1 &
  PEER_PID=$!
  # The mDNS peer logs every mDNS packet it parses and each answer it takes or refuses.
  RUST_LOG=${RTC_INTEROP_MDNS_LOG:-error,rtci_mdns=trace,rtci_ice::agent=debug} \
    ip netns exec lan-b "$PEER" --listen 10.99.0.51:8080 --ice-ip 10.99.0.51 \
    --media-dir "${RTC_TESTENV_MEDIA:-/run/rtc-env/media}" > "$A/interop-peer-mdns.log" 2>&1 &
  MDNS_PEER_PID=$!
  for _ in $(seq 1 50); do
    if ip netns exec open-b ss -ltn | grep -q '203.0.113.51:8080' \
      && ip netns exec lan-b ss -ltn | grep -q '10.99.0.51:8080' \
      && { [ -z "$C_PEER_PID" ] || ip netns exec open-b ss -ltn | grep -q '203.0.113.51:8081'; }; then
      break
    fi
    sleep 0.2
  done
fi

# Per-session traffic shaping bands on open-a and open-b's WAN interfaces that no packet takes
# unless a test adds a tc filter for its own session (common.mjs):
#   bands 1-3: default priomap
#   open-a 1:4 -> 40: netem delay 20ms loss 5% (NACK/RTX & ULPFEC cells)
#   open-a 1:5 -> 50: netem delay 60ms 50ms loss 5% (~100 ms jitter spread + 5% loss, NetEQ cell)
#   open-a 1:6 -> 60: netem delay 30ms 10ms (steady jitter trace for Chromium-vs-rtci comparison)
#   open-b 1:4 -> 40: netem delay 20ms loss 5% (impairFromRust / peers.mjs "to-peer")
#   open-b 1:5 -> 50: tbf rate 180kbit burst 16kb latency 100ms (low-BW SFU subscriber cap)
#   open-b 1:6 -> 60: netem delay 30ms 10ms (steady jitter trace)
ip netns exec open-a tc qdisc del dev eth0 root 2>/dev/null || true
ip netns exec open-a tc qdisc add dev eth0 root handle 1: prio bands 6 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1 \
  && ip netns exec open-a tc qdisc add dev eth0 parent 1:4 handle 40: netem delay 20ms loss 5% \
  && ip netns exec open-a tc qdisc add dev eth0 parent 1:5 handle 50: netem delay 60ms 50ms loss 5% \
  && ip netns exec open-a tc qdisc add dev eth0 parent 1:6 handle 60: netem delay 30ms 10ms \
  || { echo "tc setup for the loss/jitter tests failed (open-a)"; exit 1; }
ip netns exec open-b tc qdisc del dev eth0 root 2>/dev/null || true
ip netns exec open-b tc qdisc add dev eth0 root handle 1: prio bands 6 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1 \
  && ip netns exec open-b tc qdisc add dev eth0 parent 1:4 handle 40: netem delay 20ms loss 5% \
  && ip netns exec open-b tc qdisc add dev eth0 parent 1:5 handle 50: tbf rate 180kbit burst 16kb latency 100ms \
  && ip netns exec open-b tc qdisc add dev eth0 parent 1:6 handle 60: netem delay 30ms 10ms \
  || { echo "tc setup for the impairment tests failed (open-b)"; exit 1; }

# The runner and its node_modules live in the image; the specs come from the checkout.
cp "$HERE"/*.mjs "$HERE"/peer.js /opt/interop/
cd /opt/interop
rc=0
if [ ${#BROWSERS[@]} -gt 0 ]; then
  WAN_PROJECTS=() MDNS_PROJECTS=()
  for b in "${BROWSERS[@]}"; do WAN_PROJECTS+=(--project "$b"); MDNS_PROJECTS+=(--project "$b-mdns"); done
  RTC_INTEROP_WS=ws://203.0.113.51:8080 RTC_INTEROP_C_HTTP=http://203.0.113.51:8081 \
    RTC_INTEROP_JSON="$A/interop-results-wan.json" \
    RTC_INTEROP_SDP_DIR="$A/browser-sdp" \
    ip netns exec open-a npx playwright test --config playwright.config.mjs \
    "${WAN_PROJECTS[@]}" "$@" || rc=1
  # Every mDNS packet on the LAN while the mDNS projects run, seen from the Rust peer's host.
  ip netns exec lan-b tcpdump -i eth0 -n -vvv -l udp port 5353 > "$A/mdns-lan-b.txt" 2>&1 &
  TCPDUMP_PID=$!
  RTC_INTEROP_WS=ws://10.99.0.51:8080 RTC_INTEROP_BROWSER_IP=10.99.0.50 \
    RTC_INTEROP_JSON="$A/interop-results-mdns.json" \
    RTC_INTEROP_SDP_DIR="$A/browser-sdp" \
    ip netns exec lan-a npx playwright test --config playwright.config.mjs \
    "${MDNS_PROJECTS[@]}" "$@" || rc=1
  kill "$TCPDUMP_PID" 2>/dev/null; wait "$TCPDUMP_PID" 2>/dev/null
fi
# The non-browser peers. A peer whose build fails still runs its project: every cell then fails
# (its program is missing), so the gate reports it rather than leaving the column out.
PEERS=()
mkdir -p "$RTC_INTEROP_PEER_BIN"
for d in "$RTC_INTEROP_PEERS_DIR"/*/; do
  [ $RUN_PEERS = 1 ] || break
  [ -f "$d/peer.json" ] || continue
  name=$(basename "$d")
  PEERS+=("$name")
  if bash "$d/build.sh" "$RTC_INTEROP_PEER_BIN" > "$A/peer-build-$name.log" 2>&1; then
    echo "peer $name built"
  else
    echo "peer $name: build failed (peer-build-$name.log)"; tail -30 "$A/peer-build-$name.log"; rc=1
  fi
done
export RTC_INTEROP_PEERS=$(IFS=,; echo "${PEERS[*]}")
if [ ${#PEERS[@]} -gt 0 ]; then
  # Headless PulseAudio null sink so native libwebrtc's Linux AudioDeviceModule initializes
  # cleanly across network namespaces (Unix socket path crosses netns boundaries).
  if command -v pulseaudio >/dev/null 2>&1; then
    mkdir -p /run/rtc-env/pulse
    if PULSE_RUNTIME_PATH=/run/rtc-env/pulse pulseaudio --system=false --daemonize=yes \
      --disallow-exit --exit-idle-time=-1 --disallow-module-loading=0 \
      --load="module-null-sink sink_name=null" \
      --load="module-native-protocol-unix socket=/run/rtc-env/pulse/native auth-anonymous=1" \
      > "$A/pulseaudio.log" 2>&1; then
      export PULSE_SERVER=unix:/run/rtc-env/pulse/native
      PULSE_STARTED=1
    fi
  fi
  PROJECTS=()
  for p in "${PEERS[@]}"; do PROJECTS+=(--project "$p"); done
  RTC_INTEROP_WS=ws://203.0.113.51:8080 RTC_INTEROP_MDNS_WS=ws://10.99.0.51:8080 \
    RTC_INTEROP_JSON="$A/interop-results-peers.json" \
    ip netns exec open-a npx playwright test --config playwright.config.mjs "${PROJECTS[@]}" "$@" || rc=1
fi
SFUS=()
if [ $RUN_SFUS = 1 ]; then
  SFUS=(mediasoup janus livekit)
  cp "$HERE"/../sfu/*.mjs /opt/sfu/
  SFU_PROJECTS=()
  for s in "${SFUS[@]}"; do SFU_PROJECTS+=(--project "$s"); done
  RTC_INTEROP_JSON="$A/interop-results-sfus.json" \
    ip netns exec open-a npx playwright test --config playwright.config.mjs "${SFU_PROJECTS[@]}" "$@" || rc=1
fi
# One report for the matrix: all runs' suites.
node /opt/interop/merge.mjs "$A/interop-results.json" "$A/interop-results-wan.json" "$A/interop-results-mdns.json" \
  "$A/interop-results-peers.json" "$A/interop-results-sfus.json" || rc=1
node /opt/interop/matrix.mjs "$A/interop-results.json" "$A/interop-summary.json" > "$A/interop-matrix.md" || rc=1
cat "$A/interop-matrix.md"
# C3: every cell a pass or a cited n/a (na-browser / na-env / na-peer), every browser, peer
# and external SFU this run's parts name present.
RTC_INTEROP_BROWSERS=$(IFS=,; echo "${BROWSERS[*]}")
RTC_INTEROP_SFUS=$(IFS=,; echo "${SFUS[*]}")
export RTC_INTEROP_BROWSERS RTC_INTEROP_SFUS
node /opt/interop/gate.mjs "$A/interop-summary.json" > "$A/interop-gate.txt" 2>&1 || rc=1
cat "$A/interop-gate.txt"
exit $rc
