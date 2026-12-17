#!/usr/bin/env bash
# Multi-core Linux benchmark harness for `rtci-turn-ebpf` (XDP / TC vs userspace TURN relay).
#
# Comparable to STUNner's published TURN eBPF benchmark methodology:
#   - Frame sizes: 64 B and 1024 B L2 Ethernet frames (client -> TURN leg, excluding FCS)
#   - Allocation sweeps: 1, 2, 4, 8, 16, 32, 64, 128 concurrent RFC 8656 allocations
#   - Modes: userspace (`--offload none`), tc (`--offload tc`), xdp (`--offload xdp` / `xdp-generic`)
#   - Metrics: Relayed Mpps, Wire Gbit/s, Busy logical CPUs (from 1 Hz `/proc/stat` including
#     softirq), `turn-server` process CPUs, Mpps / busy CPU, loss %, and kernel `OFFLOAD_STATS`
#
# Supports two topologies:
#   1. Multi-queue veth + 3 Linux network namespaces (default; zero external hardware needed)
#   2. Real NIC(s) via `--iface <dev>` (repeatable; e.g. `--iface eth0 --iface eth1`)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Defaults
MODES="userspace,tc,xdp"
FRAMES="64,1024"
ALLOCATIONS="1,2,4,8,16,32,64,128"
DURATION="5"
WARMUP_MS="300"
DRAIN_MS="60"
TRAFFIC_MODE="echo"
BATCH_SIZE="32"
WINDOW="0"
XDP_MODE="auto"
THREADS=""
QUEUES=""
RELAY_CPUS=""
SERVER_IP="10.110.1.1"
SERVER_PORT="3478"
RELAY_IP="10.110.2.1"
CLIENT_IP="10.110.1.2"
PEER_IP="10.110.2.2"
PEER_PORT="45555"
PEER_PORTS="1"
USERNAME="bench"
PASSWORD="secret"
REALM="test"
TURN_BIN="${ROOT_DIR}/target/release/examples/turn-server"
BENCH_BIN="${ROOT_DIR}/target/release/examples/ebpf_bench"
BPF_OBJ="${ROOT_DIR}/rtci-turn-ebpf/bpf/turn_offload.o"
NO_BUILD=0
VERIFY_INTEGRITY=1
JSON_OUT=""
MD_OUT=""
IFACES=()

NS_CLIENT="rtci_ebpf_client"
NS_TURN="rtci_ebpf_turn"
NS_PEER="rtci_ebpf_peer"

usage() {
    cat <<'EOF'
Usage: sudo bench/run-turn-ebpf-bench.sh [options]

Sweep options:
  --modes <csv>           Offload modes (default: userspace,tc,xdp)
  --frames <csv>          L2 Ethernet frame sizes in bytes (default: 64,1024)
  --allocations <csv>     Concurrent TURN allocations (default: 1,2,4,8,16,32,64,128)
  --quick                 Shortcut: --allocations 1,4,16,64,128 --duration 2
  --ci                    Shortcut: --allocations 1,4,16,64,128 --duration 3
  --duration <secs>       Steady-state duration per cell in seconds (default: 5)
  --warmup-ms <ms>        Warmup sleep after ChannelBind + warmup pkt (default: 300)
  --mode <echo|sink>      Bidirectional echo (default) or 1-way sink saturation
  --batch-size <n>        sendmmsg/recvmmsg batch size (default: 32)
  --window <n>            Max in-flight packets per allocation in echo mode (0 = saturation)
  --threads <n>           Client/peer worker threads (default: nproc)
  --queues <n>            Multi-queue veth TX/RX queues (default: min(nproc, 16))
  --xdp-mode <mode>       auto (native on NIC, generic on veth), native, or generic
  --relay-cpus <csv>      Pin turn-server & sample /proc/stat on these CPU IDs (e.g. 0,1,2,3)
  --no-verify             Skip byte-for-byte integrity check before steady-state burst

Real-NIC options (skips netns/veth creation when --iface is supplied):
  --iface <dev>           Attach eBPF to real NIC (repeatable for 2-NIC topology)
  --server-ip <ip>        TURN listening IPv4 (default: 10.110.1.1)
  --server-port <port>    TURN listening UDP port (default: 3478)
  --relay-ip <ip>         TURN relay IPv4 (default: 10.110.2.1)
  --client-ip <ip>        Client bind IPv4 (default: 10.110.1.2)
  --peer-ip <ip>          Peer bind IPv4 (default: 10.110.2.2)
  --peer-port <port>      Peer base UDP port (default: 45555)
  --peer-ports <n>        Number of consecutive peer UDP ports (default: 1)

Build & output options:
  --turn-bin <path>       Path to compiled `turn-server` binary
  --bench-bin <path>      Path to compiled `ebpf_bench` binary
  --bpf-obj <path>        Path to compiled `turn_offload.o` BPF ELF
  --no-build              Skip cargo/clang builds
  --json <path>           Write structured JSON report to <path>
  --md <path>             Write Markdown report to <path>
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --modes) MODES="$2"; shift 2 ;;
        --frames) FRAMES="$2"; shift 2 ;;
        --allocations) ALLOCATIONS="$2"; shift 2 ;;
        --quick) ALLOCATIONS="1,4,16,64,128"; DURATION="2"; shift ;;
        --ci) ALLOCATIONS="1,4,16,64,128"; DURATION="3"; shift ;;
        --duration) DURATION="$2"; shift 2 ;;
        --warmup-ms) WARMUP_MS="$2"; shift 2 ;;
        --drain-ms) DRAIN_MS="$2"; shift 2 ;;
        --mode) TRAFFIC_MODE="$2"; shift 2 ;;
        --batch-size) BATCH_SIZE="$2"; shift 2 ;;
        --window) WINDOW="$2"; shift 2 ;;
        --threads) THREADS="$2"; shift 2 ;;
        --queues) QUEUES="$2"; shift 2 ;;
        --xdp-mode) XDP_MODE="$2"; shift 2 ;;
        --relay-cpus) RELAY_CPUS="$2"; shift 2 ;;
        --no-verify) VERIFY_INTEGRITY=0; shift ;;
        --iface) IFACES+=("$2"); shift 2 ;;
        --server-ip) SERVER_IP="$2"; shift 2 ;;
        --server-port) SERVER_PORT="$2"; shift 2 ;;
        --relay-ip) RELAY_IP="$2"; shift 2 ;;
        --client-ip) CLIENT_IP="$2"; shift 2 ;;
        --peer-ip) PEER_IP="$2"; shift 2 ;;
        --peer-port) PEER_PORT="$2"; shift 2 ;;
        --peer-ports) PEER_PORTS="$2"; shift 2 ;;
        --turn-bin) TURN_BIN="$2"; shift 2 ;;
        --bench-bin) BENCH_BIN="$2"; shift 2 ;;
        --bpf-obj) BPF_OBJ="$2"; shift 2 ;;
        --no-build) NO_BUILD=1; shift ;;
        --json) JSON_OUT="$2"; shift 2 ;;
        --md) MD_OUT="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "error: bench/run-turn-ebpf-bench.sh requires Linux (found $(uname -s))" >&2
    exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "error: this script must run as root (sudo) to configure netns/RPS and attach eBPF" >&2
    exit 2
fi

for req in ip python3; do
    if ! command -v "$req" >/dev/null 2>&1; then
        echo "error: required command not found on PATH: $req" >&2
        exit 2
    fi
done

NPROC="$(nproc)"
if [[ -z "$THREADS" ]]; then
    THREADS="$NPROC"
fi
if [[ -z "$QUEUES" ]]; then
    if (( NPROC > 16 )); then
        QUEUES=16
    else
        QUEUES="$NPROC"
    fi
fi

USE_NETNS=1
if (( ${#IFACES[@]} > 0 )); then
    USE_NETNS=0
fi

ulimit -n 65536 2>/dev/null || true

# ---------------------------------------------------------------------------
# Build artifacts if needed
# ---------------------------------------------------------------------------

if (( NO_BUILD == 0 )); then
    if [[ ! -f "$BPF_OBJ" ]]; then
        echo "==> Compiling BPF object: $BPF_OBJ"
        clang -target bpf -O2 -g -Wall -Werror -Wframe-larger-than=448 \
            -I"/usr/include/$(uname -m)-linux-gnu" \
            -c "${ROOT_DIR}/rtci-turn-ebpf/bpf/turn_offload.c" \
            -o "$BPF_OBJ"
    fi
    if [[ ! -x "$TURN_BIN" ]]; then
        echo "==> Building release turn-server"
        (cd "$ROOT_DIR" && CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo build --release --example turn-server)
    fi
    if [[ ! -x "$BENCH_BIN" ]]; then
        echo "==> Building release ebpf_bench"
        (cd "$ROOT_DIR" && CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo build --release -p rtci-turn-ebpf --example ebpf_bench)
    fi
fi

for path in "$TURN_BIN" "$BENCH_BIN" "$BPF_OBJ"; do
    if [[ ! -e "$path" ]]; then
        echo "error: missing required artifact: $path" >&2
        exit 1
    fi
done

WORK_DIR="$(mktemp -d -t rtci-turn-ebpf-bench.XXXXXX)"
CELLS_JSONL="${WORK_DIR}/cells.jsonl"
: > "$CELLS_JSONL"

TURN_PID=""
PEER_PID=""
SAMPLER_PID=""

cleanup_procs() {
    for pid_var in "$SAMPLER_PID" "$PEER_PID" "$TURN_PID"; do
        if [[ -n "$pid_var" ]] && kill -0 "$pid_var" 2>/dev/null; then
            kill "$pid_var" 2>/dev/null || true
            wait "$pid_var" 2>/dev/null || true
        fi
    done
    SAMPLER_PID=""
    PEER_PID=""
    TURN_PID=""
}

cleanup_netns() {
    if (( USE_NETNS == 1 )); then
        for ns in "$NS_CLIENT" "$NS_TURN" "$NS_PEER"; do
            ip netns del "$ns" 2>/dev/null || true
        done
    fi
}

cleanup_all() {
    cleanup_procs
    cleanup_netns
    rm -rf "$WORK_DIR"
}
trap cleanup_all EXIT

# ---------------------------------------------------------------------------
# Multi-queue veth + 3-netns setup (when --iface is not provided)
# ---------------------------------------------------------------------------

configure_rps_mask() {
    local ns="$1"
    local dev="$2"
    local cpu_mask
    cpu_mask="$(python3 -c '
import os
n = min(os.cpu_count() or 1, 64)
print(f"{(1 << n) - 1:x}")
')"
    ip netns exec "$ns" bash -c "
        for f in /sys/class/net/${dev}/queues/rx-*/rps_cpus; do
            [[ -w \"\$f\" ]] && echo '${cpu_mask}' > \"\$f\" || true
        done
    " 2>/dev/null || true
}

setup_netns() {
    echo "==> Setting up 3-netns multi-queue veth topology (${QUEUES} TX/RX queues)"
    cleanup_netns
    for ns in "$NS_CLIENT" "$NS_TURN" "$NS_PEER"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
        ip netns exec "$ns" sysctl -q -w net.core.rmem_max=16777216 2>/dev/null || true
        ip netns exec "$ns" sysctl -q -w net.core.wmem_max=16777216 2>/dev/null || true
        ip netns exec "$ns" sysctl -q -w net.core.netdev_max_backlog=16384 2>/dev/null || true
    done

    ip link add veth_c numtxqueues "$QUEUES" numrxqueues "$QUEUES" \
        type veth peer name veth_tc numtxqueues "$QUEUES" numrxqueues "$QUEUES"
    ip link set veth_c netns "$NS_CLIENT"
    ip link set veth_tc netns "$NS_TURN"

    ip link add veth_tp numtxqueues "$QUEUES" numrxqueues "$QUEUES" \
        type veth peer name veth_p numtxqueues "$QUEUES" numrxqueues "$QUEUES"
    ip link set veth_tp netns "$NS_TURN"
    ip link set veth_p netns "$NS_PEER"

    ip netns exec "$NS_CLIENT" ip addr add "${CLIENT_IP}/24" dev veth_c
    ip netns exec "$NS_CLIENT" ip link set veth_c up
    ip netns exec "$NS_CLIENT" ip route add default via "$SERVER_IP"

    ip netns exec "$NS_TURN" ip addr add "${SERVER_IP}/24" dev veth_tc
    ip netns exec "$NS_TURN" ip link set veth_tc up
    ip netns exec "$NS_TURN" ip addr add "${RELAY_IP}/24" dev veth_tp
    ip netns exec "$NS_TURN" ip link set veth_tp up
    ip netns exec "$NS_TURN" sysctl -q -w net.ipv4.ip_forward=1

    ip netns exec "$NS_PEER" ip addr add "${PEER_IP}/24" dev veth_p
    ip netns exec "$NS_PEER" ip link set veth_p up
    ip netns exec "$NS_PEER" ip route add default via "$RELAY_IP"

    if command -v ethtool >/dev/null 2>&1; then
        ip netns exec "$NS_CLIENT" ethtool -K veth_c tx off rx off >/dev/null 2>&1 || true
        ip netns exec "$NS_TURN" ethtool -K veth_tc tx off rx off >/dev/null 2>&1 || true
        ip netns exec "$NS_TURN" ethtool -K veth_tp tx off rx off >/dev/null 2>&1 || true
        ip netns exec "$NS_PEER" ethtool -K veth_p tx off rx off >/dev/null 2>&1 || true
    fi

    configure_rps_mask "$NS_TURN" veth_tc
    configure_rps_mask "$NS_TURN" veth_tp
    configure_rps_mask "$NS_CLIENT" veth_c
    configure_rps_mask "$NS_PEER" veth_p

    # Warm ARP / neighbor tables so bpf_fib_lookup resolves MACs immediately.
    ip netns exec "$NS_CLIENT" ping -c 1 -W 2 "$SERVER_IP" >/dev/null
    ip netns exec "$NS_PEER" ping -c 1 -W 2 "$RELAY_IP" >/dev/null
}

if (( USE_NETNS == 1 )); then
    setup_netns
fi

# ---------------------------------------------------------------------------
# Per-second /proc/stat CPU sampler (runs strictly during steady-state window)
# ---------------------------------------------------------------------------

CPU_SAMPLER_PY="${WORK_DIR}/cpu_sampler.py"
cat <<'PYEOF' > "$CPU_SAMPLER_PY"
import json
import os
import sys
import time
from pathlib import Path

steady_file = Path(sys.argv[1])
turn_pid = int(sys.argv[2])
relay_cpus_arg = sys.argv[3].strip()
out_file = Path(sys.argv[4])

clk_tck = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
total_logical_cpus = os.cpu_count() or 1
selected_cpus = (
    [int(x) for x in relay_cpus_arg.split(",") if x.strip()]
    if relay_cpus_arg
    else None
)
sampled_cpu_count = len(selected_cpus) if selected_cpus else total_logical_cpus


def read_proc_stat():
    lines = Path("/proc/stat").read_text().splitlines()
    if selected_cpus is None:
        parts = lines[0].split()[1:]
        vals = [int(x) for x in parts[:8]]
        while len(vals) < 8:
            vals.append(0)
        return vals
    acc = [0] * 8
    wanted = {f"cpu{c}" for c in selected_cpus}
    for line in lines[1:]:
        cols = line.split()
        if cols and cols[0] in wanted:
            vals = [int(x) for x in cols[1:9]]
            while len(vals) < 8:
                vals.append(0)
            for i in range(8):
                acc[i] += vals[i]
    return acc


def read_pid_cpu(pid: int) -> float:
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
        rparen = text.rfind(")")
        fields = text[rparen + 2 :].split()
        return (int(fields[11]) + int(fields[12])) / clk_tck
    except OSError:
        return 0.0


# Wait for ebpf_bench client to signal STEADY_START (creating steady_file).
wait_deadline = time.monotonic() + 30.0
while not steady_file.exists():
    if time.monotonic() > wait_deadline:
        out_file.write_text(json.dumps({"error": "steady_file_timeout"}) + "\n")
        sys.exit(0)
    time.sleep(0.02)

samples = []
prev_stat = read_proc_stat()
prev_pid_cpu = read_pid_cpu(turn_pid)
prev_t = time.monotonic()
t_start = prev_t
stat_start = list(prev_stat)
pid_start = prev_pid_cpu

while steady_file.exists():
    time.sleep(1.0)
    now_t = time.monotonic()
    dt = max(now_t - prev_t, 1e-6)
    cur_stat = read_proc_stat()
    cur_pid = read_pid_cpu(turn_pid)
    d = [max(cur_stat[i] - prev_stat[i], 0) for i in range(8)]
    total = sum(d)
    # fields: 0=user 1=nice 2=sys 3=idle 4=iowait 5=irq 6=softirq 7=steal
    busy = d[0] + d[1] + d[2] + d[5] + d[6] + d[7]
    if total > 0:
        samples.append(
            {
                "dt_s": round(dt, 4),
                "busy_cpus": (busy / total) * sampled_cpu_count,
                "softirq_cpus": (d[6] / total) * sampled_cpu_count,
                "irq_cpus": (d[5] / total) * sampled_cpu_count,
                "user_cpus": ((d[0] + d[1]) / total) * sampled_cpu_count,
                "sys_cpus": (d[2] / total) * sampled_cpu_count,
                "turn_proc_cpus": max(cur_pid - prev_pid_cpu, 0.0) / dt,
            }
        )
    prev_stat = cur_stat
    prev_pid_cpu = cur_pid
    prev_t = now_t

end_t = time.monotonic()
stat_end = read_proc_stat()
pid_end = read_pid_cpu(turn_pid)
wall = max(end_t - t_start, 1e-6)
d_all = [max(stat_end[i] - stat_start[i], 0) for i in range(8)]
tot_all = sum(d_all)
busy_all = d_all[0] + d_all[1] + d_all[2] + d_all[5] + d_all[6] + d_all[7]

result = {
    "sampled_cpu_count": sampled_cpu_count,
    "relay_cpus": selected_cpus,
    "wall_s": wall,
    "busy_cpus": (busy_all / tot_all) * sampled_cpu_count if tot_all > 0 else 0.0,
    "softirq_cpus": (d_all[6] / tot_all) * sampled_cpu_count if tot_all > 0 else 0.0,
    "irq_cpus": (d_all[5] / tot_all) * sampled_cpu_count if tot_all > 0 else 0.0,
    "user_cpus": ((d_all[0] + d_all[1]) / tot_all) * sampled_cpu_count if tot_all > 0 else 0.0,
    "sys_cpus": (d_all[2] / tot_all) * sampled_cpu_count if tot_all > 0 else 0.0,
    "turn_proc_cpus": max(pid_end - pid_start, 0.0) / wall,
    "samples_1hz": samples,
}
out_file.write_text(json.dumps(result) + "\n")
PYEOF

# ---------------------------------------------------------------------------
# Run one benchmark cell: (mode, frame_bytes, allocations)
# ---------------------------------------------------------------------------

resolve_offload_flag() {
    local mode="$1"
    case "$mode" in
        userspace|none) echo "none" ;;
        tc) echo "tc" ;;
        xdp)
            case "$XDP_MODE" in
                native) echo "xdp" ;;
                generic) echo "xdp-generic" ;;
                auto)
                    if (( USE_NETNS == 1 )); then
                        echo "xdp-generic"
                    else
                        echo "xdp"
                    fi
                    ;;
                *) echo "error: invalid --xdp-mode: $XDP_MODE" >&2; exit 2 ;;
            esac
            ;;
        xdp-generic|xdp-native|auto) echo "$mode" ;;
        *) echo "error: invalid mode: $mode" >&2; exit 2 ;;
    esac
}

run_cell() {
    local mode="$1"
    local frame_bytes="$2"
    local allocs="$3"
    local offload_flag
    offload_flag="$(resolve_offload_flag "$mode")"

    local cell_dir="${WORK_DIR}/cell_${mode}_${frame_bytes}_${allocs}"
    mkdir -p "$cell_dir"
    local turn_log="${cell_dir}/turn.log"
    local peer_log="${cell_dir}/peer.log"
    local peer_stats="${cell_dir}/peer_stats.json"
    local peer_stop="${cell_dir}/peer.stop"
    local client_out="${cell_dir}/client.json"
    local client_err="${cell_dir}/client.err"
    local steady_file="${cell_dir}/steady.active"
    local cpu_out="${cell_dir}/cpu.json"

    echo "==> Cell: mode=${mode} (engine=${offload_flag}) frame=${frame_bytes}B allocs=${allocs} duration=${DURATION}s (${TRAFFIC_MODE})"

    # 1. Start peer worker
    local peer_cmd=(
        "$BENCH_BIN" peer
        --bind-ip "$PEER_IP"
        --port "$PEER_PORT"
        --ports "$PEER_PORTS"
        --threads "$THREADS"
        --mode "$TRAFFIC_MODE"
        --batch-size "$BATCH_SIZE"
        --stop-file "$peer_stop"
        --stats-file "$peer_stats"
    )
    if (( USE_NETNS == 1 )); then
        peer_cmd+=(--netns "$NS_PEER")
    fi
    "${peer_cmd[@]}" >"$peer_log" 2>&1 &
    PEER_PID=$!

    local waited=0
    while ! grep -q '^READY ' "$peer_log" 2>/dev/null; do
        if ! kill -0 "$PEER_PID" 2>/dev/null; then
            echo "error: peer exited early:" >&2
            cat "$peer_log" >&2
            exit 1
        fi
        sleep 0.05
        waited=$((waited + 1))
        if (( waited > 100 )); then
            echo "error: peer failed to become ready" >&2
            exit 1
        fi
    done

    # 2. Start turn-server
    local turn_cmd=(
        "$TURN_BIN"
        --listening-ip "$SERVER_IP"
        --listening-port "$SERVER_PORT"
        --relay-ip "$RELAY_IP"
        --no-tcp
        --no-tls
        --realm "$REALM"
        --user "${USERNAME}:${PASSWORD}"
        --allowed-peer-ip "${PEER_IP}/32"
        --total-quota "$((allocs + 64))"
        --user-quota "$((allocs + 64))"
        --metrics-interval 60
    )
    if [[ "$offload_flag" != "none" ]]; then
        turn_cmd+=(--offload "$offload_flag" --offload-bpf "$BPF_OBJ")
        if (( USE_NETNS == 1 )); then
            turn_cmd+=(--offload-iface veth_tc --offload-iface veth_tp)
        else
            for dev in "${IFACES[@]}"; do
                turn_cmd+=(--offload-iface "$dev")
            done
        fi
    fi

    local launch_prefix=()
    if [[ -n "$RELAY_CPUS" ]] && command -v taskset >/dev/null 2>&1; then
        launch_prefix+=(taskset -c "$RELAY_CPUS")
    fi
    if (( USE_NETNS == 1 )); then
        "${launch_prefix[@]}" ip netns exec "$NS_TURN" "${turn_cmd[@]}" >"$turn_log" 2>&1 &
    else
        "${launch_prefix[@]}" "${turn_cmd[@]}" >"$turn_log" 2>&1 &
    fi
    TURN_PID=$!
    sleep 0.4
    if ! kill -0 "$TURN_PID" 2>/dev/null; then
        echo "error: turn-server (${mode}) exited early:" >&2
        cat "$turn_log" >&2
        exit 1
    fi

    # 3. Start 1 Hz /proc/stat CPU sampler waiting on steady_file
    python3 "$CPU_SAMPLER_PY" "$steady_file" "$TURN_PID" "$RELAY_CPUS" "$cpu_out" &
    SAMPLER_PID=$!

    # 4. Run multi-core client load generator
    local client_cmd=(
        "$BENCH_BIN" client
        --server "${SERVER_IP}:${SERVER_PORT}"
        --client-ip "$CLIENT_IP"
        --peer "${PEER_IP}:${PEER_PORT}"
        --peer-ports "$PEER_PORTS"
        --username "$USERNAME"
        --password "$PASSWORD"
        --realm "$REALM"
        --allocations "$allocs"
        --threads "$THREADS"
        --frame-bytes "$frame_bytes"
        --duration "$DURATION"
        --warmup-ms "$WARMUP_MS"
        --drain-ms "$DRAIN_MS"
        --batch-size "$BATCH_SIZE"
        --window "$WINDOW"
        --mode "$TRAFFIC_MODE"
        --steady-file "$steady_file"
    )
    if (( VERIFY_INTEGRITY == 1 )); then
        client_cmd+=(--verify-integrity)
    fi
    if (( USE_NETNS == 1 )); then
        client_cmd+=(--netns "$NS_CLIENT")
    fi

    if ! "${client_cmd[@]}" >"$client_out" 2>"$client_err"; then
        echo "error: ebpf_bench client failed in mode=${mode} frame=${frame_bytes} allocs=${allocs}" >&2
        cat "$client_err" >&2
        cat "$turn_log" >&2
        exit 1
    fi

    # 5. Finish CPU sampler, stop peer & turn-server cleanly so shutdown stats flush
    wait "$SAMPLER_PID" || true
    SAMPLER_PID=""

    : > "$peer_stop"
    wait "$PEER_PID" || true
    PEER_PID=""

    kill -TERM "$TURN_PID" 2>/dev/null || true
    wait "$TURN_PID" 2>/dev/null || true
    TURN_PID=""

    # 6. Combine cell metrics and verify offload stats
    python3 - "$mode" "$offload_flag" "$frame_bytes" "$allocs" "$TRAFFIC_MODE" \
        "$client_out" "$peer_stats" "$cpu_out" "$turn_log" "$CELLS_JSONL" <<'PYEOF'
import json
import re
import sys
from pathlib import Path

(
    mode,
    offload_flag,
    frame_bytes_s,
    allocs_s,
    traffic_mode,
    client_path,
    peer_path,
    cpu_path,
    turn_log_path,
    out_jsonl,
) = sys.argv[1:11]

frame_bytes = int(frame_bytes_s)
allocs = int(allocs_s)
client = json.loads(Path(client_path).read_text().strip().splitlines()[-1])
peer = json.loads(Path(peer_path).read_text().strip()) if Path(peer_path).exists() else {}
cpu = json.loads(Path(cpu_path).read_text().strip()) if Path(cpu_path).exists() else {}
turn_log = Path(turn_log_path).read_text() if Path(turn_log_path).exists() else ""

matches = re.findall(
    r"ebpf offload \([^)]+\): c2p (\d+) packets / (\d+) bytes, "
    r"p2c (\d+) packets / (\d+) bytes; "
    r"pass\(control (\d+), miss (\d+), expired (\d+), fib (\d+)\); "
    r"drop\(malformed (\d+)\)",
    turn_log,
)
offload_stats = None
if matches:
    m = matches[-1]
    offload_stats = {
        "c2p_packets": int(m[0]),
        "c2p_bytes": int(m[1]),
        "p2c_packets": int(m[2]),
        "p2c_bytes": int(m[3]),
        "pass_control": int(m[4]),
        "pass_miss": int(m[5]),
        "pass_expired": int(m[6]),
        "pass_fib": int(m[7]),
        "drop_malformed": int(m[8]),
    }

duration_s = max(float(client.get("duration_s", 1.0)), 1e-6)
payload_bytes = int(client["payload_bytes"])
client_wire_bytes = int(client["frame_bytes"])
peer_wire_bytes = client_wire_bytes - 4

if traffic_mode == "sink" and peer.get("packets_rx", 0) > 0:
    # True relayed count in sink mode is what actually reached the peer.
    relayed_packets = int(peer["packets_rx"])
    tx_packets = int(client["tx_packets"])
    loss_pct = (
        max(tx_packets - relayed_packets, 0) * 100.0 / tx_packets
        if tx_packets > 0
        else 0.0
    )
    wire_gbps = (relayed_packets * client_wire_bytes * 8.0) / duration_s / 1e9
    payload_gbps = (relayed_packets * payload_bytes * 8.0) / duration_s / 1e9
    relayed_mpps = relayed_packets / duration_s / 1e6
else:
    relayed_packets = int(client["relayed_packets"])
    relayed_mpps = float(client["relayed_mpps"])
    wire_gbps = float(client["wire_gbps"])
    payload_gbps = float(client["payload_gbps"])
    loss_pct = float(client["loss_pct"])

busy_cpus = float(cpu.get("busy_cpus", 0.0))
softirq_cpus = float(cpu.get("softirq_cpus", 0.0))
turn_proc_cpus = float(cpu.get("turn_proc_cpus", 0.0))
mpps_per_busy_cpu = relayed_mpps / busy_cpus if busy_cpus > 1e-6 else 0.0

if offload_flag != "none":
    if offload_stats is None:
        raise SystemExit(f"error: mode={mode} missing ebpf offload stats in turn-server log")
    if offload_stats["c2p_packets"] == 0:
        raise SystemExit(f"error: mode={mode} recorded 0 kernel c2p packets: {offload_stats}")
    if traffic_mode == "echo" and offload_stats["p2c_packets"] == 0:
        raise SystemExit(f"error: mode={mode} recorded 0 kernel p2c packets: {offload_stats}")
    if offload_stats["drop_malformed"] != 0:
        raise SystemExit(f"error: mode={mode} recorded malformed drops: {offload_stats}")

record = {
    "mode": mode,
    "engine": offload_flag,
    "traffic_mode": traffic_mode,
    "frame_bytes": frame_bytes,
    "payload_bytes": payload_bytes,
    "allocations": allocs,
    "allocations_established": int(client["allocations_established"]),
    "threads": int(client["threads"]),
    "duration_s": duration_s,
    "setup_ms": float(client["setup_ms"]),
    "integrity_verified": bool(client["integrity_verified"]),
    "tx_packets": int(client["tx_packets"]),
    "rx_packets": int(client["rx_packets"]),
    "peer_rx_packets": int(peer.get("packets_rx", 0)),
    "relayed_packets": relayed_packets,
    "relayed_mpps": relayed_mpps,
    "wire_gbps": wire_gbps,
    "payload_gbps": payload_gbps,
    "loss_pct": loss_pct,
    "busy_cpus": busy_cpus,
    "softirq_cpus": softirq_cpus,
    "turn_proc_cpus": turn_proc_cpus,
    "mpps_per_busy_cpu": mpps_per_busy_cpu,
    "cpu_samples_1hz": cpu.get("samples_1hz", []),
    "offload_stats": offload_stats,
}

with Path(out_jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\n")

off_summary = (
    f"c2p={offload_stats['c2p_packets']} p2c={offload_stats['p2c_packets']} fib_pass={offload_stats['pass_fib']}"
    if offload_stats
    else "userspace"
)
print(
    f"    -> {relayed_mpps:.4f} Mpps | {wire_gbps:.3f} Gbit/s wire | "
    f"busy={busy_cpus:.2f} CPUs (softirq={softirq_cpus:.2f}, proc={turn_proc_cpus:.2f}) | "
    f"{mpps_per_busy_cpu:.4f} Mpps/CPU | loss={loss_pct:.2f}% | {off_summary}",
    flush=True,
)
PYEOF
}

# ---------------------------------------------------------------------------
# Execute full sweep
# ---------------------------------------------------------------------------

IFS=',' read -r -a FRAME_LIST <<< "$FRAMES"
IFS=',' read -r -a ALLOC_LIST <<< "$ALLOCATIONS"
IFS=',' read -r -a MODE_LIST <<< "$MODES"

for frame in "${FRAME_LIST[@]}"; do
    for alloc in "${ALLOC_LIST[@]}"; do
        for mode in "${MODE_LIST[@]}"; do
            run_cell "$mode" "$frame" "$alloc"
        done
    done
done

# ---------------------------------------------------------------------------
# Aggregate structured JSON + Markdown table
# ---------------------------------------------------------------------------

TOPOLOGY="netns-veth"
if (( USE_NETNS == 0 )); then
    TOPOLOGY="nic:${IFACES[*]}"
fi

python3 - "$CELLS_JSONL" "$JSON_OUT" "$MD_OUT" "$TOPOLOGY" "$TRAFFIC_MODE" \
    "$DURATION" "$QUEUES" "$THREADS" "$RELAY_CPUS" <<'PYEOF'
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

(
    cells_jsonl,
    json_out,
    md_out,
    topology,
    traffic_mode,
    duration_s,
    queues,
    threads,
    relay_cpus,
) = sys.argv[1:10]

cells = [
    json.loads(line)
    for line in Path(cells_jsonl).read_text(encoding="utf-8").splitlines()
    if line.strip()
]

cpu_model = platform.processor() or "unknown"
try:
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break
except OSError:
    pass

git_sha = "unknown"
try:
    git_sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
except Exception:
    pass

report = {
    "suite": "rtci-turn-ebpf",
    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    "git_sha": git_sha,
    "host": {
        "os": platform.platform(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "logical_cpus": os.cpu_count() or 1,
    },
    "config": {
        "topology": topology,
        "traffic_mode": traffic_mode,
        "duration_s": float(duration_s),
        "veth_queues": int(queues),
        "worker_threads": int(threads),
        "relay_cpus": relay_cpus or "all",
    },
    "results": cells,
}

lines = []
lines.append("## `rtci-turn-ebpf` Multi-Core XDP / TC vs Userspace TURN Relay Benchmark\n")
lines.append(
    f"- **Host**: `{report['host']['cpu_model']}` ({report['host']['logical_cpus']} logical CPUs) · "
    f"Linux `{report['host']['kernel']}` (`{report['host']['arch']}`)"
)
lines.append(
    f"- **Topology**: `{topology}` (queues={queues}, threads={threads}, "
    f"traffic=`{traffic_mode}`, steady={duration_s}s, relay_cpus=`{relay_cpus or 'all'}`)"
)
lines.append(f"- **Commit**: `{git_sha}` · `{report['timestamp_utc']}`\n")

lines.append(
    "| Frame (B) | Allocs | Mode | Relayed (Mpps) | Wire (Gbit/s) | Busy CPUs | "
    "SoftIRQ / Proc CPUs | Mpps / Busy CPU | Loss (%) | Kernel Offload Pkts (C2P / P2C) |"
)
lines.append("|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|")

for c in cells:
    off = c.get("offload_stats")
    off_col = (
        f"{off['c2p_packets']:,} / {off['p2c_packets']:,}"
        if off
        else "userspace"
    )
    lines.append(
        f"| {c['frame_bytes']} | {c['allocations']} | `{c['mode']}` (`{c['engine']}`) | "
        f"{c['relayed_mpps']:.4f} | {c['wire_gbps']:.3f} | {c['busy_cpus']:.2f} | "
        f"{c['softirq_cpus']:.2f} / {c['turn_proc_cpus']:.2f} | "
        f"{c['mpps_per_busy_cpu']:.4f} | {c['loss_pct']:.2f}% | {off_col} |"
    )

# Build speedup summary comparing tc & xdp against userspace per (frame, allocs)
by_key = {}
for c in cells:
    by_key.setdefault((c["frame_bytes"], c["allocations"]), {})[c["mode"]] = c

summary_rows = []
for (frame, allocs), group in sorted(by_key.items()):
    base = group.get("userspace")
    if not base or base["relayed_mpps"] <= 0:
        continue
    row = [str(frame), str(allocs), f"{base['relayed_mpps']:.4f}", f"{base['mpps_per_busy_cpu']:.4f}"]
    for m in ("tc", "xdp"):
        cur = group.get(m)
        if cur:
            sp_mpps = cur["relayed_mpps"] / base["relayed_mpps"]
            sp_eff = (
                cur["mpps_per_busy_cpu"] / base["mpps_per_busy_cpu"]
                if base["mpps_per_busy_cpu"] > 0
                else 0.0
            )
            row.append(f"{cur['relayed_mpps']:.4f} ({sp_mpps:.2f}×)")
            row.append(f"{cur['mpps_per_busy_cpu']:.4f} ({sp_eff:.2f}×)")
        else:
            row.extend(["—", "—"])
    summary_rows.append(row)

if summary_rows:
    lines.append("\n### Offload Speedup vs Userspace (`rtci-turn`)\n")
    lines.append(
        "| Frame (B) | Allocs | Userspace Mpps | Userspace Mpps/CPU | "
        "TC Mpps (vs userspace) | TC Mpps/CPU | XDP Mpps (vs userspace) | XDP Mpps/CPU |"
    )
    lines.append("|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in summary_rows:
        lines.append("| " + " | ".join(r) + " |")

md_text = "\n".join(lines) + "\n"

if json_out:
    Path(json_out).parent.mkdir(parents=True, exist_ok=True)
    Path(json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
if md_out:
    Path(md_out).parent.mkdir(parents=True, exist_ok=True)
    Path(md_out).write_text(md_text, encoding="utf-8")

print("\n" + md_text)
PYEOF
