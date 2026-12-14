#!/usr/bin/env python3
"""Linux multi-netns integration test & benchmark for rtci-turn-ebpf.

Creates three isolated Linux network namespaces connected by two veth pairs:

    client_ns (10.110.1.2) <--- veth ---> (10.110.1.1) turn_ns (10.110.2.1) <--- veth ---> (10.110.2.2) peer_ns

Runs `turn-server` inside `turn_ns` in three modes:
  1. `none`        (user-space FastRoutes baseline)
  2. `tc`          (Linux TC ingress eBPF offload)
  3. `xdp-generic` (Linux generic XDP eBPF offload)

For each mode it performs a real RFC 8656 Allocate + ChannelBind handshake,
streams bidirectional 1200-byte ChannelData frames through an echo peer, checks
payload integrity, verifies `OFFLOAD_STATS.c2p_packets > 0` and `p2c_packets > 0`
in kernel-offloaded modes, and prints a throughput comparison table.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import multiprocessing
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAGIC_COOKIE = 0x2112A442

NS_CLIENT = "rtci_ebpf_client"
NS_TURN = "rtci_ebpf_turn"
NS_PEER = "rtci_ebpf_peer"

CLIENT_IP = "10.110.1.2"
SERVER_IP = "10.110.1.1"
RELAY_IP = "10.110.2.1"
PEER_IP = "10.110.2.2"
SERVER_PORT = 3478
PEER_PORT = 45555
CHANNEL_NUM = 0x4000

USERNAME = "bench"
PASSWORD = "secret"
REALM = "test"


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def setns_by_name(ns_name: str) -> None:
    """Switch the calling process into `/var/run/netns/<ns_name>`."""
    fd = os.open(f"/var/run/netns/{ns_name}", os.O_RDONLY)
    try:
        os.setns(fd, os.CLONE_NEWNET)
    finally:
        os.close(fd)


def cleanup_netns() -> None:
    for ns in (NS_CLIENT, NS_TURN, NS_PEER):
        run(["ip", "netns", "del", ns], check=False)


def setup_netns() -> None:
    cleanup_netns()
    for ns in (NS_CLIENT, NS_TURN, NS_PEER):
        run(["ip", "netns", "add", ns])
        run(["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"])

    # Client <-> TURN veth pair
    run(["ip", "link", "add", "veth_c", "type", "veth", "peer", "name", "veth_tc"])
    run(["ip", "link", "set", "veth_c", "netns", NS_CLIENT])
    run(["ip", "link", "set", "veth_tc", "netns", NS_TURN])

    # TURN <-> Peer veth pair
    run(["ip", "link", "add", "veth_tp", "type", "veth", "peer", "name", "veth_p"])
    run(["ip", "link", "set", "veth_tp", "netns", NS_TURN])
    run(["ip", "link", "set", "veth_p", "netns", NS_PEER])

    # Configure IPv4 addresses and bring links up
    run(["ip", "netns", "exec", NS_CLIENT, "ip", "addr", "add", f"{CLIENT_IP}/24", "dev", "veth_c"])
    run(["ip", "netns", "exec", NS_CLIENT, "ip", "link", "set", "veth_c", "up"])
    run(["ip", "netns", "exec", NS_CLIENT, "ip", "route", "add", "default", "via", SERVER_IP])

    run(["ip", "netns", "exec", NS_TURN, "ip", "addr", "add", f"{SERVER_IP}/24", "dev", "veth_tc"])
    run(["ip", "netns", "exec", NS_TURN, "ip", "link", "set", "veth_tc", "up"])
    run(["ip", "netns", "exec", NS_TURN, "ip", "addr", "add", f"{RELAY_IP}/24", "dev", "veth_tp"])
    run(["ip", "netns", "exec", NS_TURN, "ip", "link", "set", "veth_tp", "up"])

    run(["ip", "netns", "exec", NS_PEER, "ip", "addr", "add", f"{PEER_IP}/24", "dev", "veth_p"])
    run(["ip", "netns", "exec", NS_PEER, "ip", "link", "set", "veth_p", "up"])
    run(["ip", "netns", "exec", NS_PEER, "ip", "route", "add", "default", "via", RELAY_IP])

    # Enable IPv4 forwarding on the two-NIC turn_ns router so bpf_fib_lookup(flags=0)
    # resolves cross-interface routes between veth_tc and veth_tp.
    run(["ip", "netns", "exec", NS_TURN, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])

    # Disable veth TX checksum offload so packets carry full RFC 768 UDP checksums on wire,
    # validating our RFC 1624 incremental checksum arithmetic end-to-end.
    for ns, iface in (
        (NS_CLIENT, "veth_c"),
        (NS_TURN, "veth_tc"),
        (NS_TURN, "veth_tp"),
        (NS_PEER, "veth_p"),
    ):
        run(["ip", "netns", "exec", ns, "ethtool", "-K", iface, "tx", "off", "rx", "off"], check=False)

    # Warm ARP / neighbor tables so bpf_fib_lookup resolves MACs immediately.
    run(["ip", "netns", "exec", NS_CLIENT, "ping", "-c", "1", "-W", "2", SERVER_IP])
    run(["ip", "netns", "exec", NS_PEER, "ping", "-c", "1", "-W", "2", RELAY_IP])


# ---------------------------------------------------------------------------
# Minimal RFC 8656 TURN client helpers (stdlib only)
# ---------------------------------------------------------------------------

def stun_attr(attr_type: int, value: bytes) -> bytes:
    pad = (-len(value)) % 4
    return struct.pack("!HH", attr_type, len(value)) + value + (b"\x00" * pad)


def build_stun_message(msg_type: int, attrs: list[bytes], auth_key: bytes | None = None) -> tuple[bytes, bytes]:
    txn = os.urandom(12)
    body = b"".join(attrs)
    if auth_key is not None:
        # Length in header includes MESSAGE-INTEGRITY (4 + 20 = 24 bytes).
        hdr = struct.pack("!HHI12s", msg_type, len(body) + 24, MAGIC_COOKIE, txn)
        digest = hmac.new(auth_key, hdr + body, hashlib.sha1).digest()
        body += stun_attr(0x0008, digest)
    hdr = struct.pack("!HHI12s", msg_type, len(body), MAGIC_COOKIE, txn)
    return hdr + body, txn


def parse_stun_attrs(pkt: bytes) -> tuple[int, dict[int, bytes]]:
    msg_type, length, cookie = struct.unpack("!HHI", pkt[:8])
    if cookie != MAGIC_COOKIE:
        raise RuntimeError(f"invalid STUN magic cookie: {cookie:#x}")
    pos = 20
    end = 20 + length
    attrs: dict[int, bytes] = {}
    while pos + 4 <= end:
        atype, alen = struct.unpack("!HH", pkt[pos : pos + 4])
        pos += 4
        attrs[atype] = pkt[pos : pos + alen]
        pos += alen + ((-alen) % 4)
    return msg_type, attrs


def xor_peer_addr_attr(ip_str: str, port: int) -> bytes:
    xport = port ^ (MAGIC_COOKIE >> 16)
    ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]
    xip = ip_int ^ MAGIC_COOKIE
    return stun_attr(0x0012, struct.pack("!BBHI", 0, 1, xport, xip))


def peer_echo_worker(ready_q: multiprocessing.Queue, stop_ev: multiprocessing.Event, count_q: multiprocessing.Queue) -> None:
    setns_by_name(NS_PEER)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    sock.bind((PEER_IP, PEER_PORT))
    sock.settimeout(0.05)
    ready_q.put(True)

    echoed = 0
    while not stop_ev.is_set():
        try:
            data, addr = sock.recvfrom(4096)
        except TimeoutError:
            continue
        sock.sendto(data, addr)
        echoed += 1
    sock.close()
    count_q.put(echoed)


def client_bench_worker(
    num_packets: int,
    payload_size: int,
    result_q: multiprocessing.Queue,
) -> None:
    setns_by_name(NS_CLIENT)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    sock.bind((CLIENT_IP, 0))
    sock.settimeout(3.0)
    server = (SERVER_IP, SERVER_PORT)

    # 1. Unauthenticated Allocate -> 401 challenge with REALM + NONCE.
    req1, _ = build_stun_message(0x0003, [stun_attr(0x0019, b"\x11\x00\x00\x00")])
    sock.sendto(req1, server)
    resp1, _ = sock.recvfrom(2048)
    mtype1, attrs1 = parse_stun_attrs(resp1)
    if mtype1 != 0x0113:
        raise RuntimeError(f"expected Allocate 401 (0x0113), got {mtype1:#06x}")
    realm = attrs1[0x0014].decode("utf-8")
    nonce = attrs1[0x0015]
    key = hashlib.md5(f"{USERNAME}:{realm}:{PASSWORD}".encode("utf-8")).digest()

    # 2. Authenticated Allocate -> 200 OK.
    req2, _ = build_stun_message(
        0x0003,
        [
            stun_attr(0x0019, b"\x11\x00\x00\x00"),
            stun_attr(0x0006, USERNAME.encode("utf-8")),
            stun_attr(0x0014, realm.encode("utf-8")),
            stun_attr(0x0015, nonce),
        ],
        auth_key=key,
    )
    sock.sendto(req2, server)
    resp2, _ = sock.recvfrom(2048)
    mtype2, _ = parse_stun_attrs(resp2)
    if mtype2 != 0x0103:
        raise RuntimeError(f"expected Allocate 200 (0x0103), got {mtype2:#06x}")

    # 3. Authenticated ChannelBind(CHANNEL_NUM -> PEER_IP:PEER_PORT) -> 200 OK.
    req3, _ = build_stun_message(
        0x0009,
        [
            stun_attr(0x000C, struct.pack("!HH", CHANNEL_NUM, 0)),
            xor_peer_addr_attr(PEER_IP, PEER_PORT),
            stun_attr(0x0006, USERNAME.encode("utf-8")),
            stun_attr(0x0014, realm.encode("utf-8")),
            stun_attr(0x0015, nonce),
        ],
        auth_key=key,
    )
    sock.sendto(req3, server)
    resp3, _ = sock.recvfrom(2048)
    mtype3, _ = parse_stun_attrs(resp3)
    if mtype3 != 0x0109:
        raise RuntimeError(f"expected ChannelBind 200 (0x0109), got {mtype3:#06x}")

    # 4. Warmup packet #1 through user space to populate FastRoutes + eBPF BPF maps.
    warmup_payload = b"RTCI-EBPF-WARMUP-" + bytes(range(32))
    warmup_cd = struct.pack("!HH", CHANNEL_NUM, len(warmup_payload)) + warmup_payload
    sock.sendto(warmup_cd, server)
    echo_cd, _ = sock.recvfrom(4096)
    if echo_cd != warmup_cd:
        raise RuntimeError(f"warmup ChannelData mismatch: got {len(echo_cd)} bytes")

    # Small pause so turn-server finishes inserting BPF map entries before the burst.
    time.sleep(0.05)

    # 5. Bidirectional ping-pong integrity check (20 distinct payloads) + burst benchmark.
    for seq in range(20):
        body = struct.pack("!I", seq) + bytes([(seq + i) & 0xFF for i in range(payload_size - 4)])
        frame = struct.pack("!HH", CHANNEL_NUM, len(body)) + body
        sock.sendto(frame, server)
        got, _ = sock.recvfrom(4096)
        if got != frame:
            raise RuntimeError(f"seq {seq}: ChannelData echo mismatch (len {len(got)} vs {len(frame)})")

    # Pipelined burst (window of 32 in flight to saturate relay without overflowing UDP buffers).
    template_payload = b"\xAB" * payload_size
    template_frame = struct.pack("!HH", CHANNEL_NUM, payload_size) + template_payload
    window = 32
    sent = 0
    received = 0
    sock.settimeout(0.5)

    t0 = time.perf_counter()
    while sent < num_packets:
        batch = min(window, num_packets - sent)
        for _ in range(batch):
            sock.sendto(template_frame, server)
            sent += 1
        for _ in range(batch):
            try:
                got, _ = sock.recvfrom(4096)
                if len(got) == len(template_frame):
                    received += 1
            except TimeoutError:
                break
    elapsed = time.perf_counter() - t0
    sock.close()
    result_q.put(
        {
            "sent": sent + 20,
            "received": received + 20,
            "elapsed": elapsed,
            "payload_size": payload_size,
        }
    )


def parse_offload_stats(log_text: str) -> dict[str, int] | None:
    matches = re.findall(
        r"ebpf offload \([^)]+\): c2p (\d+) packets / (\d+) bytes, "
        r"p2c (\d+) packets / (\d+) bytes; "
        r"pass\(control (\d+), miss (\d+), expired (\d+), fib (\d+)\); "
        r"drop\(malformed (\d+)\)",
        log_text,
    )
    if not matches:
        return None
    m = matches[-1]
    return {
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


def run_mode(turn_bin: Path, bpf_obj: Path, mode: str, packets: int, payload_size: int) -> dict[str, object]:
    with tempfile.NamedTemporaryFile(mode="w+", prefix=f"turn-{mode}-", suffix=".log", delete=False) as lf:
        log_path = Path(lf.name)

    cmd = [
        "ip",
        "netns",
        "exec",
        NS_TURN,
        str(turn_bin),
        "--listening-ip",
        SERVER_IP,
        "--listening-port",
        str(SERVER_PORT),
        "--relay-ip",
        RELAY_IP,
        "--no-tcp",
        "--no-tls",
        "--realm",
        REALM,
        "--user",
        f"{USERNAME}:{PASSWORD}",
        "--allowed-peer-ip",
        f"{PEER_IP}/32",
        "--metrics-interval",
        "60",
    ]
    if mode != "none":
        cmd += [
            "--offload",
            mode,
            "--offload-iface",
            "veth_tc",
            "--offload-iface",
            "veth_tp",
            "--offload-bpf",
            str(bpf_obj),
        ]

    log_file = log_path.open("w")
    proc = subprocess.Popen(cmd, stdout=log_file, stderr=subprocess.STDOUT)
    ready_q: multiprocessing.Queue = multiprocessing.Queue()
    count_q: multiprocessing.Queue = multiprocessing.Queue()
    result_q: multiprocessing.Queue = multiprocessing.Queue()
    stop_ev = multiprocessing.Event()
    peer_proc = multiprocessing.Process(target=peer_echo_worker, args=(ready_q, stop_ev, count_q))

    try:
        peer_proc.start()
        ready_q.get(timeout=5)
        time.sleep(0.4)
        if proc.poll() is not None:
            log_file.flush()
            raise RuntimeError(f"turn-server ({mode}) exited early:\n{log_path.read_text()}")

        client_proc = multiprocessing.Process(
            target=client_bench_worker,
            args=(packets, payload_size, result_q),
        )
        client_proc.start()
        client_proc.join(timeout=60)
        if client_proc.exitcode != 0:
            log_file.flush()
            raise RuntimeError(
                f"client worker failed in mode {mode} (exit {client_proc.exitcode}); turn-server log:\n{log_path.read_text()}"
            )
        metrics = result_q.get(timeout=5)
    finally:
        stop_ev.set()
        peer_proc.join(timeout=5)
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log_file.close()

    log_text = log_path.read_text()
    log_path.unlink(missing_ok=True)
    offload_stats = parse_offload_stats(log_text)
    if mode != "none":
        if offload_stats is None:
            raise RuntimeError(f"mode {mode}: missing ebpf offload stats in log:\n{log_text}")
        if offload_stats["c2p_packets"] == 0 or offload_stats["p2c_packets"] == 0:
            raise RuntimeError(
                f"mode {mode}: expected kernel offload packets > 0, got {offload_stats}\n{log_text}"
            )
        if offload_stats["drop_malformed"] != 0:
            raise RuntimeError(f"mode {mode}: unexpected malformed drops: {offload_stats}")

    pps = (metrics["received"] * 2) / max(metrics["elapsed"], 1e-6)
    mbps = (metrics["received"] * 2 * payload_size * 8) / (max(metrics["elapsed"], 1e-6) * 1_000_000)
    return {
        "mode": mode,
        "sent": metrics["sent"],
        "received": metrics["received"],
        "elapsed": metrics["elapsed"],
        "pps": pps,
        "mbps": mbps,
        "offload": offload_stats,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--turn-bin", type=Path, required=True, help="Path to compiled turn-server binary")
    parser.add_argument("--bpf-obj", type=Path, required=True, help="Path to compiled turn_offload.o ELF")
    parser.add_argument("--packets", type=int, default=20000, help="Packets per mode")
    parser.add_argument("--payload-size", type=int, default=1200, help="Media payload size in bytes")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("error: this script must run as root (sudo) to manage netns and attach eBPF", file=sys.stderr)
        return 2

    setup_netns()
    results = []
    try:
        for mode in ("none", "tc", "xdp-generic"):
            print(f"==> Running mode={mode} ({args.packets} bidirectional {args.payload_size}B packets)...", flush=True)
            res = run_mode(args.turn_bin, args.bpf_obj, mode, args.packets, args.payload_size)
            results.append(res)
            off = res["offload"]
            if off:
                print(
                    f"    mode={mode}: recv={res['received']}/{res['sent']} in {res['elapsed']:.3f}s "
                    f"({res['pps']:.0f} pps, {res['mbps']:.1f} Mbps) | "
                    f"kernel c2p={off['c2p_packets']} p2c={off['p2c_packets']} fib_pass={off['pass_fib']}",
                    flush=True,
                )
            else:
                print(
                    f"    mode={mode}: recv={res['received']}/{res['sent']} in {res['elapsed']:.3f}s "
                    f"({res['pps']:.0f} pps, {res['mbps']:.1f} Mbps) [user-space]",
                    flush=True,
                )
    finally:
        cleanup_netns()

    print("\n| Mode | Received / Sent | Relay PPS (bidir) | Throughput (Mbps) | Kernel C2P Pkts | Kernel P2C Pkts |")
    print("|---|---:|---:|---:|---:|---:|")
    for r in results:
        off = r["offload"] or {}
        print(
            f"| `{r['mode']}` | {r['received']} / {r['sent']} | {r['pps']:.0f} | "
            f"{r['mbps']:.1f} | {off.get('c2p_packets', 0)} | {off.get('p2c_packets', 0)} |"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
