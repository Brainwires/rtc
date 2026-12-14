#!/usr/bin/env python3
"""Head-to-head real-world SFU server benchmark: `rtci-sfu` vs `mediasoup` vs `livekit`.

Topologies:
  - broadcast: 1 publisher -> 10, 50, 100 subscribers (quick: 10, 25)
  - room:      10 participants = 90 forwarded streams (quick: 4 participants = 12 streams)

Measures per server:
  - Server process-tree CPU % (parent + worker children, e.g. mediasoup-worker)
  - Server RSS / PSS (MiB, Linux /proc/<pid>/smaps_rollup for PSS)
  - Forwarding latency p50 / p95 / p99 (ms)
  - Delivery ratio (%)
  - Total Mbps forwarded

Gracefully records `status: "na"` with a clear reason when `mediasoup` or `livekit-server`
is not installed locally.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
ROOT = HARNESS_DIR.parents[1]


def raise_nofile_limit(target: int = 8192) -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        desired = min(target, hard) if hard != resource.RLIM_INFINITY else target
        if desired > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
    except Exception:
        pass


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http_health(port: int, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=0.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


def wait_tcp_open(port: int, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def process_tree_pids(root_pid: int) -> list[int]:
    """Return [root_pid] plus all direct/recursive descendant PIDs."""
    pids = [root_pid]
    if Path("/proc").is_dir():
        children_map: dict[int, list[int]] = {}
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat_text = (entry / "stat").read_text()
                rparen = stat_text.rfind(")")
                fields = stat_text[rparen + 2 :].split()
                ppid = int(fields[1])
                children_map.setdefault(ppid, []).append(int(entry.name))
            except Exception:
                continue
        stack = [root_pid]
        while stack:
            cur = stack.pop()
            for child in children_map.get(cur, []):
                if child not in pids:
                    pids.append(child)
                    stack.append(child)
        return pids
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid=,ppid="], text=True, stderr=subprocess.DEVNULL
        )
        children_map = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2:
                children_map.setdefault(int(parts[1]), []).append(int(parts[0]))
        stack = [root_pid]
        while stack:
            cur = stack.pop()
            for child in children_map.get(cur, []):
                if child not in pids:
                    pids.append(child)
                    stack.append(child)
    except Exception:
        pass
    return pids


def single_pid_cpu_seconds(pid: int) -> float:
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            text = stat_path.read_text()
            rparen = text.rfind(")")
            fields = text[rparen + 2 :].split()
            utime = int(fields[11])
            stime = int(fields[12])
            hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
            return (utime + stime) / float(hz)
        except Exception:
            return 0.0
    try:
        out = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "cputime="], text=True, stderr=subprocess.DEVNULL
        ).strip()
        if not out:
            return 0.0
        parts = out.split(":")
        if len(parts) == 2:
            return int(parts[0]) * 60.0 + float(parts[1])
        if len(parts) == 3:
            return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    except Exception:
        return 0.0
    return 0.0


def single_pid_rss_kib(pid: int) -> int:
    status_path = Path(f"/proc/{pid}/status")
    if status_path.exists():
        try:
            for line in status_path.read_text().splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
        except Exception:
            return 0
    try:
        out = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "rss="], text=True, stderr=subprocess.DEVNULL
        ).strip()
        return int(out) if out else 0
    except Exception:
        return 0


def single_pid_pss_kib(pid: int) -> int | None:
    rollup = Path(f"/proc/{pid}/smaps_rollup")
    if not rollup.exists():
        return None
    try:
        for line in rollup.read_text().splitlines():
            if line.startswith("Pss:"):
                return int(line.split()[1])
    except Exception:
        return None
    return None


def tree_metrics(root_pid: int) -> tuple[float, float, float | None]:
    """Return (cpu_seconds, rss_mib, pss_mib_or_none) across the process tree."""
    pids = process_tree_pids(root_pid)
    cpu_s = sum(single_pid_cpu_seconds(p) for p in pids)
    rss_kib = sum(single_pid_rss_kib(p) for p in pids)
    pss_vals = [single_pid_pss_kib(p) for p in pids]
    pss_mib = (
        sum(v for v in pss_vals if v is not None) / 1024.0
        if any(v is not None for v in pss_vals)
        else None
    )
    return cpu_s, rss_kib / 1024.0, pss_mib


def run_topology(
    loadgen: Path,
    server_http_port: int,
    measured_pid: int,
    spec: dict[str, Any],
    pps: int,
    payload_bytes: int,
    duration_s: float,
) -> dict[str, Any]:
    cmd = [
        str(loadgen),
        "--server",
        f"127.0.0.1:{server_http_port}",
        "--topology",
        spec["topology"],
        "--room",
        f"room-{spec['name']}",
        "--pps",
        str(pps),
        "--payload-bytes",
        str(payload_bytes),
        "--duration-secs",
        str(duration_s),
    ]
    if spec["topology"] == "broadcast":
        cmd.extend(["--subscribers", str(spec["subscribers"])])
    else:
        cmd.extend(["--participants", str(spec["participants"])])

    peak_rss_mib = 0.0
    peak_pss_mib: float | None = None
    stop_evt = threading.Event()

    def sampler() -> None:
        nonlocal peak_rss_mib, peak_pss_mib
        while not stop_evt.is_set():
            _, rss, pss = tree_metrics(measured_pid)
            if rss > peak_rss_mib:
                peak_rss_mib = rss
            if pss is not None and (peak_pss_mib is None or pss > peak_pss_mib):
                peak_pss_mib = pss
            stop_evt.wait(0.2)

    cpu0, rss0, pss0 = tree_metrics(measured_pid)
    peak_rss_mib = rss0
    peak_pss_mib = pss0
    t_samp = threading.Thread(target=sampler, daemon=True)
    t_samp.start()
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
            timeout=120,
        )
    finally:
        wall = max(time.monotonic() - t0, 1e-6)
        stop_evt.set()
        t_samp.join(timeout=2.0)

    cpu1, rss1, pss1 = tree_metrics(measured_pid)
    peak_rss_mib = max(peak_rss_mib, rss1)
    if pss1 is not None:
        peak_pss_mib = max(peak_pss_mib or 0.0, pss1)

    data = json.loads(proc.stdout.strip().splitlines()[-1])
    cpu_delta = max(cpu1 - cpu0, 0.0)
    data["scenario"] = spec["name"]
    data["server_cpu_s"] = cpu_delta
    data["server_cpu_pct"] = (cpu_delta / wall) * 100.0
    data["server_rss_mib"] = peak_rss_mib
    data["server_pss_mib"] = peak_pss_mib
    return data


def terminate_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3)
        except Exception:
            pass


def reset_server(port: int) -> None:
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/reset", method="POST", data=b"{}"
        )
        with urllib.request.urlopen(req, timeout=5):
            pass
    except Exception:
        pass


def read_tail(path: str, max_bytes: int = 4096) -> str:
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            return f.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def benchmark_rtci_sfu(
    loadgen: Path,
    server_bin: Path,
    topologies: list[dict[str, Any]],
    pps: int,
    payload_bytes: int,
    duration_s: float,
) -> dict[str, Any]:
    port = free_tcp_port()
    shards = min(os.cpu_count() or 2, 4)
    with tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False) as lf:
        log_path = lf.name
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        [str(server_bin), "--http", f"127.0.0.1:{port}", "--shards", str(shards)],
        stdout=subprocess.DEVNULL,
        stderr=log_f,
    )
    try:
        if not wait_http_health(port, timeout=10.0):
            err = read_tail(log_path)
            return {"status": "error", "reason": f"rtci-sfu failed to start: {err}"}
        rows = []
        for spec in topologies:
            reset_server(port)
            rows.append(run_topology(loadgen, port, proc.pid, spec, pps, payload_bytes, duration_s))
        return {"status": "ok", "shards": shards, "results": rows}
    except Exception as exc:
        return {"status": "error", "reason": str(exc)}
    finally:
        terminate_proc(proc)
        log_f.close()
        try:
            os.unlink(log_path)
        except OSError:
            pass


def benchmark_mediasoup(
    loadgen: Path,
    topologies: list[dict[str, Any]],
    pps: int,
    payload_bytes: int,
    duration_s: float,
) -> dict[str, Any]:
    node = shutil.which("node")
    ms_dir = HARNESS_DIR / "mediasoup-server"
    if not node:
        return {"status": "na", "reason": "node is not installed"}
    if not (ms_dir / "node_modules" / "mediasoup").exists():
        return {
            "status": "na",
            "reason": "mediasoup npm package not installed (run `npm install` in benchmarks/sfu-compare/mediasoup-server)",
        }

    port = free_tcp_port()
    with tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False) as lf:
        log_path = lf.name
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        [node, str(ms_dir / "server.mjs"), "--http", f"127.0.0.1:{port}"],
        cwd=ms_dir,
        stdout=subprocess.DEVNULL,
        stderr=log_f,
    )
    try:
        if not wait_http_health(port, timeout=15.0):
            err = read_tail(log_path)
            return {"status": "error", "reason": f"mediasoup failed to start: {err}"}
        rows = []
        for spec in topologies:
            reset_server(port)
            rows.append(run_topology(loadgen, port, proc.pid, spec, pps, payload_bytes, duration_s))
        return {"status": "ok", "results": rows}
    except Exception as exc:
        return {"status": "error", "reason": str(exc)}
    finally:
        terminate_proc(proc)
        log_f.close()
        try:
            os.unlink(log_path)
        except OSError:
            pass


def benchmark_livekit(
    loadgen: Path,
    topologies: list[dict[str, Any]],
    pps: int,
    payload_bytes: int,
    duration_s: float,
) -> dict[str, Any]:
    lk_bin = shutil.which("livekit-server")
    node = shutil.which("node")
    if not lk_bin:
        return {"status": "na", "reason": "livekit-server binary is not installed"}
    if not node:
        return {"status": "na", "reason": "node is not installed (needed for livekit-adapter)"}

    lk_port = free_tcp_port()
    lk_udp_port = free_udp_port()
    adapter_port = free_tcp_port()

    # Write minimal deterministic localhost-only LiveKit config (no external STUN/cloud deps).
    # Restricting `rtc.ips.includes` to 127.0.0.0/8 prevents NAT1To1 (`node_ip: 127.0.0.1`) from
    # aliasing non-loopback NICs onto `(127.0.0.1, udp_port)` in pion/ice's MultiUDPMux.
    cfg_text = (
        f"port: {lk_port}\n"
        f"bind_addresses:\n"
        f"  - 127.0.0.1\n"
        f"rtc:\n"
        f"  udp_port: {lk_udp_port}\n"
        f"  node_ip: 127.0.0.1\n"
        f"  use_external_ip: false\n"
        f"  enable_loopback_candidate: true\n"
        f"  ips:\n"
        f"    includes:\n"
        f"      - 127.0.0.0/8\n"
        f"keys:\n"
        f"  devkey: secret\n"
        f"logging:\n"
        f"  level: warn\n"
    )
    lk_proc = None
    adapter_proc = None
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tf:
        tf.write(cfg_text)
        cfg_path = tf.name
    with tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False) as lkf:
        lk_log_path = lkf.name
    with tempfile.NamedTemporaryFile("wb", suffix=".log", delete=False) as adf:
        ad_log_path = adf.name
    lk_log_f = open(lk_log_path, "wb")
    ad_log_f = open(ad_log_path, "wb")
    try:
        lk_proc = subprocess.Popen(
            [lk_bin, "--config", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=lk_log_f,
        )
        if not wait_tcp_open(lk_port, timeout=15.0):
            err = read_tail(lk_log_path)
            return {"status": "error", "reason": f"livekit-server failed to start: {err}"}

        adapter_proc = subprocess.Popen(
            [
                node,
                str(HARNESS_DIR / "livekit-adapter" / "server.mjs"),
                "--http",
                f"127.0.0.1:{adapter_port}",
                "--livekit-url",
                f"ws://127.0.0.1:{lk_port}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=ad_log_f,
        )
        if not wait_http_health(adapter_port, timeout=10.0):
            err = read_tail(ad_log_path)
            return {"status": "error", "reason": f"livekit-adapter failed to start: {err}"}

        rows = []
        for spec in topologies:
            reset_server(adapter_port)
            # Measure livekit-server's own PID (NOT the signaling adapter!)
            rows.append(
                run_topology(loadgen, adapter_port, lk_proc.pid, spec, pps, payload_bytes, duration_s)
            )
        return {"status": "ok", "results": rows}
    except Exception as exc:
        return {"status": "error", "reason": str(exc)}
    finally:
        terminate_proc(adapter_proc)
        terminate_proc(lk_proc)
        lk_log_f.close()
        ad_log_f.close()
        for p in (cfg_path, lk_log_path, ad_log_path):
            try:
                os.unlink(p)
            except OSError:
                pass


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "## 5. Real-World SFU Server Head-to-Head (`rtci-sfu` vs `mediasoup` vs `LiveKit`)\n",
        f"Loopback WebRTC SRTP/VP8 forwarding ({report['pps_per_publisher']} pps x {report['payload_bytes']} B per publisher, {report['duration_s']:.1f} s measurement window).\n",
        "| Server | Scenario | Streams | Fwd Mbps | Delivery % | Lat p50 (ms) | p95 (ms) | p99 (ms) | Server CPU % | RSS (MiB) | PSS (MiB) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for srv_name in ("rtci-sfu", "mediasoup", "livekit"):
        entry = report["servers"].get(srv_name)
        if not entry:
            continue
        status = entry.get("status")
        if status != "ok":
            reason = entry.get("reason", status)
            lines.append(f"| `{srv_name}` | *{status}* | — | — | — | — | — | — | — | — | {reason} |")
            continue
        for r in entry.get("results", []):
            lat = r["latency_ms"]
            pss_str = f"{r['server_pss_mib']:.1f}" if r.get("server_pss_mib") is not None else "n/a"
            lines.append(
                f"| `{srv_name}` | {r['scenario']} | {r['forwarded_streams']} | "
                f"{r['total_mbps_forwarded']:.1f} | {r['delivery_ratio_pct']:.1f}% | "
                f"{lat['p50']:.2f} | {lat['p95']:.2f} | {lat['p99']:.2f} | "
                f"{r['server_cpu_pct']:.1f}% | {r['server_rss_mib']:.1f} | {pss_str} |"
            )
    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Head-to-head SFU server benchmark")
    parser.add_argument(
        "--servers",
        default="rtci-sfu,mediasoup,livekit",
        help="Comma-separated servers to run (rtci-sfu,mediasoup,livekit)",
    )
    parser.add_argument("--quick", action="store_true", help="Fast smoke mode")
    parser.add_argument("--pps", type=int, default=100, help="Packets/sec per publisher")
    parser.add_argument("--payload-bytes", type=int, default=1200, help="RTP payload size")
    parser.add_argument("--json", type=Path, default=None, help="JSON output path")
    parser.add_argument("--md", type=Path, default=None, help="Markdown output path")
    args = parser.parse_args()

    raise_nofile_limit(8192)
    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")

    print("==> Building rtci-sfu-bench-server and sfu-loadgen (release)", flush=True)
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(HARNESS_DIR / "Cargo.toml"),
            "--bins",
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )

    server_bin = HARNESS_DIR / "target" / "release" / "rtci-sfu-bench-server"
    loadgen_bin = HARNESS_DIR / "target" / "release" / "sfu-loadgen"

    if args.quick:
        topologies = [
            {"name": "broadcast 1->10", "topology": "broadcast", "subscribers": 10},
            {"name": "broadcast 1->25", "topology": "broadcast", "subscribers": 25},
            {"name": "room 4p (12 streams)", "topology": "room", "participants": 4},
        ]
        duration_s = 1.5
    else:
        topologies = [
            {"name": "broadcast 1->10", "topology": "broadcast", "subscribers": 10},
            {"name": "broadcast 1->50", "topology": "broadcast", "subscribers": 50},
            {"name": "broadcast 1->100", "topology": "broadcast", "subscribers": 100},
            {"name": "room 10p (90 streams)", "topology": "room", "participants": 10},
        ]
        duration_s = 3.0

    selected = [s.strip().lower() for s in args.servers.split(",") if s.strip()]
    servers_out: dict[str, Any] = {}

    if "rtci-sfu" in selected:
        print("==> Benchmarking rtci-sfu", flush=True)
        servers_out["rtci-sfu"] = benchmark_rtci_sfu(
            loadgen_bin, server_bin, topologies, args.pps, args.payload_bytes, duration_s
        )
    if "mediasoup" in selected:
        print("==> Benchmarking mediasoup", flush=True)
        servers_out["mediasoup"] = benchmark_mediasoup(
            loadgen_bin, topologies, args.pps, args.payload_bytes, duration_s
        )
    if "livekit" in selected:
        print("==> Benchmarking livekit", flush=True)
        servers_out["livekit"] = benchmark_livekit(
            loadgen_bin, topologies, args.pps, args.payload_bytes, duration_s
        )

    for srv_name, entry in servers_out.items():
        if entry.get("status") != "ok":
            continue
        zero_scenarios = [
            r["scenario"]
            for r in entry.get("results", [])
            if float(r.get("delivery_ratio_pct", 0.0)) <= 0.0
        ]
        if zero_scenarios:
            entry["zero_delivery_warning"] = True
            print(
                f"WARNING: `{srv_name}` recorded 0.0% packet delivery in scenarios: "
                f"{', '.join(zero_scenarios)}",
                file=sys.stderr,
                flush=True,
            )

    report = {
        "suite": "sfu_compare",
        "quick": args.quick,
        "pps_per_publisher": args.pps,
        "payload_bytes": args.payload_bytes,
        "duration_s": duration_s,
        "servers": servers_out,
    }
    md = render_markdown(report)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(md)
    print(md, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
