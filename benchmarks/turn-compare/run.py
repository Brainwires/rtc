#!/usr/bin/env python3
"""Live head-to-head TURN relay benchmark: `rtci-turn` vs `coturn`.

Measures on the same host over loopback (`127.0.0.1`):
  - TURN-UDP: 1x1,000 pps, 10x1,000 pps, saturated throughput (Mbit/s), CPU/Gbit, relay p50/p99 us
  - TURN-TCP: saturated throughput (Mbit/s), CPU/Gbit, relay p50/p99 us
  - TURN-TLS: saturated throughput (Mbit/s), CPU/Gbit, relay p50/p99 us (self-signed cert)
  - Allocation scale & RSS: 100 and 1,000 concurrent active TURN allocations

Gracefully reports `coturn: na` when `turnserver` is not installed locally.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HARNESS_DIR = Path(__file__).resolve().parent


def raise_nofile_limit(target: int = 8192) -> None:
    """Raise soft RLIMIT_NOFILE so 1,000 concurrent TURN allocations never hit macOS's 256 cap."""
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


def wait_port_open(port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def proc_cpu_seconds(pid: int) -> float:
    """Cumulative user+sys CPU seconds of `pid` (Linux /proc, macOS ps)."""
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
    # macOS / BSD fallback via `ps -o cputime=` (MM:SS.cc or HH:MM:SS)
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


def proc_rss_kib(pid: int) -> int:
    """Resident set size of `pid` in KiB."""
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


def run_bench_cmd(
    turn_bench: Path,
    server_pid: int,
    cmd_args: list[str],
) -> dict[str, Any]:
    cpu0 = proc_cpu_seconds(server_pid)
    t0 = time.monotonic()
    proc = subprocess.run(
        [str(turn_bench), *cmd_args],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    wall = max(time.monotonic() - t0, 1e-6)
    cpu1 = proc_cpu_seconds(server_pid)
    rss_kib = proc_rss_kib(server_pid)

    data = json.loads(proc.stdout.strip().splitlines()[-1])
    cpu_s = max(cpu1 - cpu0, 0.0)
    data["server_cpu_s"] = cpu_s
    data["server_cpu_pct"] = (cpu_s / wall) * 100.0
    data["server_rss_kib"] = rss_kib
    mbit_s = data.get("throughput_mbit_s", 0.0)
    if mbit_s > 0.0:
        gbit_total = (mbit_s * data.get("duration_s", wall)) / 1000.0
        data["cpu_cores_per_gbit"] = cpu_s / max(gbit_total, 1e-9)
    else:
        data["cpu_cores_per_gbit"] = None
    return data


def run_alloc_scale_cmd(
    turn_bench: Path,
    server_pid: int,
    port: int,
    count: int,
) -> dict[str, Any]:
    baseline_rss = proc_rss_kib(server_pid)
    proc = subprocess.Popen(
        [
            str(turn_bench),
            "alloc-scale",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--user",
            "bench",
            "--pass",
            "benchpass",
            "--realm",
            "bench.local",
            "--count",
            str(count),
            "--hold-ms",
            "800",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline()
    # Sample RSS while all allocations are held open!
    peak_rss = proc_rss_kib(server_pid)
    _, err = proc.communicate(timeout=45)
    if proc.returncode != 0 or not line.strip():
        raise RuntimeError(f"alloc-scale failed ({proc.returncode}): {err}")
    data = json.loads(line.strip())
    est = max(int(data.get("established", 0)), 1)
    delta_rss = max(peak_rss - baseline_rss, 0)
    data["baseline_rss_kib"] = baseline_rss
    data["peak_rss_kib"] = peak_rss
    data["delta_rss_kib"] = delta_rss
    data["rss_kib_per_alloc"] = delta_rss / float(est)
    return data


def benchmark_server(
    name: str,
    cmd: list[str],
    port: int,
    tls_port: int,
    turn_bench: Path,
    quick: bool,
    log_path: Path,
) -> dict[str, Any]:
    secs = "1.5" if quick else "3.0"
    alloc_counts = [100, 400] if quick else [100, 1000]

    log_file = log_path.open("w+", encoding="utf-8")
    server = subprocess.Popen(
        cmd,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        if not wait_port_open(port, timeout=6.0):
            server.terminate()
            server.wait(timeout=3)
            log_file.flush()
            log_file.seek(0)
            detail = log_file.read().strip()
            return {
                "server": name,
                "available": False,
                "error": f"failed to listen on port {port}: {detail}",
            }

        results: dict[str, Any] = {
            "server": name,
            "available": True,
            "relay": [],
            "alloc_scale": [],
        }

        scenarios: list[tuple[str, list[str]]] = [
            (
                "TURN-UDP 1x1,000 pps",
                [
                    "udp-paced",
                    "--port",
                    str(port),
                    "--streams",
                    "1",
                    "--pps",
                    "1000",
                    "--secs",
                    secs,
                ],
            ),
            (
                "TURN-UDP 10x1,000 pps",
                [
                    "udp-paced",
                    "--port",
                    str(port),
                    "--streams",
                    "10",
                    "--pps",
                    "1000",
                    "--secs",
                    secs,
                ],
            ),
            (
                "TURN-UDP saturated",
                ["udp-sat", "--port", str(port), "--streams", "4", "--secs", secs],
            ),
            (
                "TURN-TCP saturated",
                ["tcp-sat", "--port", str(port), "--secs", secs],
            ),
            (
                "TURN-TLS saturated",
                ["tls-sat", "--port", str(tls_port), "--secs", secs],
            ),
        ]

        for label, sargs in scenarios:
            try:
                res = run_bench_cmd(turn_bench, server.pid, sargs)
                res["label"] = label
                results["relay"].append(res)
            except subprocess.CalledProcessError as exc:
                detail = (exc.stderr or exc.stdout or str(exc)).strip()
                results["relay"].append({"label": label, "error": detail})
            except Exception as exc:
                results["relay"].append({"label": label, "error": str(exc)})

        for count in alloc_counts:
            try:
                res = run_alloc_scale_cmd(turn_bench, server.pid, port, count)
                results["alloc_scale"].append(res)
            except Exception as exc:
                results["alloc_scale"].append({"requested": count, "error": str(exc)})

        return results
    finally:
        server.terminate()
        try:
            server.wait(timeout=4)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=2)
        log_file.close()


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("### `rtci-turn` Live Relay Throughput & Scale vs `coturn`\n")

    rtci_res = report["servers"].get("rtci-turn", {})
    coturn_res = report["servers"].get("coturn")

    coturn_avail = bool(coturn_res and coturn_res.get("available"))
    if not coturn_avail:
        reason = (coturn_res or {}).get("error", "turnserver not installed")
        lines.append(f"> Note: `coturn` reported as `na` on this host ({reason}).\n")

    lines.append("#### Relay Throughput, Latency & CPU Efficiency (1,200 B ChannelData)\n")
    lines.append(
        "| Scenario | `rtci-turn` Mbit/s | `rtci-turn` p50/p99 (µs) | `rtci-turn` CPU/Gbit | "
        "`coturn` Mbit/s | `coturn` p50/p99 (µs) | `coturn` CPU/Gbit |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|")

    rtci_by_label = {r.get("label"): r for r in rtci_res.get("relay", [])}
    coturn_by_label = (
        {r.get("label"): r for r in coturn_res.get("relay", [])} if coturn_avail else {}
    )

    def fmt_relay(rec: dict[str, Any] | None) -> tuple[str, str, str]:
        if not rec or "error" in rec:
            return ("na", "na", "na")
        mbit = f"{rec['throughput_mbit_s']:.1f}"
        lat = f"{rec['latency_p50_us']:.0f} / {rec['latency_p99_us']:.0f}"
        cpg = (
            f"{rec['cpu_cores_per_gbit']:.3f}"
            if rec.get("cpu_cores_per_gbit") is not None
            else "na"
        )
        return (mbit, lat, cpg)

    for label in rtci_by_label:
        rm, rl, rc = fmt_relay(rtci_by_label.get(label))
        cm, cl, cc = fmt_relay(coturn_by_label.get(label)) if coturn_avail else ("na", "na", "na")
        lines.append(f"| {label} | {rm} | {rl} | {rc} | {cm} | {cl} | {cc} |")

    lines.append("\n#### Concurrent TURN Allocation Scale & RSS\n")
    lines.append(
        "| Concurrent Allocations | `rtci-turn` Setup (ms) | `rtci-turn` RSS/alloc (KiB) | "
        "`coturn` Setup (ms) | `coturn` RSS/alloc (KiB) |"
    )
    lines.append("|---:|---:|---:|---:|---:|")

    rtci_alloc = {a.get("requested"): a for a in rtci_res.get("alloc_scale", [])}
    coturn_alloc = (
        {a.get("requested"): a for a in coturn_res.get("alloc_scale", [])} if coturn_avail else {}
    )

    for req, ra in rtci_alloc.items():
        if "error" in ra:
            r_setup, r_rss = "err", "err"
        else:
            r_setup = f"{ra['setup_ms']:.1f} ({ra['established']}/{req})"
            r_rss = f"{ra['rss_kib_per_alloc']:.2f}"
        ca = coturn_alloc.get(req) if coturn_avail else None
        if not ca or "error" in ca:
            c_setup, c_rss = "na", "na"
        else:
            c_setup = f"{ca['setup_ms']:.1f} ({ca['established']}/{req})"
            c_rss = f"{ca['rss_kib_per_alloc']:.2f}"
        lines.append(f"| {req} | {r_setup} | {r_rss} | {c_setup} | {c_rss} |")

    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Head-to-head TURN relay benchmark")
    parser.add_argument("--json", type=Path, default=None, help="Output JSON path")
    parser.add_argument("--md", type=Path, default=None, help="Output Markdown path")
    parser.add_argument("--quick", action="store_true", help="Short smoke windows")
    parser.add_argument("--no-build", action="store_true", help="Skip cargo build")
    args = parser.parse_args()
    raise_nofile_limit(8192)

    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")

    if not args.no_build:
        subprocess.run(
            ["cargo", "build", "--release", "--example", "turn-server"],
            cwd=ROOT,
            env=env,
            check=True,
        )
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--manifest-path",
                str(HARNESS_DIR / "Cargo.toml"),
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )

    turn_server_bin = ROOT / "target" / "release" / "examples" / "turn-server"
    turn_bench_bin = HARNESS_DIR / "target" / "release" / "turn-bench"

    with tempfile.TemporaryDirectory(prefix="rtci-turn-bench-") as tmp:
        cert_path = Path(tmp) / "cert.pem"
        key_path = Path(tmp) / "key.pem"
        subprocess.run(
            [str(turn_bench_bin), "gen-cert", "--cert", str(cert_path), "--key", str(key_path)],
            check=True,
        )

        # Pick distinct ephemeral ports for UDP/TCP and TLS listeners.
        port_rtci = free_tcp_port()
        tls_port_rtci = free_tcp_port()
        min_relay = 49_200
        max_relay = 54_000

        rtci_cmd = [
            str(turn_server_bin),
            "--listening-ip",
            "127.0.0.1",
            "--listening-port",
            str(port_rtci),
            "--tls-listening-port",
            str(tls_port_rtci),
            "--relay-ip",
            "127.0.0.1",
            "--min-port",
            str(min_relay),
            "--max-port",
            str(max_relay),
            "--realm",
            "bench.local",
            "--user",
            "bench:benchpass",
            "--cert",
            str(cert_path),
            "--pkey",
            str(key_path),
            "--total-quota",
            "2000",
            "--user-quota",
            "2000",
            "--allow-loopback-peers",
            "--no-tcp-relay",
            "--no-stdout-log",
        ]
        rtci_results = benchmark_server(
            "rtci-turn",
            rtci_cmd,
            port_rtci,
            tls_port_rtci,
            turn_bench_bin,
            args.quick,
            Path(tmp) / "rtci-turn.log",
        )

        coturn_bin = shutil.which("turnserver")
        if coturn_bin:
            port_co = free_tcp_port()
            tls_port_co = free_tcp_port()
            coturn_cmd = [
                coturn_bin,
                "-n",
                "--no-cli",
                "--no-dtls",
                "--lt-cred-mech",
                "--listening-ip",
                "127.0.0.1",
                "--listening-port",
                str(port_co),
                "--tls-listening-port",
                str(tls_port_co),
                "--relay-ip",
                "127.0.0.1",
                "--min-port",
                str(min_relay),
                "--max-port",
                str(max_relay),
                "--realm",
                "bench.local",
                "--user",
                "bench:benchpass",
                "--cert",
                str(cert_path),
                "--pkey",
                str(key_path),
                "--total-quota",
                "2000",
                "--user-quota",
                "2000",
                "--allow-loopback-peers",
                "--no-multicast-peers",
                "--no-stdout-log",
                "--log-file",
                str(Path(tmp) / "coturn.log"),
            ]
            coturn_results = benchmark_server(
                "coturn",
                coturn_cmd,
                port_co,
                tls_port_co,
                turn_bench_bin,
                args.quick,
                Path(tmp) / "coturn-proc.log",
            )
        else:
            coturn_results = {
                "server": "coturn",
                "available": False,
                "error": "turnserver not installed on PATH",
            }

    report = {
        "suite": "turn_compare",
        "host": platform.platform(),
        "quick": args.quick,
        "servers": {
            "rtci-turn": rtci_results,
            "coturn": coturn_results,
        },
    }
    md = render_markdown(report)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(md)
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
