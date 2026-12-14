#!/usr/bin/env python3
"""Orchestrator for the Browser-in-the-Loop W3C getStats() Media Quality Benchmark.

Builds `benchmarks/browser-quality/rtci-peer`, launches it on localhost, drives real headless
Chromium via `driver.mjs` across both media modes (`send`: `rtci -> browser`, `echo`:
`browser -> rtci -> browser` SFU loopback) and 3 reproducible network profiles:
  1. `clean`     : loopback, no impairment
  2. `step-down` : Linux `tc-netem` 2.5 Mbit/s -> 300 kbit/s (20s) -> 2.5 Mbit/s (20s), 50 ms RTT
  3. `lossy-wan` : Linux `tc-netem` 50 ms RTT, 2% packet loss

Outputs `browser-quality-results.json` and `browser-quality-results.md` in `--out`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PEER_DIR = HERE / "rtci-peer"
DRIVER = HERE / "driver.mjs"
NETEM = ROOT / "benchmarks" / "compare" / "netem.sh"

ALL_PROFILES = ["clean", "step-down", "lossy-wan"]
ALL_MODES = ["send", "echo"]


def cmd_output(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def check_netem() -> tuple[bool, str]:
    if not NETEM.exists():
        return False, "benchmarks/compare/netem.sh not found"
    try:
        p = subprocess.run([str(NETEM), "check"], capture_output=True, text=True, timeout=15)
    except subprocess.SubprocessError as e:
        return False, f"netem check failed: {e}"
    if p.returncode == 0:
        return True, ""
    reason = (p.stdout or p.stderr or "tc-netem unavailable").strip().splitlines()[-1]
    return False, reason


def clear_netem() -> None:
    if NETEM.exists():
        try:
            subprocess.run([str(NETEM), "clear"], capture_output=True, text=True, timeout=10)
        except subprocess.SubprocessError:
            pass


def wait_for_health(url: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"rtci-peer did not become healthy at {url}/health within {timeout_s}s")


def profile_schedule(profile: str, quick: bool) -> tuple[int, list[dict[str, Any]], bool]:
    """Returns (duration_s, phases, requires_netem)."""
    if profile == "clean":
        dur = 10 if quick else 20
        return dur, [{"name": "steady", "start_s": 0, "end_s": dur, "netem": None}], False
    if profile == "step-down":
        # 50 ms RTT = 25 ms each way on loopback `lo`.
        if quick:
            p1, p2, p3 = 8, 10, 10
        else:
            p1, p2, p3 = 15, 20, 20
        phases = [
            {
                "name": "initial",
                "start_s": 0,
                "end_s": p1,
                "netem": ["--delay", "25ms", "--rate", "2500kbit"],
            },
            {
                "name": "capped",
                "start_s": p1,
                "end_s": p1 + p2,
                "netem": ["--delay", "25ms", "--rate", "300kbit"],
            },
            {
                "name": "recovery",
                "start_s": p1 + p2,
                "end_s": p1 + p2 + p3,
                "netem": ["--delay", "25ms", "--rate", "2500kbit"],
            },
        ]
        return p1 + p2 + p3, phases, True
    if profile == "lossy-wan":
        dur = 12 if quick else 25
        phases = [
            {
                "name": "lossy",
                "start_s": 0,
                "end_s": dur,
                "netem": ["--delay", "25ms", "--loss", "2%"],
            }
        ]
        return dur, phases, True
    raise ValueError(f"unknown profile: {profile}")


def fmt_num(val: Any, digits: int = 1, suffix: str = "") -> str:
    if val is None:
        return "—"
    return f"{float(val):.{digits}f}{suffix}"


def render_markdown(report: dict[str, Any]) -> str:
    env = report["environment"]
    lines = [
        "## Browser-in-the-Loop W3C `getStats()` Media Quality Benchmark (`rtci` ↔ Chromium)\n",
        f"> **Host**: `{env['os']} {env['arch']}` ({env['cpu_count']} cores) · "
        f"**Commit**: `{env['git_rev']}` (`{env['git_branch']}`) · "
        f"**Profile**: `{report['run_profile']}` · "
        f"**Timestamp**: `{env['timestamp_utc']}`\n",
        "### Summary Matrix\n",
        "| Network Profile | Mode | Status | FPS (mean / p5) | Freezes (cnt / dur s) | JB Delay mean / p95 (ms) | RTT mean / p95 (ms) | Loss % | NACK / PLI / RTX | RX kbps (mean / peak) | Ramp / Recov (s) |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report["results"]:
        prof = r["profile"]
        mode = r["mode"]
        if r["status"] != "ok":
            reason = r.get("reason", "unavailable")
            lines.append(
                f"| `{prof}` | `{mode}` | *{r['status']}* ({reason}) | — | — | — | — | — | — | — | — |"
            )
            continue
        s = r["summary"]
        fps = f"{fmt_num(s.get('video_fps_mean'), 1)} / {fmt_num(s.get('video_fps_p5'), 1)}"
        freezes = f"{s.get('freeze_count', 0)} / {fmt_num(s.get('total_freezes_duration_s'), 2)}"
        jb = f"{fmt_num(s.get('jitter_buffer_delay_ms_mean'), 1)} / {fmt_num(s.get('jitter_buffer_delay_ms_p95'), 1)}"
        rtt = f"{fmt_num(s.get('rtt_ms_mean'), 1)} / {fmt_num(s.get('rtt_ms_p95'), 1)}"
        loss = fmt_num(s.get("packets_lost_pct"), 2, "%")
        fb = f"{s.get('nack_count', 0)} / {s.get('pli_count', 0)} / {s.get('retransmitted_packets_sent', 0)}"
        rx = f"{fmt_num(s.get('rx_bitrate_kbps_mean'), 0)} / {fmt_num(s.get('rx_bitrate_kbps_peak'), 0)}"
        bwe = f"{fmt_num(s.get('ramp_up_time_s'), 1)} / {fmt_num(s.get('recovery_time_s'), 1)}"
        lines.append(
            f"| `{prof}` | `{mode}` | `ok` | {fps} | {freezes} | {jb} | {rtt} | {loss} | {fb} | {rx} | {bwe} |"
        )

    # Add phase detail table for any step-down runs that succeeded.
    step_runs = [r for r in report["results"] if r["status"] == "ok" and r["profile"] == "step-down"]
    if step_runs:
        lines.append("\n### `step-down` Phase Breakdown (`2.5 Mbit/s → 300 kbit/s → 2.5 Mbit/s`, 50 ms RTT)\n")
        lines.append("| Mode | Phase | Mean FPS | Mean RX (kbps) | Mean Avail Out (kbps) | Freezes |")
        lines.append("|---|---|---:|---:|---:|---:|")
        for r in step_runs:
            for ph_name in ("initial", "capped", "recovery"):
                ph = r["summary"].get("phases", {}).get(ph_name)
                if not ph:
                    continue
                lines.append(
                    f"| `{r['mode']}` | `{ph_name}` | {fmt_num(ph.get('fps_mean'), 1)} | "
                    f"{fmt_num(ph.get('rx_bitrate_kbps_mean'), 0)} | "
                    f"{fmt_num(ph.get('available_outgoing_bitrate_kbps_mean'), 0)} | "
                    f"{ph.get('freezes_delta', 0)} |"
                )

    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run browser-in-the-loop getStats() quality benchmark")
    parser.add_argument(
        "--profiles",
        default="clean,step-down,lossy-wan",
        help="Comma-separated profiles (clean,step-down,lossy-wan)",
    )
    parser.add_argument(
        "--modes",
        default="send,echo",
        help="Comma-separated modes (send,echo)",
    )
    parser.add_argument("--quick", action="store_true", help="Shorter windows for fast smoke runs")
    parser.add_argument("--poll-ms", type=int, default=500, help="getStats() polling interval in ms")
    parser.add_argument(
        "--out",
        type=Path,
        default=HERE / "results",
        help="Output directory for browser-quality-results.json and .md",
    )
    parser.add_argument("--skip-build", action="store_true", help="Skip cargo build --release")
    parser.add_argument(
        "--chromium-executable",
        default=os.environ.get("CHROMIUM_EXECUTABLE", ""),
        help="Optional path to Chrome/Chromium executable",
    )
    args = parser.parse_args()

    profiles = [p.strip().lower() for p in args.profiles.split(",") if p.strip()]
    modes = [m.strip().lower() for m in args.modes.split(",") if m.strip()]
    for p in profiles:
        if p not in ALL_PROFILES:
            print(f"error: unknown profile '{p}' (valid: {', '.join(ALL_PROFILES)})", file=sys.stderr)
            return 2
    for m in modes:
        if m not in ALL_MODES:
            print(f"error: unknown mode '{m}' (valid: {', '.join(ALL_MODES)})", file=sys.stderr)
            return 2

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "timelines"
    raw_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")

    if not args.skip_build:
        build_cmd = [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(PEER_DIR / "Cargo.toml"),
        ]
        print(f"==> Building rtci-peer: {' '.join(build_cmd)}", flush=True)
        subprocess.run(build_cmd, cwd=ROOT, env=env, check=True)

    exe_name = "rtci-bench-browser-peer.exe" if platform.system() == "Windows" else "rtci-bench-browser-peer"
    peer_exe = PEER_DIR / "target" / "release" / exe_name
    if not peer_exe.exists():
        print(f"error: rtci-peer binary not found at {peer_exe}", file=sys.stderr)
        return 1

    netem_ok, netem_reason = check_netem()
    port = pick_free_port()
    peer_url = f"http://127.0.0.1:{port}"

    print(f"==> Starting rtci-peer on {peer_url}", flush=True)
    peer_proc = subprocess.Popen(
        [str(peer_exe), "--listen", f"127.0.0.1:{port}", "--ice-ip", "127.0.0.1"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    results: list[dict[str, Any]] = []
    try:
        wait_for_health(peer_url)
        for profile in profiles:
            dur, phases, needs_netem = profile_schedule(profile, args.quick)
            for mode in modes:
                if needs_netem and not netem_ok:
                    print(f"  [na] {profile:10} {mode:5}: {netem_reason}", flush=True)
                    results.append(
                        {
                            "profile": profile,
                            "mode": mode,
                            "status": "na",
                            "reason": netem_reason,
                        }
                    )
                    continue

                timeline_path = raw_dir / f"{profile}-{mode}.json"
                cmd = [
                    "node",
                    str(DRIVER),
                    "--peer-url",
                    peer_url,
                    "--mode",
                    mode,
                    "--profile",
                    profile,
                    "--duration",
                    str(dur),
                    "--poll-ms",
                    str(args.poll_ms),
                    "--phases-json",
                    json.dumps(phases),
                    "--out-json",
                    str(timeline_path),
                ]
                if needs_netem:
                    cmd.extend(["--netem-script", str(NETEM)])
                if args.chromium_executable:
                    cmd.extend(["--executable-path", args.chromium_executable])

                print(
                    f"==> Running profile={profile} mode={mode} duration={dur}s (poll={args.poll_ms}ms)",
                    flush=True,
                )
                try:
                    proc = subprocess.run(
                        cmd,
                        cwd=HERE,
                        capture_output=True,
                        text=True,
                        timeout=dur + 90,
                    )
                except subprocess.TimeoutExpired as e:
                    clear_netem()
                    results.append(
                        {
                            "profile": profile,
                            "mode": mode,
                            "status": "error",
                            "reason": f"timed out after {dur + 90}s",
                            "stderr": (e.stderr or "")[-2000:] if isinstance(e.stderr, str) else "",
                        }
                    )
                    continue
                finally:
                    if needs_netem:
                        clear_netem()

                if proc.returncode != 0:
                    err_tail = (proc.stderr or proc.stdout or "").strip()[-1500:]
                    print(f"  [error] {profile} {mode}: {err_tail}", flush=True)
                    results.append(
                        {
                            "profile": profile,
                            "mode": mode,
                            "status": "error",
                            "reason": f"driver exited with code {proc.returncode}",
                            "stderr": err_tail,
                        }
                    )
                    continue

                json_lines = [ln for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
                if not json_lines:
                    results.append(
                        {
                            "profile": profile,
                            "mode": mode,
                            "status": "error",
                            "reason": "driver emitted no JSON output",
                            "stderr": (proc.stderr or "")[-1500:],
                        }
                    )
                    continue
                cell = json.loads(json_lines[-1])
                cell["timeline_file"] = str(timeline_path.relative_to(out_dir))
                results.append(cell)
                s = cell.get("summary", {})
                print(
                    f"  [ok] {profile:10} {mode:5}: "
                    f"fps={fmt_num(s.get('video_fps_mean'))} "
                    f"freezes={s.get('freeze_count', 0)} "
                    f"jb={fmt_num(s.get('jitter_buffer_delay_ms_mean'))}ms "
                    f"rtt={fmt_num(s.get('rtt_ms_mean'))}ms "
                    f"loss={fmt_num(s.get('packets_lost_pct'), 2)}% "
                    f"rx={fmt_num(s.get('rx_bitrate_kbps_mean'), 0)}kbps",
                    flush=True,
                )
    finally:
        clear_netem()
        peer_proc.terminate()
        try:
            peer_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            peer_proc.kill()

    report = {
        "suite": "browser-quality",
        "run_profile": "quick" if args.quick else "full",
        "netem_available": netem_ok,
        "netem_reason": None if netem_ok else netem_reason,
        "environment": {
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "git_rev": cmd_output(["git", "rev-parse", "--short=12", "HEAD"]),
            "git_branch": cmd_output(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
            "rustc": cmd_output(["rustc", "--version"]),
            "node": cmd_output(["node", "--version"]),
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "results": results,
    }

    json_path = out_dir / "browser-quality-results.json"
    md_path = out_dir / "browser-quality-results.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n")
    md = render_markdown(report)
    md_path.write_text(md)

    print("\n" + md)
    print(f"Wrote:\n  - {json_path}\n  - {md_path}", flush=True)

    had_error = any(r.get("status") == "error" for r in results)
    return 1 if had_error else 0


if __name__ == "__main__":
    raise SystemExit(main())
