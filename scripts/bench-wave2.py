#!/usr/bin/env python3
"""Unified runner for the `rtci` Wave 2 benchmark suite.

Runs any subset of the 5 Wave 2 suites:
  - shard       : Multi-core `ShardPool` (`UfragMux`, `mio`, `recvmmsg`/`sendmmsg`/GSO) SRTP
                  forwarding scaling + batched-vs-single-packet UDP I/O comparison
  - dos         : Adversarial / DoS resilience under live UDP floods (STUN, DTLS ClientHello,
                  SRTP corrupted auth-tag, SRTP replay-window duplicates)
  - soak        : Long-duration soak & churn stability (RSS slope, PSS, FDs, threads, ICE restarts)
  - audio-dsp   : Full `rtci-audio` pure-Rust DSP stack (`sonora` AEC3/NS/AGC2 + `opus-rs` + NetEQ)
  - sfu-compare : Head-to-head real-world SFU server comparison (`rtci-sfu` vs `mediasoup` vs `LiveKit`)

Produces unified `wave2-results.json` and `wave2-results.md` in `--out`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
WAVE2_DIR = ROOT / "benchmarks" / "wave2"
SFU_COMPARE_DIR = ROOT / "benchmarks" / "sfu-compare"

ALL_SUITES = ["shard", "dos", "soak", "audio-dsp", "sfu-compare"]


def cmd_output(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def build_wave2_bins(bins: list[str], env: dict[str, str]) -> None:
    if not bins:
        return
    cmd = [
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        str(WAVE2_DIR / "Cargo.toml"),
    ]
    for b in bins:
        cmd.extend(["--bin", b])
    print(f"==> Building Wave 2 binaries: {', '.join(bins)}", flush=True)
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)


def run_wave2_bin(
    binary: str,
    slug: str,
    out_dir: Path,
    quick: bool,
    extra_args: list[str],
    env: dict[str, str],
) -> tuple[dict[str, Any], str]:
    json_path = out_dir / f"{slug}.json"
    md_path = out_dir / f"{slug}.md"
    exe = WAVE2_DIR / "target" / "release" / binary
    cmd = [str(exe), "--json", str(json_path), "--md", str(md_path), *extra_args]
    if quick:
        cmd.append("--quick")
    print(f"==> Running {binary} ({slug})", flush=True)
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)
    return json.loads(json_path.read_text()), md_path.read_text()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the rtci Wave 2 benchmark suite")
    parser.add_argument(
        "--suites",
        default="all",
        help="Comma-separated suites (shard,dos,soak,audio-dsp,sfu-compare) or 'all'",
    )
    parser.add_argument("--quick", action="store_true", help="Fast smoke mode")
    parser.add_argument(
        "--soak-minutes",
        type=float,
        default=None,
        help="Override soak duration in minutes (default: 0.25 in --quick, 2.0 in full)",
    )
    parser.add_argument(
        "--shards",
        default="",
        help="Optional comma-separated shard counts for bench_shard_scale (e.g. 1,2,4,8)",
    )
    parser.add_argument(
        "--sfu-servers",
        default="rtci-sfu,mediasoup,livekit",
        help="Comma-separated SFU servers for sfu-compare",
    )
    parser.add_argument("--out", type=Path, default=ROOT / "wave2-results", help="Output dir")
    args = parser.parse_args()

    if args.suites.strip().lower() in ("", "all"):
        suites = list(ALL_SUITES)
    else:
        suites = [s.strip().lower() for s in args.suites.split(",") if s.strip()]
        invalid = [s for s in suites if s not in ALL_SUITES]
        if invalid:
            print(f"error: unknown suite(s): {', '.join(invalid)}", file=sys.stderr)
            return 2

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")

    metadata = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "git_sha": cmd_output(["git", "rev-parse", "--short=12", "HEAD"]),
        "git_branch": cmd_output(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "rustc": cmd_output(["rustc", "--version"]),
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "quick": args.quick,
        "suites": suites,
    }

    combined_json: dict[str, Any] = {
        "metadata": metadata,
        "results": {},
    }
    md_sections: list[str] = [
        f"# `rtci` Wave 2 Systems & SFU Benchmark Suite ({'quick' if args.quick else 'full'})\n",
        f"- **Revision:** `{metadata['git_sha']}` (`{metadata['git_branch']}`)",
        f"- **Toolchain:** `{metadata['rustc']}`",
        f"- **Host:** `{metadata['os']}` ({metadata['arch']}, {metadata['cpu_count']} CPUs)",
        f"- **Timestamp (UTC):** `{metadata['timestamp_utc']}`\n",
    ]

    # Build all requested Rust wave2 binaries in one cargo invocation.
    bin_map = {
        "shard": "bench_shard_scale",
        "dos": "bench_dos_resilience",
        "soak": "bench_soak",
        "audio-dsp": "bench_audio_dsp",
    }
    bins_to_build = [bin_map[s] for s in suites if s in bin_map]
    build_wave2_bins(bins_to_build, env)

    if "shard" in suites:
        extra = ["--shards", args.shards] if args.shards.strip() else []
        data, md = run_wave2_bin("bench_shard_scale", "shard", out_dir, args.quick, extra, env)
        combined_json["results"]["shard"] = data
        md_sections.append(md)

    if "dos" in suites:
        data, md = run_wave2_bin("bench_dos_resilience", "dos", out_dir, args.quick, [], env)
        combined_json["results"]["dos"] = data
        md_sections.append(md)

    if "soak" in suites:
        extra = []
        if args.soak_minutes is not None:
            dur_secs = max(int(round(args.soak_minutes * 60.0)), 5)
            extra.extend(["--duration-secs", str(dur_secs)])
            sample_iv = max(min(dur_secs // 6, 30), 2)
            extra.extend(["--sample-interval-secs", str(sample_iv)])
        data, md = run_wave2_bin("bench_soak", "soak", out_dir, args.quick, extra, env)
        combined_json["results"]["soak"] = data
        md_sections.append(md)

    if "audio-dsp" in suites:
        data, md = run_wave2_bin("bench_audio_dsp", "audio_dsp", out_dir, args.quick, [], env)
        combined_json["results"]["audio_dsp"] = data
        md_sections.append(md)

    if "sfu-compare" in suites:
        json_path = out_dir / "sfu_compare.json"
        md_path = out_dir / "sfu_compare.md"
        cmd = [
            sys.executable,
            str(SFU_COMPARE_DIR / "run.py"),
            "--servers",
            args.sfu_servers,
            "--json",
            str(json_path),
            "--md",
            str(md_path),
        ]
        if args.quick:
            cmd.append("--quick")
        print("==> Running sfu-compare harness", flush=True)
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        combined_json["results"]["sfu_compare"] = json.loads(json_path.read_text())
        md_sections.append(md_path.read_text())

    unified_json = out_dir / "wave2-results.json"
    unified_md = out_dir / "wave2-results.md"
    unified_json.write_text(json.dumps(combined_json, indent=2) + "\n")
    unified_md.write_text("\n".join(md_sections))
    print(f"\nWrote {unified_json} and {unified_md}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
