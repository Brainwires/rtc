#!/usr/bin/env python3
"""Runner for the Hardware vs. Software Video Codec Matrix benchmark (`benchmarks/hw-video`).

Builds the standalone `rtci-bench-hw-video` binary in release mode, runs the requested
resolution/bitrate/content/backend matrix, enriches `hw-video-results.json` and
`hw-video-results.md` with host metadata, and prints the Markdown summary.

Usage:
    python3 benchmarks/hw-video/run.py --quick --out ./hw-video-results
    python3 benchmarks/hw-video/run.py --resolutions 1280x720@30,1920x1080@60 --bitrates 1500,4000
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def cmd_output(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def cpu_model() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        return cmd_output(["sysctl", "-n", "machdep.cpu.brand_string"])
    if sys_name == "Linux":
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except Exception:
            pass
    return platform.processor() or "unknown"


def host_metadata() -> dict[str, Any]:
    return {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "git_rev": cmd_output(["git", "rev-parse", "--short=12", "HEAD"]),
        "git_branch": cmd_output(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "rustc": cmd_output(["rustc", "--version"]),
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "cpu": cpu_model(),
        "cpu_count": os.cpu_count(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run rtci-video hardware vs. software codec matrix")
    parser.add_argument("--quick", action="store_true", help="Shorter frame counts for fast runs")
    parser.add_argument("--frames", type=int, default=None, help="Override frame count per cell")
    parser.add_argument(
        "--resolutions",
        default="1280x720@30,1920x1080@60,3840x2160@30",
        help="Comma-separated WxH@FPS specs",
    )
    parser.add_argument(
        "--bitrates",
        default="1500,4000,8000",
        help="Comma-separated target bitrates in kbps",
    )
    parser.add_argument(
        "--content",
        default="screen,camera",
        help="Comma-separated content patterns (screen,camera)",
    )
    parser.add_argument(
        "--backends",
        default="all",
        help="Comma-separated backend IDs or 'all'",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=HERE / "results",
        help="Output directory for hw-video-results.json and hw-video-results.md",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip cargo build --release if the binary is already compiled",
    )
    args = parser.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "hw-video-results.json"
    md_path = out_dir / "hw-video-results.md"

    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")

    if not args.skip_build:
        build_cmd = [
            "cargo",
            "build",
            "--release",
            "--manifest-path",
            str(HERE / "Cargo.toml"),
        ]
        print(f"==> Building hw-video benchmark: {' '.join(build_cmd)}", flush=True)
        subprocess.run(build_cmd, cwd=ROOT, env=env, check=True)

    exe_name = "rtci-bench-hw-video.exe" if platform.system() == "Windows" else "rtci-bench-hw-video"
    exe = HERE / "target" / "release" / exe_name
    if not exe.exists():
        print(f"error: benchmark binary not found at {exe}", file=sys.stderr)
        return 1

    run_cmd = [
        str(exe),
        "--resolutions",
        args.resolutions,
        "--bitrates",
        args.bitrates,
        "--content",
        args.content,
        "--backends",
        args.backends,
        "--json",
        str(json_path),
        "--md",
        str(md_path),
    ]
    if args.quick:
        run_cmd.append("--quick")
    if args.frames is not None:
        run_cmd.extend(["--frames", str(args.frames)])

    print(f"==> Running hw-video benchmark: {' '.join(run_cmd)}", flush=True)
    subprocess.run(run_cmd, cwd=ROOT, env=env, check=True)

    # Enrich JSON and Markdown with host metadata.
    meta = host_metadata()
    data = json.loads(json_path.read_text())
    data["environment"] = meta
    json_path.write_text(json.dumps(data, indent=2) + "\n")

    raw_md = md_path.read_text()
    header = (
        f"<!-- Generated by benchmarks/hw-video/run.py -->\n"
        f"> **Host**: `{meta['cpu']}` ({meta['cpu_count']} cores, `{meta['os']} {meta['arch']}`) · "
        f"**Commit**: `{meta['git_rev']}` (`{meta['git_branch']}`) · "
        f"**Toolchain**: `{meta['rustc']}` · "
        f"**Timestamp**: `{meta['timestamp_utc']}`\n\n"
    )
    md_path.write_text(header + raw_md)
    print(f"\nWrote:\n  - {json_path}\n  - {md_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
