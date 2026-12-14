#!/usr/bin/env python3
"""Unified runner for the `rtci 0.9+` ecosystem benchmark suite.

Runs any subset of the 7 ecosystem suites:
  - crypto    : PQ / CNSA 2.0 / FIPS 140-3 handshake + SRTP across crypto providers
  - sframe    : RFC 9605 E2EE + combined SFrame+SRTP vs SRTP-only overhead
  - neteq     : NetEQ per-10ms CPU + Gilbert-Elliott bursty loss x jitter speech quality
  - sfu       : SFU room routing, simulcast RID switch, VP9 L3T3 SVC filter, heap footprint
  - video     : ReceivePipeline assembly + feature-gated 720p codec matrix
  - turn      : Live head-to-head TURN relay throughput & allocation scale (`rtci-turn` vs `coturn`)
  - c-ffi     : `rtci-c` C11 ABI per-packet overhead vs native Rust `rtci`
  - footprint : Stripped `librtci_c`, minimal `rtci`, `.wasm`, and comparison binaries

Produces one unified `ecosystem-results.json` and `ecosystem-results.md` in `--out`.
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
ECO_DIR = ROOT / "benchmarks" / "ecosystem"
TURN_DIR = ROOT / "benchmarks" / "turn-compare"

ALL_SUITES = ["crypto", "sframe", "neteq", "sfu", "video", "turn", "c-ffi", "footprint"]


def cmd_output(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def default_video_features() -> list[str]:
    feats = ["video-vp8", "video-av1", "video-libvpx", "video-dav1d", "video-openh264"]
    if platform.system() == "Darwin":
        feats.append("video-videotoolbox")
    return feats


def run_eco_bin(
    binary: str,
    features: list[str],
    out_dir: Path,
    slug: str,
    quick: bool,
    env: dict[str, str],
) -> tuple[dict[str, Any], str]:
    json_path = out_dir / f"{slug}.json"
    md_path = out_dir / f"{slug}.md"

    build_cmd = [
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        str(ECO_DIR / "Cargo.toml"),
        "--bin",
        binary,
        "--no-default-features",
        "--features",
        ",".join(features),
    ]
    print(f"==> Building {binary} ({','.join(features)})", flush=True)
    subprocess.run(build_cmd, cwd=ROOT, env=env, check=True)

    exe = ECO_DIR / "target" / "release" / binary
    run_cmd = [str(exe), "--json", str(json_path), "--md", str(md_path)]
    if quick:
        run_cmd.append("--quick")
    print(f"==> Running {binary} ({slug})", flush=True)
    subprocess.run(run_cmd, cwd=ROOT, env=env, check=True)

    return json.loads(json_path.read_text()), md_path.read_text()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the rtci ecosystem benchmark suite")
    parser.add_argument(
        "--suites",
        default="all",
        help="Comma-separated suites (crypto,sframe,neteq,sfu,video,turn,c-ffi,footprint) or 'all'",
    )
    parser.add_argument(
        "--crypto-providers",
        default="crypto-ring,crypto-aws-lc",
        help="Comma-separated crypto features for the crypto suite (crypto-ring,crypto-aws-lc,crypto-aws-lc-fips)",
    )
    parser.add_argument(
        "--video-features",
        default="",
        help="Comma-separated video features for bench_video (empty = platform auto)",
    )
    parser.add_argument("--quick", action="store_true", help="Fast smoke mode")
    parser.add_argument("--out", type=Path, default=ROOT / "ecosystem-results", help="Output dir")
    args = parser.parse_args()

    if args.suites.strip().lower() in ("", "all"):
        suites = list(ALL_SUITES)
    else:
        suites = [s.strip().lower() for s in args.suites.split(",") if s.strip()]
        invalid = [s for s in suites if s not in ALL_SUITES]
        if invalid:
            print(f"error: unknown suite(s): {', '.join(invalid)}", file=sys.stderr)
            return 2

    providers = [p.strip() for p in args.crypto_providers.split(",") if p.strip()]
    video_feats = (
        [f.strip() for f in args.video_features.split(",") if f.strip()]
        if args.video_features.strip()
        else default_video_features()
    )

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
        f"# `rtci` Ecosystem Benchmark Suite ({'quick' if args.quick else 'full'})\n",
        f"- **Revision:** `{metadata['git_sha']}` (`{metadata['git_branch']}`)",
        f"- **Toolchain:** `{metadata['rustc']}`",
        f"- **Host:** `{metadata['os']}` ({metadata['arch']}, {metadata['cpu_count']} CPUs)",
        f"- **Timestamp (UTC):** `{metadata['timestamp_utc']}`\n",
    ]

    if "crypto" in suites:
        crypto_results = {}
        for prov in providers:
            slug = f"crypto_{prov.replace('-', '_')}"
            data, md = run_eco_bin("bench_crypto_profiles", [prov], out_dir, slug, args.quick, env)
            crypto_results[prov] = data
            md_sections.append(md)
        combined_json["results"]["crypto"] = crypto_results

    if "sframe" in suites:
        data, md = run_eco_bin("bench_sframe", ["crypto-ring"], out_dir, "sframe", args.quick, env)
        combined_json["results"]["sframe"] = data
        md_sections.append(md)

    if "neteq" in suites:
        data, md = run_eco_bin("bench_neteq", ["crypto-ring"], out_dir, "neteq", args.quick, env)
        combined_json["results"]["neteq"] = data
        md_sections.append(md)

    if "sfu" in suites:
        data, md = run_eco_bin("bench_sfu", ["crypto-ring"], out_dir, "sfu", args.quick, env)
        combined_json["results"]["sfu"] = data
        md_sections.append(md)

    if "video" in suites:
        feats = ["crypto-ring", *video_feats]
        data, md = run_eco_bin("bench_video", feats, out_dir, "video", args.quick, env)
        combined_json["results"]["video"] = data
        md_sections.append(md)

    if "turn" in suites:
        json_path = out_dir / "turn.json"
        md_path = out_dir / "turn.md"
        cmd = [
            sys.executable,
            str(TURN_DIR / "run.py"),
            "--json",
            str(json_path),
            "--md",
            str(md_path),
        ]
        if args.quick:
            cmd.append("--quick")
        print("==> Running turn-compare harness", flush=True)
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        combined_json["results"]["turn"] = json.loads(json_path.read_text())
        md_sections.append(md_path.read_text())

    if "c-ffi" in suites:
        data, md = run_eco_bin("bench_c_ffi", ["crypto-ring"], out_dir, "c_ffi", args.quick, env)
        combined_json["results"]["c_ffi"] = data
        md_sections.append(md)

    if "footprint" in suites:
        json_path = out_dir / "footprint.json"
        md_path = out_dir / "footprint.md"
        cmd = [
            sys.executable,
            str(ROOT / "scripts" / "bench-footprint.py"),
            "--json",
            str(json_path),
            "--md",
            str(md_path),
        ]
        print("==> Running binary & WASM footprint benchmark", flush=True)
        subprocess.run(cmd, cwd=ROOT, env=env, check=True)
        combined_json["results"]["footprint"] = json.loads(json_path.read_text())
        md_sections.append(md_path.read_text())

    unified_json = out_dir / "ecosystem-results.json"
    unified_md = out_dir / "ecosystem-results.md"
    unified_json.write_text(json.dumps(combined_json, indent=2) + "\n")
    unified_md.write_text("\n".join(md_sections))
    print(f"\nWrote {unified_json} and {unified_md}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
