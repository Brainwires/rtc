#!/usr/bin/env python3
"""Binary & WASM footprint benchmark for `rtci 0.9+`.

Builds and strips (on temporary copies so build outputs stay intact):
  - `librtci_c.so` / `librtci_c.dylib` (`rtci-c` C11 shared library)
  - `rtci` minimal example binary (`examples/data-channels-simple`)
  - `wasm32-unknown-unknown` `.wasm` (`benchmarks/ecosystem/wasm-footprint`, if target installed)
  - Comparison stripped binaries from `benchmarks/compare` (`rtci`, `str0m`, `pion`,
    `libdatachannel`) when present (or built via `--build-compare`).

Outputs clean JSON and Markdown tables.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def strip_and_measure(src: Path, kind: str) -> dict[str, Any]:
    raw_bytes = src.stat().st_size
    with tempfile.TemporaryDirectory(prefix="rtci-strip-") as tmp:
        copy = Path(tmp) / src.name
        shutil.copy2(src, copy)
        stripped_bytes = raw_bytes
        if kind == "wasm":
            wasm_strip = shutil.which("wasm-strip")
            if wasm_strip:
                subprocess.run([wasm_strip, str(copy)], check=False, stderr=subprocess.DEVNULL)
            stripped_bytes = copy.stat().st_size
        else:
            strip_bin = shutil.which("strip")
            if strip_bin:
                cmd = [strip_bin]
                if platform.system() == "Darwin":
                    # `-x` strips local symbols on macOS dylibs/binaries safely.
                    cmd.append("-x")
                cmd.append(str(copy))
                res = subprocess.run(cmd, check=False, stderr=subprocess.DEVNULL)
                if res.returncode == 0:
                    stripped_bytes = copy.stat().st_size
        gz_bytes = len(gzip.compress(copy.read_bytes(), compresslevel=9))
    return {
        "raw_bytes": raw_bytes,
        "stripped_bytes": stripped_bytes,
        "gzip_bytes": gz_bytes,
        "stripped_kib": stripped_bytes / 1024.0,
        "gzip_kib": gz_bytes / 1024.0,
    }


def has_wasm32_target() -> bool:
    try:
        out = subprocess.check_output(
            ["rustup", "target", "list", "--installed"], text=True, stderr=subprocess.DEVNULL
        )
        return "wasm32-unknown-unknown" in out.splitlines()
    except Exception:
        return False


def shared_lib_ext() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        return "dylib"
    if sys_name == "Windows":
        return "dll"
    return "so"


def measure_item(
    name: str,
    category: str,
    path: Path | None,
    kind: str = "native",
    skip_reason: str | None = None,
) -> dict[str, Any]:
    if path is None or not path.exists():
        return {
            "name": name,
            "category": category,
            "available": False,
            "skip_reason": skip_reason or "artifact not built",
        }
    sizes = strip_and_measure(path, kind)
    return {
        "name": name,
        "category": category,
        "available": True,
        "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
        **sizes,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("### Binary & WASM Stripped Footprint\n")
    lines.append("| Artifact | Category | Raw (KiB) | Stripped (KiB) | Stripped + gzip (KiB) |")
    lines.append("|---|---|---:|---:|---:|")
    for item in report["artifacts"]:
        if not item["available"]:
            reason = item.get("skip_reason", "na")
            lines.append(f"| {item['name']} | {item['category']} | *na ({reason})* | — | — |")
            continue
        lines.append(
            f"| {item['name']} | {item['category']} | "
            f"{item['raw_bytes'] / 1024.0:.1f} | "
            f"{item['stripped_kib']:.1f} | "
            f"{item['gzip_kib']:.1f} |"
        )
    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure stripped binary and WASM footprint")
    parser.add_argument("--json", type=Path, default=None, help="Output JSON path")
    parser.add_argument("--md", type=Path, default=None, help="Output Markdown path")
    parser.add_argument("--no-build", action="store_true", help="Do not invoke cargo build")
    parser.add_argument(
        "--build-compare",
        action="store_true",
        help="Also attempt to build benchmarks/compare binaries if missing",
    )
    args = parser.parse_args()

    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")

    artifacts: list[dict[str, Any]] = []

    # 1. rtci-c shared library (`librtci_c.so` / `.dylib`)
    if not args.no_build:
        subprocess.run(
            ["cargo", "build", "--release", "-p", "rtci-c"],
            cwd=ROOT,
            env=env,
            check=True,
        )
    ext = shared_lib_ext()
    rtci_c_lib = ROOT / "target" / "release" / f"librtci_c.{ext}"
    artifacts.append(measure_item(f"`librtci_c.{ext}` (C11 ABI)", "rtci-c", rtci_c_lib))

    # 2. rtci minimal example binary (`data-channels-simple`)
    if not args.no_build:
        subprocess.run(
            ["cargo", "build", "--release", "--example", "data-channels-simple"],
            cwd=ROOT,
            env=env,
            check=True,
        )
    rtci_min_bin = ROOT / "target" / "release" / "examples" / "data-channels-simple"
    artifacts.append(measure_item("`rtci` minimal example (`data-channels-simple`)", "rtci", rtci_min_bin))

    # 3. wasm32-unknown-unknown `.wasm`
    wasm_dir = ROOT / "benchmarks" / "ecosystem" / "wasm-footprint"
    wasm_out = (
        wasm_dir
        / "target"
        / "wasm32-unknown-unknown"
        / "release"
        / "rtci_wasm_footprint.wasm"
    )
    if has_wasm32_target():
        if not args.no_build:
            wasm_env = env.copy()
            wasm_env["CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS"] = (
                '--cfg getrandom_backend="custom"'
            )
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--release",
                    "--target",
                    "wasm32-unknown-unknown",
                    "--manifest-path",
                    str(wasm_dir / "Cargo.toml"),
                ],
                cwd=ROOT,
                env=wasm_env,
                check=True,
            )
        artifacts.append(
            measure_item(
                "`rtci-wasm-footprint.wasm` (RTP/RTCP/SDP/NetEQ)",
                "wasm32",
                wasm_out,
                kind="wasm",
            )
        )
    else:
        artifacts.append(
            measure_item(
                "`rtci-wasm-footprint.wasm` (RTP/RTCP/SDP/NetEQ)",
                "wasm32",
                None,
                kind="wasm",
                skip_reason="wasm32-unknown-unknown target not installed",
            )
        )

    # 4. Comparison harness binaries (`benchmarks/compare`) if available
    compare_dir = ROOT / "benchmarks" / "compare"
    if args.build_compare and (compare_dir / "run.sh").exists():
        for stack in ("rtci", "str0m", "pion", "libdatachannel"):
            subprocess.run(
                [str(compare_dir / "run.sh"), "build", stack],
                cwd=ROOT,
                env=env,
                check=False,
            )

    compare_bins = [
        ("`bench-rtci` (compare harness)", compare_dir / "rtci" / "target" / "release" / "bench-rtci"),
        ("`bench-str0m` (compare harness)", compare_dir / "str0m" / "target" / "release" / "bench-str0m"),
        ("`bench-pion` (compare harness)", compare_dir / "build" / "pion" / "bench-pion"),
        (
            "`bench-libdatachannel` (compare harness)",
            compare_dir / "build" / "libdatachannel" / "bench-libdatachannel",
        ),
    ]
    for label, bin_path in compare_bins:
        # Also check pion's alternate in-tree build path
        if not bin_path.exists() and "pion" in label:
            alt = compare_dir / "pion" / "bench-pion"
            if alt.exists():
                bin_path = alt
        artifacts.append(
            measure_item(
                label,
                "compare",
                bin_path if bin_path.exists() else None,
                skip_reason="not built (run benchmarks/compare/run.sh build)",
            )
        )

    report = {
        "suite": "footprint",
        "os": platform.system(),
        "arch": platform.machine(),
        "artifacts": artifacts,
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
