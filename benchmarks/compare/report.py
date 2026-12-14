#!/usr/bin/env python3
"""Turns a harness result file (harness.py) into Markdown tables.

One table per figure of each scenario: a row per matrix cell (its label), a column per stack.
A cell holds the median over the runs and, with more than one run, the range
(``median (min-max)``); ``n/a`` and ``error`` cells carry a footnote with the reason. The
machine description heads the output. Lower or higher is better as each table's title says.

Usage: ``report.py results.json [--out results.md]``.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

STACK_ORDER = [
    "rtci",
    "rtci-perf",
    "rtci-direct",
    "str0m",
    "webrtc-rs",
    "rustrtc",
    "pion",
    "libdatachannel",
]

# scenario -> [(metric, title, decimals)]
TABLES: dict[str, list[tuple[str, str, int]]] = {
    "throughput": [
        ("mbit_s", "Data channel throughput, Mbit/s (higher is better)", 1),
        ("msgs_per_s", "Data channel messages a second (higher is better)", 0),
        ("cpu_s_per_gbit", "CPU per gigabit carried, core-seconds (lower is better)", 3),
        ("allocs_per_msg", "Allocations per message, both ends (lower is better)", 1),
    ],
    "rtt": [
        ("p50_us", "Data channel round trip p50, us (lower is better)", 0),
        ("p99_us", "Data channel round trip p99, us (lower is better)", 0),
    ],
    "media": [
        ("cpu_us_per_packet", "SRTP media: CPU per packet, both ends, us (lower is better)", 2),
        ("packets_per_cpu_s", "SRTP media: packets per core-second (higher is better)", 0),
        ("delivered", "SRTP media: share of packets delivered (1.0 is all)", 3),
        ("jitter_us", "SRTP media: RFC 3550 interarrival jitter, us (lower is better)", 1),
        ("allocs_per_packet", "SRTP media: allocations per packet, both ends (lower is better)", 1),
    ],
    "forward": [
        ("packets_per_cpu_s", "Forwarding: packets delivered per core-second, whole process (higher is better)", 0),
        ("cpu_us_per_packet", "Forwarding: CPU per delivered packet, us (lower is better)", 2),
        ("delivered", "Forwarding: share of packets delivered (1.0 is all)", 3),
        ("allocs_per_packet", "Forwarding: allocations per delivered packet (lower is better)", 1),
    ],
    "room": [
        ("pps", "Many-to-many room: total forwarded packets a second (higher is better)", 0),
        ("cpu_us_per_packet", "Many-to-many room: CPU per forwarded packet, us (lower is better)", 2),
        ("packets_per_cpu_s", "Many-to-many room: forwarded packets per core-second (higher is better)", 0),
        ("delivered", "Many-to-many room: share of packets delivered (1.0 is all)", 3),
        ("rss_per_participant_bytes", "Many-to-many room: RSS per participant, bytes (lower is better)", 0),
        ("allocs_per_packet", "Many-to-many room: allocations per forwarded packet (lower is better)", 1),
    ],
    "setup": [
        ("p50_ms", "Setup, offer to data channel open at both ends, p50 ms (lower is better)", 2),
        ("p99_ms", "Setup p99 ms (lower is better)", 2),
    ],
    "failover": [
        ("failover_p50_ms", "ICE restart failover to DC round trip, p50 ms (lower is better)", 2),
        ("failover_p99_ms", "ICE restart failover to DC round trip, p99 ms (lower is better)", 2),
    ],
    "idle": [
        ("rss_bytes_per_pc", "Idle memory per peer connection, RSS bytes (lower is better)", 0),
        ("pss_bytes_per_pc", "Idle memory per peer connection, PSS bytes (lower is better)", 0),
        ("cpu_us_per_pc_s", "Idle CPU per peer connection, us per second (lower is better)", 2),
        ("connect_s", "Time to connect every pair, s (lower is better)", 2),
    ],
}

# Dedicated tail-latency tables rendered after their scenario's primary tables.
TAIL_LATENCY_TABLES: dict[str, tuple[str, list[tuple[str, str, int]]]] = {
    "forward": (
        "SFU forwarding tail latency (µs, lower is better)",
        [
            ("fwd_p50_us", "p50", 1),
            ("fwd_p95_us", "p95", 1),
            ("fwd_p99_us", "p99", 1),
            ("fwd_p999_us", "p99.9", 1),
            ("fwd_jitter_us", "jitter", 1),
        ],
    ),
    "room": (
        "Many-to-many room forwarding tail latency (µs, lower is better)",
        [
            ("fwd_p50_us", "p50", 1),
            ("fwd_p95_us", "p95", 1),
            ("fwd_p99_us", "p99", 1),
            ("fwd_p999_us", "p99.9", 1),
            ("fwd_jitter_us", "jitter", 1),
        ],
    ),
}


def fmt(x: float, decimals: int) -> str:
    return f"{x:,.{decimals}f}"


def cell_text(values: list[float], decimals: int) -> str:
    med = statistics.median(values)
    if len(values) == 1:
        return fmt(med, decimals)
    return f"{fmt(med, decimals)} ({fmt(min(values), decimals)}-{fmt(max(values), decimals)})"


def render(results: dict) -> str:
    env = results.get("environment", {})
    out = ["# Comparison results", ""]
    out.append(f"Profile `{results.get('profile')}`, {results.get('runs_per_cell')} run(s) a cell; "
               "a cell is the median and, over several runs, the range.")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    for key in ("date", "cpu", "cores", "memory_kib", "kernel", "arch", "governor", "rtci_rev",
                "github_run", "rustc", "go", "cc"):
        out.append(f"| {key} | {env.get(key) if env.get(key) is not None else 'n/a'} |")
    out.append("")

    runs = results.get("runs", [])
    versions: dict[str, str] = {}
    for r in runs:
        if r.get("version"):
            versions[r["stack"]] = r["version"]
    stacks = [s for s in STACK_ORDER if any(r["stack"] == s for r in runs)]
    stacks += sorted({r["stack"] for r in runs} - set(stacks))
    out.append("Versions: " + ", ".join(f"{s} `{versions.get(s, '?')}`" for s in stacks))
    out.append("")

    # (scenario, label) -> stack -> runs
    grid: dict[tuple[str, str], dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    labels: dict[str, list[str]] = defaultdict(list)
    for r in runs:
        key = (r.get("scenario"), r.get("label"))
        grid[key][r["stack"]].append(r)
        if r.get("label") not in labels[r.get("scenario")]:
            labels[r.get("scenario")].append(r.get("label"))

    notes: list[str] = []

    def note(text: str) -> str:
        if text not in notes:
            notes.append(text)
        return f"[{notes.index(text) + 1}]"

    def build_row(scenario: str, label: str, metric: str, decimals: int, row_label: str) -> str | None:
        cells = []
        any_value = False
        for stack in stacks:
            rs = grid[(scenario, label)].get(stack, [])
            values = [r["metrics"][metric] for r in rs
                      if r.get("status") == "ok" and isinstance(r.get("metrics"), dict)
                      and isinstance(r["metrics"].get(metric), (int, float))]
            if values:
                any_value = True
                failed = sum(1 for r in rs if r.get("status") == "error")
                text = cell_text(values, decimals)
                if failed:
                    text += " " + note(f"{stack}, {scenario} {label}: {failed} of {len(rs)} runs failed")
                cells.append(text)
            elif not rs:
                cells.append("")
            elif all(r.get("status") == "na" for r in rs):
                cells.append("n/a " + note(f"{stack}: {rs[0].get('reason')}"))
            elif any(r.get("status") == "error" for r in rs):
                reason = next(r.get("reason") for r in rs if r.get("status") == "error")
                cells.append("error " + note(f"{stack}, {scenario} {label}: {reason}"))
            else:
                cells.append("-")
        if any_value:
            return f"| {row_label} | " + " | ".join(cells) + " |"
        return None

    for scenario, tables in TABLES.items():
        if scenario not in labels:
            continue
        for metric, title, decimals in tables:
            rows = []
            # Runs that count allocations pay for the counting: their other figures are not
            # shown, and only they fill the allocation tables.
            counted = metric.startswith("allocs_")
            for label in labels[scenario]:
                if counted != label.endswith(", allocations"):
                    continue
                row = build_row(scenario, label, metric, decimals, label)
                if row is not None:
                    rows.append(row)
            if not rows:
                continue
            out.append(f"### {title}")
            out.append("")
            out.append("| | " + " | ".join(stacks) + " |")
            out.append("|---|" + "---:|" * len(stacks))
            out.extend(rows)
            out.append("")

        if scenario in TAIL_LATENCY_TABLES:
            tail_title, tail_metrics = TAIL_LATENCY_TABLES[scenario]
            tail_rows = []
            for label in labels[scenario]:
                if label.endswith(", allocations"):
                    continue
                for metric, suffix, decimals in tail_metrics:
                    row = build_row(scenario, label, metric, decimals, f"{label} ({suffix})")
                    if row is not None:
                        tail_rows.append(row)
            if tail_rows:
                out.append(f"### {tail_title}")
                out.append("")
                out.append("| | " + " | ".join(stacks) + " |")
                out.append("|---|" + "---:|" * len(stacks))
                out.extend(tail_rows)
                out.append("")

    if notes:
        out.append("Notes:")
        out.append("")
        out.extend(f"{i + 1}. {n}" for i, n in enumerate(notes))
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results", type=Path)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    text = render(json.loads(a.results.read_text()))
    if a.out:
        a.out.write_text(text + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
