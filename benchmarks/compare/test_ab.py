#!/usr/bin/env python3
"""Unit tests for benchmarks/compare/ab.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ab  # noqa: E402
import harness  # noqa: E402
import report  # noqa: E402


def make_run(stack: str, scenario: str, label: str, run: int, metrics: dict, status: str = "ok") -> dict:
    return {
        "stack": stack,
        "scenario": scenario,
        "label": label,
        "run": run,
        "status": status,
        "metrics": metrics,
    }


class TestAbHarness(unittest.TestCase):
    def test_round_order_alternates_base_and_head(self) -> None:
        self.assertEqual(ab.round_order(0, ["str0m", "webrtc-rs"]),
                         ["rtci-base", "rtci-head", "str0m", "webrtc-rs"])
        self.assertEqual(ab.round_order(1, ["str0m", "webrtc-rs"]),
                         ["rtci-head", "rtci-base", "str0m", "webrtc-rs"])
        self.assertEqual(ab.round_order(2, []), ["rtci-base", "rtci-head"])
        self.assertEqual(ab.round_order(3, []), ["rtci-head", "rtci-base"])

    def test_base_regression_timing_lower_is_better(self) -> None:
        row = ab.TargetRow("media", "m", "cpu_us_per_packet", "media", False, 2, target_vs_str0m=0.90)
        # Same within noise
        self.assertEqual(ab.is_base_regression(row, [90.0, 92.0, 91.0], [91.5, 92.5, 90.5])[0], False)
        # Separated and >5% slower -> regression
        self.assertEqual(ab.is_base_regression(row, [90.0, 91.0, 92.0], [97.0, 98.0, 99.0])[0], True)
        # >10% slower median even if overlapping -> regression
        self.assertEqual(ab.is_base_regression(row, [90.0, 90.0, 105.0], [100.0, 100.0, 102.0])[0], True)
        # Faster -> not regression
        self.assertEqual(ab.is_base_regression(row, [90.0, 91.0, 92.0], [30.0, 31.0, 32.0])[0], False)

    def test_base_regression_timing_higher_is_better(self) -> None:
        row = ab.TargetRow("throughput", "t", "mbit_s", "tp", True, 1, target_vs_str0m=1.10)
        # Faster throughput
        self.assertEqual(ab.is_base_regression(row, [500.0, 510.0, 505.0], [700.0, 710.0, 705.0])[0], False)
        # Separated and >5% lower -> regression
        self.assertEqual(ab.is_base_regression(row, [500.0, 510.0, 505.0], [470.0, 475.0, 472.0])[0], True)

    def test_base_regression_alloc_and_memory(self) -> None:
        alloc_row = ab.TargetRow("media", "m", "allocs_per_packet", "allocs", False, 1,
                                 target_abs_max=1.0, kind="alloc")
        self.assertEqual(ab.is_base_regression(alloc_row, [52.0, 52.1], [52.2, 52.2])[0], False)
        self.assertEqual(ab.is_base_regression(alloc_row, [52.0, 52.0], [52.5, 52.5])[0], True)

        mem_row = ab.TargetRow("idle", "100 pairs", "rss_bytes_per_pc", "rss", False, 0,
                               target_abs_max=72 * 1024, kind="memory")
        self.assertEqual(ab.is_base_regression(mem_row, [200_000.0], [204_000.0])[0], False)
        self.assertEqual(ab.is_base_regression(mem_row, [200_000.0], [210_000.0])[0], True)

    def test_evaluate_gates_and_delivery_sanity(self) -> None:
        results = {
            "profile": "quick",
            "runs_per_cell": 2,
            "base_label": "v0.6.13",
            "head_label": "head",
            "refs": ["str0m"],
            "environment": {"cpu": "TestCPU"},
            "runs": [
                make_run("rtci-base", "media", "1 conn x 1000 pps x 1200 B", 0,
                         {"cpu_us_per_packet": 90.0, "delivered": 1.0}),
                make_run("rtci-head", "media", "1 conn x 1000 pps x 1200 B", 0,
                         {"cpu_us_per_packet": 20.0, "delivered": 1.0}),
                make_run("str0m", "media", "1 conn x 1000 pps x 1200 B", 0,
                         {"cpu_us_per_packet": 25.0, "delivered": 1.0}),
                make_run("rtci-base", "media", "1 conn x 1000 pps x 1200 B, allocations", 0,
                         {"allocs_per_packet": 55.0}),
                make_run("rtci-head", "media", "1 conn x 1000 pps x 1200 B, allocations", 0,
                         {"allocs_per_packet": 0.8}),
                make_run("str0m", "media", "1 conn x 1000 pps x 1200 B, allocations", 0,
                         {"allocs_per_packet": 2.4}),
            ],
        }
        md, failures = ab.evaluate_and_render(
            results, check_base=True, require_beat_base=True, check_targets=True
        )
        self.assertEqual(failures, [])
        self.assertIn("Gate: **PASS**", md)
        self.assertIn("0.80x", md)

        # Delivery drop on head must fail even if CPU is fast.
        bad = json.loads(json.dumps(results))
        bad["runs"][1]["metrics"]["delivered"] = 0.50
        _, bad_failures = ab.evaluate_and_render(bad, check_base=True)
        self.assertTrue(any("delivered" in f for f in bad_failures))

        # Target miss fails only when check_targets=True.
        slow_vs_str0m = json.loads(json.dumps(results))
        slow_vs_str0m["runs"][1]["metrics"]["cpu_us_per_packet"] = 24.0  # 0.96x str0m (> 0.90x)
        _, f_base = ab.evaluate_and_render(slow_vs_str0m, check_base=True, check_targets=False)
        self.assertEqual(f_base, [])
        _, f_target = ab.evaluate_and_render(slow_vs_str0m, check_base=True, check_targets=True)
        self.assertTrue(any("missed target" in f for f in f_target))

    def test_report_only_cli(self) -> None:
        results = {
            "profile": "quick",
            "runs_per_cell": 1,
            "base_label": "v0.6.13",
            "head_label": "v0.6.13",
            "refs": ["str0m"],
            "environment": {},
            "runs": [
                make_run("rtci-base", "rtt", "200 B", 0, {"p50_us": 200.0, "p99_us": 300.0}),
                make_run("rtci-head", "rtt", "200 B", 0, {"p50_us": 200.0, "p99_us": 300.0}),
                make_run("str0m", "rtt", "200 B", 0, {"p50_us": 80.0, "p99_us": 120.0}),
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ab-results.json"
            p.write_text(json.dumps(results), encoding="utf-8")
            rc_ok = ab.main(["--report-only", str(p), "--check-base", "--out", td])
            self.assertEqual(rc_ok, 0)
            self.assertTrue((Path(td) / "ab-report.md").is_file())
            rc_fail = ab.main(["--report-only", str(p), "--check-base", "--check-targets"])
            self.assertEqual(rc_fail, 1)


class TestHarnessAndReport(unittest.TestCase):
    def test_profiles_and_cells(self) -> None:
        self.assertIn("wan", harness.PROFILES)
        self.assertIn("room", harness.SCENARIOS)
        self.assertIn("failover", harness.SCENARIOS)
        for variant in ("rtci-perf", "rtci-direct"):
            self.assertIn(variant, harness.STACKS)
        # Default stacks for quick/wan unchanged; full/scale include rtci-perf.
        self.assertEqual(
            harness.DEFAULT_STACKS,
            ["rtci", "str0m", "webrtc-rs", "rustrtc", "pion", "libdatachannel"],
        )
        self.assertIn("rtci-perf", harness.PROFILES["full"].default_stacks)
        self.assertIn("rtci-perf", harness.PROFILES["scale"].default_stacks)

        # Room cells in scale (10 and 20) and full (10).
        scale_rooms = [c for c in harness.PROFILES["scale"].cells if c.scenario == "room"]
        self.assertEqual(len(scale_rooms), 2)
        self.assertIn("10 participants (90 streams)", scale_rooms[0].label)
        self.assertIn("20 participants (380 streams)", scale_rooms[1].label)
        self.assertIn("--seconds", scale_rooms[0].argv((5.0, 20.0)))

        # Failover cell in quick & full.
        full_failovers = [c for c in harness.PROFILES["full"].cells if c.scenario == "failover"]
        self.assertEqual(len(full_failovers), 1)
        self.assertEqual(full_failovers[0].argv((2.0, 10.0)), ["failover", "--count", "20"])

        # WAN profile has all 3 impairment tiers with netem flags.
        wan_cells = harness.PROFILES["wan"].cells
        self.assertEqual(len(wan_cells), 10)
        self.assertTrue(all(c.netem for c in wan_cells))
        self.assertTrue(any("50ms RTT, 0% loss" in c.label and "65536 B" in c.label for c in wan_cells))
        self.assertTrue(any("50ms RTT, 1% loss" in c.label and c.scenario == "media" for c in wan_cells))
        self.assertTrue(any("100ms RTT, 2% loss" in c.label and c.scenario == "forward" for c in wan_cells))

    def test_report_renders_tail_latency_room_failover_and_variants(self) -> None:
        results = {
            "profile": "full",
            "runs_per_cell": 1,
            "environment": {"cpu": "TestCPU"},
            "runs": [
                make_run("rtci", "forward", "1 -> 10 x 1000 pps x 1200 B", 0, {
                    "packets_per_cpu_s": 50000.0,
                    "cpu_us_per_packet": 20.0,
                    "delivered": 1.0,
                    "fwd_p50_us": 120.5,
                    "fwd_p95_us": 180.0,
                    "fwd_p99_us": 240.2,
                    "fwd_p999_us": 410.0,
                    "fwd_jitter_us": 14.3,
                }),
                make_run("rtci-perf", "forward", "1 -> 10 x 1000 pps x 1200 B", 0, {
                    "packets_per_cpu_s": 60000.0,
                    "cpu_us_per_packet": 16.7,
                    "delivered": 1.0,
                    "fwd_p50_us": 110.0,
                    "fwd_p95_us": 160.0,
                    "fwd_p99_us": 210.0,
                    "fwd_p999_us": 350.0,
                    "fwd_jitter_us": 11.2,
                }),
                make_run("rtci-direct", "room", "10 participants (90 streams) x 100 pps x 1200 B", 0, {
                    "pps": 9000.0,
                    "cpu_us_per_packet": 35.0,
                    "packets_per_cpu_s": 28571.0,
                    "delivered": 1.0,
                    "rss_per_participant_bytes": 120000.0,
                    "fwd_p50_us": 250.0,
                    "fwd_p95_us": 400.0,
                    "fwd_p99_us": 550.0,
                    "fwd_p999_us": 900.0,
                    "fwd_jitter_us": 22.5,
                }),
                make_run("rtci", "failover", "ICE restart to DC echo", 0, {
                    "failover_p50_ms": 12.4,
                    "failover_p99_ms": 18.9,
                }),
                make_run("rtci-direct", "failover", "ICE restart to DC echo", 0, None, status="na")
                | {"reason": "failover requires SDP ICE restart"},
                make_run("rtci", "media", "1 conn x 1000 pps x 1200 B", 0, {
                    "cpu_us_per_packet": 25.0,
                    "packets_per_cpu_s": 40000.0,
                    "delivered": 1.0,
                    "jitter_us": 8.4,
                }),
            ],
        }
        md = report.render(results)
        # Stack column order keeps rtci, rtci-perf, rtci-direct in order.
        self.assertIn("| | rtci | rtci-perf | rtci-direct |", md)
        # Dedicated SFU forwarding tail latency table.
        self.assertIn("### SFU forwarding tail latency (µs, lower is better)", md)
        self.assertIn("| 1 -> 10 x 1000 pps x 1200 B (p50) | 120.5 | 110.0 |", md)
        self.assertIn("| 1 -> 10 x 1000 pps x 1200 B (p99.9) | 410.0 | 350.0 |", md)
        self.assertIn("| 1 -> 10 x 1000 pps x 1200 B (jitter) | 14.3 | 11.2 |", md)
        # Room tables & tail latency table.
        self.assertIn("### Many-to-many room: total forwarded packets a second (higher is better)", md)
        self.assertIn("### Many-to-many room: RSS per participant, bytes (lower is better)", md)
        self.assertIn("### Many-to-many room forwarding tail latency (µs, lower is better)", md)
        # Failover table with n/a note for rtci-direct.
        self.assertIn("### ICE restart failover to DC round trip, p50 ms (lower is better)", md)
        self.assertIn("### ICE restart failover to DC round trip, p99 ms (lower is better)", md)
        self.assertIn("n/a [1]", md)
        # Media jitter table.
        self.assertIn("### SRTP media: RFC 3550 interarrival jitter, us (lower is better)", md)

    def test_report_backward_compatible_without_tail_latency(self) -> None:
        results = {
            "profile": "quick",
            "runs_per_cell": 1,
            "environment": {},
            "runs": [
                make_run("rtci", "forward", "1 -> 1 x 1000 pps x 1200 B", 0, {
                    "packets_per_cpu_s": 40000.0,
                    "cpu_us_per_packet": 25.0,
                    "delivered": 1.0,
                }),
            ],
        }
        md = report.render(results)
        self.assertIn("### Forwarding: packets delivered per core-second", md)
        self.assertNotIn("SFU forwarding tail latency", md)


if __name__ == "__main__":
    unittest.main()
