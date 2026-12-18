//! Differential oracle tests comparing `rtci-record`'s `RtpClock` 32-bit
//! timestamp unwrapping and tick-to-time conversions against the formally
//! verified Lean 4 specification (`formal/lean/RtciFormal/RtpSync.lean` via
//! `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::sync::{AUDIO_RTP_CLOCK_RATE, RtpClock, VIDEO_RTP_CLOCK_RATE};

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn gen_range(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

fn find_oracle() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RTCI_LEAN_ORACLE") {
        let p = PathBuf::from(&path);
        assert!(
            p.exists(),
            "RTCI_LEAN_ORACLE={path} was set but does not exist"
        );
        return Some(p);
    }
    let fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../formal/lean/.lake/build/bin/rtci-oracle");
    fallback.exists().then_some(fallback)
}

fn run_oracle_batch(oracle: &PathBuf, commands: &[String]) -> Vec<String> {
    let mut child = Command::new(oracle)
        .arg("batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to spawn rtci-oracle");

    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");

    let lines = std::thread::scope(|s| {
        s.spawn(move || {
            let mut writer = BufWriter::new(stdin);
            for cmd in commands {
                writeln!(writer, "{cmd}").expect("write command");
            }
            writer.flush().expect("flush commands");
        });

        BufReader::new(stdout)
            .lines()
            .map(|l| l.expect("read oracle line"))
            .collect::<Vec<String>>()
    });

    let status = child.wait().expect("wait rtci-oracle");
    assert!(status.success(), "rtci-oracle exited with {status}");
    assert_eq!(lines.len(), commands.len(), "oracle line count mismatch");
    lines
}

fn run_clock_trace(clock_rate: u32, timestamps: &[u32]) -> (String, String) {
    let mut clock = RtpClock::new(clock_rate).expect("non-zero clock rate");
    let mut cmd = format!("rtp-clock-trace {clock_rate}");
    let mut out = Vec::with_capacity(timestamps.len());
    let mut prev_high = 0u64;

    for &ts in timestamps {
        let unwrapped = clock.update(ts).expect("no 64-bit overflow in trace");
        let high = clock
            .highest_unwrapped_ticks()
            .expect("clock initialized after first update");
        assert!(
            high >= prev_high,
            "high-water mark decreased from {prev_high} to {high}"
        );
        prev_high = high;
        cmd.push(' ');
        cmd.push_str(&ts.to_string());
        out.push(unwrapped.to_string());
    }
    (cmd, out.join(" "))
}

#[test]
fn lean_oracle_rtp_clock_boundaries() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_rtp_clock_boundaries (rtci-oracle not built)");
        return;
    };

    let boundary_traces: &[(u32, &[u32])] = &[
        // Direct u32::MAX -> 0 wraparound (+1 tick)
        (VIDEO_RTP_CLOCK_RATE, &[u32::MAX, 0, 1, 3000]),
        // Wraparound with out-of-order frame from before wrap
        (
            VIDEO_RTP_CLOCK_RATE,
            &[
                0xFFFF_F000,
                0xFFFF_FBB8,
                0x0000_1000,
                0xFFFF_FFE0,
                0x0000_2000,
            ],
        ),
        // Out-of-order near 0 clamping at 0
        (
            AUDIO_RTP_CLOCK_RATE,
            &[100, 50, 0, 0xFFFF_FF00, 99, 100, 200, 0],
        ),
        // Exact signed 32-bit half-space boundaries: +0, +(2^31 - 1), -(2^31)
        (
            VIDEO_RTP_CLOCK_RATE,
            &[
                0,
                0,
                0x7FFF_FFFF,
                0xFFFF_FFFE,
                0x7FFF_FFFE, // delta = -2^31 (clamps/subtracts 2^31)
                0xFFFF_FFFE,
                0x0000_0000,
            ],
        ),
        // Multiple full 32-bit wraparounds (10 steps of 2^30 = 2.5 wraps)
        (
            8_000,
            &[
                0x0000_0000,
                0x4000_0000,
                0x8000_0000,
                0xC000_0000,
                0x0000_0000,
                0x4000_0000,
                0x8000_0000,
                0xC000_0000,
                0x0000_0000,
                0x4000_0000,
            ],
        ),
    ];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &(rate, trace) in boundary_traces {
        let (cmd, out) = run_clock_trace(rate, trace);
        commands.push(cmd);
        rust_outputs.push(out);
    }

    // Boundary tick-to-ns and tick-to-ms conversions.
    for &rate in &[
        8_000u32,
        16_000,
        44_100,
        AUDIO_RTP_CLOCK_RATE,
        VIDEO_RTP_CLOCK_RATE,
    ] {
        let clock = RtpClock::new(rate).unwrap();
        let edge_ticks: &[u64] = &[
            0,
            1,
            u64::from(rate) - 1,
            u64::from(rate),
            u64::from(rate) + 1,
            u64::from(u32::MAX),
            1u64 << 40,
        ];
        for &ticks in edge_ticks {
            let ns = clock.ticks_to_ns(ticks).unwrap();
            let ms = clock.ticks_to_ms(ticks).unwrap();
            commands.push(format!("rtp-ticks-ns {ticks} {rate}"));
            rust_outputs.push(ns.to_string());
            commands.push(format!("rtp-ticks-ms {ticks} {rate}"));
            rust_outputs.push(ms.to_string());
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "rtp-clock boundary mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_rtp_clock_traces_and_conversions() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_randomized_rtp_clock_traces_and_conversions (rtci-oracle not built)"
        );
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x8E0C_0001_2026);
    const CLOCK_RATES: &[u32] = &[
        VIDEO_RTP_CLOCK_RATE,
        AUDIO_RTP_CLOCK_RATE,
        8_000,
        16_000,
        44_100,
    ];

    let mut commands = Vec::with_capacity(4_040);
    let mut rust_outputs = Vec::with_capacity(4_040);
    let mut trace_ops = 0usize;

    // 1. 40 randomized multi-step traces x 250 timestamps = 10,000 RtpClock::update ops.
    for trace_idx in 0..40usize {
        let rate = CLOCK_RATES[trace_idx % CLOCK_RATES.len()];
        let mut cur_ts = match trace_idx % 4 {
            0 => 0u32,
            1 => u32::MAX.wrapping_sub(5_000),
            2 => (1u32 << 31).wrapping_sub(1_000),
            _ => rng.next_u32(),
        };

        let mut timestamps = Vec::with_capacity(250);
        for step in 0..250usize {
            let ts = if step == 0 {
                cur_ts
            } else {
                match trace_idx % 5 {
                    // Normal media cadence with occasional out-of-order jitter
                    0 => {
                        let cadence = if rate == VIDEO_RTP_CLOCK_RATE {
                            3_000
                        } else {
                            960
                        };
                        if rng.gen_range(5) == 0 {
                            let back = (rng.gen_range(10_000) + 1) as u32;
                            cur_ts.wrapping_sub(back)
                        } else {
                            cur_ts = cur_ts.wrapping_add(cadence + (rng.gen_range(500) as u32));
                            cur_ts
                        }
                    }
                    // Frequent wraparounds via large forward jumps (2^28..2^30) + reorders
                    1 => {
                        if rng.gen_range(4) == 0 {
                            let back = (rng.gen_range(1u64 << 20) + 1) as u32;
                            cur_ts.wrapping_sub(back)
                        } else {
                            let jump = (1u32 << 28) + (rng.gen_range(1u64 << 29) as u32);
                            cur_ts = cur_ts.wrapping_add(jump);
                            cur_ts
                        }
                    }
                    // Heavy clamp-at-0 out-of-order bursts near initial timestamp
                    2 => {
                        if step < 40 && rng.gen_range(2) == 0 {
                            cur_ts.wrapping_sub((rng.gen_range(50_000) + 1) as u32)
                        } else {
                            let delta = rng.gen_range(5_000) as u32;
                            cur_ts = cur_ts.wrapping_add(delta);
                            cur_ts
                        }
                    }
                    // Edge deltas near +/- 2^31 boundary
                    3 => {
                        let edge = match rng.gen_range(5) {
                            0 => 0u32,
                            1 => 0x7FFF_FFFFu32,
                            2 => 0x8000_0000u32,
                            3 => 0xFFFF_FFFFu32,
                            _ => rng.next_u32(),
                        };
                        let candidate = cur_ts.wrapping_add(edge);
                        if (edge as i32) >= 0 {
                            cur_ts = candidate;
                        }
                        candidate
                    }
                    // Completely uniform random 32-bit timestamps
                    _ => rng.next_u32(),
                }
            };
            timestamps.push(ts);
        }

        trace_ops += timestamps.len();
        let (cmd, out) = run_clock_trace(rate, &timestamps);
        commands.push(cmd);
        rust_outputs.push(out);
    }

    // 2. 2,000 random (ticks, clock_rate) pairs comparing ticks_to_ns and ticks_to_ms
    //    (4,000 conversion oracle queries).
    for i in 0..2_000usize {
        let rate = if i % 5 == 0 {
            1 + (rng.gen_range(192_000) as u32)
        } else {
            CLOCK_RATES[rng.gen_range(CLOCK_RATES.len() as u64) as usize]
        };
        let clock = RtpClock::new(rate).unwrap();
        // Bound ticks so ticks * 1e9 / rate fits in u64 without overflow.
        let max_ticks = ((u128::from(u64::MAX) * u128::from(rate)) / 1_000_000_000u128)
            .min(u128::from(u64::MAX)) as u64;
        let ticks = match i % 6 {
            0 => 0,
            1 => max_ticks,
            2 => rng.gen_range(100_000),
            3 => u64::from(rng.next_u32()),
            _ => rng.gen_range(max_ticks.saturating_add(1).max(1)),
        };

        let ns = clock.ticks_to_ns(ticks).unwrap();
        let ms = clock.ticks_to_ms(ticks).unwrap();

        commands.push(format!("rtp-ticks-ns {ticks} {rate}"));
        rust_outputs.push(ns.to_string());
        commands.push(format!("rtp-ticks-ms {ticks} {rate}"));
        rust_outputs.push(ms.to_string());
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized rtp-clock mismatch for `{cmd}`");
    }

    eprintln!(
        "lean_oracle_randomized_rtp_clock_traces_and_conversions: {} trace ops + 4000 conversion queries ({} batch lines) matched in {:.2?}",
        trace_ops,
        commands.len(),
        started.elapsed()
    );
}
