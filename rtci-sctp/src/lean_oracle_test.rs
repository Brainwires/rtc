//! Differential oracle tests comparing `rtci-sctp`'s RFC 1982 serial-number
//! arithmetic (`sna32*`, `sna16lt`) against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/Sctp.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::util::{sna16lt, sna32gt, sna32gte, sna32lt, sna32lte};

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

    fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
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

#[test]
fn lean_oracle_sctp_serial_number_arithmetic() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_sctp_serial_number_arithmetic (rtci-oracle not built)");
        return;
    };

    let vals32: &[u32] = &[
        0,
        1,
        2,
        1000,
        0x7FFF_FFFE,
        0x7FFF_FFFF,
        0x8000_0000,
        0x8000_0001,
        0x8000_0002,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];

    let vals16: &[u16] = &[0, 1, 2, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &a in vals32 {
        for &b in vals32 {
            commands.push(format!("sctp-sna32 {a} {b}"));
            let b0 = |x: bool| if x { 1 } else { 0 };
            rust_outputs.push(format!(
                "{} {} {} {}",
                b0(sna32lt(a, b)),
                b0(sna32lte(a, b)),
                b0(sna32gt(a, b)),
                b0(sna32gte(a, b)),
            ));
        }
    }

    for &a in vals16 {
        for &b in vals16 {
            commands.push(format!("sctp-sna16 {a} {b}"));
            rust_outputs.push(if sna16lt(a, b) { "1" } else { "0" }.to_string());
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "SCTP SNA mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_sctp_sna() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_sctp_sna (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x5C79_0004_2026);
    let mut commands = Vec::with_capacity(10_000);
    let mut rust_outputs = Vec::with_capacity(10_000);

    const ANCHORS32: &[u32] = &[
        0,
        1,
        0x7FFF_FFFE,
        0x7FFF_FFFF,
        0x8000_0000,
        0x8000_0001,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
    ];
    const ANCHORS16: &[u16] = &[0, 1, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF];

    let b0 = |x: bool| if x { 1 } else { 0 };

    // 1. 6,000 random 32-bit pairs weighted heavily near boundaries, antipodes, and wrap clusters.
    for i in 0..6_000 {
        let (a, b) = match i % 5 {
            // Near 0, u32::MAX, i32::MAX, 0x8000_0000
            0 => {
                let base_a = ANCHORS32[rng.gen_range(ANCHORS32.len() as u64) as usize];
                let base_b = ANCHORS32[rng.gen_range(ANCHORS32.len() as u64) as usize];
                let da = (rng.gen_range(5) as i32) - 2;
                let db = (rng.gen_range(5) as i32) - 2;
                (
                    base_a.wrapping_add_signed(da),
                    base_b.wrapping_add_signed(db),
                )
            }
            // Antipodal (a, a ^ 0x8000_0000 +/- delta)
            1 => {
                let a = rng.next_u32();
                let delta = (rng.gen_range(5) as i32) - 2;
                let b = (a ^ 0x8000_0000).wrapping_add_signed(delta);
                (a, b)
            }
            // Nearby wrap clusters around 0 / u32::MAX
            2 => {
                let a = 0u32.wrapping_add_signed((rng.gen_range(65) as i32) - 32);
                let b = a.wrapping_add_signed((rng.gen_range(65) as i32) - 32);
                (a, b)
            }
            // Random a with small signed delta (including equal pairs)
            3 => {
                let a = rng.next_u32();
                let delta = (rng.gen_range(2049) as i32) - 1024;
                (a, a.wrapping_add_signed(delta))
            }
            // Uniform random 32-bit pairs
            _ => (rng.next_u32(), rng.next_u32()),
        };

        commands.push(format!("sctp-sna32 {a} {b}"));
        rust_outputs.push(format!(
            "{} {} {} {}",
            b0(sna32lt(a, b)),
            b0(sna32lte(a, b)),
            b0(sna32gt(a, b)),
            b0(sna32gte(a, b)),
        ));
    }

    // 2. 4,000 random 16-bit pairs with the same boundary/antipode/wrap-cluster weighting.
    for i in 0..4_000 {
        let (a, b) = match i % 5 {
            0 => {
                let base_a = ANCHORS16[rng.gen_range(ANCHORS16.len() as u64) as usize];
                let base_b = ANCHORS16[rng.gen_range(ANCHORS16.len() as u64) as usize];
                let da = (rng.gen_range(5) as i16) - 2;
                let db = (rng.gen_range(5) as i16) - 2;
                (
                    base_a.wrapping_add_signed(da),
                    base_b.wrapping_add_signed(db),
                )
            }
            1 => {
                let a = rng.next_u16();
                let delta = (rng.gen_range(5) as i16) - 2;
                let b = (a ^ 0x8000).wrapping_add_signed(delta);
                (a, b)
            }
            2 => {
                let a = 0u16.wrapping_add_signed((rng.gen_range(65) as i16) - 32);
                let b = a.wrapping_add_signed((rng.gen_range(65) as i16) - 32);
                (a, b)
            }
            3 => {
                let a = rng.next_u16();
                let delta = (rng.gen_range(513) as i16) - 256;
                (a, a.wrapping_add_signed(delta))
            }
            _ => (rng.next_u16(), rng.next_u16()),
        };

        commands.push(format!("sctp-sna16 {a} {b}"));
        rust_outputs.push(if sna16lt(a, b) { "1" } else { "0" }.to_string());
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized SCTP SNA mismatch for `{cmd}`");
    }

    eprintln!(
        "rtci-sctp randomized oracle: 6,000 sna32 + 4,000 sna16 queries verified in {:?}",
        started.elapsed()
    );
}
