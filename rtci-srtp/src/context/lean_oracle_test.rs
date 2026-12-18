//! Differential oracle tests comparing `rtci-srtp`'s `PackedSentSlot` and
//! `SrtpSsrcState::next_rollover_count` against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/Srtp.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use super::{PackedSentSlot, SrtpSsrcState};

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
fn lean_oracle_srtp_packed_sent_slot() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_srtp_packed_sent_slot (rtci-oracle not built)");
        return;
    };

    let indices: &[u64] = &[0, 1, 1024, 65_535, 65_536, (1 << 32) - 1, (1 << 48) - 1];
    let epochs: &[u32] = &[0, 1, 255, 0x3FFF, 0x7FFF];
    let fps: &[u64] = &[0, 1, 0xDEAD_BEEF_CAFE_BABE, u64::MAX];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &idx in indices {
        for &ep in epochs {
            for &fp in fps {
                let slot = PackedSentSlot::pack(idx, fp, ep);
                let unpacked = slot.unpack();
                let occ = if slot.is_occupied() { 1 } else { 0 };
                commands.push(format!("srtp-pack {idx} {fp} {ep}"));
                rust_outputs.push(format!(
                    "{occ} {} {} {}",
                    unpacked.index, unpacked.epoch, unpacked.fingerprint
                ));
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "PackedSentSlot mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_srtp_next_rollover_count() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_srtp_next_rollover_count (rtci-oracle not built)");
        return;
    };

    let state_indices: &[u64] = &[
        0,
        1,
        32_767,
        32_768,
        32_769,
        65_535,
        65_536,
        65_536 + 32_767,
        65_536 + 32_768,
        65_536 + 65_535,
        (100u64 << 16) + 1234,
        (u32::MAX as u64) << 16,
        ((u32::MAX as u64) << 16) + 32_768,
        ((u32::MAX as u64) << 16) + 65_535,
    ];
    let seqs: &[u16] = &[0, 1, 100, 32_767, 32_768, 32_769, 65_534, 65_535];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &index in state_indices {
        for &processed in &[false, true] {
            let st = SrtpSsrcState {
                ssrc: 0x1234_5678,
                index,
                rollover_has_processed: processed,
                replay_detector: None,
                sent_indexes: Default::default(),
            };
            let proc_bit = if processed { 1 } else { 0 };
            for &seq in seqs {
                let (roc, diff, wrapped) = st.next_rollover_count(seq);
                let wrap_bit = if wrapped { 1 } else { 0 };
                commands.push(format!("srtp-roc {index} {proc_bit} {seq}"));
                rust_outputs.push(format!("{roc} {diff} {wrap_bit}"));
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "next_rollover_count mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_srtp_pack_and_roc() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_srtp_pack_and_roc (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x5279_0002_2026);
    let mut commands = Vec::with_capacity(10_000);
    let mut rust_outputs = Vec::with_capacity(10_000);

    // 1. 5,000 random (index, fingerprint, epoch) tuples comparing PackedSentSlot vs srtp-pack.
    const INDEX_EDGES: &[u64] = &[
        0,
        1,
        65_535,
        65_536,
        (1u64 << 32) - 1,
        1u64 << 32,
        (1u64 << 48) - 2,
        (1u64 << 48) - 1,
        1u64 << 48,
        u64::MAX - 1,
        u64::MAX,
    ];
    const EPOCH_EDGES: &[u32] = &[0, 1, 15, 16, 255, 0x3FFF, 0x7FFE, 0x7FFF, 0x8000, u32::MAX];

    for i in 0..5_000 {
        let idx = if i % 5 == 0 {
            INDEX_EDGES[rng.gen_range(INDEX_EDGES.len() as u64) as usize]
        } else if i % 5 == 1 {
            rng.next_u64() & ((1u64 << 48) - 1)
        } else {
            rng.next_u64()
        };
        let fp = if i % 10 == 0 {
            match rng.gen_range(4) {
                0 => 0,
                1 => 1,
                2 => u64::MAX,
                _ => 0xDEAD_BEEF_CAFE_BABE,
            }
        } else {
            rng.next_u64()
        };
        let ep = if i % 4 == 0 {
            EPOCH_EDGES[rng.gen_range(EPOCH_EDGES.len() as u64) as usize]
        } else if i % 4 == 1 {
            rng.next_u32() & 0x7FFF
        } else {
            rng.next_u32()
        };

        let slot = PackedSentSlot::pack(idx, fp, ep);
        let unpacked = slot.unpack();
        let occ = if slot.is_occupied() { 1 } else { 0 };
        commands.push(format!("srtp-pack {idx} {fp} {ep}"));
        rust_outputs.push(format!(
            "{occ} {} {} {}",
            unpacked.index, unpacked.epoch, unpacked.fingerprint
        ));
    }

    // 2. 5,000 random multi-step (index, rollover_has_processed, seq) queries (50 traces x 100 steps)
    //    covering u16::MAX wraparounds, backward reorderings, median boundaries, and ROC overflow.
    for trace in 0..50usize {
        let (init_index, init_processed) = match trace % 5 {
            // Fresh SSRC state (rollover_has_processed = false).
            0 => (0u64, false),
            // ROC = 0 near u16::MAX wraparound.
            1 => (65_500u64 + rng.gen_range(36), true),
            // Mid-ROC random state.
            2 => {
                let roc = u64::from(rng.next_u32() & 0x0FFF_FFFF);
                let seq = u64::from(rng.next_u16());
                ((roc << 16) | seq, true)
            }
            // Around SEQ_NUM_MEDIAN (32768) boundary at ROC 0 and ROC >= 1.
            3 => {
                let roc = if trace % 2 == 0 {
                    0u64
                } else {
                    1 + rng.gen_range(10)
                };
                let seq = 32_765u64 + rng.gen_range(8);
                ((roc << 16) | seq, true)
            }
            // Near u32::MAX ROC overflow boundary.
            _ => {
                let roc = u64::from(u32::MAX - (rng.gen_range(2) as u32));
                let seq = 65_500u64 + rng.gen_range(36);
                ((roc << 16) | seq, true)
            }
        };

        let mut st = SrtpSsrcState {
            ssrc: 0x1234_5678u32.wrapping_add(trace as u32),
            index: init_index,
            rollover_has_processed: init_processed,
            replay_detector: None,
            sent_indexes: Default::default(),
        };

        for _ in 0..100 {
            let local_seq = st.index as u16;
            let seq = match rng.gen_range(10) {
                // Forward step (often crossing u16::MAX -> 0)
                0..=3 => local_seq.wrapping_add(1 + rng.gen_range(64) as u16),
                // Backward reordering within window
                4..=5 => local_seq.wrapping_sub(1 + rng.gen_range(256) as u16),
                // Exact SEQ_NUM_MEDIAN boundary probes
                6..=7 => {
                    let delta = match rng.gen_range(6) {
                        0 => 32_767u16,
                        1 => 32_768u16,
                        2 => 32_769u16,
                        3 => 32_767u16.wrapping_neg(),
                        4 => 32_768u16.wrapping_neg(),
                        _ => 32_769u16.wrapping_neg(),
                    };
                    local_seq.wrapping_add(delta)
                }
                // Boundary absolute sequence numbers
                8 => [0, 1, 32_767, 32_768, 32_769, 65_534, 65_535][rng.gen_range(7) as usize],
                // Uniform random u16
                _ => rng.next_u16(),
            };

            let proc_bit = if st.rollover_has_processed { 1 } else { 0 };
            let (roc, diff, wrapped) = st.next_rollover_count(seq);
            let wrap_bit = if wrapped { 1 } else { 0 };
            commands.push(format!("srtp-roc {} {proc_bit} {seq}", st.index));
            rust_outputs.push(format!("{roc} {diff} {wrap_bit}"));

            // Evolve state when packet does not overflow ROC (80% accepted, 20% probe-only).
            if !wrapped && rng.gen_range(10) < 8 {
                let can_advance = diff <= 0
                    || st
                        .index
                        .checked_add(diff as u64)
                        .is_some_and(|n| n < (1u64 << 48));
                if can_advance {
                    st.update_rollover_count(seq, diff);
                }
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized SRTP mismatch for `{cmd}`");
    }

    eprintln!(
        "rtci-srtp randomized oracle: 5,000 pack + 5,000 multi-step roc queries verified in {:?}",
        started.elapsed()
    );
}
