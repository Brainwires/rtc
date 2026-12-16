//! Differential oracle tests comparing `rtci-srtp`'s `PackedSentSlot` and
//! `SrtpSsrcState::next_rollover_count` against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/Srtp.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use super::{PackedSentSlot, SrtpSsrcState};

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

    {
        let mut stdin = child.stdin.take().expect("stdin");
        for cmd in commands {
            writeln!(stdin, "{cmd}").expect("write command");
        }
    }

    let stdout = child.stdout.take().expect("stdout");
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .map(|l| l.expect("read oracle line"))
        .collect();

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
