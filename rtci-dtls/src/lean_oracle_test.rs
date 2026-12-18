//! Differential oracle tests comparing `rtci-dtls`'s DTLS 1.3 sequence-number
//! reconstruction, read-epoch pruning, and `KeyUpdateUnderOldKeys` (RFC 9147 §4.2.2, §8)
//! guard against the formally verified Lean 4 specification (`formal/lean/RtciFormal/Dtls.lean`
//! via `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use bytes::BytesMut;

use crate::dtls13::conn::{EPOCH_APPLICATION, EPOCH_EARLY, EPOCH_HANDSHAKE, MAX_SEND_EPOCH};
use crate::dtls13::handshake_test::{
    Pair, client_addr, client_builder, server_addr, server_builder, take,
};
use crate::dtls13::messages::{self, alert};
use crate::dtls13::record::{CONTENT_TYPE_HANDSHAKE, reconstruct_sequence_number};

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

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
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
fn lean_oracle_dtls13_reconstruct_sequence_number() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_dtls13_reconstruct_sequence_number (rtci-oracle not built)"
        );
        return;
    };

    let expected_values: &[u64] = &[
        0,
        1,
        127,
        128,
        129,
        255,
        256,
        384,
        511,
        512,
        32767,
        32768,
        32769,
        65535,
        65536,
        98304,
        (1u64 << 24) - 1,
        1u64 << 24,
        (1u64 << 48) - 129,
        (1u64 << 48) - 1,
    ];
    let trunc8_values: &[u64] = &[0, 1, 0x7f, 0x80, 0x81, 0xfe, 0xff];
    let trunc16_values: &[u64] = &[0, 1, 0x00ff, 0x7fff, 0x8000, 0x8001, 0xfffe, 0xffff];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &expected in expected_values {
        for &t in trunc8_values {
            let r = reconstruct_sequence_number(t, 8, expected);
            commands.push(format!("dtls-reconstruct-seq {t} 8 {expected}"));
            rust_outputs.push(r.to_string());
        }
        for &t in trunc16_values {
            let r = reconstruct_sequence_number(t, 16, expected);
            commands.push(format!("dtls-reconstruct-seq {t} 16 {expected}"));
            rust_outputs.push(r.to_string());
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(
            r, l,
            "DTLS 1.3 sequence reconstruction mismatch for `{cmd}`"
        );
    }
}

#[test]
fn lean_oracle_dtls13_epoch_progression_and_key_update_guard() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_dtls13_epoch_progression_and_key_update_guard (rtci-oracle not built)"
        );
        return;
    };

    let mut pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false),
    )
    .expect("Pair::new")
    .complete();

    let fmt_epochs =
        |eps: &[u64]| -> String { eps.iter().map(u64::to_string).collect::<Vec<_>>().join(" ") };

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    // Initial post-handshake server read epochs: [2, 3].
    let mut prev_epochs = pair.server_conn().read_epochs_for_test();
    assert_eq!(prev_epochs, vec![EPOCH_HANDSHAKE, EPOCH_APPLICATION]);

    // Drive 4 consecutive legitimate client KeyUpdates (epochs 3 -> 4 -> 5 -> 6 -> 7)
    // and cross-check every resulting read-epoch window & 2-bit epoch selection against Lean.
    for step in 0..4u64 {
        let msg_epoch = EPOCH_APPLICATION + step;
        pair.client
            .update_keys(pair.now, server_addr(), false)
            .expect("client update_keys");
        let ku = take(&mut pair.client);
        pair.deliver_to_server(ku);
        let ack = take(&mut pair.server);
        pair.deliver_to_client(ack);

        // Send an app-data record under the new epoch so the server observes it.
        let payload = format!("epoch-{}", msg_epoch + 1);
        let received = pair.client_sends(payload.as_bytes());
        assert_eq!(received, vec![payload.into_bytes()]);

        let next_epochs = pair.server_conn().read_epochs_for_test();
        commands.push(format!(
            "dtls-epoch-advance {msg_epoch} {}",
            fmt_epochs(&prev_epochs)
        ));
        rust_outputs.push(fmt_epochs(&next_epochs));

        // Check RFC 9147 §4.2.2 2-bit epoch selection across all 4 wire values (0..4).
        for bits in 0..4u64 {
            let expected_rust = next_epochs
                .iter()
                .copied()
                .filter(|e| (e & 3) == bits)
                .max()
                .map_or_else(|| "none".to_owned(), |e| e.to_string());
            commands.push(format!(
                "dtls-epoch-select {bits} {}",
                fmt_epochs(&next_epochs)
            ));
            rust_outputs.push(expected_rust);
        }

        prev_epochs = next_epochs;
    }

    // Now test Security Review F-2 (`KeyUpdateUnderOldKeys`):
    // Craft two KeyUpdates sealed under the same current epoch; the first advances,
    // the second arrives under the now-older epoch and MUST be refused.
    let mut stale_pair = Pair::new(
        client_builder(),
        server_builder().with_cookie_exchange(false),
    )
    .expect("Pair::new")
    .complete();
    let initial_epochs = stale_pair.server_conn().read_epochs_for_test();

    let mut key_updates = Vec::new();
    for _ in 0..2 {
        let message_seq = stale_pair.client_conn().next_send_seq;
        stale_pair.client_conn().next_send_seq = message_seq.wrapping_add(1);
        let body = messages::key_update(false);
        let fragment =
            messages::handshake_fragment(messages::KEY_UPDATE, body.len(), message_seq, 0, &body);
        let record = stale_pair
            .client_conn()
            .seal_for_fuzzing(CONTENT_TYPE_HANDSHAKE, &fragment)
            .expect("seal key update");
        key_updates.push(BytesMut::from(&record[..]));
    }

    // First KeyUpdate under epoch 3 succeeds -> [2, 3, 4].
    stale_pair.deliver_to_server(vec![key_updates[0].clone()]);
    let after_first = stale_pair.server_conn().read_epochs_for_test();
    commands.push(format!(
        "dtls-epoch-advance {EPOCH_APPLICATION} {}",
        fmt_epochs(&initial_epochs)
    ));
    rust_outputs.push(fmt_epochs(&after_first));

    // Second KeyUpdate still under epoch 3 while epoch 4 is active -> refused!
    stale_pair.deliver_to_server(vec![key_updates[1].clone()]);
    assert!(stale_pair.server.is_connection_failed(&client_addr()));
    assert_eq!(
        stale_pair.server_conn().fatal_alerts(),
        (Some(alert::UNEXPECTED_MESSAGE), None)
    );
    commands.push(format!(
        "dtls-epoch-advance {EPOCH_APPLICATION} {}",
        fmt_epochs(&after_first)
    ));
    rust_outputs.push("refuse".to_owned());

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "DTLS 1.3 epoch window mismatch for `{cmd}`");
    }
}

/// Mirror of `Conn13::on_post_handshake_message(KEY_UPDATE)` + `advance_read_keys`
/// (`rtci-dtls/src/dtls13/conn.rs:3245-3261, 3420-3425`).
fn rust_advance_read_epoch_window(epochs: &[u64], msg_epoch: u64) -> Option<Vec<u64>> {
    if epochs.iter().any(|&e| e > msg_epoch) {
        return None;
    }
    let newest = epochs.iter().copied().max().unwrap_or(EPOCH_APPLICATION) + 1;
    let mut next = Vec::with_capacity(epochs.len() + 1);
    next.extend_from_slice(epochs);
    next.push(newest);
    next.retain(|&e| e < EPOCH_APPLICATION || e.saturating_add(1) >= newest);
    Some(next)
}

/// Mirror of RFC 9147 §4.2.2 2-bit read-epoch selection (`rtci-dtls/src/dtls13/conn.rs:2260-2265`).
fn rust_select_read_epoch(epochs: &[u64], epoch_bits: u64) -> Option<u64> {
    let target = epoch_bits & 3;
    epochs.iter().copied().filter(|&e| (e & 3) == target).max()
}

#[test]
fn lean_oracle_randomized_dtls_seq_and_epochs() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_dtls_seq_and_epochs (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0xD715_1303_2026);
    let mut commands = Vec::with_capacity(10_000);
    let mut rust_outputs = Vec::with_capacity(10_000);

    // 1. 6,000 random (truncated, bits ∈ {8, 16}, expected) triples across 48-bit space + wrap zones.
    const SEQ_MASK_48: u64 = (1u64 << 48) - 1;
    const EXPECTED_ANCHORS: &[u64] = &[
        0,
        128,
        256,
        32_768,
        65_536,
        1u64 << 24,
        1u64 << 32,
        (1u64 << 48) - 65_536,
        (1u64 << 48) - 256,
        (1u64 << 48) - 1,
    ];

    for i in 0..6_000 {
        let bits: u32 = if rng.next_bool() { 8 } else { 16 };
        let window = 1u64 << bits;
        let half = window / 2;

        let expected = match i % 5 {
            0 | 1 => {
                let anchor =
                    EXPECTED_ANCHORS[rng.gen_range(EXPECTED_ANCHORS.len() as u64) as usize];
                let jitter = rng.gen_range(512);
                if rng.next_bool() {
                    anchor.saturating_add(jitter).min(SEQ_MASK_48)
                } else {
                    anchor.saturating_sub(jitter)
                }
            }
            2 => rng.gen_range(window * 4),
            _ => rng.next_u64() & SEQ_MASK_48,
        };

        let truncated = match rng.gen_range(5) {
            // Near half-window wrap boundaries (-half-2 ..= -half+2 or +half-2 ..= +half+2)
            0 => {
                let offset = half.saturating_sub(2) + rng.gen_range(5);
                let target = if rng.next_bool() {
                    expected.wrapping_add(offset)
                } else {
                    expected.wrapping_sub(offset)
                };
                target & (window - 1)
            }
            // Small delta around expected
            1 => {
                let delta = rng.gen_range(32);
                let target = if rng.next_bool() {
                    expected.wrapping_add(delta)
                } else {
                    expected.wrapping_sub(delta)
                };
                target & (window - 1)
            }
            // Unmasked truncated value (> window) to verify masking parity
            2 => rng.next_u64() & 0xFFFF_FFFF,
            // Uniform in 0..window
            _ => rng.gen_range(window),
        };

        let r = reconstruct_sequence_number(truncated, bits, expected);
        commands.push(format!(
            "dtls-reconstruct-seq {truncated} {bits} {expected}"
        ));
        rust_outputs.push(r.to_string());
    }

    // 2. 4,000 random epoch-window advance (2,000) & 2-bit selection (2,000) traces.
    let fmt_epochs =
        |eps: &[u64]| -> String { eps.iter().map(u64::to_string).collect::<Vec<_>>().join(" ") };

    for trace in 0..40usize {
        let mut epochs: Vec<u64> = match trace % 4 {
            0 => vec![EPOCH_HANDSHAKE, EPOCH_APPLICATION],
            1 => vec![EPOCH_EARLY, EPOCH_HANDSHAKE, EPOCH_APPLICATION],
            2 => vec![EPOCH_APPLICATION],
            _ => {
                let base = EPOCH_APPLICATION + 1 + rng.gen_range(MAX_SEND_EPOCH - 10_000);
                vec![EPOCH_HANDSHAKE, base - 1, base]
            }
        };

        for _ in 0..50 {
            let max_ep = epochs.iter().copied().max().unwrap_or(EPOCH_APPLICATION);
            let msg_epoch = match rng.gen_range(10) {
                // Legitimate KeyUpdate under current newest read epoch
                0..=6 => max_ep,
                // Stale KeyUpdate under older epoch (F-2 KeyUpdateUnderOldKeys)
                7..=8 => max_ep.saturating_sub(1 + rng.gen_range(4)),
                // Edge case: ahead epoch
                _ => max_ep.saturating_add(1),
            };

            let adv = rust_advance_read_epoch_window(&epochs, msg_epoch);
            commands.push(format!(
                "dtls-epoch-advance {msg_epoch} {}",
                fmt_epochs(&epochs)
            ));
            match &adv {
                Some(next) => {
                    rust_outputs.push(fmt_epochs(next));
                    epochs = next.clone();
                }
                None => rust_outputs.push("refuse".to_owned()),
            }

            // 2-bit wire epoch selection against the resulting active read-epoch window.
            let bits = if rng.gen_range(5) == 0 {
                rng.gen_range(16)
            } else {
                rng.gen_range(4)
            };
            let sel = rust_select_read_epoch(&epochs, bits);
            commands.push(format!("dtls-epoch-select {bits} {}", fmt_epochs(&epochs)));
            rust_outputs.push(sel.map_or_else(|| "none".to_owned(), |e| e.to_string()));
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized DTLS 1.3 oracle mismatch for `{cmd}`");
    }

    eprintln!(
        "rtci-dtls randomized oracle: 6,000 seq-reconstruct + 4,000 epoch-advance/select queries verified in {:?}",
        started.elapsed()
    );
}
