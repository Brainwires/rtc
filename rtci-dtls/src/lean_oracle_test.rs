//! Differential oracle tests comparing `rtci-dtls`'s DTLS 1.3 sequence-number
//! reconstruction, read-epoch pruning, and `KeyUpdateUnderOldKeys` (RFC 9147 §4.2.2, §8)
//! guard against the formally verified Lean 4 specification (`formal/lean/RtciFormal/Dtls.lean`
//! via `rtci-oracle`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use bytes::BytesMut;

use crate::dtls13::conn::{EPOCH_APPLICATION, EPOCH_HANDSHAKE};
use crate::dtls13::handshake_test::{
    Pair, client_addr, client_builder, server_addr, server_builder, take,
};
use crate::dtls13::messages::{self, alert};
use crate::dtls13::record::{CONTENT_TYPE_HANDSHAKE, reconstruct_sequence_number};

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
