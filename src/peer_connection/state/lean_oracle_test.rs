//! Differential oracle tests comparing `rtci`'s JSEP signaling state machine
//! (`check_next_signaling_state`) against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/Jsep.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

use super::signaling_state::{RTCSignalingState, StateChangeOp, check_next_signaling_state};
use crate::peer_connection::sdp::sdp_type::RTCSdpType;

const ALL_STATES: &[RTCSignalingState] = &[
    RTCSignalingState::Stable,
    RTCSignalingState::HaveLocalOffer,
    RTCSignalingState::HaveRemoteOffer,
    RTCSignalingState::HaveLocalPranswer,
    RTCSignalingState::HaveRemotePranswer,
    RTCSignalingState::Closed,
];

const ALL_OPS: &[StateChangeOp] = &[StateChangeOp::SetLocal, StateChangeOp::SetRemote];

const ALL_SDP_TYPES: &[RTCSdpType] = &[
    RTCSdpType::Offer,
    RTCSdpType::Pranswer,
    RTCSdpType::Answer,
    RTCSdpType::Rollback,
];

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
    let fallback =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("formal/lean/.lake/build/bin/rtci-oracle");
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

fn state_str(s: RTCSignalingState) -> &'static str {
    match s {
        RTCSignalingState::Stable => "stable",
        RTCSignalingState::HaveLocalOffer => "have-local-offer",
        RTCSignalingState::HaveRemoteOffer => "have-remote-offer",
        RTCSignalingState::HaveLocalPranswer => "have-local-pranswer",
        RTCSignalingState::HaveRemotePranswer => "have-remote-pranswer",
        RTCSignalingState::Closed => "closed",
        _ => unreachable!("unexpected signaling state"),
    }
}

fn op_str(op: StateChangeOp) -> &'static str {
    match op {
        StateChangeOp::SetLocal => "local",
        StateChangeOp::SetRemote => "remote",
    }
}

fn sdp_type_str(t: RTCSdpType) -> &'static str {
    match t {
        RTCSdpType::Offer => "offer",
        RTCSdpType::Pranswer => "pranswer",
        RTCSdpType::Answer => "answer",
        RTCSdpType::Rollback => "rollback",
        _ => unreachable!("unexpected SDP type"),
    }
}

/// Computes the unique successor state admitted by `check_next_signaling_state`,
/// verifying determinism (at most one target state succeeds) and that no SDP
/// transition ever enters `Closed`.
fn rust_next_signaling_state(
    cur: RTCSignalingState,
    op: StateChangeOp,
    sdp_type: RTCSdpType,
) -> Option<RTCSignalingState> {
    let mut matches = Vec::new();
    for &candidate in ALL_STATES {
        if let Ok(got) = check_next_signaling_state(cur, candidate, op, sdp_type) {
            assert_eq!(got, candidate);
            assert_ne!(
                got,
                RTCSignalingState::Closed,
                "SDP signaling transition must never produce Closed"
            );
            matches.push(got);
        }
    }
    assert!(
        matches.len() <= 1,
        "non-deterministic signaling transition from {cur} via ({op}, {sdp_type}): {matches:?}"
    );
    matches.into_iter().next()
}

#[test]
fn lean_oracle_jsep_exhaustive_matrix() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_jsep_exhaustive_matrix (rtci-oracle not built)");
        return;
    };

    // 1. Exhaustive 6 x 6 x 2 x 4 = 288 jsep-check queries + 48 jsep-next queries.
    let mut commands = Vec::with_capacity(288 + 48);
    let mut rust_outputs = Vec::with_capacity(288 + 48);

    for &cur in ALL_STATES {
        for &next in ALL_STATES {
            for &op in ALL_OPS {
                for &sdp_type in ALL_SDP_TYPES {
                    let ok = check_next_signaling_state(cur, next, op, sdp_type).is_ok();
                    commands.push(format!(
                        "jsep-check {} {} {} {}",
                        state_str(cur),
                        state_str(next),
                        op_str(op),
                        sdp_type_str(sdp_type)
                    ));
                    rust_outputs.push(if ok { "1" } else { "0" }.to_owned());
                }
            }
        }
    }

    for &cur in ALL_STATES {
        for &op in ALL_OPS {
            for &sdp_type in ALL_SDP_TYPES {
                let next = rust_next_signaling_state(cur, op, sdp_type);
                commands.push(format!(
                    "jsep-next {} {} {}",
                    state_str(cur),
                    op_str(op),
                    sdp_type_str(sdp_type)
                ));
                rust_outputs.push(match next {
                    None => "none".to_owned(),
                    Some(s) => format!("ok {}", state_str(s)),
                });
            }
        }
    }

    assert_eq!(commands.len(), 288 + 48);
    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "JSEP exhaustive mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_randomized_jsep_state_machine() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_randomized_jsep_state_machine (rtci-oracle not built)");
        return;
    };

    let started = Instant::now();
    let mut rng = SplitMix64::new(0x15E9_0001_2026);
    let mut commands = Vec::with_capacity(10_000);
    let mut rust_outputs = Vec::with_capacity(10_000);

    // 100 randomized JSEP state-machine traces x 100 steps = 10,000 queries
    // covering offers, answers, pranswers, rollbacks, glare attempts, and Closed absorption.
    for trace_idx in 0..100usize {
        let mut cur = if trace_idx % 10 == 9 {
            RTCSignalingState::Closed
        } else {
            RTCSignalingState::Stable
        };

        for step in 0..100usize {
            // Periodically simulate explicit PeerConnection::close() to test Closed absorption.
            if step == 85 && trace_idx % 3 == 0 {
                cur = RTCSignalingState::Closed;
            }

            let prev = cur;
            let op = ALL_OPS[rng.gen_range(ALL_OPS.len() as u64) as usize];
            let sdp_type = ALL_SDP_TYPES[rng.gen_range(ALL_SDP_TYPES.len() as u64) as usize];
            let next = rust_next_signaling_state(prev, op, sdp_type);

            if prev == RTCSignalingState::Closed {
                assert!(
                    next.is_none(),
                    "Closed signaling state must absorb all SDP transitions"
                );
            }
            if let Some(n) = next {
                if matches!(sdp_type, RTCSdpType::Answer | RTCSdpType::Rollback) {
                    assert_eq!(n, RTCSignalingState::Stable);
                }
                cur = n;
            }

            commands.push(format!(
                "jsep-next {} {} {}",
                state_str(prev),
                op_str(op),
                sdp_type_str(sdp_type)
            ));
            rust_outputs.push(match next {
                None => "none".to_owned(),
                Some(s) => format!("ok {}", state_str(s)),
            });
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized JSEP mismatch for `{cmd}`");
    }

    eprintln!(
        "lean_oracle_randomized_jsep_state_machine: {} queries matched in {:.2?}",
        commands.len(),
        started.elapsed()
    );
}
