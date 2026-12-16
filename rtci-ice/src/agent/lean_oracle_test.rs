//! Differential oracle tests comparing `rtci-ice`'s RFC 8445 §7.3.1.1 role-conflict
//! resolution (`Agent::detect_role_conflict`) against the formally verified Lean 4
//! specification (`formal/lean/RtciFormal/Ice.lean` via `rtci-oracle`).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Instant;

use stun::message::{BINDING_REQUEST, Message};

use super::{Agent, AgentConfig};
use crate::attributes::control::{AttrControlled, AttrControlling};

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
fn lean_oracle_ice_role_conflict_resolution() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_ice_role_conflict_resolution (rtci-oracle not built)");
        return;
    };

    let provider =
        crypto::default_provider().expect("a built-in crypto provider must be enabled for tests");
    let now = Instant::now();
    let tie_breakers: &[u64] = &[0, 1, 100, 101, u32::MAX as u64, u64::MAX - 1, u64::MAX];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &local_ctrl in &[true, false] {
        for &remote_ctrl in &[true, false] {
            for &local_tb in tie_breakers {
                for &remote_tb in tie_breakers {
                    let config = Arc::new(AgentConfig {
                        is_controlling: local_ctrl,
                        tie_breaker: Some(local_tb),
                        ..Default::default()
                    });
                    let mut agent =
                        Agent::new(now, config, Arc::clone(&provider)).expect("Agent::new");

                    let mut msg = Message::new();
                    if remote_ctrl {
                        msg.build(&[
                            Box::new(BINDING_REQUEST),
                            Box::new(AttrControlling(remote_tb)),
                        ])
                        .expect("build controlling binding request");
                    } else {
                        msg.build(&[
                            Box::new(BINDING_REQUEST),
                            Box::new(AttrControlled(remote_tb)),
                        ])
                        .expect("build controlled binding request");
                    }

                    let send_487 = agent
                        .detect_role_conflict(now, &msg)
                        .expect("detect_role_conflict");

                    let role_str = |c: bool| if c { "controlling" } else { "controlled" };
                    commands.push(format!(
                        "ice-role {} {local_tb} {} {remote_tb}",
                        role_str(local_ctrl),
                        role_str(remote_ctrl)
                    ));
                    rust_outputs.push(format!(
                        "{} {}",
                        role_str(agent.is_controlling),
                        if send_487 { 1 } else { 0 }
                    ));
                }
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "ICE role conflict mismatch for `{cmd}`");
    }
}
