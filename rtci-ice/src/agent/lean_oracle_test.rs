//! Differential oracle tests comparing `rtci-ice`'s RFC 8445 §7.3.1.1 role-conflict
//! resolution (`Agent::detect_role_conflict`), RFC 8445 §6.1.2.3 pair-priority tie-breaking
//! (`CandidatePair::priority`), RFC 8445 §8.1.1 / libwebrtc nomination acceptance
//! (`Agent::accept_nomination`), and RFC 7675 §5.1 consent expiry (`Agent::validate_selected_pair`)
//! against the formally verified Lean 4 specification (`formal/lean/RtciFormal/Ice.lean` via
//! `rtci-oracle`).

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use stun::message::{BINDING_REQUEST, Message};

use super::agent_config::NominationAcceptance;
use super::{Agent, AgentConfig};
use crate::attributes::control::{AttrControlled, AttrControlling};
use crate::candidate::candidate_host::CandidateHostConfig;
use crate::candidate::candidate_pair::{CandidatePair, CandidatePairState};
use crate::candidate::{Candidate, CandidateConfig};
use crate::state::ConnectionState;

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

#[test]
fn lean_oracle_ice_pair_priority_and_tie_breaking() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_ice_pair_priority_and_tie_breaking (rtci-oracle not built)"
        );
        return;
    };

    let priorities: &[u32] = &[
        0,
        1,
        2,
        1000,
        1001,
        65535,
        1_000_000,
        (1u32 << 31) - 2,
        (1u32 << 31) - 1,
    ];

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &controlling in &[true, false] {
        for &local_prio in priorities {
            for &remote_prio in priorities {
                let pair = CandidatePair::new(0, 0, local_prio, remote_prio, controlling);
                commands.push(format!(
                    "ice-pair-priority {} {local_prio} {remote_prio}",
                    if controlling { 1 } else { 0 }
                ));
                rust_outputs.push(pair.priority().to_string());
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "ICE pair priority mismatch for `{cmd}`");
    }
}

fn make_host(addr: SocketAddr, prio_override: u32) -> Candidate {
    let mut c = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: addr.ip().to_string(),
            port: addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
    .expect("new_candidate_host");
    c.priority_override = prio_override;
    c
}

#[test]
fn lean_oracle_ice_nomination_acceptance() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_ice_nomination_acceptance (rtci-oracle not built)");
        return;
    };

    let provider =
        crypto::default_provider().expect("a built-in crypto provider must be enabled for tests");
    let now = Instant::now();

    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    let policies = [
        (NominationAcceptance::HighestPriority, "highest"),
        (NominationAcceptance::Latest, "latest"),
    ];
    let prio_cases: &[(u32, u32)] = &[(1000, 2000), (2000, 1000), (1500, 1500)];
    let nom_cases: &[(u32, u32)] = &[(1, 1), (1, 2), (2, 1), (5, 5)];

    for &(policy, pol_name) in &policies {
        for &disconnected in &[false, true] {
            for &(cur_remote_prio, off_remote_prio) in prio_cases {
                for &(cur_nom, off_nom) in nom_cases {
                    let config = Arc::new(AgentConfig {
                        is_controlling: false,
                        nomination_acceptance: policy,
                        ..Default::default()
                    });
                    let mut agent =
                        Agent::new(now, config, Arc::clone(&provider)).expect("Agent::new");
                    agent
                        .add_local_candidate(make_host("192.168.0.2:1000".parse().unwrap(), 1000))
                        .unwrap();
                    agent
                        .add_remote_candidate(make_host(
                            "192.168.0.3:2000".parse().unwrap(),
                            cur_remote_prio,
                        ))
                        .unwrap();
                    agent
                        .add_remote_candidate(make_host(
                            "192.168.0.4:3000".parse().unwrap(),
                            off_remote_prio,
                        ))
                        .unwrap();
                    agent
                        .set_remote_credentials("remoteufrag".to_owned(), "remotepwd".to_owned())
                        .unwrap();

                    for (idx, p) in agent.candidate_pairs.iter_mut().enumerate() {
                        p.state = CandidatePairState::Succeeded;
                        p.valid = true;
                        p.valid_pair = Some(idx);
                    }
                    agent.candidate_pairs[0].remote_nomination = cur_nom;
                    agent.candidate_pairs[1].remote_nomination = off_nom;

                    let cur_prio = agent.candidate_pairs[0].priority();
                    let off_prio = agent.candidate_pairs[1].priority();

                    agent.accept_nomination(now, 0);
                    if disconnected {
                        agent.connection_state = ConnectionState::Disconnected;
                    } else {
                        agent.connection_state = ConnectionState::Connected;
                    }
                    agent.accept_nomination(now, 1);

                    let winner = agent.get_selected_pair().expect("selected pair");
                    commands.push(format!(
                        "ice-nominate {pol_name} {} 0 {cur_prio} {cur_nom} 1 {off_prio} {off_nom}",
                        if disconnected { 1 } else { 0 }
                    ));
                    rust_outputs.push(winner.to_string());
                }
            }
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "ICE nomination acceptance mismatch for `{cmd}`");
    }
}

#[test]
fn lean_oracle_ice_consent_expiry() {
    let Some(oracle) = find_oracle() else {
        eprintln!("skipping lean_oracle_ice_consent_expiry (rtci-oracle not built)");
        return;
    };

    let provider =
        crypto::default_provider().expect("a built-in crypto provider must be enabled for tests");

    let elapsed_ms_cases: &[u64] = &[0, 1, 5_000, 15_000, 29_999, 30_000, 30_001, 60_000];
    let mut commands = Vec::new();
    let mut rust_outputs = Vec::new();

    for &elapsed_ms in elapsed_ms_cases {
        let base = Instant::now();
        let mut agent = Agent::new(
            base,
            Arc::new(AgentConfig::default()),
            Arc::clone(&provider),
        )
        .expect("Agent::new");
        agent
            .add_local_candidate(make_host("192.168.0.2:1000".parse().unwrap(), 0))
            .unwrap();
        agent
            .add_remote_candidate(make_host("192.168.0.3:2000".parse().unwrap(), 0))
            .unwrap();
        agent
            .set_remote_credentials("remoteufrag".to_owned(), "remotepwd".to_owned())
            .unwrap();
        agent.set_selected_pair(Some(base), Some(0));

        let check_at = base + Duration::from_millis(elapsed_ms);
        agent.validate_selected_pair(check_at);
        let can_send = agent.media_path().is_some();

        commands.push(format!("ice-consent-check 0 {elapsed_ms}"));
        rust_outputs.push(if can_send { "1" } else { "0" }.to_owned());
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "ICE consent expiry mismatch for `{cmd}`");
    }
}
