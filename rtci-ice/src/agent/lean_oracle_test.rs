//! Differential oracle tests comparing `rtci-ice`'s RFC 8445 §7.3.1.1 role-conflict
//! resolution (`Agent::detect_role_conflict`), RFC 8445 §6.1.2.3 pair-priority tie-breaking
//! (`CandidatePair::priority`), RFC 8445 §8.1.1 / libwebrtc nomination acceptance
//! (`Agent::accept_nomination`), and RFC 7675 §5.1 consent expiry (`Agent::validate_selected_pair`)
//! against the formally verified Lean 4 specification (`formal/lean/RtciFormal/Ice.lean` via
//! `rtci-oracle`).

use std::io::{BufRead, BufReader, BufWriter, Write};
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

#[test]
fn lean_oracle_randomized_ice_role_priority_nomination_consent() {
    let Some(oracle) = find_oracle() else {
        eprintln!(
            "skipping lean_oracle_randomized_ice_role_priority_nomination_consent (rtci-oracle not built)"
        );
        return;
    };

    let started = Instant::now();
    let provider =
        crypto::default_provider().expect("a built-in crypto provider must be enabled for tests");
    let base = Instant::now();
    let mut rng = SplitMix64::new(0x1CE0_0005_2026);
    let mut commands = Vec::with_capacity(10_000);
    let mut rust_outputs = Vec::with_capacity(10_000);

    // 1. 2,500 random role-conflict scenarios vs ice-role.
    {
        let role_str = |c: bool| if c { "controlling" } else { "controlled" };
        let config = Arc::new(AgentConfig {
            tie_breaker: Some(0),
            ..Default::default()
        });
        let mut agent = Agent::new(base, config, Arc::clone(&provider)).expect("Agent::new");

        for i in 0..2_500 {
            let local_ctrl = rng.next_bool();
            let remote_ctrl = if i % 3 == 0 {
                rng.next_bool()
            } else {
                // Weight same-role conflict cases heavily.
                local_ctrl
            };
            let local_tb = match i % 6 {
                0 => 0,
                1 => u64::MAX,
                _ => rng.next_u64(),
            };
            let remote_tb = match rng.gen_range(6) {
                0 => local_tb,
                1 => local_tb.saturating_add(1),
                2 => local_tb.saturating_sub(1),
                3 => 0,
                4 => u64::MAX,
                _ => rng.next_u64(),
            };

            agent.is_controlling = local_ctrl;
            agent.tie_breaker = local_tb;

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
                .detect_role_conflict(base, &msg)
                .expect("detect_role_conflict");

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

    // 2. 2,500 random pair-priority calculations vs ice-pair-priority (RFC 8445 §5.1.2 < 2^31).
    {
        const PRIO_MASK: u32 = (1u32 << 31) - 1;
        const PRIO_EDGES: &[u32] = &[0, 1, 2, 65_535, 65_536, (1u32 << 31) - 2, (1u32 << 31) - 1];

        for i in 0..2_500 {
            let controlling = rng.next_bool();
            let local_prio = if i % 5 == 0 {
                PRIO_EDGES[rng.gen_range(PRIO_EDGES.len() as u64) as usize]
            } else {
                rng.next_u32() & PRIO_MASK
            };
            let remote_prio = match rng.gen_range(5) {
                0 => local_prio,
                1 => local_prio.saturating_add(1).min(PRIO_MASK),
                2 => local_prio.saturating_sub(1),
                3 => PRIO_EDGES[rng.gen_range(PRIO_EDGES.len() as u64) as usize],
                _ => rng.next_u32() & PRIO_MASK,
            };

            let pair = CandidatePair::new(0, 0, local_prio, remote_prio, controlling);
            commands.push(format!(
                "ice-pair-priority {} {local_prio} {remote_prio}",
                if controlling { 1 } else { 0 }
            ));
            rust_outputs.push(pair.priority().to_string());
        }
    }

    // 3. 2,500 random nomination decisions across HighestPriority/Latest & disconnected states.
    {
        const PRIO_MASK: u32 = (1u32 << 31) - 1;
        let local_cand = make_host("192.168.0.2:1000".parse().unwrap(), 1000);
        let remote_cand_a = make_host("192.168.0.3:2000".parse().unwrap(), 1000);
        let remote_cand_b = make_host("192.168.0.4:3000".parse().unwrap(), 2000);

        let build_nom_agent = |policy: NominationAcceptance| {
            let config = Arc::new(AgentConfig {
                is_controlling: false,
                nomination_acceptance: policy,
                tie_breaker: Some(1),
                ..Default::default()
            });
            let mut agent = Agent::new(base, config, Arc::clone(&provider)).expect("Agent::new");
            agent.add_local_candidate(local_cand.clone()).unwrap();
            agent.add_remote_candidate(remote_cand_a.clone()).unwrap();
            agent.add_remote_candidate(remote_cand_b.clone()).unwrap();
            agent
                .set_remote_credentials("remoteufrag".to_owned(), "remotepwd".to_owned())
                .unwrap();
            for (idx, p) in agent.candidate_pairs.iter_mut().enumerate() {
                p.state = CandidatePairState::Succeeded;
                p.valid = true;
                p.valid_pair = Some(idx);
            }
            agent
        };

        let mut agent_highest = build_nom_agent(NominationAcceptance::HighestPriority);
        let mut agent_latest = build_nom_agent(NominationAcceptance::Latest);

        for i in 0..2_500 {
            let use_latest = rng.next_bool();
            let pol_name = if use_latest { "latest" } else { "highest" };
            let disconnected = rng.next_bool();
            let local_p = (rng.next_u32() & PRIO_MASK).max(1);
            let cur_remote_p = (rng.next_u32() & PRIO_MASK).max(1);
            let off_remote_p = match i % 4 {
                0 => cur_remote_p,
                1 => cur_remote_p.saturating_add(1).min(PRIO_MASK),
                2 => cur_remote_p.saturating_sub(1).max(1),
                _ => (rng.next_u32() & PRIO_MASK).max(1),
            };
            let cur_nom = match rng.gen_range(5) {
                0 => 0,
                1 => 1,
                _ => rng.next_u32(),
            };
            let off_nom = match rng.gen_range(5) {
                0 => cur_nom,
                1 => cur_nom.saturating_add(1),
                2 => cur_nom.saturating_sub(1),
                3 => 0,
                _ => rng.next_u32(),
            };

            let agent = if use_latest {
                &mut agent_latest
            } else {
                &mut agent_highest
            };

            agent.set_selected_pair(None, None);
            agent.connection_state = ConnectionState::Checking;
            agent.candidate_pairs[0].local_priority = local_p;
            agent.candidate_pairs[0].remote_priority = cur_remote_p;
            agent.candidate_pairs[0].remote_nomination = cur_nom;
            agent.candidate_pairs[0].nominated = false;
            agent.candidate_pairs[1].local_priority = local_p;
            agent.candidate_pairs[1].remote_priority = off_remote_p;
            agent.candidate_pairs[1].remote_nomination = off_nom;
            agent.candidate_pairs[1].nominated = false;

            let cur_prio = agent.candidate_pairs[0].priority();
            let off_prio = agent.candidate_pairs[1].priority();

            agent.accept_nomination(base, 0);
            agent.connection_state = if disconnected {
                ConnectionState::Disconnected
            } else {
                ConnectionState::Connected
            };
            agent.accept_nomination(base, 1);

            let winner = agent.get_selected_pair().expect("selected pair");
            commands.push(format!(
                "ice-nominate {pol_name} {} 0 {cur_prio} {cur_nom} 1 {off_prio} {off_nom}",
                if disconnected { 1 } else { 0 }
            ));
            rust_outputs.push(winner.to_string());
        }
    }

    // 4. 2,500 random RFC 7675 consent liveness checks around the 30,000 ms boundary.
    {
        let local_cand = make_host("192.168.0.2:1000".parse().unwrap(), 0);
        let remote_cand = make_host("192.168.0.3:2000".parse().unwrap(), 0);
        let config = Arc::new(AgentConfig {
            tie_breaker: Some(2),
            ..Default::default()
        });

        for i in 0..2_500 {
            let last_ms = if i % 4 == 0 {
                0u64
            } else {
                rng.gen_range(60_000)
            };
            let elapsed_ms = match i % 5 {
                // Tight cluster right around the 30,000 ms hard-stop boundary
                0 | 1 => 29_995 + rng.gen_range(11),
                // Exact boundary values
                2 => [0, 1, 29_999, 30_000, 30_001][rng.gen_range(5) as usize],
                // Below boundary
                3 => rng.gen_range(30_000),
                // Above boundary
                _ => 30_000 + rng.gen_range(90_000),
            };
            let now_ms = last_ms + elapsed_ms;
            let last_at = base + Duration::from_millis(last_ms);
            let check_at = base + Duration::from_millis(now_ms);

            let mut agent = Agent::new(last_at, Arc::clone(&config), Arc::clone(&provider))
                .expect("Agent::new");
            agent.add_local_candidate(local_cand.clone()).unwrap();
            agent.add_remote_candidate(remote_cand.clone()).unwrap();
            agent
                .set_remote_credentials("remoteufrag".to_owned(), "remotepwd".to_owned())
                .unwrap();
            agent.set_selected_pair(Some(last_at), Some(0));

            agent.validate_selected_pair(check_at);
            let can_send = agent.media_path().is_some();

            commands.push(format!("ice-consent-check {last_ms} {now_ms}"));
            rust_outputs.push(if can_send { "1" } else { "0" }.to_owned());
        }
    }

    let oracle_outputs = run_oracle_batch(&oracle, &commands);
    for (cmd, (r, l)) in commands
        .iter()
        .zip(rust_outputs.iter().zip(oracle_outputs.iter()))
    {
        assert_eq!(r, l, "randomized ICE oracle mismatch for `{cmd}`");
    }

    eprintln!(
        "rtci-ice randomized oracle: 2,500 role + 2,500 pair-priority + 2,500 nominate + 2,500 consent queries verified in {:?}",
        started.elapsed()
    );
}
