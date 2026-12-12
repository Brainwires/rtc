//! What the application's transport reports about the path of a connectivity check, through
//! `RTCPeerConnection::handle_ice_transport_error`:
//!
//! - RFC 8445 section 7.2.5.2.2: "If the agent supports processing of ICMP errors, and if a
//!   Binding request generates a hard ICMP error, the agent SHOULD set the state of the
//!   candidate pair to Failed." Two `rtci` peers on `tests/stream_net`; the first is also given
//!   a remote candidate nobody answers on, and the application reports the hard ICMP error its
//!   socket's error queue would give for the check sent there.
//! - RFC 6544 section 7.1: "If the TCP connection cannot be established, the check is
//!   considered to have failed, and a full-mode agent MUST update the pair state to Failed."
//!   An application with its own active TCP candidate opens the connection a check asks for,
//!   and reports that it could not.

mod stream_net;

use anyhow::Result;
use bytes::BytesMut;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::{SettingEngine, SettingEngineBuilder};
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::{TransportContext, TransportProtocol};
use rtci::statistics::StatsSelector;
use rtci::statistics::report::RTCStatsReportEntry;
use rtci::statistics::stats::ice_candidate_pair::RTCStatsIceCandidatePairState;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use stream_net::{Net, Peer, udp_host};

fn pc(settings: SettingEngine, now: Instant) -> RTCPeerConnection {
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_setting_engine(settings)
        .build(now)
        .unwrap()
}

/// The state of `pc`'s candidate pair whose remote candidate has port `port`.
fn pair_state_to(
    pc: &mut RTCPeerConnection,
    now: Instant,
    port: u16,
) -> Option<RTCStatsIceCandidatePairState> {
    let report = pc.get_stats(now, StatsSelector::None);
    let remote = report.iter().find_map(|e| match e {
        RTCStatsReportEntry::RemoteCandidate(c) if c.port == port => Some(c.stats.id.clone()),
        _ => None,
    })?;
    report
        .candidate_pairs()
        .find(|p| p.remote_candidate_id == remote)
        .map(|p| p.state)
}

/// The remote candidate's port of `pc`'s nominated pair.
fn nominated_remote_port(pc: &mut RTCPeerConnection, now: Instant) -> Option<u16> {
    let report = pc.get_stats(now, StatsSelector::None);
    let pair = report.candidate_pairs().find(|p| p.nominated)?;
    report.iter().find_map(|e| match e {
        RTCStatsReportEntry::RemoteCandidate(c) if c.stats.id == pair.remote_candidate_id => {
            Some(c.port)
        }
        _ => None,
    })
}

/// A remote host candidate of the first peer's that nothing answers on, with the highest
/// priority a candidate may have (RFC 8445 section 5.1.2), so that its pair is checked first.
const UNANSWERED: &str = "10.0.0.9:4009";

/// RFC 8445 section 7.2.5.2.2 through the peer connection. A hard ICMP error for a path no
/// check is in flight on concludes nothing; one for the path of the check in flight fails that
/// pair, and ICE goes on with the other and connects; a valid pair is not failed by one (ICMP
/// is not authenticated).
#[test]
fn a_hard_icmp_error_for_a_check_fails_its_pair_and_ice_connects_over_another() -> Result<()> {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut net = Net::new();
    net.udp = true;
    let settings = || {
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build()
    };
    let mut peers = vec![
        Peer::new(pc(settings(), net.start), 0),
        Peer::new(pc(settings(), net.start), 1),
    ];
    let now = net.now;
    let channel = peers[0].pc.create_data_channel("icmp", None)?.id();
    let offer = peers[0].pc.create_offer(None)?;
    peers[0].pc.set_local_description(now, offer.clone())?;
    peers[1].pc.set_remote_description(now, offer)?;
    let answer = peers[1].pc.create_answer(None)?;
    peers[1].pc.set_local_description(now, answer.clone())?;
    peers[0].pc.set_remote_description(now, answer)?;
    for p in peers.iter_mut() {
        let c = udp_host(p);
        p.pc.add_local_candidate(c)?;
    }
    let unanswered: SocketAddr = UNANSWERED.parse()?;
    peers[0].pc.add_remote_candidate(RTCIceCandidateInit {
        candidate: format!(
            "candidate:9 1 udp 2147483647 {} {} typ host",
            unanswered.ip(),
            unanswered.port()
        ),
        sdp_mline_index: Some(0),
        ..Default::default()
    })?;

    // The path of a check to the unanswered candidate, as the datagram's context gives it.
    let path = TransportContext {
        local_addr: peers[0].udp,
        peer_addr: unanswered,
        ecn: None,
        transport_protocol: TransportProtocol::UDP,
    };
    assert!(
        !peers[0]
            .pc
            .handle_ice_transport_error(net.now, path, ice::TransportError::IcmpHardError),
        "no check is in flight on that path yet"
    );
    let elsewhere = TransportContext {
        peer_addr: "10.0.0.77:1".parse()?,
        ..path
    };

    let mut reported = false;
    let mut reported_elsewhere = false;
    let deadline = Duration::from_secs(30);
    let mut sent = false;
    while net.elapsed() < deadline {
        net.step(&mut peers);
        if !reported {
            reported_elsewhere |= peers[0].pc.handle_ice_transport_error(
                net.now,
                elsewhere,
                ice::TransportError::IcmpHardError,
            );
            reported = peers[0].pc.handle_ice_transport_error(
                net.now,
                path,
                ice::TransportError::IcmpHardError,
            );
        }
        if peers[0].channel_open == Some(channel) && !sent {
            peers[0]
                .pc
                .data_channel(channel)
                .expect("open channel")
                .send(net.now, BytesMut::from(&b"after the icmp error"[..]))?;
            sent = true;
        }
        if sent && !peers[1].received.is_empty() {
            break;
        }
        net.advance(&mut peers);
    }
    assert!(
        reported,
        "the hard ICMP error for the check in flight failed its pair"
    );
    assert!(
        !reported_elsewhere,
        "a path that is no candidate pair's concludes nothing"
    );
    assert_eq!(
        peers[1].received,
        vec![b"after the icmp error".to_vec()],
        "ICE went on with the other pair and the peers connected"
    );
    let now = net.now;
    assert_eq!(
        pair_state_to(&mut peers[0].pc, now, unanswered.port()),
        Some(RTCStatsIceCandidatePairState::Failed)
    );
    let selected_remote = peers[1].udp;
    assert_eq!(
        nominated_remote_port(&mut peers[0].pc, now),
        Some(selected_remote.port())
    );

    // The selected pair is valid: a hard ICMP error on its path fails nothing.
    let selected = TransportContext {
        peer_addr: selected_remote,
        ..path
    };
    assert!(!peers[0].pc.handle_ice_transport_error(
        now,
        selected,
        ice::TransportError::IcmpHardError
    ));
    let until = net.elapsed() + Duration::from_secs(2);
    while net.elapsed() < until {
        net.step(&mut peers);
        net.advance(&mut peers);
    }
    assert!(peers[0].connected() && !peers[0].failed());
    let now = net.now;
    assert_eq!(
        pair_state_to(&mut peers[0].pc, now, selected_remote.port()),
        Some(RTCStatsIceCandidatePairState::Succeeded)
    );
    Ok(())
}

fn tcp_pc(now: Instant) -> Result<RTCPeerConnection> {
    Ok(RTCPeerConnectionBuilder::new()
        .with_setting_engine(
            SettingEngineBuilder::new()
                .ice(|s| s.with_network_types(vec![ice::network_type::NetworkType::Tcp4]))
                .build(),
        )
        .build(now)?)
}

/// Two remote passive TCP candidates on addresses of their own.
const PASSIVE_A: &str = "127.0.0.2:6002";
const PASSIVE_B: &str = "127.0.0.3:6003";

/// RFC 6544 section 7.1 through the peer connection: the application's active TCP candidate
/// is checked against two passive ones. The connection to the first could not be established:
/// the application reports it, its pair fails at once (not when the check's transaction runs
/// out), no further check goes to it, and the other pair is still checked. The same report
/// for a UDP path changes nothing. When the second connection cannot be established either,
/// every pair has failed.
#[test]
fn a_tcp_connection_that_could_not_be_established_fails_its_pair_and_ice_goes_on() -> Result<()> {
    let mut now = Instant::now();
    let mut pc = tcp_pc(now)?;
    let mut peer = tcp_pc(now)?;
    pc.create_data_channel("tcp", None)?;
    let offer = pc.create_offer(None)?;
    pc.set_local_description(now, offer.clone())?;
    peer.set_remote_description(now, offer)?;
    let answer = peer.create_answer(None)?;
    peer.set_local_description(now, answer.clone())?;
    pc.set_remote_description(now, answer)?;

    let active = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "tcp".to_owned(),
            address: "127.0.0.1".to_owned(),
            port: 9,
            component: 1,
            ..Default::default()
        },
        tcp_type: ice::tcp_type::TcpType::Active,
    }
    .new_candidate_host()?;
    pc.add_local_candidate(RTCIceCandidate::from(&active).to_json()?)?;
    // The application takes the candidate's event to trickle it: only then is it paired (RFC
    // 8838 section 10).
    while pc.poll_event().is_some() {}
    let a: SocketAddr = PASSIVE_A.parse()?;
    let b: SocketAddr = PASSIVE_B.parse()?;
    for (foundation, priority, addr) in [(1, 2128609279u32, a), (2, 2128609278, b)] {
        pc.add_remote_candidate(RTCIceCandidateInit {
            sdp_mline_index: Some(0),
            candidate: format!(
                "candidate:{foundation} 1 tcp {priority} {} {} typ host tcptype passive",
                addr.ip(),
                addr.port()
            ),
            ..Default::default()
        })?;
    }

    // The first check to A leaves on the connection the application is to open for it.
    let until = now + Duration::from_secs(2);
    let mut to_a = None;
    while now < until && to_a.is_none() {
        pc.handle_timeout(now)?;
        while let Some(out) = pc.poll_write() {
            if out.transport.peer_addr == a
                && out.transport.transport_protocol == TransportProtocol::TCP
            {
                to_a = Some(out.transport);
            }
        }
        now += Duration::from_millis(10);
    }
    let to_a = to_a.expect("a check to the passive candidate A");

    // The same report for a UDP path concludes nothing.
    let udp = TransportContext {
        transport_protocol: TransportProtocol::UDP,
        ..to_a
    };
    assert!(!pc.handle_ice_transport_error(now, udp, ice::TransportError::ConnectionFailed));
    assert_ne!(
        pair_state_to(&mut pc, now, a.port()),
        Some(RTCStatsIceCandidatePairState::Failed)
    );

    assert!(
        pc.handle_ice_transport_error(now, to_a, ice::TransportError::ConnectionFailed),
        "the pair of a connection that could not be established fails"
    );
    assert_eq!(
        pair_state_to(&mut pc, now, a.port()),
        Some(RTCStatsIceCandidatePairState::Failed),
        "RFC 6544 7.1: at once"
    );
    assert_ne!(
        pair_state_to(&mut pc, now, b.port()),
        Some(RTCStatsIceCandidatePairState::Failed)
    );

    // ICE goes on: the check to B is sent (or was already), none goes to A any more.
    let mut to_b = None;
    let until = now + Duration::from_secs(2);
    while now < until {
        pc.handle_timeout(now)?;
        while let Some(out) = pc.poll_write() {
            assert_ne!(out.transport.peer_addr, a, "no check to a failed pair");
            if out.transport.peer_addr == b
                && out.transport.transport_protocol == TransportProtocol::TCP
            {
                to_b = Some(out.transport);
            }
        }
        now += Duration::from_millis(10);
    }
    let to_b = match to_b {
        Some(to_b) => to_b,
        // Sent in the first loop, before A's failure.
        None => TransportContext {
            peer_addr: b,
            ..to_a
        },
    };
    assert_ne!(
        pair_state_to(&mut pc, now, b.port()),
        Some(RTCStatsIceCandidatePairState::Failed)
    );

    assert!(pc.handle_ice_transport_error(now, to_b, ice::TransportError::ConnectionFailed));
    assert_eq!(
        pair_state_to(&mut pc, now, b.port()),
        Some(RTCStatsIceCandidatePairState::Failed)
    );
    Ok(())
}
