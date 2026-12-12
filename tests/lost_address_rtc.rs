//! A local address the host no longer has leaves nothing running behind it
//! (`RTCPeerConnection::withdraw_local_candidates_of_base`, which a driver calls when an
//! interface goes): the engine's TURN allocation made through it is let go (RFC 8656 section 8.1,
//! a Refresh of LIFETIME 0, sent once: no answer can come back to an address the host no
//! longer has, and libwebrtc's `TurnPort` sends it once as its port goes), its server-reflexive
//! keepalives stop (RFC 8445 section 5.1.1.4), the engine's ICE-TCP listeners on it stop, and a
//! rollback of a local offer whose ICE restart was applied before the address went (RFC 9429
//! section 5.7) does not bring its candidates back.
//!
//! Sans-I/O, virtual time: the TURN server is the in-memory one of `common/turn_server.rs`; the
//! STUN server and the stream driver are this file's few lines.

use anyhow::Result;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::stream::{StreamCommand, StreamEvent};
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::message::{
    BINDING_REQUEST, BINDING_SUCCESS, Getter, METHOD_REFRESH, Message, Setter,
};
use rtci::stun::xoraddr::XorMappedAddress;
use rtci::turn::proto::lifetime::Lifetime;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
#[path = "common/turn_server.rs"]
mod turn_server;
use turn_server::{Auth, TurnServer};

/// The address the host loses, and one it keeps.
const LOST: &str = "10.0.0.1:4000";
const KEPT: &str = "10.0.0.2:4000";
const TURN: &str = "192.0.2.20:3478";
const STUN: &str = "192.0.2.10:3478";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn host_candidate(host: SocketAddr) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: host.ip().to_string(),
            port: host.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    Ok(RTCIceCandidate::from(&candidate).to_json()?)
}

/// A peer connection with `servers` and the host candidates `hosts`, its offer answered by a
/// second one (nothing reaches the answerer: its checks go nowhere, so ICE does not complete).
fn peer(
    now: Instant,
    servers: Vec<RTCIceServer>,
    settings: SettingEngineBuilder,
    hosts: &[&str],
) -> Result<RTCPeerConnection> {
    common::install_crypto_provider();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(servers)
                .build(),
        )
        .with_setting_engine(settings.build())
        .build(now)?;
    pc.create_data_channel("lost", None)?;
    let offer = pc.create_offer(None)?;
    pc.set_local_description(now, offer.clone())?;
    let mut answerer = RTCPeerConnectionBuilder::new().build(now)?;
    answerer.set_remote_description(now, offer)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    pc.set_remote_description(now, answer)?;
    // The stream interface is served (ICE-TCP listeners are bound for it).
    let _ = pc.poll_stream_command();
    for host in hosts {
        pc.add_local_candidate(host_candidate(a(host))?)?;
    }
    Ok(pc)
}

fn turn_server_config() -> Vec<RTCIceServer> {
    vec![RTCIceServer {
        urls: vec![format!("turn:{TURN}")],
        username: "u1".to_owned(),
        credential: "p1".to_owned(),
    }]
}

/// Moves `pc`'s datagrams to the TURN server and a STUN server (answering every Binding
/// request with a mapped address), its stream commands to a driver that binds every listener
/// (on port 7000 and up) and connects nothing, and its timers on, recording what it sends.
struct World {
    now: Instant,
    turn: TurnServer,
    /// (when, local, peer, datagram)
    sent: Vec<(Instant, SocketAddr, SocketAddr, Vec<u8>)>,
    commands: Vec<StreamCommand>,
    events: Vec<RTCPeerConnectionEvent>,
    next_port: u16,
}

impl World {
    fn new(now: Instant) -> Self {
        Self {
            now,
            turn: TurnServer::new(
                Auth::Static(vec![("u1".to_owned(), "p1".to_owned())]),
                vec![a(TURN)],
                a(TURN).ip(),
                now,
            ),
            sent: vec![],
            commands: vec![],
            events: vec![],
            next_port: 7000,
        }
    }

    fn run(&mut self, pc: &mut RTCPeerConnection, until: Instant) -> Result<()> {
        loop {
            let mut moved = false;
            while let Some(c) = pc.poll_stream_command() {
                moved = true;
                if let StreamCommand::Listen {
                    listener, local, ..
                } = &c
                {
                    let bound = SocketAddr::new(local.ip(), self.next_port);
                    self.next_port += 1;
                    pc.handle_stream_event(
                        self.now,
                        StreamEvent::Listening {
                            listener: *listener,
                            local: bound,
                        },
                    )?;
                }
                self.commands.push(c);
            }
            while pc.poll_stream_transmit().is_some() {
                moved = true;
            }
            let mut answers = vec![];
            while let Some(w) = pc.poll_write() {
                moved = true;
                let (local, peer) = (w.transport.local_addr, w.transport.peer_addr);
                self.sent.push((self.now, local, peer, w.message.to_vec()));
                if peer == a(TURN) {
                    self.turn.client_sent(self.now, local, peer, &w.message)?;
                } else if peer == a(STUN)
                    && let Some(answer) = binding_success(&w.message, local)
                {
                    answers.push((peer, local, answer));
                }
            }
            answers.extend(std::mem::take(&mut self.turn.out));
            for (from, to, data) in answers {
                moved = true;
                let _ = pc.handle_read(TaggedBytesMut {
                    now: self.now,
                    transport: TransportContext {
                        local_addr: to,
                        peer_addr: from,
                        transport_protocol: TransportProtocol::UDP,
                        ecn: None,
                    },
                    message: data[..].into(),
                });
            }
            while let Some(e) = pc.poll_event() {
                moved = true;
                self.events.push(e);
            }
            if moved {
                continue;
            }
            match pc.poll_timeout() {
                Some(t) if t <= until => {
                    self.now = t.max(self.now + Duration::from_micros(1));
                    pc.handle_timeout(self.now)?;
                }
                _ => {
                    self.now = self.now.max(until);
                    return Ok(());
                }
            }
        }
    }

    /// What `pc` sent from `local` at or after `since`.
    fn sent_from(&self, local: SocketAddr, since: Instant) -> Vec<&[u8]> {
        self.sent
            .iter()
            .filter(|(at, from, _, _)| *at >= since && *from == local)
            .map(|(_, _, _, d)| d.as_slice())
            .collect()
    }

    fn released(&self) -> Vec<SocketAddr> {
        self.events
            .iter()
            .filter_map(|e| match e {
                RTCPeerConnectionEvent::OnTurnAllocationReleased { local_address, .. } => {
                    Some(*local_address)
                }
                _ => None,
            })
            .collect()
    }
}

/// The success response to a Binding request in `datagram` from `from`, mapped to
/// 203.0.113.5 with the sender's port. `None` for anything else.
fn binding_success(datagram: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let mut request = Message::new();
    if request.unmarshal_binary(datagram).is_err() || request.typ != BINDING_REQUEST {
        return None;
    }
    let mut response = Message::new();
    let setters: Vec<Box<dyn Setter>> = vec![
        Box::new(request.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(XorMappedAddress {
            ip: "203.0.113.5".parse().unwrap(),
            port: from.port(),
        }),
    ];
    response.build(&setters).ok()?;
    Some(response.raw)
}

/// Whether `datagram` is a TURN Refresh request of LIFETIME 0 (a release, RFC 8656 section 8.1).
fn is_release(datagram: &[u8]) -> bool {
    let mut m = Message::new();
    if m.unmarshal_binary(datagram).is_err() || m.typ.method != METHOD_REFRESH {
        return false;
    }
    let mut lifetime = Lifetime::default();
    lifetime.get_from(&m).is_ok() && lifetime.0 == Duration::ZERO
}

/// The offer of an ICE restart, set as the local description: the candidates the restart
/// keeps (RFC 8445 section 9, the default of `with_discard_local_candidates_during_ice_restart`).
fn restart_offer(pc: &mut RTCPeerConnection, world: &mut World) -> Result<String> {
    pc.restart_ice();
    let offer = pc.create_offer(None)?;
    pc.set_local_description(world.now, offer)?;
    let until = world.now + Duration::from_secs(5);
    world.run(pc, until)?;
    Ok(pc.local_description().expect("the offer").sdp)
}

/// `addr` as a candidate line writes it.
fn in_sdp(addr: SocketAddr) -> String {
    format!(" {} {} typ ", addr.ip(), addr.port())
}

/// RFC8656-8-2 with a lost address. The engine allocates from every UDP base (rtci 0.5.0,
/// RFC 8828 section 5.2), here from the address the host loses and from the one it keeps. The
/// lost address's allocation is let go with one Refresh of LIFETIME 0 from that address (lost
/// on the way here, as it would be from an address the host no longer has), which is not sent
/// again, nor is anything else from there; the engine no longer lists the address as one its
/// TURN client uses and says the release ended; the next ICE generation does not carry its
/// relayed candidate. The kept address's allocation is untouched: it is refreshed, and its
/// relayed candidate stays.
#[test]
fn a_lost_address_lets_its_turn_allocation_go_with_one_release() -> Result<()> {
    let start = Instant::now();
    let mut world = World::new(start);
    let mut pc = peer(
        start,
        turn_server_config(),
        SettingEngineBuilder::new().ice(|s| s.with_tcp_candidate_gathering(false)),
        &[LOST, KEPT],
    )?;
    world.run(&mut pc, start + Duration::from_secs(5))?;
    let relayed_from = |w: &World, base: &str| {
        w.turn
            .allocations
            .iter()
            .find(|(k, _)| k.0 == a(base))
            .map(|(_, al)| al.relayed)
    };
    let (Some(lost_relay), Some(kept_relay)) =
        (relayed_from(&world, LOST), relayed_from(&world, KEPT))
    else {
        panic!(
            "an allocation from each UDP base: {:?}",
            world.turn.allocations.keys().collect::<Vec<_>>()
        );
    };
    assert!(pc.turn_local_addresses_in_use().contains(&a(LOST)));

    world.turn.lose_releases = 1;
    let lost_at = world.now;
    let withdrawn = pc.withdraw_local_candidates_of_base(a(LOST));
    assert!(
        withdrawn >= 2,
        "the host and the relayed candidate: {withdrawn}"
    );
    world.run(&mut pc, lost_at + Duration::from_secs(15 * 60))?;

    let from_lost = world.sent_from(a(LOST), lost_at);
    let releases = from_lost.iter().filter(|d| is_release(d)).count();
    assert_eq!(
        releases, 1,
        "one Refresh of LIFETIME 0 from the lost address, not retransmitted: {releases}"
    );
    assert_eq!(
        from_lost.len(),
        1,
        "nothing else from the lost address: {} datagrams",
        from_lost.len()
    );
    assert!(!pc.turn_local_addresses_in_use().contains(&a(LOST)));
    assert_eq!(
        world.released(),
        vec![a(LOST)],
        "the lost address's release ended"
    );

    // The kept allocation goes on: refreshed in the 15 minutes (its lifetime is 10), and
    // still in use.
    assert!(
        world
            .turn
            .requests
            .iter()
            .any(|r| r.0 == a(KEPT) && r.2 == METHOD_REFRESH && r.4 != Some(Duration::ZERO)),
        "the allocation from {KEPT} is refreshed"
    );
    assert_eq!(relayed_from(&world, KEPT), Some(kept_relay), "and alive");
    assert_eq!(relayed_from(&world, LOST), None, "the lost one is gone");
    assert!(pc.turn_local_addresses_in_use().contains(&a(KEPT)));

    // A new ICE generation carries the kept relayed candidate, not the lost one.
    let announced_before = world.events.len();
    let sdp = restart_offer(&mut pc, &mut world)?;
    let mut offered: Vec<String> = world.events[announced_before..]
        .iter()
        .filter_map(|e| match e {
            RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => {
                ev.candidate.as_ref()?.to_json().ok().map(|c| c.candidate)
            }
            _ => None,
        })
        .collect();
    offered.push(sdp);
    let any_has = |addr: SocketAddr| {
        let needle = in_sdp(addr);
        offered.iter().any(|c| c.contains(&needle))
    };
    assert!(
        !any_has(lost_relay),
        "the lost relayed candidate is withdrawn: {offered:?}"
    );
    assert!(!any_has(a(LOST)), "{offered:?}");
    assert!(
        any_has(kept_relay),
        "the kept relayed candidate stays: {offered:?}"
    );
    assert_eq!(
        world.sent_from(a(LOST), lost_at).len(),
        1,
        "nothing more from {LOST}"
    );
    Ok(())
}

/// RFC 8445 section 5.1.1.4 (server-reflexive bindings are kept alive while their candidates may
/// be used, by Binding requests every 15 seconds until ICE completes) and RFC 6544 section 4.1:
/// once the host lost the address, no keepalive leaves from it, and the engine's ICE-TCP
/// listener on it stops.
#[test]
fn a_lost_address_stops_its_keepalives_and_listeners() -> Result<()> {
    let start = Instant::now();
    let mut world = World::new(start);
    let mut pc = peer(
        start,
        vec![RTCIceServer {
            urls: vec![format!("stun:{STUN}")],
            ..Default::default()
        }],
        SettingEngineBuilder::new().ice(|s| s.with_tcp_simultaneous_open(false)),
        &[LOST],
    )?;
    world.run(&mut pc, start + Duration::from_secs(5))?;
    let listener = world
        .commands
        .iter()
        .find_map(|c| match c {
            StreamCommand::Listen {
                listener, local, ..
            } if local.ip() == a(LOST).ip() => Some(*listener),
            _ => None,
        })
        .expect("an ICE-TCP listener on the address");
    // The binding is learned, and kept alive while ICE has not completed.
    let to_stun = |w: &World, since: Instant| {
        w.sent
            .iter()
            .filter(|(at, from, to, _)| *at >= since && *from == a(LOST) && *to == a(STUN))
            .count()
    };
    let learned = world.now;
    world.run(&mut pc, learned + Duration::from_secs(20))?;
    assert!(to_stun(&world, learned) >= 1, "a keepalive while ICE runs");

    let lost_at = world.now;
    let before = world.commands.len();
    pc.withdraw_local_candidates_of_base(a(LOST));
    world.run(&mut pc, lost_at + Duration::from_secs(60))?;
    assert_eq!(
        to_stun(&world, lost_at),
        0,
        "no keepalive from the lost address"
    );
    assert!(
        world.commands[before..]
            .iter()
            .any(|c| matches!(c, StreamCommand::StopListening { listener: l } if *l == listener)),
        "the listener stops: {:?}",
        &world.commands[before..]
    );
    let sdp = restart_offer(&mut pc, &mut world)?;
    assert!(
        !sdp.contains(&a(LOST).ip().to_string()),
        "nothing of the address (host, TCP or server-reflexive) is offered again:\n{sdp}"
    );
    Ok(())
}

/// RFC 9429 section 5.7 with RFC 8445 section 5.1.1.4: the local offer of an ICE restart is
/// applied, the host loses an address, and the offer is rolled back. The restored session has
/// the candidates it had, but the address is still gone: its candidate is withdrawn from it
/// again, so the next restart's offer does not carry it.
#[test]
fn a_rollback_does_not_bring_back_the_candidates_of_a_lost_address() -> Result<()> {
    let start = Instant::now();
    let mut world = World::new(start);
    let mut pc = peer(
        start,
        vec![],
        SettingEngineBuilder::new().ice(|s| s.with_tcp_candidate_gathering(false)),
        &[LOST, KEPT],
    )?;
    world.run(&mut pc, start + Duration::from_secs(1))?;

    pc.restart_ice();
    let offer = pc.create_offer(None)?;
    pc.set_local_description(world.now, offer)?;
    world.run(&mut pc, world.now + Duration::from_secs(1))?;
    assert_eq!(pc.withdraw_local_candidates_of_base(a(LOST)), 1);
    pc.set_local_description(world.now, RTCSessionDescription::rollback(None)?)?;
    world.run(&mut pc, world.now + Duration::from_secs(1))?;

    let sdp = restart_offer(&mut pc, &mut world)?;
    assert!(
        !sdp.contains(&in_sdp(a(LOST))),
        "the restart after the rollback does not offer the lost address:\n{sdp}"
    );
    assert!(
        sdp.contains(&in_sdp(a(KEPT))),
        "it offers the kept one:\n{sdp}"
    );
    Ok(())
}
