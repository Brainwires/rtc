//! When the engine's own gathering starts (RFC 9429 sections 4.1.1 and 3.5.4: no pre-gathering
//! unless the application asks) and what it gathers before a local description of the
//! candidates' generation (W3C webrtc-pc 5.6 `[[EarlyCandidates]]`, 4.4.1.4 "release early
//! candidates").
//!
//! A peer connection with a STUN server and a TURN server (the in-memory server of
//! `common/turn_server.rs`, which behaves like coturn where it matters), both a configurable
//! one-way delay away; the clock is virtual and there are no sockets.

use anyhow::Result;
use bytes::BytesMut;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{
    RTCConfiguration, RTCConfigurationBuilder, RTCIceServer, RTCIceTransportPolicy,
};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::state::{RTCIceGatheringState, RTCPeerConnectionState};
use rtci::peer_connection::transport::{RTCIceCandidateInit, RTCIceCandidateType};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::message::{BINDING_REQUEST, BINDING_SUCCESS, METHOD_ALLOCATE, Message, Setter};
use rtci::stun::xoraddr::XorMappedAddress;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
#[path = "common/turn_server.rs"]
mod turn_server;
use turn_server::{Auth, TurnServer};

const A_HOST: &str = "10.0.0.1:4000";
const B_HOST: &str = "10.0.0.2:5000";
const TURN: &str = "192.0.2.20:3478";
const TURN_2: &str = "192.0.2.21:3478";
const STUN: &str = "192.0.2.30:3478";
const STUN_2: &str = "192.0.2.31:3478";
/// Where the STUN server sees A (a NAT): the server-reflexive address.
const MAPPED_IP: &str = "203.0.113.5";
const USER: &str = "user";
const PASS: &str = "pass";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn servers(turn: &str, stun: &str) -> Vec<RTCIceServer> {
    vec![
        RTCIceServer {
            urls: vec![format!("stun:{stun}")],
            ..Default::default()
        },
        RTCIceServer {
            urls: vec![format!("turn:{turn}")],
            username: USER.to_owned(),
            credential: PASS.to_owned(),
        },
    ]
}

fn config(pool: u8, policy: RTCIceTransportPolicy) -> RTCConfiguration {
    RTCConfigurationBuilder::new()
        .with_ice_servers(servers(TURN, STUN))
        .with_ice_transport_policy(policy)
        .with_ice_candidate_pool_size(pool)
        .build()
}

fn host(addr: &str) -> RTCIceCandidateInit {
    let addr = a(addr);
    RTCIceCandidateInit {
        candidate: format!(
            "candidate:1 1 udp 2130706431 {} {} typ host",
            addr.ip(),
            addr.port()
        ),
        ..Default::default()
    }
}

/// Where a datagram in flight goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum To {
    Turn,
    Stun,
    PeerA,
}

/// A local candidate surfaced: when, of what type, the URL.
struct Surfaced {
    at: Instant,
    typ: RTCIceCandidateType,
    init: RTCIceCandidateInit,
}

struct World {
    a: RTCPeerConnection,
    b: Option<RTCPeerConnection>,
    server: TurnServer,
    now: Instant,
    /// One-way delay between A and the STUN / TURN servers.
    delay: Duration,
    /// Datagrams in flight: (arrives, from, to, bytes, where).
    wire: Vec<(Instant, SocketAddr, SocketAddr, Vec<u8>, To)>,
    /// The STUN server's addresses and the TURN server's.
    stun: Vec<SocketAddr>,
    /// Binding requests each STUN address received: (from, to).
    bindings: Vec<(SocketAddr, SocketAddr, Instant)>,
    /// A's local candidates surfaced, in order.
    surfaced: Vec<Surfaced>,
    /// A's events other than candidates, in order (debug text), with when.
    a_events: Vec<(Instant, String)>,
    a_gathering: Vec<RTCIceGatheringState>,
    a_connected: Option<Instant>,
    /// Whether the descriptions were exchanged (candidates are trickled from then on).
    signalled: bool,
    b_candidates: Vec<RTCIceCandidateInit>,
    /// Each side's end of candidates, surfaced and not yet given to the other.
    a_ended: bool,
    b_ended: bool,
}

impl World {
    fn new(configuration: RTCConfiguration, delay: Duration, with_b: bool) -> Result<Self> {
        Self::with_early_gathering(configuration, delay, with_b, false)
    }

    /// `early`: `IceSettings::with_gathering_before_local_description` for A.
    fn with_early_gathering(
        configuration: RTCConfiguration,
        delay: Duration,
        with_b: bool,
        early: bool,
    ) -> Result<Self> {
        common::install_crypto_provider();
        let now = Instant::now();
        let pc_a = RTCPeerConnectionBuilder::new()
            .with_configuration(configuration)
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .ice(|s| {
                        s.with_tcp_candidate_gathering(false)
                            .with_gathering_before_local_description(early)
                    })
                    .build(),
            )
            .build(now)?;
        let b = if with_b {
            Some(
                RTCPeerConnectionBuilder::new()
                    .with_setting_engine(
                        SettingEngineBuilder::new()
                            .ice(|s| s.with_tcp_candidate_gathering(false))
                            .build(),
                    )
                    .build(now)?,
            )
        } else {
            None
        };
        let server = TurnServer::new(
            Auth::Static(vec![(USER.to_owned(), PASS.to_owned())]),
            vec![a(TURN), a(TURN_2)],
            "192.0.2.20".parse()?,
            now,
        );
        Ok(Self {
            a: pc_a,
            b,
            server,
            now,
            delay,
            wire: vec![],
            stun: vec![a(STUN), a(STUN_2)],
            bindings: vec![],
            surfaced: vec![],
            a_events: vec![],
            a_gathering: vec![],
            a_connected: None,
            signalled: false,
            b_candidates: vec![],
            a_ended: false,
            b_ended: false,
        })
    }

    fn deliver(
        pc: &mut RTCPeerConnection,
        now: Instant,
        from: SocketAddr,
        to: SocketAddr,
        data: &[u8],
    ) {
        let _ = pc.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
                local_addr: to,
                peer_addr: from,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(data),
        });
    }

    fn binding_success(request: &Message, mapped: SocketAddr) -> Result<Vec<u8>> {
        let mut m = Message::new();
        let setters: Vec<Box<dyn Setter>> = vec![
            Box::new(request.transaction_id),
            Box::new(BINDING_SUCCESS),
            Box::new(XorMappedAddress {
                ip: mapped.ip(),
                port: mapped.port(),
            }),
        ];
        m.build(&setters)?;
        Ok(m.raw)
    }

    /// One pass: everything that can move now moves. Returns whether anything did.
    fn pass(&mut self) -> Result<bool> {
        let now = self.now;
        let mut moved = false;
        while let Some(w) = self.a.poll_write() {
            moved = true;
            let (from, to) = (w.transport.local_addr, w.transport.peer_addr);
            let data = w.message.to_vec();
            if self.server.addresses.contains(&to) {
                self.wire.push((now + self.delay, from, to, data, To::Turn));
            } else if self.stun.contains(&to) {
                self.wire.push((now + self.delay, from, to, data, To::Stun));
            } else if to == a(B_HOST)
                && let Some(b) = self.b.as_mut()
            {
                Self::deliver(b, now, from, to, &data);
            }
        }
        if let Some(b) = self.b.as_mut() {
            while let Some(w) = b.poll_write() {
                moved = true;
                let (from, to) = (w.transport.local_addr, w.transport.peer_addr);
                if self.server.is_relayed(to) {
                    self.server.peer_sent(now, from, to, &w.message)?;
                } else if to == a(A_HOST) {
                    Self::deliver(&mut self.a, now, from, to, &w.message);
                }
            }
        }
        // What is due on the wire.
        let mut due = vec![];
        self.wire.retain(|entry| {
            if entry.0 <= now {
                due.push(entry.clone());
                false
            } else {
                true
            }
        });
        due.sort_by_key(|e| e.0);
        for (at, from, to, data, kind) in due {
            moved = true;
            match kind {
                To::Turn => self.server.client_sent(at, from, to, &data)?,
                To::Stun => {
                    let mut m = Message::new();
                    if m.unmarshal_binary(&data).is_ok() && m.typ == BINDING_REQUEST {
                        self.bindings.push((from, to, at));
                        let mapped = SocketAddr::new(MAPPED_IP.parse()?, from.port());
                        let reply = Self::binding_success(&m, mapped)?;
                        self.wire
                            .push((at + self.delay, to, from, reply, To::PeerA));
                    }
                }
                To::PeerA => Self::deliver(&mut self.a, at, from, to, &data),
            }
        }
        for (from, to, data) in std::mem::take(&mut self.server.out) {
            moved = true;
            if to == a(A_HOST) {
                self.wire
                    .push((now + self.delay, from, to, data, To::PeerA));
            } else if to == a(B_HOST)
                && let Some(b) = self.b.as_mut()
            {
                Self::deliver(b, now, from, to, &data);
            }
        }
        while let Some(event) = self.a.poll_event() {
            moved = true;
            match event {
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => {
                    if ev.candidate.as_ref().is_some_and(|c| c.end_of_candidates) {
                        self.a_ended = true;
                    }
                    if let Some(c) = ev.candidate
                        && !c.end_of_candidates
                    {
                        let mut init = c.to_json()?;
                        init.url = None;
                        self.surfaced.push(Surfaced {
                            at: now,
                            typ: c.typ,
                            init,
                        });
                    }
                }
                RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(state) => {
                    self.a_gathering.push(state);
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    if state == RTCPeerConnectionState::Connected && self.a_connected.is_none() {
                        self.a_connected = Some(now);
                    }
                    self.a_events.push((now, format!("{state:?}")));
                }
                other => self
                    .a_events
                    .push((now, format!("{other:?}").chars().take(60).collect())),
            }
        }
        if let Some(b) = self.b.as_mut() {
            while let Some(event) = b.poll_event() {
                moved = true;
                if let RTCPeerConnectionEvent::OnIceCandidateEvent(ev) = event
                    && let Some(c) = ev.candidate
                {
                    if c.end_of_candidates {
                        self.b_ended = true;
                    } else {
                        self.b_candidates.push(c.to_json()?);
                    }
                }
            }
        }
        if self.signalled
            && let Some(b) = self.b.as_mut()
        {
            for s in self.surfaced.iter_mut() {
                if !s.init.candidate.is_empty() {
                    b.add_remote_candidate(std::mem::take(&mut s.init))?;
                    moved = true;
                }
            }
            for init in std::mem::take(&mut self.b_candidates) {
                self.a.add_remote_candidate(init)?;
                moved = true;
            }
            // RFC 8838 section 13: the end of candidates goes after them (the agents nominate
            // without the wait for more candidates once both sides have ended).
            if std::mem::take(&mut self.a_ended) {
                b.add_remote_candidate(RTCIceCandidateInit::default())?;
                moved = true;
            }
            if std::mem::take(&mut self.b_ended) {
                self.a
                    .add_remote_candidate(RTCIceCandidateInit::default())?;
                moved = true;
            }
        }
        Ok(moved)
    }

    /// Runs until `until` of virtual time, or `done`.
    fn run_until(&mut self, until: Instant, done: impl Fn(&World) -> bool) -> Result<()> {
        loop {
            while self.pass()? {}
            if done(self) || self.now >= until {
                return Ok(());
            }
            let mut next = self.a.poll_timeout();
            if let Some(b) = self.b.as_mut()
                && let Some(t) = b.poll_timeout()
            {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
            if let Some(t) = self.wire.iter().map(|e| e.0).min() {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
            let next = next.unwrap_or(until).min(until);
            self.now = next.max(self.now + Duration::from_micros(1));
            self.a.handle_timeout(self.now)?;
            if let Some(b) = self.b.as_mut() {
                b.handle_timeout(self.now)?;
            }
        }
    }

    fn run_for(&mut self, d: Duration) -> Result<()> {
        let until = self.now + d;
        self.run_until(until, |_| false)
    }

    /// A's offer, set locally now; with B, B answers it and A applies the answer, all at once
    /// (the signalling takes no time).
    fn signal(&mut self) -> Result<()> {
        if self.a.get_transceivers().count() == 0 && self.a.data_channel_ids().is_empty() {
            self.a.create_data_channel("pool", None)?;
        }
        let offer = self.a.create_offer(None)?;
        self.a.set_local_description(self.now, offer.clone())?;
        if let Some(b) = self.b.as_mut() {
            b.set_remote_description(self.now, offer)?;
            let answer = b.create_answer(None)?;
            b.set_local_description(self.now, answer.clone())?;
            self.a.set_remote_description(self.now, answer)?;
            b.add_local_candidate(host(B_HOST))?;
            b.add_local_candidate(RTCIceCandidateInit::default())?;
            self.signalled = true;
        }
        Ok(())
    }

    fn surfaced_of(&self, typ: RTCIceCandidateType) -> Vec<&Surfaced> {
        self.surfaced.iter().filter(|s| s.typ == typ).collect()
    }

    fn allocates_to(&self, server: &str) -> usize {
        self.server
            .requests
            .iter()
            .filter(|r| r.1 == a(server) && r.2 == METHOD_ALLOCATE)
            .count()
    }

    fn bindings_to(&self, server: &str) -> usize {
        self.bindings.iter().filter(|b| b.1 == a(server)).count()
    }
}

/// RFC 9429 section 4.1.1 ("this MUST only occur upon application request, and therefore the
/// default candidate pool size MUST be zero") and section 3.5.4: without a pool, a host
/// candidate the application adds before the first local description sends nothing to the
/// STUN or TURN server; its own host candidate is surfaced as it is added (the application
/// gathers and times it). The description starts the requests.
#[test]
fn without_a_pool_no_server_is_asked_before_the_local_description() -> Result<()> {
    let mut w = World::new(config(0, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(5))?;
    assert_eq!(w.bindings_to(STUN), 0, "no STUN request");
    assert_eq!(w.allocates_to(TURN), 0, "no Allocate");
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Host).len(), 1);
    assert!(w.surfaced_of(RTCIceCandidateType::Srflx).is_empty());
    w.signal()?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.bindings_to(STUN), 1);
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Srflx).len(), 1);
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Relay).len(), 1);
    Ok(())
}

/// W3C webrtc-pc 5.6 ("If either connection.[[PendingLocalDescription]] or
/// connection.[[CurrentLocalDescription]] are not null, and represent the ICE generation for
/// which candidate was gathered, surface the candidate [...] Otherwise, append candidate to
/// connection.[[EarlyCandidates]]") and 4.4.1.4 (release early candidates): with
/// `with_gathering_before_local_description(true)` the STUN request leaves before the
/// description, and the server-reflexive candidate it finds waits for the description, which
/// surfaces it at once.
#[test]
fn a_candidate_the_engine_gathers_before_the_description_waits_for_it() -> Result<()> {
    let mut w = World::with_early_gathering(
        config(0, RTCIceTransportPolicy::All),
        Duration::ZERO,
        false,
        true,
    )?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.bindings_to(STUN), 1, "the setting sends it early");
    assert_eq!(w.allocates_to(TURN), 0, "TURN waits for the description");
    assert!(
        w.surfaced_of(RTCIceCandidateType::Srflx).is_empty(),
        "held in [[EarlyCandidates]]"
    );
    w.signal()?;
    w.pass()?;
    let srflx = w.surfaced_of(RTCIceCandidateType::Srflx);
    assert_eq!(srflx.len(), 1);
    assert_eq!(srflx[0].at, w.now, "released with the description");
    Ok(())
}

/// W3C webrtc-pc 5.6 for an ICE restart: a server-reflexive candidate the engine gathers for
/// the new generation before the description that carries it is applied (the restart offer
/// created, not yet set) waits for it, then is surfaced.
#[test]
fn a_restart_candidate_gathered_before_its_description_waits_for_it() -> Result<()> {
    let mut w = World::new(config(0, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.signal()?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Srflx).len(), 1);
    w.a.restart_ice();
    let offer = w.a.create_offer(None)?;
    w.a.add_local_candidate(host("10.0.0.1:4002"))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.bindings_to(STUN), 2, "asked for the new generation");
    assert_eq!(
        w.surfaced_of(RTCIceCandidateType::Srflx).len(),
        1,
        "the new generation's candidate waits for its description"
    );
    w.a.set_local_description(w.now, offer)?;
    w.pass()?;
    let srflx = w.surfaced_of(RTCIceCandidateType::Srflx);
    assert_eq!(srflx.len(), 2);
    assert!(
        srflx[1]
            .init
            .candidate
            .contains("203.0.113.5 4002 typ srflx"),
        "{}",
        srflx[1].init.candidate
    );
    Ok(())
}
