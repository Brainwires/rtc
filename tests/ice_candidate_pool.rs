//! The ICE candidate pool (`iceCandidatePoolSize`; RFC 9429 sections 3.5.4, 4.1.1, 4.1.18 and
//! 5.11; W3C webrtc-pc 4.2.1 and 4.4.1.5 "set the configuration"), and the measurement of what
//! it saves.
//!
//! A peer connection with a STUN server and a TURN server (the in-memory server of
//! `common/turn_server.rs`, which behaves like coturn where it matters), both a configurable
//! one-way delay away; the clock is virtual and there are no sockets. The application adds
//! its UDP host candidate either right after building the connection (the pool's use) or
//! right after `set_local_description` (W3C 5.6: gathering begins there).

use anyhow::{Result, bail};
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
use rtci::stun::message::{
    BINDING_REQUEST, BINDING_SUCCESS, METHOD_ALLOCATE, METHOD_REFRESH, Message, Setter,
};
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
    /// The server it was gathered from.
    url: Option<String>,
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
                            url: ev.url,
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

    fn releases_to(&self, server: &str) -> usize {
        self.server
            .requests
            .iter()
            .filter(|r| r.1 == a(server) && r.2 == METHOD_REFRESH && r.4 == Some(Duration::ZERO))
            .count()
    }

    fn bindings_to(&self, server: &str) -> usize {
        self.bindings.iter().filter(|b| b.1 == a(server)).count()
    }
}

/// RFC 9429 section 3.5.4 (rows RFC9429-3.5.4-1 and -2) and W3C webrtc-pc 4.4.1.5 (the ICE
/// agent's pool size is the configuration's): with a pool of one, the engine allocates on the
/// TURN server and asks the STUN server before any local description, from the host candidate
/// the application added; nothing is surfaced then. `set_local_description` hands every pooled
/// candidate out at once (host, server-reflexive, relayed), after the gathering state went to
/// "gathering", without a further request to either server.
#[test]
fn with_a_pool_the_candidates_are_gathered_before_and_handed_out_at_set_local_description()
-> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(2))?;
    assert_eq!(
        w.allocates_to(TURN),
        2,
        "the 401 exchange, then the signed Allocate"
    );
    assert_eq!(w.bindings_to(STUN), 1);
    assert!(
        w.surfaced.is_empty(),
        "nothing is surfaced before the local description"
    );
    assert!(w.a_gathering.is_empty(), "{:?}", w.a_gathering);

    let requests = w.server.requests.len();
    let bindings = w.bindings.len();
    w.signal()?;
    w.pass()?;
    let at = w.now;
    for typ in [
        RTCIceCandidateType::Host,
        RTCIceCandidateType::Srflx,
        RTCIceCandidateType::Relay,
    ] {
        let of = w.surfaced_of(typ);
        assert_eq!(of.len(), 1, "{typ:?}");
        assert_eq!(of[0].at, at, "{typ:?} handed out at once");
    }
    assert_eq!(
        w.a_gathering.first(),
        Some(&RTCIceGatheringState::Gathering)
    );
    assert_eq!(
        w.server.requests.len(),
        requests,
        "no request after the description"
    );
    assert_eq!(w.bindings.len(), bindings);
    Ok(())
}

/// RFC 9429 section 4.1.1 (row RFC9429-4.1.1-2): pre-gathering only on request, and the
/// default pool size is zero. Without a pool, a host candidate added before the local
/// description gets no TURN allocation until the description is set.
#[test]
fn without_a_pool_nothing_is_allocated_before_the_local_description() -> Result<()> {
    let default = RTCConfigurationBuilder::new()
        .with_ice_servers(servers(TURN, STUN))
        .build();
    assert_eq!(default.ice_candidate_pool_size(), 0);
    let mut w = World::new(default, Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(2))?;
    assert_eq!(w.allocates_to(TURN), 0, "no allocation without a pool");
    w.signal()?;
    w.run_for(Duration::from_secs(2))?;
    assert_eq!(
        w.allocates_to(TURN),
        2,
        "allocated from the local description on"
    );
    Ok(())
}

/// RFC 9429 section 4.1.18: before a local description a change of the pool size takes effect
/// at once. Raised from zero, the allocation starts at once.
#[test]
fn a_pool_size_raised_before_the_local_description_allocates_at_once() -> Result<()> {
    let mut w = World::new(config(0, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.allocates_to(TURN), 0);
    w.a.set_configuration(config(1, RTCIceTransportPolicy::All))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.allocates_to(TURN), 2, "the pool allocates at once");
    assert!(
        w.surfaced_of(RTCIceCandidateType::Relay).is_empty(),
        "pooled, not surfaced"
    );
    Ok(())
}

/// RFC 9429 section 4.1.18: "if decreased, the now-superfluous candidates are discarded". Without
/// a pool nothing goes to a server before the description, so what the pool gathered from its
/// servers is superfluous: the allocation is deleted (a Refresh of LIFETIME 0, RFC 8656
/// section 8) and the server-reflexive candidate dropped, nothing of it ever surfaced. The
/// description then gathers as without a pool: the host candidate goes out with it, the STUN
/// request and the allocation follow it.
#[test]
fn a_pool_size_lowered_to_zero_deletes_the_pooled_allocation() -> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.server.allocations.len(), 1, "the pooled allocation");
    assert_eq!(w.bindings_to(STUN), 1);
    w.a.set_configuration(config(0, RTCIceTransportPolicy::All))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.releases_to(TURN), 1, "deleted with LIFETIME 0");
    assert!(w.server.allocations.is_empty());
    assert!(
        w.surfaced.is_empty(),
        "nothing surfaced before the description"
    );
    assert_eq!(w.bindings_to(STUN), 1, "no request since");
    let sld = w.now;
    w.signal()?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Host).len(), 1);
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Srflx).len(), 1);
    assert_eq!(w.surfaced_of(RTCIceCandidateType::Relay).len(), 1);
    assert!(w.surfaced.iter().all(|c| c.at >= sld));
    assert_eq!(w.bindings_to(STUN), 2, "asked again from the description");
    assert_eq!(
        w.server.allocations.len(),
        1,
        "allocated again from the description"
    );
    Ok(())
}

/// RFC 9429 section 4.1.18 and W3C "set the configuration": with a non-zero pool, new servers
/// before the local description discard the pooled candidates (the allocation deleted) and
/// new ones are gathered from the new servers; the description hands out only those.
#[test]
fn new_servers_discard_the_pool_and_gather_from_them() -> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.allocates_to(TURN), 2);
    assert_eq!(w.bindings_to(STUN), 1);
    w.a.set_configuration(
        RTCConfigurationBuilder::new()
            .with_ice_servers(servers(TURN_2, STUN_2))
            .with_ice_candidate_pool_size(1)
            .build(),
    )?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(
        w.releases_to(TURN),
        1,
        "the old pooled allocation is deleted"
    );
    assert_eq!(
        w.allocates_to(TURN_2),
        2,
        "allocated on the new server at once"
    );
    assert_eq!(
        w.bindings_to(STUN_2),
        1,
        "asked the new STUN server at once"
    );
    assert!(w.surfaced.is_empty());
    w.signal()?;
    w.pass()?;
    // The pool took the new servers in: no ICE restart, so the first offer is of the
    // generation the pool gathered for and lists what it gathered.
    let offer = w.a.local_description().expect("set").sdp;
    assert!(
        offer.contains("typ relay") && offer.contains("typ srflx"),
        "the offer lists the pooled candidates: {offer}"
    );
    let relays = w.surfaced_of(RTCIceCandidateType::Relay);
    assert_eq!(relays.len(), 1);
    assert_eq!(
        relays[0].url.as_deref(),
        Some("turn:192.0.2.21:3478?transport=udp"),
        "the new server's"
    );
    let reflexive = w.surfaced_of(RTCIceCandidateType::Srflx);
    assert_eq!(
        reflexive.len(),
        1,
        "gathered again from the new STUN server"
    );
    assert_eq!(reflexive[0].url.as_deref(), Some("stun:192.0.2.31:3478"));
    assert_eq!(
        w.server.allocations.len(),
        1,
        "only the new server's allocation remains"
    );
    Ok(())
}

/// RFC 9429 section 4.1.18: "changes to the policy have no effect on the candidate pool [...]
/// any necessary filtering can still be done on any pooled candidates". With the relay policy
/// set before the local description, only the pooled relayed candidate is handed out
/// (section 3.5.3: nothing the policy rules out is exposed).
#[test]
fn a_relay_policy_set_while_pooled_hands_out_the_relayed_candidate_only() -> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    w.a.set_configuration(config(1, RTCIceTransportPolicy::Relay))?;
    w.signal()?;
    w.run_for(Duration::from_secs(1))?;
    let relays = w.surfaced_of(RTCIceCandidateType::Relay);
    assert_eq!(relays.len(), 1);
    // RFC 8827 section 6.4: under the relay policy the related address is not given away.
    assert!(
        !relays[0].init.candidate.contains("10.0.0.1"),
        "{}",
        relays[0].init.candidate
    );
    assert!(w.surfaced_of(RTCIceCandidateType::Host).is_empty());
    assert!(w.surfaced_of(RTCIceCandidateType::Srflx).is_empty());
    let sdp = w.a.local_description().expect("a description").sdp;
    assert!(!sdp.contains("typ host"), "{sdp}");
    assert!(!sdp.contains("typ srflx"), "{sdp}");
    assert!(!sdp.contains("10.0.0.1"), "{sdp}");
    Ok(())
}

/// RFC 9429 section 5.11: "If the description is of type "answer" and there are still
/// remaining candidates in the ICE candidate pool, discard them." A first offer without an m=
/// section does not use the pool; the answer to it discards it: the pooled allocation is
/// deleted and nothing of the pool is surfaced.
#[test]
fn an_answer_discards_a_pool_the_offer_did_not_use() -> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, true)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.server.allocations.len(), 1);
    let offer = w.a.create_offer(None)?;
    assert!(!offer.sdp.contains("m="), "{}", offer.sdp);
    w.a.set_local_description(w.now, offer.clone())?;
    w.run_for(Duration::from_millis(100))?;
    assert_eq!(w.releases_to(TURN), 0, "kept until the answer");
    let b = w.b.as_mut().expect("B");
    b.set_remote_description(w.now, offer)?;
    let answer = b.create_answer(None)?;
    b.set_local_description(w.now, answer.clone())?;
    w.a.set_remote_description(w.now, answer)?;
    w.run_for(Duration::from_secs(1))?;
    assert_eq!(w.releases_to(TURN), 1, "the answer discards the pool");
    assert!(w.surfaced_of(RTCIceCandidateType::Relay).is_empty());
    assert!(w.surfaced_of(RTCIceCandidateType::Srflx).is_empty());
    Ok(())
}

/// RFC 9429 section 3.5.4: "This only occurs for the first offer/answer exchange, after which
/// the candidate pool is emptied and no longer used." After the first description, a
/// candidate of an ICE restart is surfaced as it is gathered, not held.
#[test]
fn the_pool_serves_the_first_exchange_only() -> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, true)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(1))?;
    w.signal()?;
    w.run_for(Duration::from_secs(2))?;
    let before = w.surfaced.len();
    // The restart's candidates are not passed to B (its offer is not sent).
    w.signalled = false;
    w.a.restart_ice();
    let offer = w.a.create_offer(None)?;
    w.a.set_local_description(w.now, offer)?;
    w.a.add_local_candidate(host("10.0.0.1:4002"))?;
    w.pass()?;
    assert!(
        w.surfaced.len() > before,
        "a candidate of the restart is surfaced as it is gathered"
    );
    Ok(())
}

/// RFC 9429 section 3.5.4: pooled candidates "will be kept alive as long as they may be
/// needed". While pooled the engine refreshes its server-reflexive binding with a Binding
/// every 15 s, as it does every such binding until ICE completes (RFC 8445 section 5.1.1.4,
/// `srflx::SRFLX_REFRESH`), and refreshes its allocation before it expires (RFC 8656 section
/// 7). Handing the pool out changes nothing there: here no peer answers, so ICE never
/// completes and the refreshes go on.
#[test]
fn pooled_candidates_are_kept_alive() -> Result<()> {
    let mut w = World::new(config(1, RTCIceTransportPolicy::All), Duration::ZERO, false)?;
    w.a.add_local_candidate(host(A_HOST))?;
    w.run_for(Duration::from_secs(35))?;
    assert!(
        w.bindings_to(STUN) >= 3,
        "the first request and a refresh every 15 s: {}",
        w.bindings_to(STUN)
    );
    w.run_for(Duration::from_secs(600))?;
    assert!(
        w.server
            .requests
            .iter()
            .any(|r| r.2 == METHOD_REFRESH && r.4 != Some(Duration::ZERO)),
        "the allocation is refreshed while pooled"
    );
    assert_eq!(w.server.allocations.len(), 1, "and still there");
    w.signal()?;
    w.pass()?;
    let after = w.bindings_to(STUN);
    w.run_for(Duration::from_secs(30))?;
    assert!(
        w.bindings_to(STUN) >= after + 2,
        "the refreshes go on until ICE completes: {} after {after}",
        w.bindings_to(STUN)
    );
    Ok(())
}

/// What the pool saves, in virtual time, with the STUN and TURN servers `rtt` away: the
/// virtual time from `set_local_description` to the first server-reflexive candidate and to
/// the first relayed candidate (one peer, policy `all`), and to "connected" (A under the
/// `relay` policy, B with its host candidate, the signalling instant). Without a pool the
/// application adds its host candidate right after `set_local_description`; with a pool of
/// one, right after building the connection, and sets the description two seconds later.
/// Returns (srflx, relay, connected).
fn measure(rtt: Duration, pool: u8) -> Result<(Duration, Duration, Duration)> {
    let one_way = rtt / 2;
    let gather = |policy, with_b| -> Result<World> {
        let mut w = World::new(config(pool, policy), one_way, with_b)?;
        if pool > 0 {
            w.a.add_local_candidate(host(A_HOST))?;
            w.a.add_local_candidate(RTCIceCandidateInit::default())?;
            w.run_for(Duration::from_secs(2))?;
        }
        Ok(w)
    };
    let mut w = gather(RTCIceTransportPolicy::All, false)?;
    let sld = w.now;
    w.signal()?;
    if pool == 0 {
        w.a.add_local_candidate(host(A_HOST))?;
    }
    w.run_until(sld + Duration::from_secs(5), |w| {
        !w.surfaced_of(RTCIceCandidateType::Srflx).is_empty()
            && !w.surfaced_of(RTCIceCandidateType::Relay).is_empty()
    })?;
    let first = |w: &World, typ| -> Result<Duration> {
        match w.surfaced_of(typ).first() {
            Some(s) => Ok(s.at.duration_since(sld)),
            None => bail!("no {typ:?} candidate within 5 s"),
        }
    };
    let srflx = first(&w, RTCIceCandidateType::Srflx)?;
    let relay = first(&w, RTCIceCandidateType::Relay)?;

    let mut w = gather(RTCIceTransportPolicy::Relay, true)?;
    let sld = w.now;
    w.signal()?;
    if pool == 0 {
        w.a.add_local_candidate(host(A_HOST))?;
        w.a.add_local_candidate(RTCIceCandidateInit::default())?;
    }
    w.run_until(sld + Duration::from_secs(10), |w| w.a_connected.is_some())?;
    let Some(connected) = w.a_connected else {
        bail!("not connected within 10 s: {:?}", w.a_events);
    };
    Ok((srflx, relay, connected.duration_since(sld)))
}

/// The measurement behind the performance ledger row `ice-candidate-pool`: at a 50 ms and a
/// 150 ms round trip to the servers, the pool takes the STUN round trip (one) and the TURN
/// allocation (two round trips: the 401, then the signed Allocate) off the time from
/// `set_local_description` to the candidates, and the same two round trips off the time to
/// "connected" on a relayed path. The figures are printed for the ledger.
#[test]
fn the_pool_takes_the_server_round_trips_off_the_set_up() -> Result<()> {
    for rtt in [Duration::from_millis(50), Duration::from_millis(150)] {
        let without = measure(rtt, 0)?;
        let with = measure(rtt, 1)?;
        println!(
            "candidate pool, rtt {rtt:?}: set_local_description to first srflx {:?} -> {:?}, \
             to first relay {:?} -> {:?}, to connected (relay policy) {:?} -> {:?}",
            without.0, with.0, without.1, with.1, without.2, with.2
        );
        // Without a pool: at least the STUN round trip, and the two of the TURN allocation.
        assert!(without.0 >= rtt, "{without:?}");
        assert!(without.1 >= rtt * 2, "{without:?}");
        // With one: handed out with the description.
        assert_eq!(with.0, Duration::ZERO, "{with:?}");
        assert_eq!(with.1, Duration::ZERO, "{with:?}");
        // The allocation's two round trips off the time to connected, less at most one Ta
        // (50 ms) of check pacing.
        assert!(
            without.2 + Duration::from_millis(50) >= with.2 + rtt * 2,
            "the allocation's two round trips off the time to connected: {without:?} {with:?}"
        );
    }
    Ok(())
}
