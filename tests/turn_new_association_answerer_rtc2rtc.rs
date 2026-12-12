//! The answerer of a new DTLS association keeps the TURN allocation its call runs on until the
//! new ICE generation's pair carries the data, as the offerer does (RFC 8445 section 9: "The
//! only difference between an ICE restart and a brand new data session is that during the
//! restart, data can continue to be sent using existing data sessions"; section 5.1.1.4:
//! relayed candidates "MUST be kept alive until ICE processing has completed"; RFC 8842 section
//! 5.5: "each endpoint needs to be prepared to receive data on both the new and old DTLS
//! associations as long as both are alive").
//!
//! A new DTLS association runs on a new 3-tuple (RFC 8842 section 5.1), so each side allocates
//! a new relayed address for it, from the socket the application binds for the new association
//! (`OnLocalCandidatesNeeded`): a second allocation needs another 5-tuple (RFC 8656 section
//! 3.2). The previous allocation is deleted with a Refresh of LIFETIME 0 (section 8.2) once the
//! new pair has taken the data over. Exactly one new allocation per side.
//!
//! Both peers have the relay policy and allocate on the in-memory coturn-like server of
//! `common/turn_server.rs` (as a ParolNet relay-only call does); each has one UDP socket and
//! binds a second for the new association when asked. The assertions read the server's record
//! of what was allocated, relayed and deleted (not the application's data at a given instant:
//! across a *new DTLS association* the data channel is re-established on the new pair, so the
//! SCTP flow pauses during the handshake and resumes once the new pair carries it; the relayed
//! path the call runs on, which this fix governs, is the server's business). Time is virtual,
//! shared by both peers and the server, so a run does not depend on the wall clock or on
//! whether the tests run in parallel; nothing touches a network. `RUST_LOG` shows the engine's
//! own logs (env_logger, test writer).

use anyhow::{Result, bail};
use bytes::BytesMut;
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{
    RTCConfiguration, RTCConfigurationBuilder, RTCIceServer, RTCIceTransportPolicy,
};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::message::METHOD_ALLOCATE;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
#[path = "common/turn_server.rs"]
mod turn_server;
use turn_server::{Auth, TurnServer};

/// Virtual time a data-channel message gets to arrive once the call runs.
const STEP: Duration = Duration::from_secs(3);
/// Virtual time a signalling step is given before the next (the engine's timers run: it starts
/// the new generation's TURN links, allocates, selects a pair).
const SETTLE: Duration = Duration::from_millis(500);
const A_HOST: &str = "10.0.0.1:4000";
const A_HOST_2: &str = "10.0.0.1:4001";
const B_HOST: &str = "10.0.0.2:5000";
const B_HOST_2: &str = "10.0.0.2:5001";
const SERVER: &str = "192.0.2.20:3478";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// `RUST_LOG` shows the engine's own logs, anchored in virtual time; a no-op otherwise.
fn init_log() {
    let _ = env_logger::builder().is_test(true).try_init();
}

struct Peer {
    pc: RTCPeerConnection,
    /// The sockets the application has bound.
    addrs: Vec<SocketAddr>,
    /// Sockets it binds, one per `OnLocalCandidatesNeeded` (in order).
    spare: Vec<SocketAddr>,
    connected: bool,
    channel: Option<RTCDataChannelId>,
    received: Vec<Vec<u8>>,
    /// Local candidates announced, not yet given to the other peer.
    candidates: Vec<RTCIceCandidateInit>,
    /// `OnLocalCandidatesNeeded` events seen.
    needed: usize,
    /// `OnTurnAllocationReplacedInPlace`: the local addresses named.
    replaced_in_place: Vec<SocketAddr>,
    /// When a candidate pair was selected (`OnSelectedCandidatePairChange`).
    selected_at: Vec<Instant>,
}

impl Peer {
    fn new(now: Instant, addrs: &[&str], spare: &[&str], config: RTCConfiguration) -> Result<Self> {
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(config)
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .ice(|s| s.with_tcp_candidate_gathering(false))
                    .build(),
            )
            .build(now)?;
        Ok(Self {
            pc,
            addrs: addrs.iter().map(|s| a(s)).collect(),
            spare: spare.iter().map(|s| a(s)).collect(),
            connected: false,
            channel: None,
            received: vec![],
            candidates: vec![],
            needed: 0,
            replaced_in_place: vec![],
            selected_at: vec![],
        })
    }

    fn host(addr: SocketAddr) -> Result<RTCIceCandidateInit> {
        let candidate = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        Ok(RTCIceCandidate::from(&candidate).to_json()?)
    }

    /// The application's gathering: the host candidate of each socket `addrs`, then the end of
    /// candidates (as `rtci-stream-driver`'s `PeerDriver` does).
    fn gather(&mut self, addrs: &[SocketAddr]) -> Result<()> {
        for addr in addrs {
            self.pc.add_local_candidate(Self::host(*addr)?)?;
        }
        self.pc
            .add_local_candidate(RTCIceCandidateInit::default())?;
        Ok(())
    }

    /// `OnLocalCandidatesNeeded`: a new DTLS association needs a new 3-tuple, so the
    /// application binds a socket for it when it has one to bind, and ends its gathering.
    fn gather_for_new_association(&mut self) -> Result<()> {
        self.needed += 1;
        let bound: Vec<SocketAddr> = self.spare.pop().into_iter().collect();
        self.addrs.extend(bound.iter().copied());
        self.gather(&bound)
    }
}

fn turn_config() -> RTCConfiguration {
    RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec![format!("turn:{SERVER}")],
            username: "u1".to_owned(),
            credential: "p1".to_owned(),
        }])
        .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
        .build()
}

struct World {
    peers: Vec<Peer>,
    server: TurnServer,
    now: Instant,
    /// Whether announced candidates are passed on (off while a restart's descriptions are on
    /// their way, as over a signalling channel that orders them after the descriptions).
    trickle: bool,
    /// Datagrams with nowhere to go: (from, to, when). A datagram relayed to a relayed address
    /// whose allocation is gone is one: it tells a path that was dropped out from under the
    /// data.
    lost: Vec<(SocketAddr, SocketAddr, Instant)>,
}

impl World {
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

    /// Runs everything until `done`, or fails after `STEP` of virtual time.
    fn run(&mut self, what: &str, done: impl Fn(&World) -> bool) -> Result<()> {
        self.run_for(what, STEP, done)
    }

    /// Lets `d` of virtual time pass with everything running.
    fn idle(&mut self, d: Duration) {
        let _ = self.run_for("idle", d, |_| false);
    }

    /// What the server holds and lost, for a failure message.
    fn state(&self) -> String {
        let allocations: Vec<_> = self
            .server
            .allocations
            .iter()
            .map(|(t, al)| (t.0, al.relayed))
            .collect();
        format!(
            "allocations {allocations:?}; deleted {:?}; rejections {:?}; replaced in place {:?} / {:?}; lost {:?}",
            self.server.deleted,
            self.server.rejections,
            self.peers[0].replaced_in_place,
            self.peers[1].replaced_in_place,
            self.lost.iter().rev().take(4).collect::<Vec<_>>()
        )
    }

    /// Hands `(from, to, data)` on: to the server, through an allocation to a peer, or to a
    /// peer's socket; a datagram to a relayed address with no live allocation is lost.
    fn route(&mut self, now: Instant, from: SocketAddr, to: SocketAddr, data: &[u8]) -> Result<()> {
        if self.server.addresses.contains(&to) {
            self.server.client_sent(now, from, to, data)?;
        } else if self.server.is_relayed(to) {
            self.server.peer_sent(now, from, to, data)?;
        } else if let Some(j) = self.peers.iter().position(|p| p.addrs.contains(&to)) {
            Self::deliver(&mut self.peers[j].pc, now, from, to, data);
        } else {
            self.lost.push((from, to, now));
        }
        Ok(())
    }

    fn run_for(
        &mut self,
        what: &str,
        limit: Duration,
        done: impl Fn(&World) -> bool,
    ) -> Result<()> {
        let start = self.now;
        loop {
            let mut moved = false;
            let now = self.now;
            for i in 0..2 {
                while let Some(w) = self.peers[i].pc.poll_write() {
                    moved = true;
                    let (from, to) = (w.transport.local_addr, w.transport.peer_addr);
                    if self.peers[i].addrs.contains(&from) {
                        self.route(now, from, to, &w.message)?;
                    } else {
                        // From an address the peer has no socket on: it could only leave
                        // through an allocation, which the engine does on its own.
                        self.lost.push((from, to, now));
                    }
                }
            }
            for (from, to, data) in std::mem::take(&mut self.server.out) {
                moved = true;
                self.route(now, from, to, &data)?;
            }
            for (i, peer) in self.peers.iter_mut().enumerate() {
                while let Some(event) = peer.pc.poll_event() {
                    moved = true;
                    match event {
                        RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                            if state == RTCPeerConnectionState::Failed {
                                bail!("{what}: peer {i}'s connection failed");
                            }
                            peer.connected = state == RTCPeerConnectionState::Connected;
                        }
                        RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                            peer.channel = Some(id)
                        }
                        RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => {
                            if let Some(mut init) = ev.candidate.and_then(|c| c.to_json().ok()) {
                                init.url = None;
                                peer.candidates.push(init);
                            }
                        }
                        RTCPeerConnectionEvent::OnLocalCandidatesNeeded(_) => {
                            peer.gather_for_new_association()?;
                        }
                        RTCPeerConnectionEvent::OnTurnAllocationReplacedInPlace {
                            local_address,
                            ..
                        } => peer.replaced_in_place.push(local_address),
                        RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_) => {
                            peer.selected_at.push(now);
                        }
                        _ => {}
                    }
                }
                while let Some(message) = peer.pc.poll_read() {
                    if let RTCMessage::DataChannelMessage(_, m) = message.message {
                        peer.received.push(m.data.to_vec());
                    }
                }
            }
            if self.trickle {
                for i in 0..2 {
                    for init in std::mem::take(&mut self.peers[i].candidates) {
                        if init.candidate.is_empty() {
                            continue;
                        }
                        self.peers[1 - i].pc.add_remote_candidate(init)?;
                        moved = true;
                    }
                }
            }
            if done(self) {
                return Ok(());
            }
            if moved {
                continue;
            }
            if self.now.duration_since(start) >= limit {
                bail!(
                    "{what}: not done after {limit:?} of virtual time ({})",
                    self.state()
                );
            }
            let next = self
                .peers
                .iter_mut()
                .filter_map(|p| p.pc.poll_timeout())
                .min()
                .unwrap_or(self.now + Duration::from_millis(50));
            self.now = next
                .max(self.now + Duration::from_millis(1))
                .min(self.now + Duration::from_millis(20));
            for peer in self.peers.iter_mut() {
                let _ = peer.pc.handle_timeout(self.now);
            }
        }
    }

    /// A message each way over the data channel; each must arrive within `STEP`. Used once the
    /// call runs, not during a handshake.
    fn ping_pong(&mut self, what: &str) -> Result<()> {
        for from in 0..2 {
            let to = 1 - from;
            let payload = format!("{what} / {from} to {to}").into_bytes();
            let before = self.peers[to].received.len();
            let channel = self.peers[from].channel.expect("an open channel");
            self.peers[from]
                .pc
                .data_channel(channel)
                .expect("the channel")
                .send(self.now, BytesMut::from(&payload[..]))?;
            self.run(&format!("{what}: a message from peer {from}"), |w| {
                w.peers[to].received.len() > before
            })?;
            assert_eq!(self.peers[to].received.last(), Some(&payload), "{what}");
        }
        Ok(())
    }

    /// The relayed address of the live allocation from `client`.
    fn relayed_of(&self, client: SocketAddr) -> Option<SocketAddr> {
        self.server
            .allocations
            .iter()
            .find_map(|(t, al)| (t.0 == client).then_some(al.relayed))
    }

    /// When the allocation whose relayed address is `relayed` was deleted.
    fn deleted_at(&self, relayed: SocketAddr) -> Option<Instant> {
        self.server
            .deleted
            .iter()
            .find(|d| d.2 == relayed)
            .map(|d| d.3)
    }

    /// The client addresses the Allocates among the server's requests from index `from` on
    /// came from (one per 5-tuple: a retransmission carries the same transaction id and the
    /// server answers from its record).
    fn allocate_clients_since(&self, from: usize) -> BTreeSet<SocketAddr> {
        self.server.requests[from..]
            .iter()
            .filter(|r| r.2 == METHOD_ALLOCATE)
            .map(|r| r.0)
            .collect()
    }

    /// Datagrams lost on their way to the relayed address `relayed` (its allocation gone).
    fn lost_to(&self, relayed: SocketAddr) -> usize {
        self.lost.iter().filter(|l| l.1 == relayed).count()
    }

    /// The live allocations' client sockets, sorted.
    fn live_clients(&self) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self.server.allocations.keys().map(|t| t.0).collect();
        v.sort();
        v
    }
}

/// Connects A and B, both with the relay policy, over the in-memory server: an allocation
/// each. `b_spare` / `a_spare`: the socket each binds for a new association.
fn connected_world(a_spare: &[&str], b_spare: &[&str]) -> Result<World> {
    init_log();
    common::install_crypto_provider();
    // One virtual instant for the server and both peers: the run is independent of the wall
    // clock (and so of whether the tests run in parallel).
    let now = Instant::now();
    let server = TurnServer::new(
        Auth::Static(vec![("u1".to_owned(), "p1".to_owned())]),
        vec![a(SERVER)],
        a(SERVER).ip(),
        now,
    );
    let mut world = World {
        peers: vec![
            Peer::new(now, &[A_HOST], a_spare, turn_config())?,
            Peer::new(now, &[B_HOST], b_spare, turn_config())?,
        ],
        server,
        now,
        trickle: true,
        lost: vec![],
    };
    world.peers[0].pc.create_data_channel("relayed", None)?;
    let offer = world.peers[0].pc.create_offer(None)?;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.peers[1].pc.set_remote_description(now, offer)?;
    let answer = world.peers[1].pc.create_answer(None)?;
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.peers[0].pc.set_remote_description(now, answer)?;
    for peer in world.peers.iter_mut() {
        let addrs = peer.addrs.clone();
        peer.gather(&addrs)?;
    }
    world.run("the first connection", |w| {
        w.peers.iter().all(|p| p.connected && p.channel.is_some())
    })?;
    world.ping_pong("connected")?;
    assert_eq!(
        world.live_clients(),
        vec![a(A_HOST), a(B_HOST)],
        "an allocation each"
    );
    Ok(world)
}

/// A asks for a new DTLS association; the offer / answer exchange runs one signalling step at a
/// time, each followed by `SETTLE` of virtual time so the engine starts and allocates the new
/// generation's links. Candidates trickle once both sides applied the answer. Returns the
/// relayed addresses the call ran on before. The answerer's allocation is checked not to be
/// deleted when it applies its answer: the call still runs on it (RFC 8445 section 9).
fn renew(world: &mut World) -> Result<(SocketAddr, SocketAddr)> {
    let first_a = world.relayed_of(a(A_HOST)).expect("A's allocation");
    let first_b = world.relayed_of(a(B_HOST)).expect("B's allocation");
    world.peers[0].pc.renew_dtls_association();
    world.trickle = false;
    let offer = world.peers[0].pc.create_offer(None)?;
    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.idle(SETTLE);
    let now = world.now;
    world.peers[1].pc.set_remote_description(now, offer)?;
    world.idle(SETTLE);
    let answer = world.peers[1].pc.create_answer(None)?;
    let now = world.now;
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.idle(SETTLE);
    assert_eq!(
        world.deleted_at(first_b),
        None,
        "the answerer keeps the allocation its call runs on when it applies its answer: {}",
        world.state()
    );
    let now = world.now;
    world.peers[0].pc.set_remote_description(now, answer)?;
    world.idle(SETTLE);
    world.trickle = true;
    Ok((first_a, first_b))
}

/// Runs the new generation (candidates trickle, checks run, a pair is selected, the data
/// channel is re-established) until both previous allocations are deleted, or `rounds` of
/// `STEP` pass.
fn until_released(world: &mut World, first: (SocketAddr, SocketAddr), rounds: usize) -> Result<()> {
    for _ in 0..rounds {
        let _ = world.run("the new generation", |w| {
            w.deleted_at(first.0).is_some() && w.deleted_at(first.1).is_some()
        });
        if world.deleted_at(first.0).is_some() && world.deleted_at(first.1).is_some() {
            break;
        }
    }
    Ok(())
}

/// RFC 8445 section 9 and RFC 8842 section 5.5 on the answerer's side. B keeps the allocation
/// its call runs on when it applies its answer, and until the new generation's pair carries the
/// data; nothing is relayed to a dropped allocation. Each side makes exactly one new
/// allocation, from the socket it bound for the new association; both previous allocations are
/// deleted. The data channel recovers on the new association.
///
/// Before the fix, B deleted its allocation as it applied the answer and allocated again on the
/// same link from the same socket, so the offerer (still on the previously selected pair) was
/// relayed into a deleted allocation, and the link made for B's new socket allocated too:
/// three new allocations instead of two (ParolNet's
/// `a_relay_only_call_re_keys_on_new_allocations` counted six in all where five are right).
#[test]
fn the_answerer_keeps_its_allocation_until_the_new_pair_carries_the_data() -> Result<()> {
    let mut world = connected_world(&[A_HOST_2], &[B_HOST_2])?;
    let requests_before = world.server.requests.len();
    let (first_a, first_b) = renew(&mut world)?;
    until_released(&mut world, (first_a, first_b), 25)?;

    // The answerer's previous allocation outlived its selection of the new pair (make before
    // break), and no datagram was relayed to a dropped allocation across the re-key.
    let b_selected = *world.peers[1]
        .selected_at
        .last()
        .expect("B selected the new generation's pair");
    let deleted_b = world
        .deleted_at(first_b)
        .expect("B's previous allocation is deleted in the end");
    assert!(
        deleted_b > b_selected,
        "B's previous allocation outlives B's selection of the new pair: deleted at {deleted_b:?}, selected at {b_selected:?} ({})",
        world.state()
    );
    assert_eq!(
        world.lost_to(first_b),
        0,
        "nothing relayed to the answerer's dropped allocation across the re-key: {}",
        world.state()
    );
    assert_eq!(
        world.lost_to(first_a),
        0,
        "nor to the offerer's: {}",
        world.state()
    );

    // One new allocation per side, each from the socket bound for the new association; the two
    // previous ones deleted and nothing else.
    assert_eq!(
        world.allocate_clients_since(requests_before),
        [a(A_HOST_2), a(B_HOST_2)].into_iter().collect(),
        "one Allocate per side, from the new socket: {}",
        world.state()
    );
    assert_eq!(
        world.live_clients(),
        vec![a(A_HOST_2), a(B_HOST_2)],
        "the new allocations live: {}",
        world.state()
    );
    assert_eq!(world.server.deleted.len(), 2, "{:?}", world.server.deleted);
    assert!(
        !world
            .server
            .rejections
            .iter()
            .any(|r| r.0 == METHOD_ALLOCATE && r.1 == 437),
        "no Allocate on a 5-tuple in use: {:?}",
        world.server.rejections
    );
    assert_eq!(world.peers[1].needed, 1, "B was asked to gather once");
    assert!(
        world.peers[1].replaced_in_place.is_empty(),
        "B made before it broke: {}",
        world.state()
    );
    assert!(
        world.relayed_of(a(A_HOST)).is_none() && world.relayed_of(a(B_HOST)).is_none(),
        "neither previous allocation lives: {}",
        world.state()
    );

    // The call runs on the new association: the connection is back to connected and the data
    // channel carries messages again.
    world.run("the call recovers on the new association", |w| {
        w.peers.iter().all(|p| p.connected)
    })?;
    world.ping_pong("the call runs on the new association")?;
    Ok(())
}

/// RFC 9429 section 5.7: a rollback of the remote offer that asked for a new association leaves
/// the answerer's allocation as it was (nothing deleted, no Allocate); the answerer applies the
/// restart only with its answer, so the offer alone changes nothing to roll back. A later
/// exchange sets the new association up.
#[test]
fn a_rolled_back_offer_for_a_new_association_leaves_the_answerers_allocation_alone() -> Result<()> {
    let mut world = connected_world(&[A_HOST_2], &[B_HOST_2])?;
    let first_b = world.relayed_of(a(B_HOST)).expect("B's allocation");
    world.peers[0].pc.renew_dtls_association();
    world.trickle = false;
    let offer = world.peers[0].pc.create_offer(None)?;
    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.idle(SETTLE);
    let requests_before = world.server.requests.len();
    let now = world.now;
    world.peers[1].pc.set_remote_description(now, offer)?;
    world.idle(SETTLE);
    let now = world.now;
    world.peers[1]
        .pc
        .set_remote_description(now, RTCSessionDescription::rollback(None)?)?;
    world.idle(SETTLE);
    assert_eq!(
        world.deleted_at(first_b),
        None,
        "the answerer's allocation is untouched: {}",
        world.state()
    );
    assert!(
        world.allocate_clients_since(requests_before).is_empty(),
        "B allocated nothing for the rolled-back offer: {}",
        world.state()
    );
    assert_eq!(world.relayed_of(a(B_HOST)), Some(first_b));
    assert_eq!(world.peers[1].needed, 0, "B was not asked to gather");

    // A takes its own offer back too (its new allocation goes with it, RFC 9429 section 5.7);
    // the call goes on through the first allocations.
    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, RTCSessionDescription::rollback(None)?)?;
    world.trickle = true;
    world.idle(SETTLE);
    world.ping_pong("both offers rolled back")?;
    assert_eq!(world.relayed_of(a(B_HOST)), Some(first_b));

    // The next exchange sets the new association up. A's fresh link allocates at once from the
    // socket it bound for the rolled-back offer, whose allocation the rollback released (a
    // known base, free again: `turn_unused_udp_base`); the application has no further socket to
    // bind and ends its gathering. Both previous allocations are released once the new pair
    // carries the data.
    let first = renew(&mut world)?;
    until_released(&mut world, first, 25)?;
    assert!(
        world.deleted_at(first.0).is_some() && world.deleted_at(first.1).is_some(),
        "both previous allocations are released: {}",
        world.state()
    );
    assert_eq!(
        world.live_clients(),
        vec![a(A_HOST_2), a(B_HOST_2)],
        "{}",
        world.state()
    );
    world.run("the call recovers after the new association", |w| {
        w.peers.iter().all(|p| p.connected)
    })?;
    Ok(())
}

/// An answerer with one socket that gives no new one: the new allocation needs the 5-tuple the
/// previous one holds (RFC 8656 section 3.2), so once the application ends its gathering
/// without a new socket the previous allocation is released first (break before make) and the
/// application is told (`OnTurnAllocationReplacedInPlace`); the new generation then connects
/// through the new allocation from the same socket. The wait ends at the application's end of
/// candidates, not after a timer: a new association on one socket cannot be made before it
/// breaks, and nothing waits forever.
#[test]
fn with_one_socket_the_answerer_breaks_before_it_makes_once_its_gathering_ends() -> Result<()> {
    let mut world = connected_world(&[A_HOST_2], &[])?;
    let first_a = world.relayed_of(a(A_HOST)).expect("A's allocation");
    let first_b = world.relayed_of(a(B_HOST)).expect("B's allocation");
    world.peers[0].pc.renew_dtls_association();
    world.trickle = false;
    let offer = world.peers[0].pc.create_offer(None)?;
    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    world.idle(SETTLE);
    let now = world.now;
    world.peers[1].pc.set_remote_description(now, offer)?;
    world.idle(SETTLE);
    let answer = world.peers[1].pc.create_answer(None)?;
    let now = world.now;
    world.peers[1]
        .pc
        .set_local_description(now, answer.clone())?;
    world.idle(SETTLE);
    assert_eq!(
        world.peers[1].replaced_in_place,
        vec![a(B_HOST)],
        "the break before make is announced once the gathering ends: {}",
        world.state()
    );
    assert!(
        world.deleted_at(first_b).is_some(),
        "the previous allocation is released first: {}",
        world.state()
    );
    let now = world.now;
    world.peers[0].pc.set_remote_description(now, answer)?;
    world.trickle = true;
    world.run("the new generation connects from the same socket", |w| {
        w.relayed_of(a(B_HOST)).is_some_and(|r| r != first_b)
    })?;
    // The new allocation is from B's one socket (the previous one was released to free it).
    assert_ne!(world.relayed_of(a(B_HOST)), Some(first_b));
    // The offerer's previous allocation goes the usual way: kept while the new generation
    // selects its pair and for `RETIRED_MEDIA_PATH_GRACE` after, then released (bounded wait).
    until_released(&mut world, (first_a, first_b), 25)?;
    assert!(
        world.deleted_at(first_a).is_some(),
        "the offerer's previous allocation is released once the new pair carries the data: {}",
        world.state()
    );
    assert_eq!(
        world.live_clients(),
        vec![a(A_HOST_2), a(B_HOST)],
        "{}",
        world.state()
    );
    assert!(
        !world
            .server
            .rejections
            .iter()
            .any(|r| r.0 == METHOD_ALLOCATE && r.1 == 437),
        "{:?}",
        world.server.rejections
    );
    Ok(())
}
