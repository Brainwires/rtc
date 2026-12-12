//! `setConfiguration({iceTransportPolicy: "relay"})` and the ICE restart it calls for, on a
//! connection whose selected pair is a host pair: nothing leaves on the host pair once the
//! restart offer is applied, and the connection completes over the relayed pair.
//!
//! W3C webrtc-pc `RTCIceTransportPolicy` "relay": "The ICE Agent uses only media relay
//! candidates such as candidates passing through a TURN server. This can be used to prevent
//! the remote endpoint from learning the user's IP addresses". "Set the configuration": "no
//! action will be taken until the next gathering phase. If a script wants this to happen
//! immediately, it should do an ICE restart". RFC 8445 section 9 lets data "continue to be
//! sent using existing data sessions" during a restart; a host pair under the relay policy is
//! not one the ICE agent may use (WPT `webrtc/RTCConfiguration-iceTransportPolicy.html`, "Changing
//! iceTransportPolicy from "all" to "relay" causes an ICE restart which should fail").
//!
//! Peer A has the "all" policy, a `turn:` server and a UDP host candidate; peer B has a host
//! candidate. The server is the in-memory one of `common/turn_server.rs`. Time is virtual,
//! nothing touches a network.

use anyhow::{Result, bail};
use bytes::BytesMut;
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{
    RTCConfiguration, RTCConfigurationBuilder, RTCIceServer, RTCIceTransportPolicy,
};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::{RTCIceConnectionState, RTCPeerConnectionState};
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
#[path = "common/turn_server.rs"]
mod turn_server;
use turn_server::{Auth, TurnServer};

/// Virtual time a step gets: far below the ICE timeouts.
const STEP: Duration = Duration::from_secs(3);
/// Virtual time each signalling step is given (the engine's timers run).
const SETTLE: Duration = Duration::from_millis(500);
const A_HOST: &str = "10.0.0.1:4000";
const B_HOST: &str = "10.0.0.2:5000";
const SERVER: &str = "192.0.2.20:3478";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

struct Peer {
    pc: RTCPeerConnection,
    addrs: Vec<SocketAddr>,
    channel: Option<RTCDataChannelId>,
    received: Vec<Vec<u8>>,
    candidates: Vec<RTCIceCandidateInit>,
    /// The ICE connection states, in order.
    ice_states: Vec<RTCIceConnectionState>,
}

impl Peer {
    fn new(addr: &str, configuration: RTCConfiguration) -> Result<Self> {
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(configuration)
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .ice(|s| s.with_tcp_candidate_gathering(false))
                    .build(),
            )
            .build(Instant::now())?;
        Ok(Self {
            pc,
            addrs: vec![a(addr)],
            channel: None,
            received: vec![],
            candidates: vec![],
            ice_states: vec![],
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

    fn ufrag(&self) -> String {
        let sdp = self.pc.local_description().expect("a description").sdp;
        sdp.lines()
            .find_map(|l| l.strip_prefix("a=ice-ufrag:"))
            .expect("an ice-ufrag")
            .to_owned()
    }
}

fn config(policy: RTCIceTransportPolicy) -> RTCConfiguration {
    RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec![format!("turn:{SERVER}")],
            username: "u1".to_owned(),
            credential: "p1".to_owned(),
        }])
        .with_ice_transport_policy(policy)
        .build()
}

struct World {
    peers: Vec<Peer>,
    server: TurnServer,
    now: Instant,
    trickle: bool,
    /// Every datagram A wrote straight to one of B's addresses (not through the server):
    /// (when, from, to).
    direct: Vec<(Instant, SocketAddr, SocketAddr)>,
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

    fn idle(&mut self, d: Duration) {
        let _ = self.run_for("idle", d, |_| false);
    }

    fn run(&mut self, what: &str, done: impl Fn(&World) -> bool) -> Result<()> {
        self.run_for(what, STEP, done)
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
                    if self.server.addresses.contains(&to) {
                        self.server.client_sent(now, from, to, &w.message)?;
                    } else if self.server.is_relayed(to) {
                        self.server.peer_sent(now, from, to, &w.message)?;
                    } else if let Some(j) = self.peers.iter().position(|p| p.addrs.contains(&to)) {
                        if i == 0 {
                            self.direct.push((now, from, to));
                        }
                        if self.peers[i].addrs.contains(&from) {
                            Self::deliver(&mut self.peers[j].pc, now, from, to, &w.message);
                        }
                    }
                }
            }
            for (from, to, data) in std::mem::take(&mut self.server.out) {
                moved = true;
                if let Some(j) = self.peers.iter().position(|p| p.addrs.contains(&to)) {
                    Self::deliver(&mut self.peers[j].pc, now, from, to, &data);
                }
            }
            for (i, peer) in self.peers.iter_mut().enumerate() {
                while let Some(event) = peer.pc.poll_event() {
                    moved = true;
                    match event {
                        RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                            if state == RTCPeerConnectionState::Failed {
                                bail!("{what}: peer {i}'s connection failed");
                            }
                        }
                        RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state) => {
                            peer.ice_states.push(state)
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
                    "{what}: not done after {limit:?} of virtual time (A's ICE states {:?}; A's datagrams straight to B {}; relayed {})",
                    self.peers[0].ice_states,
                    self.direct.len(),
                    self.server.relayed.len()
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

    /// A message each way over the data channel; each must arrive within `STEP`.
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
}

/// A ("all" policy, a TURN server) and B connected over their host pair.
fn connected_over_host() -> Result<World> {
    common::install_crypto_provider();
    let now = Instant::now();
    let server = TurnServer::new(
        Auth::Static(vec![("u1".to_owned(), "p1".to_owned())]),
        vec![a(SERVER)],
        a(SERVER).ip(),
        now,
    );
    let mut world = World {
        peers: vec![
            Peer::new(A_HOST, config(RTCIceTransportPolicy::All))?,
            Peer::new(B_HOST, RTCConfigurationBuilder::new().build())?,
        ],
        server,
        now,
        trickle: true,
        direct: vec![],
    };
    world.peers[0].pc.create_data_channel("policy", None)?;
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
        for addr in peer.addrs.clone() {
            peer.pc.add_local_candidate(Peer::host(addr)?)?;
        }
    }
    world.run("the first connection", |w| {
        w.peers.iter().all(|p| {
            p.channel.is_some() && p.ice_states.last() == Some(&RTCIceConnectionState::Connected)
        })
    })?;
    world.ping_pong("connected")?;
    // The precondition: data runs on the host pair, straight from A to B.
    let before = world.direct.len();
    world.ping_pong("over the host pair")?;
    assert!(
        world.direct[before..]
            .iter()
            .any(|(_, from, to)| *from == a(A_HOST) && *to == a(B_HOST)),
        "the precondition: the data channel runs on the host pair"
    );
    Ok(world)
}

/// `setConfiguration` with the relay policy, then the offer / answer it calls for (as the WPT
/// test does it: the change sets `needs-ice-restart`, RFC 9429 section 4.1.18). From the moment
/// the restart offer is applied A writes nothing straight to B (no data, no consent request,
/// no answer to B's consent requests on the old pair, no check of the new generation from the
/// host candidate); A's ICE transport is "checking" until the relayed pair is selected, then
/// "connected"; data runs through the TURN server.
#[test]
fn a_restart_into_the_relay_policy_sends_nothing_on_the_host_pair() -> Result<()> {
    let mut world = connected_over_host()?;
    let ufrag = world.peers[0].ufrag();
    let relayed_before = world.server.relayed.len();

    world.peers[0]
        .pc
        .set_configuration(config(RTCIceTransportPolicy::Relay))?;
    // Without the restart nothing changes (W3C: "no action will be taken until the next
    // gathering phase"): the host pair still carries the data.
    let before = world.direct.len();
    world.ping_pong("the policy changed, no restart yet")?;
    assert!(
        world.direct.len() > before,
        "the host pair carries the data until the restart"
    );

    world.trickle = false;
    let offer = world.peers[0].pc.create_offer(None)?;
    let now = world.now;
    world.peers[0]
        .pc
        .set_local_description(now, offer.clone())?;
    assert_ne!(
        world.peers[0].ufrag(),
        ufrag,
        "the policy change restarts ICE"
    );
    let restart_at = world.direct.len();
    let states_at = world.peers[0].ice_states.len();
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
    let now = world.now;
    world.peers[0].pc.set_remote_description(now, answer)?;
    world.trickle = true;
    // B keeps its host candidate across the restart and announces nothing: the application
    // gives it again for the new generation.
    world.peers[0]
        .pc
        .add_remote_candidate(Peer::host(a(B_HOST))?)?;
    world.run_for(
        "the relayed pair is selected",
        Duration::from_secs(10),
        |w| w.peers[0].ice_states[states_at..].contains(&RTCIceConnectionState::Connected),
    )?;
    world.ping_pong("over the relayed pair")?;
    for round in 0..5 {
        world.idle(STEP);
        world.ping_pong(&format!("round {round} over the relayed pair"))?;
    }

    assert!(
        world.direct[restart_at..].is_empty(),
        "A wrote {} datagrams straight to B after the restart into the relay policy: {:?}",
        world.direct.len() - restart_at,
        &world.direct[restart_at..world.direct.len().min(restart_at + 4)]
    );
    assert!(
        world.server.relayed[relayed_before..]
            .iter()
            .any(|(_, peer, client_to_peer, _)| *client_to_peer && *peer == a(B_HOST)),
        "data runs through the TURN server"
    );
    // W3C webrtc-pc RTCIceTransportState "checking": "has either not yet found a connection
    // or consent checks have failed on all previously successful candidate pairs"; the host
    // pair is no connection the policy lets the agent use.
    let after = &world.peers[0].ice_states[states_at..];
    assert_eq!(
        after.first(),
        Some(&RTCIceConnectionState::Checking),
        "A's ICE transport checks from the restart until the relayed pair is selected: {after:?}"
    );
    let connected_at = after
        .iter()
        .position(|s| *s == RTCIceConnectionState::Connected)
        .expect("connected again");
    assert!(
        after[..connected_at]
            .iter()
            .all(|s| *s == RTCIceConnectionState::Checking),
        "{after:?}"
    );
    Ok(())
}
