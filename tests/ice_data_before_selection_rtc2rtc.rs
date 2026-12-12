//! Data before the ICE selection (RFC 8445 section 12.1: "An ICE agent MAY send data on any
//! valid pair before selected pairs have been produced for the data stream"), on by default
//! (`IceSettings::with_data_before_nomination`), and what it saves.
//!
//! The pair data goes on before the nomination is the transport's selected candidate pair
//! (W3C webrtc-pc: `getSelectedCandidatePair` is "the selected candidate pair on which packets
//! are sent"; `connected`: "has found a usable connection"), as libwebrtc's selected connection
//! is the best writable one, nominated or not (`p2p/base/basic_ice_controller.cc`
//! `ShouldSwitchConnection`, `ReadyToSend`). So the ICE transport is `connected` with a selected
//! pair, and the DTLS client starts its handshake on it, before the controlling agent's
//! nomination; the nomination then confirms the pair without a second selected-pair event.
//!
//! Two `rtci` peer connections in virtual time (no sockets), 25 ms each way, the offerer the
//! controlling agent and the DTLS server, a data channel negotiated in the offer. Two networks:
//!
//! - `Nat`: each peer behind a full-cone NAT, only its server-reflexive candidate signalled.
//!   The controlling agent nominates a pair with a server-reflexive remote candidate only after
//!   that type's acceptance wait (500 ms by default, `with_srflx_acceptance_min_wait`, RFC 8838
//!   section 14: higher-priority candidates may still come); without data before the
//!   selection the handshake waits for it.
//! - `Lan`: host candidates on one network; the nomination comes as soon as a pair is valid.
//!
//! The public ports are 7000: 6000 is on the Fetch "bad port" list, and a remote candidate
//! on it is never checked (W3C webrtc-pc 4.4.1.4, `prohibited.rs`).
//!
//! The tests assert the gain and that `connected` always comes with a selected pair, and print
//! the absolute figures for the ledger row `ice-data-before-selection` in
//! `docs/performance.md`.

use anyhow::{Result, bail};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::BehaviourProfile;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCIceConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, CandidateServerReflexiveConfig, RTCDtlsTransportState,
    RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// One way across the in-memory network.
const LATENCY: Duration = Duration::from_millis(25);
/// A round trip.
const ROUND_TRIP: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Network {
    /// Each peer behind a full-cone NAT; only server-reflexive candidates are signalled.
    Nat,
    /// One network; host candidates.
    Lan,
}

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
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

fn srflx(public: SocketAddr, base: SocketAddr) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateServerReflexiveConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: public.ip().to_string(),
            port: public.port(),
            component: 1,
            ..Default::default()
        },
        rel_addr: base.ip().to_string(),
        rel_port: base.port(),
        ..Default::default()
    }
    .new_candidate_server_reflexive()?;
    Ok(RTCIceCandidate::from(&candidate).to_json()?)
}

/// Whether `datagram` is a DTLS record carrying a ClientHello (content type 22, handshake
/// type 1 after the 13-octet record header).
fn is_client_hello(datagram: &[u8]) -> bool {
    datagram.first() == Some(&22) && datagram.get(13) == Some(&1)
}

struct Peer {
    pc: RTCPeerConnection,
    /// The address its socket is bound to.
    private: SocketAddr,
    /// The address others reach it at: its NAT's mapping, or `private` on the LAN.
    public: SocketAddr,
    /// Each `OnSelectedCandidatePairChange`, when.
    selected: Vec<Instant>,
    /// When its ICE transport was first `connected`, and whether it had a selected pair then.
    ice_connected_at: Option<Instant>,
    /// Every ICE `connected` (or `completed`) that came without a selected candidate pair.
    connected_without_a_pair: usize,
    first_client_hello_at: Option<Instant>,
    dtls_connected_at: Option<Instant>,
    channel_open_at: Option<Instant>,
}

struct World {
    peers: [Peer; 2],
    network: Network,
    start: Instant,
    now: Instant,
    /// (arrives, to peer, destination, source, bytes)
    in_flight: Vec<(Instant, usize, SocketAddr, SocketAddr, bytes::BytesMut)>,
}

impl World {
    /// The offerer (controlling, DTLS server) with `offerer`, the answerer (controlled, DTLS
    /// client) with `answerer`.
    fn new(
        network: Network,
        offerer: SettingEngineBuilder,
        answerer: SettingEngineBuilder,
    ) -> Result<Self> {
        let now = Instant::now();
        let peer = |settings: SettingEngineBuilder, private: &str, public: &str| -> Result<Peer> {
            Ok(Peer {
                pc: RTCPeerConnectionBuilder::new()
                    .with_setting_engine(settings.build())
                    .build(now)?,
                private: a(private),
                public: match network {
                    Network::Nat => a(public),
                    Network::Lan => a(private),
                },
                selected: vec![],
                ice_connected_at: None,
                connected_without_a_pair: 0,
                first_client_hello_at: None,
                dtls_connected_at: None,
                channel_open_at: None,
            })
        };
        let mut world = Self {
            peers: [
                peer(offerer, "10.0.0.1:5000", "203.0.113.1:7000")?,
                peer(answerer, "10.0.1.2:5000", "203.0.113.2:7000")?,
            ],
            network,
            start: now,
            now,
            in_flight: Vec::new(),
        };
        let [o, b] = &mut world.peers;
        o.pc.create_data_channel("d", None)?;
        let offer = o.pc.create_offer(None)?;
        o.pc.set_local_description(now, offer.clone())?;
        b.pc.set_remote_description(now, offer)?;
        let answer = b.pc.create_answer(None)?;
        b.pc.set_local_description(now, answer.clone())?;
        o.pc.set_remote_description(now, RTCSessionDescription::answer(answer.sdp)?)?;
        for (from, to) in [(0, 1), (1, 0)] {
            let (private, public) = (world.peers[from].private, world.peers[from].public);
            world.peers[from].pc.add_local_candidate(host(private)?)?;
            let signalled = match network {
                Network::Nat => {
                    let candidate = srflx(public, private)?;
                    world.peers[from]
                        .pc
                        .add_local_candidate(candidate.clone())?;
                    candidate
                }
                Network::Lan => host(private)?,
            };
            world.peers[to].pc.add_remote_candidate(signalled)?;
        }
        Ok(world)
    }

    fn drain(&mut self) {
        let now = self.now;
        let publics: Vec<SocketAddr> = self.peers.iter().map(|p| p.public).collect();
        for (index, peer) in self.peers.iter_mut().enumerate() {
            while let Some(datagram) = peer.pc.poll_write() {
                if is_client_hello(&datagram.message) {
                    peer.first_client_hello_at.get_or_insert(now);
                }
                // A full-cone NAT: what leaves the private address arrives from the public
                // one; what is sent to a public address reaches that peer.
                let Some(to) = publics
                    .iter()
                    .position(|p| *p == datagram.transport.peer_addr)
                    .filter(|to| *to != index)
                else {
                    continue;
                };
                if datagram.transport.local_addr != peer.private {
                    continue;
                }
                self.in_flight.push((
                    now + LATENCY,
                    to,
                    datagram.transport.peer_addr,
                    peer.public,
                    datagram.message,
                ));
            }
            while let Some(event) = peer.pc.poll_event() {
                let has_pair = peer.pc.sctp().is_some_and(|sctp| {
                    sctp.transport()
                        .ice_transport()
                        .get_selected_candidate_pair()
                        .is_some()
                });
                match event {
                    RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_) => {
                        peer.selected.push(now);
                    }
                    RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(
                        RTCIceConnectionState::Connected | RTCIceConnectionState::Completed,
                    ) => {
                        peer.ice_connected_at.get_or_insert(now);
                        if !has_pair {
                            peer.connected_without_a_pair += 1;
                        }
                    }
                    RTCPeerConnectionEvent::OnDtlsTransportStateChange(
                        RTCDtlsTransportState::Connected,
                    ) => {
                        peer.dtls_connected_at.get_or_insert(now);
                    }
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) => {
                        peer.channel_open_at.get_or_insert(now);
                    }
                    _ => {}
                }
            }
            while peer.pc.poll_read().is_some() {}
        }
    }

    /// Runs until the data channel is open at both peers, then `linger` more (the nomination
    /// comes after the channel opens on the NAT network).
    fn run(&mut self, limit: Duration, linger: Duration) -> Result<()> {
        let end = self.now + limit;
        let mut open_since: Option<Instant> = None;
        let mut iterations = 0u32;
        while self.now < end {
            iterations += 1;
            if iterations > 400_000 {
                bail!("the peers never stop asking for the current instant");
            }
            self.drain();
            if self.peers.iter().all(|p| p.channel_open_at.is_some()) {
                let since = *open_since.get_or_insert(self.now);
                if self.now >= since + linger {
                    return Ok(());
                }
            }
            let timeouts: Vec<Option<Instant>> =
                self.peers.iter_mut().map(|p| p.pc.poll_timeout()).collect();
            let arrival = self.in_flight.iter().map(|(at, ..)| *at).min();
            let linger_end = open_since.map(|since| since + linger);
            let next = timeouts
                .iter()
                .flatten()
                .copied()
                .chain(arrival)
                .chain(linger_end)
                .min()
                .unwrap_or(end)
                .min(end);
            self.now = self.now.max(next);
            let now = self.now;
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.in_flight)
                .into_iter()
                .partition(|(at, ..)| *at <= now);
            self.in_flight = later;
            for (_, to, _, source, message) in due {
                let local_addr = self.peers[to].private;
                let _ = self.peers[to].pc.handle_read(TaggedBytesMut {
                    now,
                    transport: TransportContext {
                        local_addr,
                        peer_addr: source,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message,
                });
            }
            for (peer, timeout) in self.peers.iter_mut().zip(timeouts) {
                if timeout.is_some_and(|at| at <= now) {
                    peer.pc.handle_timeout(now)?;
                }
            }
        }
        bail!(
            "{:?}: the data channel did not open at both peers within {limit:?}: {:?} / {:?}",
            self.network,
            self.peers[0].channel_open_at.map(|t| t - self.start),
            self.peers[1].channel_open_at.map(|t| t - self.start),
        )
    }
}

/// What one connection did, every time from the offer.
#[derive(Debug)]
struct Setup {
    /// The answerer's (the DTLS client's) selected-pair events.
    client_selected: Vec<Duration>,
    /// The offerer's.
    server_selected: Vec<Duration>,
    first_client_hello: Duration,
    ice_connected: [Duration; 2],
    dtls_connected: [Duration; 2],
    /// The data channel open at both peers (the later).
    channels_open: Duration,
    /// ICE `connected` events without a selected pair, both peers.
    connected_without_a_pair: usize,
}

fn setup(
    name: &str,
    network: Network,
    offerer: SettingEngineBuilder,
    answerer: SettingEngineBuilder,
) -> Result<Setup> {
    let mut world = World::new(network, offerer, answerer)?;
    // The nomination comes 500 ms in on the NAT network: it has come by then.
    world.run(Duration::from_secs(10), Duration::from_secs(2))?;
    let start = world.start;
    let since = |at: Option<Instant>| at.map(|at| at.duration_since(start)).unwrap_or_default();
    let [o, b] = &world.peers;
    let figures = Setup {
        client_selected: b
            .selected
            .iter()
            .map(|at| at.duration_since(start))
            .collect(),
        server_selected: o
            .selected
            .iter()
            .map(|at| at.duration_since(start))
            .collect(),
        first_client_hello: since(b.first_client_hello_at),
        ice_connected: [since(o.ice_connected_at), since(b.ice_connected_at)],
        dtls_connected: [since(o.dtls_connected_at), since(b.dtls_connected_at)],
        channels_open: since(o.channel_open_at).max(since(b.channel_open_at)),
        connected_without_a_pair: o.connected_without_a_pair + b.connected_without_a_pair,
    };
    println!("{name} ({network:?}), from the offer: {figures:?}");
    Ok(figures)
}

fn before_nomination_off() -> SettingEngineBuilder {
    SettingEngineBuilder::new().ice(|s| s.with_data_before_nomination(false))
}

/// Behind NATs (server-reflexive pairs, whose nomination waits for the acceptance wait): with
/// data before the selection, the default, the DTLS handshake starts on the first valid pair
/// and the data channel is open at both peers at least one round trip sooner than with
/// `with_ice_data_before_nomination(false)` (in fact before the nomination comes at all).
#[test]
fn data_before_the_selection_opens_the_channel_sooner_behind_nats() -> Result<()> {
    let on = setup(
        "default",
        Network::Nat,
        SettingEngineBuilder::new(),
        SettingEngineBuilder::new(),
    )?;
    let off = setup(
        "data before nomination off",
        Network::Nat,
        before_nomination_off(),
        before_nomination_off(),
    )?;
    assert!(
        on.channels_open + ROUND_TRIP <= off.channels_open,
        "at least one round trip sooner to the open data channel: {on:?} against {off:?}"
    );
    assert!(
        on.dtls_connected.iter().max() < off.dtls_connected.iter().max(),
        "DTLS connected sooner at both: {on:?} against {off:?}"
    );
    assert!(
        on.first_client_hello + ROUND_TRIP <= off.first_client_hello,
        "the ClientHello leaves on the first valid pair, not at the nomination: {on:?} \
         against {off:?}"
    );
    println!(
        "Nat: saved {:?} to the open data channel, {:?} to the first ClientHello",
        off.channels_open - on.channels_open,
        off.first_client_hello - on.first_client_hello
    );
    Ok(())
}

/// On one network the nomination follows the first valid pair closely; data before the
/// selection costs nothing there (no later than without it).
#[test]
fn data_before_the_selection_costs_nothing_on_a_lan() -> Result<()> {
    let on = setup(
        "default",
        Network::Lan,
        SettingEngineBuilder::new(),
        SettingEngineBuilder::new(),
    )?;
    let off = setup(
        "data before nomination off",
        Network::Lan,
        before_nomination_off(),
        before_nomination_off(),
    )?;
    assert!(
        on.channels_open <= off.channels_open,
        "no later to the open data channel: {on:?} against {off:?}"
    );
    println!(
        "Lan: saved {:?} to the open data channel",
        off.channels_open - on.channels_open
    );
    Ok(())
}

/// W3C webrtc-pc: `connected` is "found a usable connection", and the selected candidate pair is
/// the one packets are sent on. Every ICE `connected` comes with a selected pair; the pair data
/// goes on before the nomination is announced once, and the nomination of that same pair
/// announces nothing more (one `OnSelectedCandidatePairChange` per peer); `connected` comes
/// before the nomination does, at the first valid pair.
#[test]
fn connected_comes_with_the_selected_pair_and_the_nomination_confirms_it() -> Result<()> {
    for network in [Network::Nat, Network::Lan] {
        let on = setup(
            "default",
            network,
            SettingEngineBuilder::new(),
            SettingEngineBuilder::new(),
        )?;
        assert_eq!(
            on.connected_without_a_pair, 0,
            "{network:?}: connected without a selected pair: {on:?}"
        );
        assert_eq!(
            (on.client_selected.len(), on.server_selected.len()),
            (1, 1),
            "{network:?}: one selected-pair event per peer, the nomination confirms it: {on:?}"
        );
        assert!(
            on.ice_connected.iter().all(|at| !at.is_zero()),
            "{network:?}: both connected: {on:?}"
        );
        if network == Network::Nat {
            // The nomination of a server-reflexive pair waits 500 ms; connected does not.
            assert!(
                on.ice_connected
                    .iter()
                    .all(|at| *at < Duration::from_millis(500)),
                "{network:?}: connected before the nomination: {on:?}"
            );
        }
    }
    Ok(())
}

/// `StrictRfc` (and `with_ice_data_before_nomination(false)`) waits for the nomination: nothing
/// is selected, and nothing is `connected`, before it (on the NAT network, 500 ms in).
#[test]
fn strict_rfc_waits_for_the_nomination() -> Result<()> {
    let strict = || SettingEngineBuilder::new().with_behaviour_profile(BehaviourProfile::StrictRfc);
    let off = setup("StrictRfc", Network::Nat, strict(), strict())?;
    assert_eq!(off.connected_without_a_pair, 0, "{off:?}");
    assert!(
        off.client_selected
            .first()
            .is_some_and(|at| *at >= Duration::from_millis(500)),
        "selected at the nomination: {off:?}"
    );
    assert!(
        off.first_client_hello >= Duration::from_millis(500),
        "the ClientHello waits for the nomination: {off:?}"
    );
    Ok(())
}
