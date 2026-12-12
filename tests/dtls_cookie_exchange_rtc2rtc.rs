//! The DTLS server of a peer connection answers the first ClientHello: no cookie exchange by
//! default, one with `DtlsSettings::with_cookie_exchange(true)` (the `StrictRfc`
//! profile). Two `rtci` peer connections in virtual time (no sockets), a fixed one-way delay,
//! the offerer the DTLS server (the answer takes `active`, RFC 8842 section 5.3), a data
//! channel negotiated in the offer.
//!
//! RFC 9147 section 5.1 (RFC 6347 section 4.2.1 says the same without the example): "If the
//! server is being operated in an environment where amplification is not a problem, e.g.,
//! where ICE [RFC8445] has been used to establish bidirectional connectivity, the server MAY be
//! configured not to perform a cookie exchange." Without it the client sends one ClientHello
//! and the server no HelloRetryRequest (DTLS 1.3) or HelloVerifyRequest (DTLS 1.2): one round
//! trip less from the ClientHello to the client's `connected`, and from the offer to an open
//! data channel at both peers.
//!
//! The tests assert the gain (the differences between the two runs), which is what the change
//! is about, and print the absolute figures (from the offer: ICE selection, first ClientHello,
//! DTLS `connected`, data channel open) for the ledger row `dtls-cookie-over-ice` in
//! `docs/performance.md`.

use anyhow::{Result, bail};
use dtls::cipher_suite::CipherSuiteId;
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::BehaviourProfile;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsTransportState, RTCIceCandidate,
    RTCIceCandidateInit,
};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// One way across the in-memory network.
const LATENCY: Duration = Duration::from_millis(25);
/// A round trip.
const ROUND_TRIP: Duration = Duration::from_millis(50);

/// The random of a HelloRetryRequest, SHA-256 of "HelloRetryRequest" (RFC 8446 section 4.1.3).
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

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

/// The handshake messages in the clear in `datagram` (DTLSPlaintext records of epoch 0, RFC
/// 6347 section 4.1, RFC 9147 section 4): their type, `message_seq`, and the random of a
/// ServerHello whose first fragment it is.
fn plaintext_handshake_messages(datagram: &[u8]) -> Vec<(u8, u16, Option<[u8; 32]>)> {
    let mut messages = vec![];
    let mut rest = datagram;
    while rest.len() >= 13 && (20..=26).contains(&rest[0]) && rest[1] == 0xfe {
        let length = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
        let Some(record) = rest.get(13..13 + length) else {
            break;
        };
        let epoch_zero = rest[3] == 0 && rest[4] == 0;
        if rest[0] == 22 && epoch_zero {
            let mut fragments = record;
            while fragments.len() >= 12 {
                let u24 = |b: &[u8]| {
                    (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
                };
                let kind = fragments[0];
                let seq = u16::from_be_bytes([fragments[4], fragments[5]]);
                let offset = u24(&fragments[6..9]);
                let size = u24(&fragments[9..12]);
                let Some(body) = fragments.get(12..12 + size) else {
                    break;
                };
                // ServerHello: legacy_version (2 bytes), then the random.
                let random = (kind == 2 && offset == 0)
                    .then(|| body.get(2..34))
                    .flatten()
                    .and_then(|r| <[u8; 32]>::try_from(r).ok());
                messages.push((kind, seq, random));
                fragments = &fragments[12 + size..];
            }
        }
        rest = &rest[13 + length..];
    }
    messages
}

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    /// The `message_seq` of every ClientHello this peer sent.
    client_hello_seqs: BTreeSet<u16>,
    /// When it sent its first ClientHello.
    first_client_hello_at: Option<Instant>,
    /// HelloVerifyRequests it sent (DTLS 1.2).
    hello_verify_requests: usize,
    /// HelloRetryRequests it sent (DTLS 1.3).
    hello_retry_requests: usize,
    /// When it first reported a selected candidate pair.
    selected_at: Option<Instant>,
    /// When its DTLS transport became `connected`.
    dtls_connected_at: Option<Instant>,
    /// When a data channel opened at it.
    channel_open_at: Option<Instant>,
}

struct World {
    peers: [Peer; 2],
    /// When the offer was made: the start of every figure.
    start: Instant,
    now: Instant,
    in_flight: Vec<(Instant, usize, SocketAddr, SocketAddr, bytes::BytesMut)>,
}

impl World {
    /// The offerer (the DTLS server) with `server`, the answerer (the DTLS client) with
    /// `client`. The descriptions and the host candidates are exchanged at once.
    fn new(server: SettingEngineBuilder, client: SettingEngineBuilder) -> Result<Self> {
        let now = Instant::now();
        let peer = |settings: SettingEngineBuilder, addr: &str| -> Result<Peer> {
            Ok(Peer {
                pc: RTCPeerConnectionBuilder::new()
                    .with_setting_engine(settings.build())
                    .build(now)?,
                addr: addr.parse()?,
                client_hello_seqs: BTreeSet::new(),
                first_client_hello_at: None,
                hello_verify_requests: 0,
                hello_retry_requests: 0,
                selected_at: None,
                dtls_connected_at: None,
                channel_open_at: None,
            })
        };
        let mut world = Self {
            peers: [
                peer(server, "10.0.0.1:5000")?,
                peer(client, "10.0.0.2:5000")?,
            ],
            start: now,
            now,
            in_flight: Vec::new(),
        };
        let [offerer, answerer] = &mut world.peers;
        offerer.pc.create_data_channel("d", None)?;
        let offer = offerer.pc.create_offer(None)?;
        offerer.pc.set_local_description(now, offer.clone())?;
        answerer.pc.set_remote_description(now, offer)?;
        let answer = answerer.pc.create_answer(None)?;
        answerer.pc.set_local_description(now, answer.clone())?;
        offerer
            .pc
            .set_remote_description(now, RTCSessionDescription::answer(answer.sdp)?)?;
        for (from, to) in [(0, 1), (1, 0)] {
            let candidate = host(world.peers[from].addr)?;
            world.peers[from]
                .pc
                .add_local_candidate(candidate.clone())?;
            world.peers[to].pc.add_remote_candidate(candidate)?;
        }
        Ok(world)
    }

    /// The README's loop for each peer at the current instant: writes, events, reads.
    fn drain(&mut self) {
        let now = self.now;
        let addrs: Vec<SocketAddr> = self.peers.iter().map(|p| p.addr).collect();
        for peer in self.peers.iter_mut() {
            while let Some(datagram) = peer.pc.poll_write() {
                for (kind, seq, random) in plaintext_handshake_messages(&datagram.message) {
                    match kind {
                        1 => {
                            peer.client_hello_seqs.insert(seq);
                            peer.first_client_hello_at.get_or_insert(now);
                        }
                        3 => peer.hello_verify_requests += 1,
                        2 if random == Some(HELLO_RETRY_REQUEST_RANDOM) => {
                            peer.hello_retry_requests += 1
                        }
                        _ => {}
                    }
                }
                let to = addrs
                    .iter()
                    .position(|a| *a == datagram.transport.peer_addr)
                    .unwrap_or(usize::MAX);
                self.in_flight.push((
                    now + LATENCY,
                    to,
                    datagram.transport.peer_addr,
                    datagram.transport.local_addr,
                    datagram.message,
                ));
            }
            while let Some(event) = peer.pc.poll_event() {
                match event {
                    RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_) => {
                        peer.selected_at.get_or_insert(now);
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

    fn done(&self) -> bool {
        self.peers
            .iter()
            .all(|p| p.dtls_connected_at.is_some() && p.channel_open_at.is_some())
    }

    /// Runs until both DTLS transports are connected and the data channel is open at both
    /// peers, or `limit` has passed.
    fn run(&mut self, limit: Duration) -> Result<()> {
        let end = self.now + limit;
        let mut iterations = 0u32;
        while self.now < end {
            iterations += 1;
            if iterations > 200_000 {
                bail!("the peers never stop asking for the current instant");
            }
            self.drain();
            if self.done() {
                return Ok(());
            }
            let timeouts: Vec<Option<Instant>> =
                self.peers.iter_mut().map(|p| p.pc.poll_timeout()).collect();
            let arrival = self.in_flight.iter().map(|(at, ..)| *at).min();
            let next = timeouts
                .iter()
                .flatten()
                .copied()
                .chain(arrival)
                .min()
                .unwrap_or(end)
                .min(end);
            self.now = self.now.max(next);
            let now = self.now;
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.in_flight)
                .into_iter()
                .partition(|(at, ..)| *at <= now);
            self.in_flight = later;
            for (_, to, destination, source, message) in due {
                let Some(peer) = self.peers.get_mut(to) else {
                    continue;
                };
                let _ = peer.pc.handle_read(TaggedBytesMut {
                    now,
                    transport: TransportContext {
                        local_addr: destination,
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
            "not done within {limit:?}: server dtls {:?} channel {:?}, client dtls {:?} channel {:?}",
            self.peers[0].dtls_connected_at,
            self.peers[0].channel_open_at,
            self.peers[1].dtls_connected_at,
            self.peers[1].channel_open_at,
        )
    }
}

/// What one connection did: the ClientHellos the client sent (their `message_seq`), the
/// cookie messages the server sent, and the times that matter.
#[derive(Debug)]
struct Handshake {
    client_hellos: Vec<u16>,
    hello_verify_requests: usize,
    hello_retry_requests: usize,
    /// From the client's first ClientHello to the client's DTLS `connected`.
    hello_to_connected: Duration,
    /// From the offer to the data channel open at both peers (the later of the two).
    offer_to_channels_open: Duration,
}

fn handshake(
    name: &str,
    server: SettingEngineBuilder,
    client: SettingEngineBuilder,
) -> Result<Handshake> {
    let mut world = World::new(server, client)?;
    world.run(Duration::from_secs(10))?;
    let start = world.start;
    let [server, client] = &world.peers;
    let (Some(hello), Some(connected)) = (client.first_client_hello_at, client.dtls_connected_at)
    else {
        bail!("{name}: the client sent no ClientHello or never connected");
    };
    let since = |at: Option<Instant>| at.map(|at| at.duration_since(start));
    let open = server
        .channel_open_at
        .max(client.channel_open_at)
        .map(|at| at.duration_since(start))
        .unwrap_or_default();
    // The figures the ledger row quotes.
    println!(
        "{name}: from the offer: selected server {:?} client {:?}; first ClientHello {:?}; \
         dtls connected server {:?} client {:?}; channel open server {:?} client {:?}. \
         ClientHellos {:?}, HelloVerifyRequests {}, HelloRetryRequests {}",
        since(server.selected_at),
        since(client.selected_at),
        since(Some(hello)),
        since(server.dtls_connected_at),
        since(Some(connected)),
        since(server.channel_open_at),
        since(client.channel_open_at),
        client.client_hello_seqs,
        server.hello_verify_requests,
        server.hello_retry_requests,
    );
    Ok(Handshake {
        client_hellos: client.client_hello_seqs.iter().copied().collect(),
        hello_verify_requests: server.hello_verify_requests,
        hello_retry_requests: server.hello_retry_requests,
        hello_to_connected: connected.duration_since(hello),
        offer_to_channels_open: open,
    })
}

fn dtls12(settings: SettingEngineBuilder) -> SettingEngineBuilder {
    settings.dtls(|s| {
        s.with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256])
    })
}

/// Asserts the gain of answering the first ClientHello: `without` sent one ClientHello and no
/// cookie message, `with` two ClientHellos (message_seq 0 and 1) after one cookie message, and
/// `without` is connected at least one round trip sooner, from the ClientHello and from the
/// offer to the open data channel.
fn assert_one_round_trip_saved(what: &str, without: &Handshake, with: &Handshake) {
    assert_eq!(
        (
            without.client_hellos.as_slice(),
            without.hello_verify_requests,
            without.hello_retry_requests
        ),
        (&[0u16][..], 0, 0),
        "{what}: by default the server answers the first ClientHello: {without:?}"
    );
    assert_eq!(
        with.client_hellos,
        vec![0, 1],
        "{what}: with the exchange the client sends its ClientHello again: {with:?}"
    );
    assert!(
        with.hello_verify_requests + with.hello_retry_requests >= 1,
        "{what}: with the exchange the server sends a cookie: {with:?}"
    );
    assert!(
        with.hello_to_connected >= without.hello_to_connected + ROUND_TRIP,
        "{what}: one round trip saved from the ClientHello to the client's connected: \
         {without:?} against {with:?}"
    );
    assert!(
        with.offer_to_channels_open >= without.offer_to_channels_open + ROUND_TRIP,
        "{what}: one round trip saved from the offer to the open data channel: \
         {without:?} against {with:?}"
    );
    println!(
        "{what}: saved {:?} from the ClientHello to connected, {:?} from the offer to the \
         open data channel",
        with.hello_to_connected - without.hello_to_connected,
        with.offer_to_channels_open - without.offer_to_channels_open,
    );
}

/// By default the server answers the first ClientHello: one ClientHello, no HelloRetryRequest
/// (DTLS 1.3) or HelloVerifyRequest (DTLS 1.2), and the connection is up at least one round
/// trip sooner than with the exchange (`with_dtls_cookie_exchange(true)`).
#[test]
fn by_default_the_dtls_server_answers_the_first_client_hello() -> Result<()> {
    let without = handshake(
        "DTLS 1.3, default",
        SettingEngineBuilder::new(),
        SettingEngineBuilder::new(),
    )?;
    let with = handshake(
        "DTLS 1.3, cookie exchange",
        SettingEngineBuilder::new().dtls(|s| s.with_cookie_exchange(true)),
        SettingEngineBuilder::new(),
    )?;
    assert_one_round_trip_saved("DTLS 1.3", &without, &with);
    assert!(with.hello_retry_requests >= 1, "DTLS 1.3: {with:?}");

    let without = handshake(
        "DTLS 1.2, default",
        dtls12(SettingEngineBuilder::new()),
        dtls12(SettingEngineBuilder::new()),
    )?;
    let with = handshake(
        "DTLS 1.2, cookie exchange",
        dtls12(SettingEngineBuilder::new().dtls(|s| s.with_cookie_exchange(true))),
        dtls12(SettingEngineBuilder::new()),
    )?;
    assert_one_round_trip_saved("DTLS 1.2", &without, &with);
    assert!(with.hello_verify_requests >= 1, "DTLS 1.2: {with:?}");
    Ok(())
}

/// The `StrictRfc` profile runs the exchange (RFC 9147 section 5.1, "The default SHOULD be
/// that the exchange is performed"): a HelloRetryRequest and a second ClientHello.
#[test]
fn the_strict_rfc_profile_runs_the_cookie_exchange() -> Result<()> {
    let strict = handshake(
        "DTLS 1.3, StrictRfc server",
        SettingEngineBuilder::new().with_behaviour_profile(BehaviourProfile::StrictRfc),
        SettingEngineBuilder::new(),
    )?;
    assert_eq!(strict.client_hellos, vec![0, 1], "{strict:?}");
    assert!(strict.hello_retry_requests >= 1, "{strict:?}");
    Ok(())
}
