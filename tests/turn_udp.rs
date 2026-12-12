//! TURN over plain UDP run by the engine (RFC 8656; `turn:` servers of the configuration), on
//! the application's UDP socket: the Allocate and everything after it leave through
//! `poll_write` from the host candidate's base, the server's answers are taken out of
//! `handle_read` before ICE sees them. The server is scripted by the test; there is no
//! network and the clock is virtual.

use anyhow::Result;
use bytes::BytesMut;
use rtci::peer_connection::configuration::setting_engine::{SettingEngine, SettingEngineBuilder};
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCIceGatheringState;
use rtci::peer_connection::transport::{RTCIceCandidateInit, RTCIceServerTransportProtocol};
use rtci::peer_connection::turn_streams::RelayGathering;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::stream::{StreamCommand, StreamEvent};
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::attributes::{ATTR_MESSAGE_INTEGRITY, ATTR_NONCE, ATTR_REALM};
use rtci::stun::error_code::{CODE_UNAUTHORIZED, ErrorCodeAttribute};
use rtci::stun::fingerprint::FINGERPRINT;
use rtci::stun::integrity::MessageIntegrity;
use rtci::stun::message::{
    CLASS_ERROR_RESPONSE, CLASS_INDICATION, CLASS_REQUEST, CLASS_SUCCESS_RESPONSE, Getter,
    METHOD_ALLOCATE, METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA, METHOD_REFRESH,
    METHOD_SEND, Message, MessageClass, MessageType, Setter, TransactionId,
};
use rtci::stun::textattrs::{Nonce, Realm};
use rtci::stun::xoraddr::XorMappedAddress;
use rtci::turn::proto::chandata::ChannelData;
use rtci::turn::proto::data::Data;
use rtci::turn::proto::lifetime::Lifetime;
use rtci::turn::proto::peeraddr::PeerAddress;
use rtci::turn::proto::relayaddr::RelayedAddress;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

mod common;
mod dtls_sdp_common;

const HOST: &str = "10.0.0.1:4000";
const HOST6: &str = "[2001:db8::1]:4000";
const SERVER: &str = "192.0.2.20:3478";
const SERVER6: &str = "[2001:db8::20]:3478";
const RELAYED: &str = "192.0.2.20:50000";
const RELAYED6: &str = "192.0.2.20:50006";
/// The IPv6 relayed address of a dual allocation (ADDITIONAL-ADDRESS-FAMILY).
const RELAYED_DUAL6: &str = "[2001:db8::20]:50000";
/// A second TURN server and the relayed address it gives.
const SERVER2: &str = "192.0.2.21:3478";
const RELAYED2: &str = "192.0.2.21:50000";
const USER: &str = "user";
const PASS: &str = "pass";
const REALM: &str = "rtc.test";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// The scripted TURN server: one or two addresses, a long-term credential unless
/// `open` (RFC 8155 section 9: no authentication).
struct Server {
    key: Vec<u8>,
    open: bool,
    /// Every datagram the engine sent to one of the server's addresses: (to, message).
    requests: Vec<(SocketAddr, Message)>,
    /// ChannelData the engine sent: (to, data).
    channel_data: Vec<(SocketAddr, Vec<u8>)>,
    /// The engine's base each of `requests` came from.
    sources: Vec<SocketAddr>,
    /// Each base gets an allocation on a relayed address of its own: the relayed port is
    /// `RELAYED`'s plus the base's port less 4000 (`HOST`'s).
    relay_per_base: bool,
    /// Addresses whose requests are held unanswered until `release`.
    silent: HashSet<SocketAddr>,
    /// Allocates get an IPv6 relayed address (a family the engine did not ask for).
    other_family: bool,
    /// Refresh requests go unanswered.
    ignore_refresh: bool,
    /// The signed Allocate is answered with this error code.
    refuse_allocate: Option<u16>,
    /// So many ChannelBind requests are answered with 400 (Bad Request) before the server
    /// binds channels again.
    refuse_channel_binds: usize,
    /// Each allocation gets a relayed address of its own: the port of the n-th allocation is
    /// the usual one plus n.
    fresh_relay: bool,
    /// The relayed addresses of the allocations made, in order.
    relays: Vec<SocketAddr>,
    /// An Allocate that asks for an IPv6 address too (ADDITIONAL-ADDRESS-FAMILY) gets
    /// `RELAYED_DUAL6` beside the IPv4 one.
    dual: bool,
    held: Vec<(SocketAddr, SocketAddr, Message)>,
    /// What the server sends back: (from server address, to base, bytes).
    out: Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
}

impl Server {
    fn new() -> Result<Self> {
        let provider = rtci::crypto::default_provider()?;
        let key = MessageIntegrity::long_term_integrity_key(
            USER.to_owned(),
            REALM.to_owned(),
            PASS.to_owned(),
            provider.crypto(),
        )?;
        Ok(Self {
            key,
            open: false,
            requests: vec![],
            sources: vec![],
            relay_per_base: false,
            channel_data: vec![],
            silent: HashSet::new(),
            other_family: false,
            ignore_refresh: false,
            refuse_allocate: None,
            refuse_channel_binds: 0,
            fresh_relay: false,
            relays: vec![],
            dual: false,
            held: vec![],
            out: vec![],
        })
    }

    fn reply(
        &self,
        request: &Message,
        class: MessageClass,
        attrs: Vec<Box<dyn Setter>>,
        sign: bool,
    ) -> Result<Vec<u8>> {
        let provider = rtci::crypto::default_provider()?;
        let mut setters: Vec<Box<dyn Setter>> = vec![
            Box::new(request.transaction_id),
            Box::new(MessageType::new(request.typ.method, class)),
        ];
        setters.extend(attrs);
        if sign {
            setters.push(Box::new(MessageIntegrity::new_raw_integrity_with_provider(
                self.key.clone(),
                provider.crypto(),
            )));
        }
        setters.push(Box::new(FINGERPRINT));
        let mut m = Message::new();
        m.build(&setters)?;
        Ok(m.raw)
    }

    fn answer(&mut self, to: SocketAddr, from: SocketAddr, request: &Message) -> Result<Vec<u8>> {
        // A Binding request needs no credential (RFC 8489 section 9: the usage decides).
        if request.typ.method == rtci::stun::message::METHOD_BINDING {
            return self.reply(
                request,
                CLASS_SUCCESS_RESPONSE,
                vec![Box::new(XorMappedAddress {
                    ip: a("203.0.113.40:41000").ip(),
                    port: 41000,
                })],
                false,
            );
        }
        let signed = request.contains(ATTR_MESSAGE_INTEGRITY);
        if !signed && !self.open {
            return self.reply(
                request,
                CLASS_ERROR_RESPONSE,
                vec![
                    Box::new(ErrorCodeAttribute {
                        code: CODE_UNAUTHORIZED,
                        reason: b"Unauthorized".to_vec(),
                    }),
                    Box::new(Nonce::new(ATTR_NONCE, "nonce".to_owned())),
                    Box::new(Realm::new(ATTR_REALM, REALM.to_owned())),
                ],
                false,
            );
        }
        if request.typ.method == METHOD_ALLOCATE
            && let Some(code) = self.refuse_allocate
        {
            return self.reply(
                request,
                CLASS_ERROR_RESPONSE,
                vec![Box::new(ErrorCodeAttribute {
                    code: rtci::stun::error_code::ErrorCode(code),
                    reason: b"refused".to_vec(),
                })],
                signed,
            );
        }
        if request.typ.method == METHOD_CHANNEL_BIND && self.refuse_channel_binds > 0 {
            self.refuse_channel_binds -= 1;
            return self.reply(
                request,
                CLASS_ERROR_RESPONSE,
                vec![Box::new(ErrorCodeAttribute {
                    code: rtci::stun::error_code::CODE_BAD_REQUEST,
                    reason: b"Bad Request".to_vec(),
                })],
                signed,
            );
        }
        let attrs: Vec<Box<dyn Setter>> = match request.typ.method {
            METHOD_ALLOCATE => {
                let mut relay = a(if to == a(SERVER6) {
                    RELAYED6
                } else if to == a(SERVER2) {
                    RELAYED2
                } else {
                    RELAYED
                });
                if self.relay_per_base {
                    relay.set_port(relay.port() + from.port().saturating_sub(4000));
                }
                if self.other_family {
                    relay = a("[2001:db8::20]:50000");
                }
                if self.fresh_relay {
                    let n = u16::try_from(self.relays.len()).unwrap_or(u16::MAX);
                    relay.set_port(relay.port() + n);
                }
                self.relays.push(relay);
                let mut attrs: Vec<Box<dyn Setter>> = vec![
                    Box::new(RelayedAddress {
                        ip: relay.ip(),
                        port: relay.port(),
                    }),
                    Box::new(XorMappedAddress {
                        ip: from.ip(),
                        port: from.port(),
                    }),
                    Box::new(Lifetime(Duration::from_secs(600))),
                ];
                if self.dual
                    && request
                        .contains(rtci::turn::proto::addfamily::ATTR_ADDITIONAL_ADDRESS_FAMILY)
                {
                    attrs.push(Box::new(RelayedAddress {
                        ip: a(RELAYED_DUAL6).ip(),
                        port: a(RELAYED_DUAL6).port(),
                    }));
                }
                attrs
            }
            METHOD_REFRESH => {
                let mut lifetime = Lifetime::default();
                let _ = lifetime.get_from(request);
                vec![Box::new(lifetime)]
            }
            _ => vec![],
        };
        self.reply(request, CLASS_SUCCESS_RESPONSE, attrs, signed)
    }

    /// Reads a datagram the engine sent from `from` to `to`.
    fn read(&mut self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> Result<()> {
        if ChannelData::is_channel_data(data) {
            self.channel_data.push((to, data.to_vec()));
            return Ok(());
        }
        let mut m = Message::new();
        m.unmarshal_binary(data)?;
        self.requests.push((to, m.clone()));
        self.sources.push(from);
        if m.typ.class != CLASS_REQUEST {
            return Ok(());
        }
        if self.silent.contains(&to) {
            self.held.push((to, from, m));
            return Ok(());
        }
        if self.ignore_refresh && m.typ.method == METHOD_REFRESH {
            return Ok(());
        }
        let reply = self.answer(to, from, &m)?;
        self.out.push((to, from, reply));
        Ok(())
    }

    /// Answers what `addr` held back.
    fn release(&mut self, addr: SocketAddr) -> Result<()> {
        self.silent.remove(&addr);
        for (to, from, m) in std::mem::take(&mut self.held) {
            if to == addr {
                let reply = self.answer(to, from, &m)?;
                self.out.push((to, from, reply));
            } else {
                self.held.push((to, from, m));
            }
        }
        Ok(())
    }

    fn requests_of(&self, method: rtci::stun::message::Method) -> Vec<(SocketAddr, Message)> {
        self.requests
            .iter()
            .filter(|(_, m)| m.typ.method == method && m.typ.class == CLASS_REQUEST)
            .cloned()
            .collect()
    }
}

struct Harness {
    pc: RTCPeerConnection,
    server: Server,
    now: Instant,
    events: Vec<RTCPeerConnectionEvent>,
    /// Datagrams to anyone but the server.
    other: Vec<TaggedBytesMut>,
    /// The server's addresses, for the routing of the engine's datagrams.
    addresses: Vec<SocketAddr>,
}

impl Harness {
    fn new(url: &str) -> Result<Self> {
        Self::with(
            url,
            SettingEngineBuilder::new()
                .ice(|s| s.with_tcp_candidate_gathering(false))
                .build(),
            vec![a(SERVER)],
        )
    }

    /// The engine with the TURN server of `url`, its offer answered by a second peer
    /// connection (so a peer's checks can be answered).
    fn with(url: &str, settings: SettingEngine, addresses: Vec<SocketAddr>) -> Result<Self> {
        Self::with_servers(&[url], settings, addresses)
    }

    /// As [`Harness::with`], with one ICE server entry per URL (same credentials).
    fn with_servers(
        urls: &[&str],
        settings: SettingEngine,
        addresses: Vec<SocketAddr>,
    ) -> Result<Self> {
        common::install_crypto_provider();
        let now = Instant::now();
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(
                RTCConfigurationBuilder::new()
                    .with_ice_servers(
                        urls.iter()
                            .map(|url| RTCIceServer {
                                urls: vec![(*url).to_owned()],
                                username: USER.to_owned(),
                                credential: PASS.to_owned(),
                            })
                            .collect(),
                    )
                    .build(),
            )
            .with_setting_engine(settings)
            .build(now)?;
        pc.create_data_channel("turn-udp", None)?;
        let offer = pc.create_offer(None)?;
        pc.set_local_description(now, offer.clone())?;
        let mut answerer = RTCPeerConnectionBuilder::new().build(now)?;
        answerer.set_remote_description(now, offer.clone())?;
        let answer = answerer.create_answer(None)?;
        answerer.set_local_description(now, answer.clone())?;
        pc.set_remote_description(now, answer.clone())?;
        Ok(Self {
            pc,
            server: Server::new()?,
            now,
            events: vec![],
            other: vec![],
            addresses,
        })
    }

    /// Answers the local offer `offer` with a peer connection of its own (no checks reach
    /// it): the exchange completes, and the ICE restart of the offer is committed.
    fn answer(&mut self, offer: RTCSessionDescription) -> Result<()> {
        let mut answerer = RTCPeerConnectionBuilder::new().build(self.now)?;
        answerer.set_remote_description(self.now, offer)?;
        let answer = answerer.create_answer(None)?;
        answerer.set_local_description(self.now, answer.clone())?;
        self.pc.set_remote_description(self.now, answer)?;
        Ok(())
    }

    fn add_host(&mut self, host: &str) -> Result<()> {
        let host = a(host);
        self.pc.add_local_candidate(RTCIceCandidateInit {
            candidate: format!(
                "candidate:1 1 udp 2130706431 {} {} typ host",
                host.ip(),
                host.port()
            ),
            ..Default::default()
        })?;
        Ok(())
    }

    /// The application's own relayed candidate for the server (its own TURN client).
    fn add_application_relay(&mut self, url: Option<&str>) -> Result<()> {
        self.pc.add_local_candidate(RTCIceCandidateInit {
            candidate: "candidate:9 1 udp 16777215 192.0.2.20 50099 typ relay raddr 10.0.0.1 \
                        rport 4000"
                .to_owned(),
            url: url.map(str::to_owned),
            ..Default::default()
        })?;
        Ok(())
    }

    fn deliver(&mut self, from: SocketAddr, to: SocketAddr, data: Vec<u8>) -> Result<()> {
        self.pc.handle_read(TaggedBytesMut {
            now: self.now,
            transport: TransportContext {
                local_addr: to,
                peer_addr: from,
                transport_protocol: TransportProtocol::UDP,
                ecn: None,
            },
            message: BytesMut::from(&data[..]),
        })?;
        Ok(())
    }

    /// Moves datagrams both ways and the timers on, until nothing moves or `until`.
    fn run(&mut self, until: Instant) -> Result<()> {
        loop {
            let mut moved = false;
            while let Some(w) = self.pc.poll_write() {
                moved = true;
                if self.addresses.contains(&w.transport.peer_addr) {
                    assert_eq!(w.transport.transport_protocol, TransportProtocol::UDP);
                    self.server
                        .read(w.transport.local_addr, w.transport.peer_addr, &w.message)?;
                } else {
                    self.other.push(w);
                }
            }
            for (from, to, data) in std::mem::take(&mut self.server.out) {
                moved = true;
                self.deliver(from, to, data)?;
            }
            while let Some(e) = self.pc.poll_event() {
                self.events.push(e);
                moved = true;
            }
            if moved {
                continue;
            }
            match self.pc.poll_timeout() {
                Some(t) if t <= until => {
                    self.now = t.max(self.now + Duration::from_micros(1));
                    self.pc.handle_timeout(self.now)?;
                }
                _ => return Ok(()),
            }
        }
    }

    /// The relayed candidates announced, with their URL and relay protocol.
    fn relayed(&self) -> Vec<(String, Option<String>, RTCIceServerTransportProtocol)> {
        self.events
            .iter()
            .filter_map(|e| match e {
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => {
                    let c = ev.candidate.as_ref()?;
                    let init = c.to_json().ok()?;
                    init.candidate
                        .contains("typ relay")
                        .then(|| (init.candidate, ev.url.clone(), c.relay_protocol))
                }
                _ => None,
            })
            .collect()
    }

    /// A Data indication from the server: `data` from `peer`, relayed.
    fn data_indication(peer: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
        let mut m = Message::new();
        m.build(&[
            Box::new(TransactionId::new()),
            Box::new(MessageType::new(METHOD_DATA, CLASS_INDICATION)),
            Box::new(PeerAddress {
                ip: peer.ip(),
                port: peer.port(),
            }),
            Box::new(Data(data.to_vec())),
            Box::new(FINGERPRINT),
        ])?;
        Ok(m.raw)
    }

    fn gathering_complete(&self) -> bool {
        self.pc.ice_gathering_state() == RTCIceGatheringState::Complete
    }
}

/// RFC 8656 sections 3.1 and 7, RFC 8445 section 5.1.1.2: with a `turn:` server over UDP the
/// engine allocates from the host candidate's base on the application's socket (the 401
/// exchange, then the signed Allocate), announces the relayed candidate with `relayProtocol`
/// "udp" and the server's URL, and the end of gathering waits for it.
#[test]
fn a_turn_server_over_udp_is_allocated_on_by_the_engine_from_the_host_candidate() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    assert!(
        !h.gathering_complete(),
        "the end of gathering waits for the allocation"
    );
    h.run(h.now + Duration::from_secs(5))?;
    let allocates = h.server.requests_of(METHOD_ALLOCATE);
    assert_eq!(
        allocates.len(),
        2,
        "the 401 exchange, then the signed request"
    );
    assert!(!allocates[0].1.contains(ATTR_MESSAGE_INTEGRITY));
    assert!(allocates[1].1.contains(ATTR_MESSAGE_INTEGRITY));
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    let (candidate, url, protocol) = &relayed[0];
    assert!(
        candidate.contains("192.0.2.20 50000 typ relay raddr 10.0.0.1 rport 4000"),
        "{candidate}"
    );
    assert_eq!(url.as_deref(), Some("turn:192.0.2.20:3478?transport=udp"));
    assert_eq!(*protocol, RTCIceServerTransportProtocol::Udp);
    assert!(h.gathering_complete());
    Ok(())
}

/// The priority of a candidate attribute (`candidate:foundation component transport priority
/// ...`).
fn priority_of(candidate: &str) -> u32 {
    candidate
        .split_whitespace()
        .nth(3)
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no priority in {candidate}"))
}

/// RFC 8445 section 5.1.2.2: "If an agent is using relayed candidates from several TURN
/// servers, its local preference ... MUST be unique for each" (section 5.1.2.1: "the local
/// preference MUST be unique for each one" of a type). Two `turn:` servers give two relayed
/// candidates from one base: the agent ranks them, so their priorities differ, and the first
/// keeps local preference 65535 (relay type preference 0: priority 65535 x 2^8 + 255).
#[test]
fn relayed_candidates_from_two_turn_servers_have_unique_priorities() -> Result<()> {
    let mut h = Harness::with_servers(
        &[&format!("turn:{SERVER}"), &format!("turn:{SERVER2}")],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build(),
        vec![a(SERVER), a(SERVER2)],
    )?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    let relayed = h.relayed();
    assert_eq!(
        relayed.len(),
        2,
        "one relayed candidate per server: {relayed:?}"
    );
    let priorities: Vec<u32> = relayed.iter().map(|(c, _, _)| priority_of(c)).collect();
    assert_ne!(priorities[0], priorities[1], "{relayed:?}");
    assert!(
        priorities.contains(&(65535 * 256 + 255)),
        "the first keeps 65535: {priorities:?}"
    );
    Ok(())
}

/// RFC 8656 section 7.3: an allocation of a family the client cannot handle (IPv6, when IPv4
/// was asked for) "MUST" be deleted: a Refresh with LIFETIME 0, which over UDP is a transaction
/// that is retransmitted until answered (RFC 8489 section 6.2.1). The server does not answer
/// it here: the engine sends it again, and no relayed candidate is announced.
#[test]
fn the_refresh_deleting_an_allocation_of_another_family_is_retransmitted() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.other_family = true;
    h.server.ignore_refresh = true;
    // The host has IPv6 too, so the Allocate asks for IPv4 alone (no ADDITIONAL-ADDRESS-FAMILY,
    // `a_host_without_ipv6_also_asks_the_turn_server_for_an_ipv6_relayed_address`).
    h.add_host(HOST6)?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    let deletes: Vec<_> = h
        .server
        .requests_of(METHOD_REFRESH)
        .into_iter()
        .filter(|(_, m)| {
            let mut lifetime = Lifetime::default();
            lifetime.get_from(m).is_ok() && lifetime.0.is_zero()
        })
        .collect();
    assert!(
        deletes.len() >= 2,
        "the deleting Refresh is retransmitted: {} sent",
        deletes.len()
    );
    assert!(
        deletes
            .iter()
            .all(|(_, m)| m.transaction_id == deletes[0].1.transaction_id),
        "one transaction"
    );
    assert!(h.relayed().is_empty(), "{:?}", h.relayed());
    Ok(())
}

/// RFC 6544 section 5: "If the local network or host does not support IPv6 addressing, then
/// clients SHOULD make use of other techniques, e.g., TURN-IPv6 [RFC6156] ... for obtaining
/// IPv6 candidates." A host with an IPv4 host candidate only: the engine's Allocate carries
/// ADDITIONAL-ADDRESS-FAMILY (RFC 8656 section 7.1), the server gives an IPv4 and an IPv6
/// relayed address, and the engine announces a relayed candidate for each, with priorities
/// of their own (RFC 8445 section 5.1.2.1). A peer's IPv6 candidate pairs with the IPv6
/// relayed candidate, and the check from it leaves through the allocation: a CreatePermission
/// for the peer's IPv6 address goes to the server, nothing goes to the peer directly.
#[test]
fn a_host_without_ipv6_also_asks_the_turn_server_for_an_ipv6_relayed_address() -> Result<()> {
    use rtci::turn::proto::addfamily::ATTR_ADDITIONAL_ADDRESS_FAMILY;
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.dual = true;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    let signed: Vec<_> = h
        .server
        .requests_of(METHOD_ALLOCATE)
        .into_iter()
        .filter(|(_, m)| m.contains(ATTR_MESSAGE_INTEGRITY))
        .collect();
    assert_eq!(signed.len(), 1, "one signed Allocate");
    assert!(
        signed[0].1.contains(ATTR_ADDITIONAL_ADDRESS_FAMILY),
        "the Allocate asks for an IPv6 relayed address too"
    );
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 2, "{relayed:?}");
    assert!(
        relayed
            .iter()
            .any(|(c, _, _)| c.contains("192.0.2.20 50000 typ relay raddr 10.0.0.1 rport 4000")),
        "{relayed:?}"
    );
    assert!(
        relayed
            .iter()
            .any(|(c, _, _)| c.contains("2001:db8::20 50000 typ relay raddr 10.0.0.1 rport 4000")),
        "{relayed:?}"
    );
    assert_ne!(
        priority_of(&relayed[0].0),
        priority_of(&relayed[1].0),
        "{relayed:?}"
    );
    assert!(h.gathering_complete());

    let peer6 = a("[2001:db8::99]:5000");
    h.pc.add_remote_candidate(RTCIceCandidateInit {
        candidate: "candidate:7 1 udp 2130706431 2001:db8::99 5000 typ host".to_owned(),
        sdp_mid: Some("0".to_owned()),
        ..Default::default()
    })?;
    h.run(h.now + Duration::from_secs(3))?;
    assert!(
        h.server
            .requests_of(METHOD_CREATE_PERMISSION)
            .iter()
            .any(|(_, m)| {
                let mut p = PeerAddress::default();
                p.get_from(m).is_ok() && p.ip == peer6.ip()
            }),
        "a permission for the peer's IPv6 address, through the allocation"
    );
    assert!(
        !h.other.iter().any(|w| w.transport.peer_addr == peer6),
        "a check went to the IPv6 peer around the server"
    );
    Ok(())
}

/// With an IPv6 host candidate the host has IPv6 itself: the Allocate asks for the IPv4
/// relayed address alone, and one relayed candidate is announced. (The choice is made when the
/// Allocate leaves, from the host candidates given by then: the IPv6 one comes first here.)
#[test]
fn a_host_with_ipv6_asks_the_turn_server_for_one_relayed_address() -> Result<()> {
    use rtci::turn::proto::addfamily::ATTR_ADDITIONAL_ADDRESS_FAMILY;
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.dual = true;
    h.add_host(HOST6)?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    let allocates = h.server.requests_of(METHOD_ALLOCATE);
    assert!(!allocates.is_empty());
    assert!(
        allocates
            .iter()
            .all(|(_, m)| !m.contains(ATTR_ADDITIONAL_ADDRESS_FAMILY)),
        "no ADDITIONAL-ADDRESS-FAMILY with an IPv6 host candidate"
    );
    assert_eq!(h.relayed().len(), 1, "{:?}", h.relayed());
    Ok(())
}

/// RFC 8305 section 7.1 and RFC 8445 section 5.1.1.2 for a `turn:` server given by IPv4
/// address on an IPv6-only host: the engine asks for the NAT64 prefix (the AAAA records of
/// ipv4only.arpa, RFC 7050), allocates from the IPv6 base on the synthesized address (RFC 6052),
/// and announces the IPv4 relayed address.
#[test]
fn a_turn_server_by_ipv4_address_is_allocated_on_through_nat64() -> Result<()> {
    // 192.0.2.20 under 64:ff9b::/96.
    let synthesized = a("[64:ff9b::c000:214]:3478");
    let mut h = Harness::with(
        &format!("turn:{SERVER}"),
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build(),
        vec![synthesized],
    )?;
    h.add_host(HOST6)?;
    let mut query = None;
    while let Some(c) = h.pc.poll_stream_command() {
        if let StreamCommand::Resolve { query: q, host, .. } = c
            && host == "ipv4only.arpa"
        {
            query = Some(q);
        }
    }
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Resolved {
            query: query.expect("the NAT64 prefix is asked for"),
            addresses: vec![a("[64:ff9b::c000:aa]:0")],
        },
    )?;
    h.run(h.now + Duration::from_secs(5))?;
    let signed: Vec<SocketAddr> = h
        .server
        .requests
        .iter()
        .zip(&h.server.sources)
        .filter(|((to, m), _)| {
            *to == synthesized
                && m.typ.method == METHOD_ALLOCATE
                && m.contains(ATTR_MESSAGE_INTEGRITY)
        })
        .map(|(_, from)| *from)
        .collect();
    assert_eq!(signed, vec![a(HOST6)], "allocated from the IPv6 base");
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    assert!(
        relayed[0]
            .0
            .contains("192.0.2.20 50000 typ relay raddr 2001:db8::1 rport 4000"),
        "{relayed:?}"
    );
    Ok(())
}

/// What [`run_relayed`] saw.
struct RelayedRun {
    server: Server,
    /// Channels A bound (the server granted them): number to peer.
    channels: Vec<(u16, SocketAddr)>,
    /// ChannelBind requests A sent while its ICE had not selected a pair.
    early_binds: usize,
    /// Send indications A sent that carry a STUN message (its checks).
    relayed_checks: usize,
    /// Datagrams of B's that reached A as ChannelData.
    inbound_channel_data: usize,
    /// Send indications A sent that carry data (DTLS), not a check.
    data_indications: usize,
    /// Datagrams of A's that went elsewhere than to the server.
    around: usize,
    /// Whether the data channel opened at A and at B.
    opened: [bool; 2],
    /// Whether B received the message A sent on the open channel.
    message_through: bool,
    /// The `a=ice-ufrag` of each offer A made.
    offer_ufrags: Vec<String>,
    /// Index in `server.requests` of the ChannelBind the server refused, if it refused one.
    refused_bind: Option<usize>,
    /// Whether A asked for a negotiation after the refusal.
    negotiation_needed_after_refusal: bool,
}

fn ufrag_of(sdp: &str) -> String {
    sdp.lines()
        .find_map(|line| line.strip_prefix("a=ice-ufrag:"))
        .unwrap_or_default()
        .to_owned()
}

/// Two peer connections that connect through the engine's UDP allocation alone. A has the
/// relay policy and a `turn:` server; the scripted server relays for it (Send indications and
/// ChannelData out, Data indications and ChannelData in) to B, which has its host candidate
/// only. The run ends once the data channel is open at both peers and a message A sent on it
/// reached B.
///
/// With `refuse_first_channel_bind`, the server answers the first ChannelBind with 400 (Bad
/// Request) and gives every allocation a relayed address of its own. When A then asks for a
/// negotiation, A offers again (the application's answer to `negotiationneeded`), and both
/// peers signal their candidates again.
fn run_relayed(refuse_first_channel_bind: bool) -> Result<RelayedRun> {
    use dtls_sdp_common::{Peer, World};
    use rtci::peer_connection::configuration::RTCIceTransportPolicy;
    use rtci::peer_connection::event::RTCDataChannelEvent;
    use rtci::peer_connection::message::RTCMessage;
    use rtci::peer_connection::state::RTCIceConnectionState;
    common::install_crypto_provider();
    let b_addr = a("10.0.0.2:5000");
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec![format!("turn:{SERVER}")],
            username: USER.to_owned(),
            credential: PASS.to_owned(),
        }])
        .with_ice_transport_policy(RTCIceTransportPolicy::Relay)
        .build();
    let mut world = World::new(
        Peer::with_configuration(HOST, config, SettingEngineBuilder::new().build())?,
        Peer::new("10.0.0.2:5000", SettingEngineBuilder::new().build())?,
    );
    world.peers[0].pc.create_data_channel("relayed", None)?;
    let (offer, _) = world.exchange(0)?;
    let host_a = world.peers[0].candidate()?;
    world.peers[0].pc.add_local_candidate(host_a)?;
    let host_b = world.peers[1].candidate()?;
    world.peers[1].pc.add_local_candidate(host_b.clone())?;
    world.peers[0].pc.add_remote_candidate(host_b)?;

    let mut server = Server::new()?;
    if refuse_first_channel_bind {
        server.refuse_channel_binds = 1;
        server.fresh_relay = true;
    }
    let mut run = RelayedRun {
        server: Server::new()?,
        channels: vec![],
        early_binds: 0,
        relayed_checks: 0,
        inbound_channel_data: 0,
        data_indications: 0,
        around: 0,
        opened: [false, false],
        message_through: false,
        offer_ufrags: vec![ufrag_of(&offer)],
        refused_bind: None,
        negotiation_needed_after_refusal: false,
    };
    let mut restarted = false;
    let mut channel_a = None;
    let mut message_sent = false;
    let message = b"through the relay".to_vec();
    let mut now = world.now;
    let end = now
        + if refuse_first_channel_bind {
            Duration::from_secs(90)
        } else {
            Duration::from_secs(30)
        };
    let read = |pc: &mut RTCPeerConnection, now, local, peer, data: &[u8]| {
        let _ = pc.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
                local_addr: local,
                peer_addr: peer,
                transport_protocol: TransportProtocol::UDP,
                ecn: None,
            },
            message: BytesMut::from(data),
        });
    };
    while now < end && !run.message_through {
        // The relayed address of the allocation the server holds for A now.
        let relay = server.relays.last().copied().unwrap_or(a(RELAYED));
        // A: everything to the server; anything else goes around it.
        while let Some(w) = world.peers[0].pc.poll_write() {
            if w.transport.peer_addr != a(SERVER) {
                run.around += 1;
                continue;
            }
            let data = w.message.to_vec();
            if ChannelData::is_channel_data(&data) {
                let mut cd = ChannelData {
                    raw: data.clone(),
                    ..Default::default()
                };
                cd.decode()?;
                if let Some((_, peer)) = run.channels.iter().find(|(n, _)| *n == cd.number.0) {
                    read(&mut world.peers[1].pc, now, *peer, relay, &cd.data);
                }
                continue;
            }
            let mut m = Message::new();
            m.unmarshal_binary(&data)?;
            if m.typ.method == METHOD_SEND && m.typ.class == CLASS_INDICATION {
                let mut peer = PeerAddress::default();
                peer.get_from(&m)?;
                let mut payload = Data::default();
                payload.get_from(&m)?;
                let to = SocketAddr::new(peer.ip, peer.port);
                if payload.0.first().is_some_and(|b| *b < 4) {
                    run.relayed_checks += 1;
                } else {
                    run.data_indications += 1;
                }
                if server
                    .requests_of(METHOD_CREATE_PERMISSION)
                    .iter()
                    .any(|(_, r)| {
                        let mut p = PeerAddress::default();
                        p.get_from(r).is_ok() && p.ip == to.ip()
                    })
                {
                    read(&mut world.peers[1].pc, now, to, relay, &payload.0);
                }
            }
            if m.typ.method == METHOD_CHANNEL_BIND && m.typ.class == CLASS_REQUEST {
                if !matches!(
                    world.peers[0].pc.ice_connection_state(),
                    RTCIceConnectionState::Connected | RTCIceConnectionState::Completed
                ) {
                    run.early_binds += 1;
                }
                if server.refuse_channel_binds > 0 {
                    run.refused_bind = Some(server.requests.len());
                } else {
                    let mut number = rtci::turn::proto::channum::ChannelNumber::default();
                    let mut peer = PeerAddress::default();
                    if number.get_from(&m).is_ok() && peer.get_from(&m).is_ok() {
                        run.channels
                            .push((number.0, SocketAddr::new(peer.ip, peer.port)));
                    }
                }
            }
            server.read(w.transport.local_addr, a(SERVER), &data)?;
        }
        for (from, to, data) in std::mem::take(&mut server.out) {
            read(&mut world.peers[0].pc, now, to, from, &data);
        }
        // B: to the relayed address of the allocation the server holds, through the server:
        // as ChannelData on the channel A bound to B once there is one (RFC 8656 section 12.4;
        // RFC 7983 / RFC 9443: first byte 64 to 79 from the TURN server), else as a Data
        // indication. A deleted allocation relays nothing.
        let relay = server.relays.last().copied().unwrap_or(a(RELAYED));
        while let Some(w) = world.peers[1].pc.poll_write() {
            if w.transport.peer_addr == relay {
                let message = match run.channels.iter().find(|(_, p)| *p == b_addr) {
                    Some((number, _)) => {
                        let mut cd = ChannelData {
                            data: w.message.to_vec(),
                            number: rtci::turn::proto::channum::ChannelNumber(*number),
                            ..Default::default()
                        };
                        cd.encode()?;
                        run.inbound_channel_data += 1;
                        cd.raw
                    }
                    None => Harness::data_indication(b_addr, &w.message)?,
                };
                read(&mut world.peers[0].pc, now, a(HOST), a(SERVER), &message);
            }
        }
        let mut relayed = vec![];
        let mut negotiate = false;
        for (i, peer) in world.peers.iter_mut().enumerate() {
            while let Some(e) = peer.pc.poll_event() {
                match e {
                    RTCPeerConnectionEvent::OnIceCandidateEvent(ev) if i == 0 => {
                        if let Some(init) = ev.candidate.and_then(|c| c.to_json().ok())
                            && init.candidate.contains("typ relay")
                        {
                            relayed.push(init);
                        }
                    }
                    RTCPeerConnectionEvent::OnNegotiationNeededEvent
                        if i == 0 && run.refused_bind.is_some() =>
                    {
                        run.negotiation_needed_after_refusal = true;
                        negotiate = !restarted;
                    }
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                        run.opened[i] = true;
                        if i == 0 {
                            channel_a = Some(id);
                        }
                    }
                    _ => {}
                }
            }
            while let Some(m) = peer.pc.poll_read() {
                if i == 1
                    && let RTCMessage::DataChannelMessage(_, m) = m.message
                    && m.data[..] == message[..]
                {
                    run.message_through = true;
                }
            }
        }
        for mut init in relayed {
            init.url = None;
            if restarted {
                // A candidate of the generation B has left is refused; that is as it should be.
                let _ = world.peers[1].pc.add_remote_candidate(init);
            } else {
                world.peers[1].pc.add_remote_candidate(init)?;
            }
        }
        if negotiate {
            // The application answers `negotiationneeded`: A offers again, B answers, and both
            // signal their candidates for the new generation.
            restarted = true;
            world.now = now;
            let (offer, _) = world.exchange(0)?;
            run.offer_ufrags.push(ufrag_of(&offer));
            let host_a = world.peers[0].candidate()?;
            world.peers[0].pc.add_local_candidate(host_a)?;
            let host_b = world.peers[1].candidate()?;
            world.peers[1].pc.add_local_candidate(host_b.clone())?;
            world.peers[0].pc.add_remote_candidate(host_b)?;
        }
        // Once the channel is open at both peers (after the restart, when there is one), A
        // sends a message on it.
        if run.opened == [true, true]
            && !message_sent
            && (restarted || !refuse_first_channel_bind)
            && let Some(id) = channel_a
            && let Some(mut channel) = world.peers[0].pc.data_channel(id)
        {
            channel.send(now, BytesMut::from(&message[..]))?;
            message_sent = true;
        }
        now += Duration::from_millis(20);
        for peer in world.peers.iter_mut() {
            let _ = peer.pc.handle_timeout(now);
        }
    }
    run.server = server;
    Ok(run)
}

/// RFC 8656 sections 9 to 12, RFC 8445 section 5.1.1.2: two peer connections connect through
/// the engine's allocation alone ([`run_relayed`]). A's checks leave through the allocation
/// once a CreatePermission for B's address was granted, nothing of A's leaves around the
/// server, and the data channel opens and carries a message. RFC 8445 section 7.2.1 ("it is
/// RECOMMENDED that the agent defer creation of a TURN channel until ICE completes") and 12.1
/// (then bind one to the remote candidate): the checks go as Send indications, and the
/// ChannelBind leaves only once A's ICE has selected the relayed pair.
#[test]
fn two_peers_connect_through_the_engine_udp_allocation() -> Result<()> {
    let run = run_relayed(false)?;
    let permissions = run.server.requests_of(METHOD_CREATE_PERMISSION);
    assert!(!permissions.is_empty(), "a permission for B");
    let mut peer = PeerAddress::default();
    peer.get_from(&permissions[0].1)?;
    assert_eq!(peer.ip, a("10.0.0.2:5000").ip());
    assert_eq!(run.around, 0, "nothing of A's went around the server");
    assert!(
        run.relayed_checks > 0,
        "the checks went as Send indications"
    );
    assert_eq!(
        run.early_binds, 0,
        "no channel before ICE selected the pair"
    );
    // RFC 8656 section 3.7: data waits for the channel and goes as ChannelData, which fits a
    // 1280-byte path MTU where a Send indication of a 1200-byte DTLS record would not.
    assert_eq!(run.data_indications, 0, "data went as Send indications");
    assert!(
        run.inbound_channel_data > 0,
        "B's datagrams reached A as ChannelData too"
    );
    assert!(
        !run.channels.is_empty(),
        "a channel to B once the pair is selected"
    );
    assert!(
        run.opened[0] && run.opened[1],
        "the data channel opened through the relay"
    );
    assert!(run.message_through, "a message went through the relay");
    Ok(())
}

/// RFC 8656 section 12.3: "If the client receives a 400 response to a ChannelBind request,
/// then it is recommended that the allocation be deleted, and the client start afresh with a
/// new allocation." The server answers A's first ChannelBind (sent once ICE selected the
/// relayed pair) with 400: A deletes the allocation (a Refresh with LIFETIME 0), allocates
/// afresh (a new signed Allocate), and, as the lost relayed candidate carried the session,
/// restarts ICE (RFC 6544 section 11.2: "restart ICE"; A asks for a negotiation and its next
/// offer has a new ufrag). The new generation pairs the new relayed candidate, a channel is
/// bound on the new allocation, the data channel opens and a message gets through.
#[test]
fn a_400_to_a_channel_bind_deletes_the_allocation_and_the_session_starts_afresh() -> Result<()> {
    let run = run_relayed(true)?;
    let requests = &run.server.requests;
    let Some(refused) = run.refused_bind else {
        panic!("no ChannelBind was sent");
    };
    let is_request = |m: &Message, method| m.typ.method == method && m.typ.class == CLASS_REQUEST;
    let delete = requests[refused..].iter().position(|(_, m)| {
        let mut lifetime = Lifetime::default();
        is_request(m, METHOD_REFRESH) && lifetime.get_from(m).is_ok() && lifetime.0.is_zero()
    });
    let Some(delete) = delete.map(|i| i + refused) else {
        panic!("no Refresh with LIFETIME 0 after the 400");
    };
    assert!(
        requests[delete..]
            .iter()
            .any(|(_, m)| is_request(m, METHOD_ALLOCATE) && m.contains(ATTR_MESSAGE_INTEGRITY)),
        "no new signed Allocate after the deleting Refresh"
    );
    assert_eq!(
        run.server.relays.len(),
        2,
        "a second allocation: {:?}",
        run.server.relays
    );
    assert!(
        run.negotiation_needed_after_refusal,
        "A asked for no negotiation after the 400"
    );
    assert_eq!(run.offer_ufrags.len(), 2, "A offered again");
    assert_ne!(
        run.offer_ufrags[0], run.offer_ufrags[1],
        "the second offer restarts ICE"
    );
    assert_eq!(run.around, 0, "nothing of A's went around the server");
    assert!(
        !run.channels.is_empty(),
        "a channel to B on the new allocation"
    );
    assert!(
        run.opened[0] && run.opened[1],
        "the data channel opened through the new allocation"
    );
    assert!(
        run.message_through,
        "a message went through the new allocation"
    );
    Ok(())
}

/// RFC 8445 section 7.2.1: "Once established, the agent MUST keep the permission active until ICE
/// concludes" (RFC 8656 section 9: a permission lasts 300 s). A remote candidate the
/// peer never answers: the engine's checks from the relayed candidate create a permission for
/// the peer's address, and while ICE has not concluded (the peer signals no end of
/// candidates, so the checklist cannot fail) the permission is refreshed with
/// further CreatePermission requests for that address before 300 s have passed.
#[test]
fn the_permission_for_a_peer_is_refreshed_while_ice_runs() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.add_host(HOST)?;
    h.run(h.now + Duration::from_secs(1))?;
    assert_eq!(h.relayed().len(), 1, "the relayed candidate");
    h.pc.add_remote_candidate(RTCIceCandidateInit {
        candidate: "candidate:7 1 udp 2130706431 10.0.0.2 5000 typ host".to_owned(),
        sdp_mid: Some("0".to_owned()),
        ..Default::default()
    })?;
    let start = h.now;
    let for_peer = |h: &Harness| {
        h.server
            .requests_of(METHOD_CREATE_PERMISSION)
            .iter()
            .filter(|(_, m)| {
                let mut p = PeerAddress::default();
                p.get_from(m).is_ok() && p.ip == a("10.0.0.2:5000").ip()
            })
            .count()
    };
    h.run(start + Duration::from_secs(10))?;
    let first = for_peer(&h);
    assert!(first >= 1, "a permission for the peer's checks");
    h.run(start + Duration::from_secs(290))?;
    assert!(
        for_peer(&h) > first,
        "refreshed before its 300 s ran out: {} CreatePermission",
        for_peer(&h)
    );
    Ok(())
}

/// RFC 8656 section 21.1.6: "If the username reveals the identity of the user, the client
/// MUST use the USERHASH attribute instead of the USERNAME attribute or use (D)TLS". With
/// `with_turn_username_identifies_user(true)`, a `turn:` server over UDP whose challenge
/// offers no USERHASH (its nonce has no RFC 8489 cookie) is sent nothing with the user name:
/// the unauthenticated Allocate only, and no relayed candidate.
#[test]
fn a_user_name_that_identifies_the_user_is_not_sent_in_the_clear() -> Result<()> {
    use rtci::stun::attributes::ATTR_USERNAME;
    let mut h = Harness::with(
        &format!("turn:{SERVER}"),
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .turn(|s| s.with_username_identifies_user(true))
            .build(),
        vec![a(SERVER)],
    )?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    assert!(
        h.server
            .requests
            .iter()
            .all(|(_, m)| !m.contains(ATTR_USERNAME)),
        "the user name went in the clear"
    );
    assert_eq!(h.server.requests_of(METHOD_ALLOCATE).len(), 1);
    assert!(h.relayed().is_empty());
    assert!(h.gathering_complete(), "the link failed; gathering ended");
    Ok(())
}

/// RFC 8828 section 5.2, Mode 1: "WebRTC MUST use all network interfaces to attempt
/// communication with STUN servers, TURN servers, or peers." Host candidates on two
/// interfaces: the engine allocates on the `turn:` server from each, and announces a relayed
/// candidate for each base.
#[test]
fn a_turn_server_is_allocated_on_from_every_interface() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.relay_per_base = true;
    h.add_host(HOST)?;
    h.add_host("10.0.0.2:4002")?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    let signed_from: HashSet<SocketAddr> = h
        .server
        .requests
        .iter()
        .zip(&h.server.sources)
        .filter(|((_, m), _)| {
            m.typ.method == METHOD_ALLOCATE
                && m.typ.class == CLASS_REQUEST
                && m.contains(ATTR_MESSAGE_INTEGRITY)
        })
        .map(|(_, from)| *from)
        .collect();
    assert_eq!(
        signed_from,
        HashSet::from([a(HOST), a("10.0.0.2:4002")]),
        "an allocation from each interface"
    );
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 2, "{relayed:?}");
    assert!(
        relayed
            .iter()
            .any(|(c, _, _)| c.contains("raddr 10.0.0.1 rport 4000"))
            && relayed
                .iter()
                .any(|(c, _, _)| c.contains("raddr 10.0.0.2 rport 4002")),
        "{relayed:?}"
    );
    assert!(h.gathering_complete());
    Ok(())
}

/// RFC 8445 section 5.1.1.2: "the agent SHOULD NOT generate transactions more frequently
/// than one every Ta milliseconds", across server-reflexive and relayed gathering. A STUN and
/// a `turn:` server: the Binding request and the Allocate leave 50 ms apart.
#[test]
fn a_binding_request_and_an_allocate_start_one_ta_apart() -> Result<()> {
    let stun = a("192.0.2.30:3478");
    let mut h = Harness::with_servers(
        &["stun:192.0.2.30:3478", &format!("turn:{SERVER}")],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build(),
        vec![a(SERVER)],
    )?;
    let t0 = h.now;
    h.add_host(HOST)?;
    let sent = |h: &Harness| {
        let binding = h
            .other
            .iter()
            .filter(|w| w.transport.peer_addr == stun)
            .count();
        // The first transaction to each server (the Allocate's 401 exchange counts once).
        (
            binding.min(1),
            h.server.requests_of(METHOD_ALLOCATE).len().min(1),
        )
    };
    h.run(t0 + Duration::from_millis(49))?;
    let (binding, allocate) = sent(&h);
    assert_eq!(
        binding + allocate,
        1,
        "one transaction within Ta: {binding} {allocate}"
    );
    h.run(t0 + Duration::from_millis(60))?;
    let (binding, allocate) = sent(&h);
    assert!(
        binding >= 1 && allocate >= 1,
        "the other one Ta later: {binding} {allocate}"
    );
    Ok(())
}

/// RFC 8445 section 5.1.1.2: "If an Allocate request is rejected because the server lacks
/// resources to fulfill it, the agent SHOULD instead send a Binding request to obtain a
/// server-reflexive candidate." The `turn:` server answers the signed Allocate with 486 and
/// 508: the engine sends it a Binding request from the base and announces the mapped address
/// as a server-reflexive candidate; the end of gathering waits for it.
#[test]
fn a_turn_server_without_resources_is_asked_for_a_server_reflexive_candidate() -> Result<()> {
    for code in [486u16, 508] {
        let mut h = Harness::new(&format!("turn:{SERVER}"))?;
        h.server.refuse_allocate = Some(code);
        h.add_host(HOST)?;
        h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
        h.run(h.now + Duration::from_secs(5))?;
        assert!(
            h.server
                .requests_of(rtci::stun::message::METHOD_BINDING)
                .iter()
                .any(|(to, _)| *to == a(SERVER)),
            "{code}: a Binding request to the server"
        );
        let srflx: Vec<String> = h
            .events
            .iter()
            .filter_map(|e| match e {
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => {
                    ev.candidate.as_ref()?.to_json().ok().map(|i| i.candidate)
                }
                _ => None,
            })
            .filter(|c| c.contains("typ srflx"))
            .collect();
        assert!(
            srflx
                .iter()
                .any(|c| c.contains("203.0.113.40 41000 typ srflx raddr 10.0.0.1 rport 4000")),
            "{code}: {srflx:?}"
        );
        assert!(h.relayed().is_empty());
        assert!(h.gathering_complete());
    }
    Ok(())
}

/// RFC 8656 section 7.3 (and 8): the engine refreshes its allocation before the lifetime the
/// server granted runs out, with the long-term credential.
#[test]
fn the_engine_refreshes_its_udp_allocation_before_it_expires() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.add_host(HOST)?;
    h.run(h.now + Duration::from_secs(1))?;
    let start = h.now;
    assert!(h.server.requests_of(METHOD_REFRESH).is_empty());
    h.run(start + Duration::from_secs(600))?;
    let refreshes = h.server.requests_of(METHOD_REFRESH);
    assert!(!refreshes.is_empty(), "a Refresh within the 600 s lifetime");
    assert!(refreshes[0].1.contains(ATTR_MESSAGE_INTEGRITY));
    Ok(())
}

/// The SOFTWARE of the engine's TURN client over UDP (RFC 8656 section 5: SOFTWARE "SHOULD"
/// be in every Allocate and Refresh request; RFC 8489 section 16.1.2: "Implementers SHOULD make usage
/// of the SOFTWARE attribute a configurable option"): `rtci-turn` and its version by default, the text
/// `with_ice_software` names, and with `with_ice_software(None)` no SOFTWARE in any message
/// sent to the server (the 401 exchange, the signed Allocate, the Refresh).
#[test]
fn the_engine_udp_turn_client_sends_the_software_with_ice_software_names() -> Result<()> {
    use rtci::stun::attributes::ATTR_SOFTWARE;
    use rtci::stun::textattrs::Software;
    for (setting, expected) in [
        (None, Some(rtci::turn::client::DEFAULT_SOFTWARE.to_owned())),
        (Some(None), None),
        (Some(Some("app 1.0".to_owned())), Some("app 1.0".to_owned())),
    ] {
        let mut settings =
            SettingEngineBuilder::new().ice(|s| s.with_tcp_candidate_gathering(false));
        if let Some(software) = setting.clone() {
            settings = settings.ice(|s| s.with_software(software));
        }
        let mut h = Harness::with(&format!("turn:{SERVER}"), settings.build(), vec![a(SERVER)])?;
        h.add_host(HOST)?;
        h.run(h.now + Duration::from_secs(600))?;
        assert_eq!(
            h.server.requests_of(METHOD_ALLOCATE).len(),
            2,
            "{setting:?}"
        );
        assert!(
            !h.server.requests_of(METHOD_REFRESH).is_empty(),
            "{setting:?}"
        );
        for (_, m) in &h.server.requests {
            let software = Software::get_from_as(m, ATTR_SOFTWARE)
                .ok()
                .map(|software| software.text);
            assert_eq!(software, expected, "{setting:?}: {}", m.typ);
        }
    }
    Ok(())
}

/// The "who gathers" rule: a server for which the application adds its own relayed candidate
/// (here before the engine had a base to start from) is left to it. The engine sends nothing
/// to the server, announces no relayed candidate of its own, and gathering is not held for
/// it.
#[test]
fn a_server_the_application_gathers_from_itself_gets_nothing_from_the_engine() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.add_application_relay(Some(&format!("turn:{SERVER}?transport=udp")))?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    assert!(h.server.requests.is_empty(), "{:?}", h.server.requests);
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 1, "the application's only: {relayed:?}");
    assert!(relayed[0].0.contains("50099"), "{relayed:?}");
    assert!(h.gathering_complete());
    Ok(())
}

/// The same while the engine's Allocate is on its way: the application's relayed candidate
/// (without a URL: any server) stops it; the server's late 401 is not taken (it may be the
/// application's client's), no signed Allocate follows, no second relayed candidate.
#[test]
fn an_application_relayed_candidate_stops_the_engine_allocation_on_its_way() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.silent.insert(a(SERVER));
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_millis(100))?;
    assert_eq!(h.server.requests_of(METHOD_ALLOCATE).len(), 1);
    assert!(!h.gathering_complete());
    h.add_application_relay(None)?;
    h.server.release(a(SERVER))?;
    h.run(h.now + Duration::from_secs(5))?;
    assert_eq!(
        h.server.requests_of(METHOD_ALLOCATE).len(),
        1,
        "no signed Allocate after the application took over"
    );
    assert_eq!(h.relayed().len(), 1, "{:?}", h.relayed());
    assert!(h.gathering_complete());
    Ok(())
}

/// `RelayGathering::Application`: the engine sends nothing to a `turn:` server over UDP.
#[test]
fn with_application_relay_gathering_the_engine_sends_nothing_to_a_udp_turn_server() -> Result<()> {
    let settings = SettingEngineBuilder::new()
        .turn(|s| s.with_relay_gathering(RelayGathering::Application))
        .build();
    let mut h = Harness::with(&format!("turn:{SERVER}"), settings, vec![a(SERVER)])?;
    h.add_host(HOST)?;
    h.pc.add_local_candidate(RTCIceCandidateInit::default())?;
    h.run(h.now + Duration::from_secs(5))?;
    assert!(h.server.requests.is_empty());
    assert!(h.relayed().is_empty());
    assert!(h.gathering_complete());
    Ok(())
}

/// The engine as the driver of a name: resolves `turn.example` to both families.
fn resolve_both(h: &mut Harness) -> Result<()> {
    let mut query = None;
    while let Some(c) = h.pc.poll_stream_command() {
        if let StreamCommand::Resolve { query: q, host, .. } = c {
            assert_eq!(host, "turn.example");
            query = Some(q);
        }
    }
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Resolved {
            query: query.expect("the name is resolved through the driver"),
            addresses: vec![a(SERVER), a(SERVER6)],
        },
    )?;
    Ok(())
}

/// RFC 8656 section 3.9 for clear text UDP: an unauthenticated Allocate to each address
/// family (IPv6 first, the IPv4 one a Connection Attempt Delay later, RFC 8305); "the TURN
/// client will use the first UDP connection on which a 401 error response is received", and
/// the 401 that comes later on the other family is dropped: no signed Allocate goes there.
#[test]
fn udp_allocates_race_across_the_families_and_the_first_401_wins() -> Result<()> {
    let mut h = Harness::with(
        "turn:turn.example:3478",
        SettingEngineBuilder::new().build(),
        vec![a(SERVER), a(SERVER6)],
    )?;
    h.server.silent.insert(a(SERVER6));
    h.add_host(HOST6)?;
    h.add_host(HOST)?;
    resolve_both(&mut h)?;
    let start = h.now;
    h.run(start + Duration::from_millis(10))?;
    let first = h.server.requests_of(METHOD_ALLOCATE);
    assert_eq!(first.len(), 1, "one attempt at first");
    assert_eq!(first[0].0, a(SERVER6), "IPv6 first (RFC 8305 section 4)");
    h.run(start + Duration::from_millis(400))?;
    let v4: Vec<_> = h
        .server
        .requests_of(METHOD_ALLOCATE)
        .into_iter()
        .filter(|(to, _)| *to == a(SERVER))
        .collect();
    assert_eq!(
        v4.len(),
        2,
        "the IPv4 Allocate after the delay, answered 401, then signed"
    );
    // The IPv6 address answers late: its 401 is dropped.
    h.server.release(a(SERVER6))?;
    h.run(h.now + Duration::from_secs(2))?;
    let signed_v6 = h
        .server
        .requests_of(METHOD_ALLOCATE)
        .into_iter()
        .filter(|(to, m)| *to == a(SERVER6) && m.contains(ATTR_MESSAGE_INTEGRITY))
        .count();
    assert_eq!(signed_v6, 0, "the later 401 is silently abandoned");
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    assert!(relayed[0].0.contains("50000"), "the IPv4 allocation's");
    Ok(())
}

/// RFC 8656 section 3.9: with a server that does not authenticate (RFC 8155 section 9) both
/// families' Allocates may succeed; "the TURN client sends a Refresh with a LIFETIME value of
/// zero on the allocation using the IP address family with lower precedence". Such a server's
/// unsigned success is taken under `with_turn_unauthenticated_allocations` only.
#[test]
fn an_allocation_the_losing_family_made_is_deleted_with_lifetime_zero() -> Result<()> {
    let mut h = Harness::with(
        "turn:turn.example:3478",
        SettingEngineBuilder::new()
            .turn(|s| s.with_unauthenticated_allocations(true))
            .build(),
        vec![a(SERVER), a(SERVER6)],
    )?;
    h.server.open = true;
    h.server.silent.insert(a(SERVER6));
    h.add_host(HOST6)?;
    h.add_host(HOST)?;
    resolve_both(&mut h)?;
    h.run(h.now + Duration::from_millis(400))?;
    h.server.release(a(SERVER6))?;
    h.run(h.now + Duration::from_secs(2))?;
    let deleted = h
        .server
        .requests_of(METHOD_REFRESH)
        .into_iter()
        .filter(|(to, _)| *to == a(SERVER6))
        .any(|(_, m)| {
            let mut lifetime = Lifetime::default();
            lifetime.get_from(&m).is_ok() && lifetime.0 == Duration::ZERO
        });
    assert!(deleted, "the IPv6 allocation is deleted");
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    assert!(
        relayed[0].0.contains("50000"),
        "the IPv4 allocation is kept"
    );
    Ok(())
}

/// RFC 8489 section 9.2.5 with RFC 8656 section 21.1.5: the engine has the TURN credential,
/// so a success to its first (unsigned) Allocate that carries no integrity attribute is not
/// believed: the Allocate is retransmitted, and no relayed candidate comes of it. A server
/// that asks for no credential (RFC 8656 section 7.2 step 1) is used under
/// `with_turn_unauthenticated_allocations`.
#[test]
fn an_unsigned_allocate_success_gives_a_relayed_candidate_only_under_the_setting() -> Result<()> {
    for accept in [false, true] {
        let mut h = Harness::with(
            &format!("turn:{SERVER}"),
            SettingEngineBuilder::new()
                .ice(|s| s.with_tcp_candidate_gathering(false))
                .turn(|s| s.with_unauthenticated_allocations(accept))
                .build(),
            vec![a(SERVER)],
        )?;
        h.server.open = true;
        h.add_host(HOST)?;
        h.run(h.now + Duration::from_secs(5))?;
        let allocates = h.server.requests_of(METHOD_ALLOCATE);
        assert!(
            !allocates.is_empty()
                && allocates
                    .iter()
                    .all(|(_, m)| !m.contains(ATTR_MESSAGE_INTEGRITY)),
            "accept={accept}: only unsigned Allocates: {allocates:?}"
        );
        let relayed = h.relayed();
        if accept {
            assert_eq!(allocates.len(), 1, "taken at once");
            assert_eq!(relayed.len(), 1, "{relayed:?}");
        } else {
            assert!(
                allocates.len() > 1
                    && allocates
                        .iter()
                        .all(|(_, m)| m.transaction_id == allocates[0].1.transaction_id),
                "the same Allocate is retransmitted: {allocates:?}"
            );
            assert!(relayed.is_empty(), "{relayed:?}");
        }
    }
    Ok(())
}

/// RFC 8842 section 5.1 with the engine's TURN client (`RelayGathering::Engine`, the
/// default): "the offerer MUST allocate a new 3-tuple for the offer" of a new DTLS
/// association, the relayed one included. `renew_dtls_association` and the offer that asks
/// for the new association: once the application gathers on a new port (the previous one is
/// refused for the new association) the engine allocates again from that base and announces
/// the relayed candidate of the new allocation, on its new relayed address. The previous
/// allocation is the session's until the offer is answered (RFC 9429 section 5.7: a rollback
/// of the offer goes back to the previous descriptions, and "Any resources or candidates that
/// were allocated by the abandoned local description are discarded", not the session's): it
/// is deleted (RFC 8656 section 8.1: a Refresh with a LIFETIME of 0, from the base it was made
/// from) when the answer commits the new association.
#[test]
fn a_new_dtls_association_deletes_the_engine_allocation_and_allocates_again() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.relay_per_base = true;
    h.add_host(HOST)?;
    h.run(h.now + Duration::from_secs(5))?;
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    assert!(
        relayed[0]
            .0
            .contains("192.0.2.20 50000 typ relay raddr 10.0.0.1 rport 4000"),
        "{relayed:?}"
    );
    let from_base = |h: &Harness, method, base: &str| {
        h.server
            .requests
            .iter()
            .zip(&h.server.sources)
            .filter(|((_, m), from)| {
                m.typ.method == method && m.typ.class == CLASS_REQUEST && **from == a(base)
            })
            .map(|((_, m), _)| m.clone())
            .collect::<Vec<Message>>()
    };
    let deleted = |h: &Harness| {
        from_base(h, METHOD_REFRESH, HOST).iter().any(|m| {
            let mut lifetime = Lifetime::default();
            lifetime.get_from(m).is_ok() && lifetime.0 == Duration::ZERO
        })
    };
    assert!(!deleted(&h), "the allocation is in use");

    h.pc.renew_dtls_association();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer.clone())?;
    h.run(h.now + Duration::from_secs(1))?;
    assert!(
        !deleted(&h),
        "the previous allocation is kept while the offer is not answered"
    );

    assert!(
        h.add_host(HOST).is_err(),
        "the previous base is refused for the new association"
    );
    let new_host = "10.0.0.1:4001";
    h.add_host(new_host)?;
    h.run(h.now + Duration::from_secs(5))?;
    let allocates = from_base(&h, METHOD_ALLOCATE, new_host);
    assert!(
        allocates.iter().any(|m| m.contains(ATTR_MESSAGE_INTEGRITY)),
        "a new allocation from the new base"
    );
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 2, "{relayed:?}");
    assert!(
        relayed[1]
            .0
            .contains("192.0.2.20 50001 typ relay raddr 10.0.0.1 rport 4001"),
        "the new allocation's relayed address: {relayed:?}"
    );

    h.answer(offer)?;
    h.run(h.now + Duration::from_secs(1))?;
    assert!(
        deleted(&h),
        "the answer commits: the previous allocation is deleted"
    );
    Ok(())
}

/// W3C webrtc-pc "set the configuration": "Set the ICE Agent's ICE servers list to
/// iceServers. As defined in [RFC9429], if a new list of servers replaces the ICE Agent's
/// existing ICE servers list, no action will be taken until the next gathering phase." The
/// engine's TURN gathering allocates on the new server from the next ICE generation on;
/// nothing happens before that. The allocation on the server that left the list stays the
/// session's while the restart offer is not answered (RFC 9429 section 5.7: a rollback goes
/// back to the previous descriptions) and is deleted once the answer commits the restart
/// (RFC 8656 section 7.2: a Refresh with lifetime 0).
#[test]
fn turn_servers_set_by_set_configuration_are_allocated_on_from_the_next_gathering_phase()
-> Result<()> {
    let new_server = a("192.0.2.21:3478");
    let mut h = Harness::with(
        &format!("turn:{SERVER}"),
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build(),
        vec![a(SERVER), new_server],
    )?;
    h.add_host(HOST)?;
    h.run(h.now + Duration::from_secs(5))?;
    let to = |h: &Harness, method, server: SocketAddr| {
        h.server
            .requests_of(method)
            .into_iter()
            .filter(|(addr, _)| *addr == server)
            .count()
    };
    assert_eq!(to(&h, METHOD_ALLOCATE, a(SERVER)), 2);
    let refreshes_before = to(&h, METHOD_REFRESH, a(SERVER));

    h.pc.set_configuration(
        RTCConfigurationBuilder::new()
            .with_ice_servers(vec![RTCIceServer {
                urls: vec![format!("turn:{new_server}")],
                username: USER.to_owned(),
                credential: PASS.to_owned(),
            }])
            .build(),
    )?;
    h.run(h.now + Duration::from_secs(1))?;
    assert_eq!(
        to(&h, METHOD_ALLOCATE, new_server),
        0,
        "no action before the next gathering phase"
    );
    assert_eq!(to(&h, METHOD_REFRESH, a(SERVER)), refreshes_before);

    let released = |h: &Harness| {
        h.server
            .requests_of(METHOD_REFRESH)
            .iter()
            .filter(|(addr, _)| *addr == a(SERVER))
            .any(|(_, m)| {
                let mut lifetime = Lifetime::default();
                lifetime.get_from(m).is_ok() && lifetime.0 == Duration::ZERO
            })
    };
    h.pc.restart_ice();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer.clone())?;
    h.add_host(HOST)?;
    h.run(h.now + Duration::from_secs(5))?;
    assert_eq!(
        to(&h, METHOD_ALLOCATE, new_server),
        2,
        "the next phase allocates on the new server"
    );
    assert_eq!(
        to(&h, METHOD_ALLOCATE, a(SERVER)),
        2,
        "and not on the old one"
    );
    assert!(
        !released(&h),
        "the old allocation is kept while the restart offer is not answered"
    );
    h.answer(offer)?;
    h.run(h.now + Duration::from_secs(1))?;
    assert!(
        to(&h, METHOD_REFRESH, a(SERVER)) > refreshes_before && released(&h),
        "the answer commits: the old allocation is deleted"
    );
    assert!(
        h.relayed()
            .iter()
            .any(|(_, url, _)| url.as_deref() == Some("turn:192.0.2.21:3478?transport=udp")),
        "{:?}",
        h.relayed()
    );
    Ok(())
}

/// RFC 8489 section 9.2.3.2: "The client SHOULD cache the username, password, realm, and nonce
/// for subsequent communications with the server." A later allocation of the connection to the
/// same server with the same credentials (here the one a new DTLS association needs, from a
/// new base, RFC 8842 section 5.1) starts with the realm and nonce the first allocation was
/// granted with: one signed Allocate, one round trip, instead of the 401 exchange's two.
#[test]
fn a_later_allocation_to_the_same_server_reuses_the_realm_and_nonce() -> Result<()> {
    let mut h = Harness::new(&format!("turn:{SERVER}"))?;
    h.server.relay_per_base = true;
    h.add_host(HOST)?;
    h.run(h.now + Duration::from_secs(5))?;
    let allocates_from = |h: &Harness, base: &str| {
        h.server
            .requests
            .iter()
            .zip(&h.server.sources)
            .filter(|((_, m), from)| {
                m.typ.method == METHOD_ALLOCATE && m.typ.class == CLASS_REQUEST && **from == a(base)
            })
            .map(|((_, m), _)| m.clone())
            .collect::<Vec<Message>>()
    };
    let first = allocates_from(&h, HOST);
    assert_eq!(first.len(), 2, "the first allocation: the 401 exchange");
    assert!(!first[0].contains(ATTR_MESSAGE_INTEGRITY));

    h.pc.renew_dtls_association();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer)?;
    h.run(h.now + Duration::from_secs(1))?;
    let new_host = "10.0.0.1:4001";
    h.add_host(new_host)?;
    h.run(h.now + Duration::from_secs(5))?;
    let later = allocates_from(&h, new_host);
    assert_eq!(later.len(), 1, "one round trip: {later:?}");
    assert!(later[0].contains(ATTR_MESSAGE_INTEGRITY), "signed at once");
    let nonce = Nonce::get_from_as(&later[0], ATTR_NONCE)?;
    assert_eq!(nonce.to_string(), "nonce", "the cached nonce");
    let relayed = h.relayed();
    assert_eq!(relayed.len(), 2, "{relayed:?}");
    assert!(
        relayed[1]
            .0
            .contains("192.0.2.20 50001 typ relay raddr 10.0.0.1 rport 4001"),
        "{relayed:?}"
    );
    Ok(())
}
