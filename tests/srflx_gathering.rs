//! Server-reflexive candidates gathered by the engine (RFC 8445 section 5.1.1.2; RFC 8489
//! sections 6.2.1 and 6.2.2; RFC 6544 section 5.2; RFC 8305 section 3): the application adds a
//! host candidate, the engine asks the configured STUN server for the address a NAT gave it,
//! over UDP through `poll_write` / `handle_read`, over TCP through the stream interface, and
//! announces what the server reports. The server here is the test, answering by hand.

use anyhow::Result;
use bytes::BytesMut;
use rtci::peer_connection::configuration::setting_engine::{SettingEngine, SettingEngineBuilder};
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::srflx::ReflexiveGathering;
use rtci::peer_connection::state::RTCIceGatheringState;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol;
use rtci::shared::stream::{StreamCommand, StreamEvent};
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::message::{BINDING_REQUEST, BINDING_SUCCESS, Message, Setter};
use rtci::stun::xoraddr::XorMappedAddress;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const HOST: &str = "10.0.0.1:4000";
const MAPPED: &str = "203.0.113.5:61000";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

struct Harness {
    pc: RTCPeerConnection,
    now: Instant,
    sent: Vec<(Instant, TaggedBytesMut)>,
    events: Vec<RTCPeerConnectionEvent>,
    commands: Vec<StreamCommand>,
    transmits: Vec<rtci::shared::stream::StreamTransmit>,
    /// Whether the harness serves the stream interface (the engine's TCP).
    serve_streams: bool,
}

impl Harness {
    fn new(urls: &[&str], settings: SettingEngine) -> Result<Self> {
        let now = Instant::now();
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(
                RTCConfigurationBuilder::new()
                    .with_ice_servers(vec![RTCIceServer {
                        urls: urls.iter().map(|u| u.to_string()).collect(),
                        ..Default::default()
                    }])
                    .build(),
            )
            .with_setting_engine(settings)
            .build(now)?;
        pc.create_data_channel("srflx", None)?;
        let offer = pc.create_offer(None)?;
        pc.set_local_description(now, offer)?;
        Ok(Self {
            pc,
            now,
            sent: vec![],
            events: vec![],
            commands: vec![],
            transmits: vec![],
            serve_streams: false,
        })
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
        self.pump();
        Ok(())
    }

    fn end_of_candidates(&mut self) -> Result<()> {
        self.pc
            .add_local_candidate(RTCIceCandidateInit::default())?;
        self.pump();
        Ok(())
    }

    fn pump(&mut self) {
        loop {
            let mut any = false;
            while let Some(w) = self.pc.poll_write() {
                self.sent.push((self.now, w));
                any = true;
            }
            while self.serve_streams
                && let Some(c) = self.pc.poll_stream_command()
            {
                self.commands.push(c);
                any = true;
            }
            while self.serve_streams
                && let Some(t) = self.pc.poll_stream_transmit()
            {
                self.transmits.push(t);
                any = true;
            }
            while let Some(e) = self.pc.poll_event() {
                self.events.push(e);
                any = true;
            }
            if !any {
                break;
            }
        }
    }

    /// Runs the timers up to `until`.
    fn advance_to(&mut self, until: Instant) {
        loop {
            self.pump();
            match self.pc.poll_timeout() {
                Some(t) if t <= until => {
                    self.now = t.max(self.now);
                    self.pc.handle_timeout(self.now).unwrap();
                }
                _ => break,
            }
        }
        self.now = until;
        self.pc.handle_timeout(self.now).unwrap();
        self.pump();
    }

    /// Binding requests sent to `server`, with when they left and from where.
    fn requests_to(&self, server: SocketAddr) -> Vec<(Instant, SocketAddr, Message)> {
        self.sent
            .iter()
            .filter(|(_, w)| w.transport.peer_addr == server)
            .filter_map(|(t, w)| {
                let mut m = Message::new();
                m.unmarshal_binary(&w.message).ok()?;
                (m.typ == BINDING_REQUEST).then_some((*t, w.transport.local_addr, m))
            })
            .collect()
    }

    fn candidates(&self) -> Vec<RTCIceCandidateInit> {
        self.events
            .iter()
            .filter_map(|e| match e {
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => ev.candidate.as_ref(),
                _ => None,
            })
            .filter(|c| !c.end_of_candidates)
            .filter_map(|c| c.to_json().ok())
            .collect()
    }

    fn srflx(&self) -> Vec<RTCIceCandidateInit> {
        self.candidates()
            .into_iter()
            .filter(|c| c.candidate.contains("typ srflx"))
            .collect()
    }

    fn gathering_complete(&self) -> bool {
        self.pc.ice_gathering_state() == RTCIceGatheringState::Complete
    }

    /// The server answers `request` from `server` to `local`, reporting `mapped`.
    fn answer(&mut self, request: &Message, server: SocketAddr, local: SocketAddr, mapped: &str) {
        let response = success(request, a(mapped));
        self.pc
            .handle_read(TaggedBytesMut {
                now: self.now,
                transport: TransportContext {
                    local_addr: local,
                    peer_addr: server,
                    transport_protocol: TransportProtocol::UDP,
                    ecn: None,
                },
                message: BytesMut::from(&response[..]),
            })
            .unwrap();
        self.pump();
    }
}

fn success(request: &Message, mapped: SocketAddr) -> Vec<u8> {
    let mut response = Message::new();
    let setters: Vec<Box<dyn Setter>> = vec![
        Box::new(request.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(XorMappedAddress {
            ip: mapped.ip(),
            port: mapped.port(),
        }),
    ];
    response.build(&setters).unwrap();
    response.raw
}

/// RFC 8445 section 5.1.1.2: the engine sends a Binding request from the host candidate's
/// address to the server and announces the mapped address it reports as a server-reflexive
/// candidate whose related address is the host candidate (RFC 8839 section 5.1), with the
/// server's URL; the end of gathering waits for it.
#[test]
fn a_binding_request_from_the_host_candidate_yields_a_server_reflexive_candidate() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    h.add_host(HOST)?;
    h.end_of_candidates()?;
    let requests = h.requests_to(server);
    assert_eq!(requests.len(), 1, "one Binding request at once");
    assert_eq!(requests[0].1, a(HOST), "from the host candidate's address");
    assert!(
        !h.gathering_complete(),
        "the end of gathering waits for the server's answer"
    );
    let request = requests[0].2.clone();
    h.answer(&request, server, a(HOST), MAPPED);
    let srflx = h.srflx();
    assert_eq!(srflx.len(), 1, "{srflx:?}");
    assert!(
        srflx[0].candidate.contains(" udp ")
            && srflx[0]
                .candidate
                .contains("203.0.113.5 61000 typ srflx raddr 10.0.0.1 rport 4000"),
        "{}",
        srflx[0].candidate
    );
    assert!(h.gathering_complete(), "every probe answered");
    let url = h.events.iter().find_map(|e| match e {
        RTCPeerConnectionEvent::OnIceCandidateEvent(ev)
            if ev
                .candidate
                .as_ref()
                .is_some_and(|c| c.to_json().is_ok_and(|i| i.candidate.contains("srflx"))) =>
        {
            ev.url.clone()
        }
        _ => None,
    });
    assert_eq!(url.as_deref(), Some("stun:192.0.2.10:3478"));
    Ok(())
}

/// RFC 8445 section 5.1.2.1: "If there are multiple candidates for a particular component
/// for a particular data stream that have the same type, the local preference MUST be unique
/// for each one" (section 5.1.2: each candidate's priority unique). Two host candidates, one
/// STUN server: the two server-reflexive candidates the engine gathers from them are ranked by
/// the agent, so their priorities differ, and the first keeps local preference 65535 (srflx
/// type preference 100: priority 100 x 2^24 + 65535 x 2^8 + 255).
#[test]
fn server_reflexive_candidates_of_two_bases_have_unique_priorities() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let (host1, host2) = (a("10.0.0.1:4000"), a("10.0.0.2:4000"));
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    let t0 = h.now;
    h.add_host("10.0.0.1:4000")?;
    h.add_host("10.0.0.2:4000")?;
    h.end_of_candidates()?;
    h.advance_to(t0 + Duration::from_millis(100));
    let requests = h.requests_to(server);
    assert_eq!(requests.len(), 2, "one Binding request from each base");
    for (_, local, request) in requests {
        let mapped = if local == host1 {
            "203.0.113.5:61000"
        } else {
            assert_eq!(local, host2);
            "203.0.113.6:61001"
        };
        h.answer(&request, server, local, mapped);
    }
    let priorities: Vec<u32> = h
        .srflx()
        .iter()
        .map(|c| {
            c.candidate
                .split_whitespace()
                .nth(3)
                .and_then(|p| p.parse().ok())
                .unwrap()
        })
        .collect();
    assert_eq!(priorities.len(), 2, "{:?}", h.srflx());
    assert_ne!(priorities[0], priorities[1], "{:?}", h.srflx());
    assert!(
        priorities.contains(&((100 << 24) + (65535 << 8) + 255)),
        "the first keeps 65535: {priorities:?}"
    );
    Ok(())
}

/// RFC 8445 section 5.1.1.4: "For server-reflexive candidates learned through a Binding
/// request, the bindings MUST be kept alive by additional Binding requests to the server",
/// until ICE has completed. With no peer yet (ICE has not completed), the engine sends a
/// Binding request from the base to the server that answered every 15 s (Tr); an answer
/// keeps the binding and announces nothing more.
#[test]
fn a_server_reflexive_binding_is_kept_alive_with_binding_requests() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    let t0 = h.now;
    h.add_host(HOST)?;
    h.end_of_candidates()?;
    let request = h.requests_to(server)[0].2.clone();
    h.answer(&request, server, a(HOST), MAPPED);
    assert_eq!(h.srflx().len(), 1);
    assert!(h.gathering_complete());

    h.advance_to(t0 + Duration::from_millis(14_900));
    assert_eq!(h.requests_to(server).len(), 1, "nothing before Tr");
    h.advance_to(t0 + Duration::from_millis(15_100));
    let requests = h.requests_to(server);
    assert_eq!(requests.len(), 2, "a keepalive Binding request at 15 s");
    assert_eq!(requests[1].1, a(HOST), "from the candidate's base");
    assert_ne!(
        requests[1].2.transaction_id, requests[0].2.transaction_id,
        "a new transaction"
    );
    let keepalive = requests[1].2.clone();
    h.answer(&keepalive, server, a(HOST), MAPPED);
    assert_eq!(h.srflx().len(), 1, "the answer announces nothing");

    h.advance_to(t0 + Duration::from_millis(30_100));
    assert_eq!(h.requests_to(server).len(), 3, "and again 15 s later");
    Ok(())
}

/// RFC 8489 section 6.2.1: over UDP an unanswered request is sent again at RTO, 2 RTO, 4
/// RTO ... (RTO 500 ms, Rc 7 sends) and the transaction fails Rm x RTO (16 x 500 ms) after
/// the last: 39.5 s. Gathering then ends without the candidate.
#[test]
fn an_unanswered_request_is_retransmitted_and_gathering_ends_when_it_fails() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    let t0 = h.now;
    h.add_host(HOST)?;
    h.end_of_candidates()?;
    h.advance_to(t0 + Duration::from_millis(39_400));
    let at: Vec<u128> = h
        .requests_to(server)
        .iter()
        .map(|(t, _, _)| t.duration_since(t0).as_millis())
        .collect();
    assert_eq!(at, vec![0, 500, 1500, 3500, 7500, 15500, 31500]);
    assert!(!h.gathering_complete(), "still waiting before 39.5 s");
    h.advance_to(t0 + Duration::from_millis(39_600));
    assert!(h.gathering_complete(), "the transaction failed at 39.5 s");
    assert!(h.srflx().is_empty());
    Ok(())
}

/// RFC 8445 section 14.3: "During the ICE gathering phase, ICE agents SHOULD calculate the
/// RTO value using the following formula: RTO = MAX (500ms, Ta * (Num-Of-Cands))". Twelve STUN
/// servers, one host candidate: twelve server-reflexive candidates on their way, so the RTO is
/// 12 x 50 = 600 ms, and the first request is sent again 600 ms after it left, not 500.
#[test]
fn the_gathering_rto_grows_with_the_candidates_gathered() -> Result<()> {
    let urls: Vec<String> = (10..22).map(|i| format!("stun:192.0.2.{i}:3478")).collect();
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    let mut h = Harness::new(&urls, SettingEngine::default())?;
    let t0 = h.now;
    h.add_host(HOST)?;
    h.advance_to(t0 + Duration::from_millis(700));
    let at: Vec<u128> = h
        .requests_to(a("192.0.2.10:3478"))
        .iter()
        .map(|(t, _, _)| t.duration_since(t0).as_millis())
        .collect();
    assert_eq!(at, vec![0, 600], "RTO = 12 x Ta");
    Ok(())
}

/// RFC 8445 section 5.1.1.2: gathering transactions start no faster than one per Ta (50 ms):
/// two servers, the second request leaves 50 ms after the first.
#[test]
fn transactions_to_two_servers_start_one_ta_apart() -> Result<()> {
    let mut h = Harness::new(
        &["stun:192.0.2.10:3478", "stun:192.0.2.11:3478"],
        SettingEngine::default(),
    )?;
    let t0 = h.now;
    h.add_host(HOST)?;
    assert_eq!(h.requests_to(a("192.0.2.10:3478")).len(), 1);
    assert!(h.requests_to(a("192.0.2.11:3478")).is_empty(), "held by Ta");
    h.advance_to(t0 + Duration::from_millis(49));
    assert!(h.requests_to(a("192.0.2.11:3478")).is_empty());
    h.advance_to(t0 + Duration::from_millis(50));
    let second = h.requests_to(a("192.0.2.11:3478"));
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].0.duration_since(t0), Duration::from_millis(50));
    Ok(())
}

/// The setting: with `ReflexiveGathering::Application` the engine asks no server; with the
/// default, a base the application adds a server-reflexive candidate for itself is left to
/// it (its own transaction is not repeated).
#[test]
fn an_application_that_gathers_itself_keeps_doing_so() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut off = Harness::new(
        &["stun:192.0.2.10:3478"],
        SettingEngineBuilder::new()
            .ice(|s| s.with_server_reflexive_gathering(ReflexiveGathering::Application))
            .build(),
    )?;
    off.add_host(HOST)?;
    off.end_of_candidates()?;
    assert!(off.requests_to(server).is_empty());
    assert!(off.gathering_complete(), "nothing to wait for");

    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    let t0 = h.now;
    h.add_host(HOST)?;
    assert_eq!(h.requests_to(server).len(), 1);
    h.pc.add_local_candidate(RTCIceCandidateInit {
        candidate:
            "candidate:2 1 udp 1694498815 203.0.113.5 61000 typ srflx raddr 10.0.0.1 rport 4000"
                .to_owned(),
        ..Default::default()
    })?;
    h.end_of_candidates()?;
    assert!(
        h.gathering_complete(),
        "the engine's probe for that base ended"
    );
    h.advance_to(t0 + Duration::from_secs(5));
    assert_eq!(h.requests_to(server).len(), 1, "no retransmission");
    Ok(())
}

/// A server address equal to the base (no NAT between them) is not a candidate (RFC 8445
/// section 5.1.3: redundant), and a response to a request the engine did not send is left to
/// ICE.
#[test]
fn a_mapped_address_equal_to_the_base_is_not_announced() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    h.add_host(HOST)?;
    h.end_of_candidates()?;
    let request = h.requests_to(server)[0].2.clone();
    h.answer(&request, server, a(HOST), HOST);
    assert!(h.srflx().is_empty());
    assert!(h.gathering_complete());
    Ok(())
}

/// RFC 6544 section 5.2 with RFC 8489 section 6.2.2: from the engine's passive ICE-TCP
/// candidate the engine connects to the server from the listener's own port (Appendix B,
/// `reuse_address`), sends one Binding request over the stream (STUN's own framing), announces
/// the mapped address as a server-reflexive passive candidate and its address on port 9 as a
/// server-reflexive active one, and keeps the connection open: the NAT binding the address
/// stands for lives as long as the connection (closed once ICE has completed, or on close).
#[test]
fn a_binding_request_over_tcp_from_the_passive_listener_yields_tcp_candidates() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(
        &["stun:192.0.2.10:3478"],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_simultaneous_open(false))
            .build(),
    )?;
    h.serve_streams = true;
    h.add_host(HOST)?;
    let listener = h
        .commands
        .iter()
        .find_map(|c| match c {
            StreamCommand::Listen { listener, .. } => Some(*listener),
            _ => None,
        })
        .expect("the passive listener");
    let bound = a("10.0.0.1:7000");
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Listening {
            listener,
            local: bound,
        },
    )?;
    h.pump();
    // The UDP probe went first; the TCP one is one Ta later.
    h.advance_to(h.now + Duration::from_millis(50));
    let (id, reuse) = h
        .commands
        .iter()
        .find_map(|c| match c {
            StreamCommand::Connect {
                id,
                local,
                remote,
                reuse_address,
            } if *local == bound && *remote == server => Some((*id, *reuse_address)),
            _ => None,
        })
        .expect("a connection from the listener's port to the server");
    assert!(reuse, "beside the listener: SO_REUSEADDR");
    h.pc.handle_stream_event(h.now, StreamEvent::Connected { id, local: bound })?;
    h.pump();
    let wire: Vec<u8> = h
        .transmits
        .iter()
        .filter(|t| t.id == id)
        .flat_map(|t| t.data.clone())
        .collect();
    let mut request = Message::new();
    request.unmarshal_binary(&wire)?;
    assert_eq!(request.typ, BINDING_REQUEST, "unframed STUN over TCP");
    h.pc.handle_stream_read(h.now, id, &success(&request, a("203.0.113.5:62000")))?;
    h.pump();
    let tcp: Vec<String> = h
        .srflx()
        .into_iter()
        .map(|c| c.candidate)
        .filter(|c| c.contains(" tcp "))
        .collect();
    assert!(
        tcp.iter()
            .any(|c| c
                .contains("203.0.113.5 62000 typ srflx raddr 10.0.0.1 rport 7000 tcptype passive")),
        "{tcp:?}"
    );
    assert!(
        tcp.iter()
            .any(|c| c.contains("203.0.113.5 9 typ srflx raddr 10.0.0.1 rport 9 tcptype active")),
        "{tcp:?}"
    );
    let closed = |h: &Harness| {
        h.commands.iter().any(|c| {
            matches!(c, StreamCommand::Close { id: closed } | StreamCommand::Reset { id: closed }
                if *closed == id)
        })
    };
    assert!(
        !closed(&h),
        "RFC 8489 section 6.2.2: open while the mapped address may be used"
    );
    h.pc.close()?;
    h.pump();
    assert!(closed(&h), "closed with the peer connection");
    Ok(())
}

/// Serves the TCP probe of a `stun:` server named `stun.rtc.test` up to its first
/// connection: the listener bound at 10.0.0.1:7000, the name resolved to `servers` (the UDP
/// probe's query too), one Ta passed. Returns the listener's address.
fn tcp_probe_started(h: &mut Harness, servers: &[SocketAddr]) -> Result<SocketAddr> {
    h.serve_streams = true;
    h.add_host(HOST)?;
    let listener = h
        .commands
        .iter()
        .find_map(|c| match c {
            StreamCommand::Listen { listener, .. } => Some(*listener),
            _ => None,
        })
        .expect("the passive listener");
    let bound = a("10.0.0.1:7000");
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Listening {
            listener,
            local: bound,
        },
    )?;
    h.pump();
    let queries: Vec<u64> = h
        .commands
        .iter()
        .filter_map(|c| match c {
            StreamCommand::Resolve { query, .. } => Some(*query),
            _ => None,
        })
        .collect();
    assert_eq!(
        queries.len(),
        2,
        "the UDP and the TCP probe each resolve the name"
    );
    for query in queries {
        h.pc.handle_stream_event(
            h.now,
            StreamEvent::Resolved {
                query,
                addresses: servers.to_vec(),
            },
        )?;
    }
    h.pump();
    h.advance_to(h.now + Duration::from_millis(50));
    Ok(bound)
}

/// The connections the engine asked for from `bound` to `server`, in order.
fn connects(
    h: &Harness,
    bound: SocketAddr,
    server: SocketAddr,
) -> Vec<rtci::shared::stream::StreamId> {
    h.commands
        .iter()
        .filter_map(|c| match c {
            StreamCommand::Connect {
                id, local, remote, ..
            } if *local == bound && *remote == server => Some(*id),
            _ => None,
        })
        .collect()
}

/// RFC 8489 section 6.2.2 on a failed connection: a Binding connection that cannot be
/// established, or ends before its answer, fails that address; the server's next address is
/// tried at once, without waiting out Happy Eyeballs' Connection Attempt Delay (250 ms).
#[test]
fn a_failed_binding_connection_moves_on_to_the_servers_next_address() -> Result<()> {
    let (first, second) = (a("192.0.2.10:3478"), a("192.0.2.11:3478"));
    let mut h = Harness::new(
        &["stun:stun.rtc.test:3478"],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_simultaneous_open(false))
            .build(),
    )?;
    let bound = tcp_probe_started(&mut h, &[first, second])?;
    let ids = connects(&h, bound, first);
    assert_eq!(ids.len(), 1, "the first address first");
    h.advance_to(h.now + Duration::from_millis(100));
    assert!(
        connects(&h, bound, second).is_empty(),
        "the second waits its turn"
    );
    h.pc.handle_stream_event(h.now, StreamEvent::ConnectFailed { id: ids[0] })?;
    h.pump();
    let next = connects(&h, bound, second);
    assert_eq!(next.len(), 1, "the failure starts the next address at once");

    // That one connects but ends before its answer: no candidate, and gathering ends.
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Connected {
            id: next[0],
            local: bound,
        },
    )?;
    h.pump();
    h.pc.handle_stream_event(h.now, StreamEvent::Closed { id: next[0] })?;
    h.pump();
    assert!(
        h.srflx().iter().all(|c| !c.candidate.contains(" tcp ")),
        "no TCP candidate without an answer"
    );
    assert!(
        connects(&h, bound, first).len() == 1 && connects(&h, bound, second).len() == 1,
        "each address is tried once"
    );
    Ok(())
}

/// RFC 8489 section 6.2.2: "if a transaction fails because an idle TCP connection doesn't
/// work anymore, the client SHOULD send a RST and try to open a new TCP connection". A
/// connection that carries the request but brings no answer within Ti (39.5 s) is reset and
/// a new one opened to the same server; when that fails too, the probe has failed.
#[test]
fn a_binding_connection_that_brings_no_answer_is_reset_and_opened_again() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(
        &["stun:stun.rtc.test:3478"],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_simultaneous_open(false))
            .build(),
    )?;
    let bound = tcp_probe_started(&mut h, &[server])?;
    let first = connects(&h, bound, server);
    assert_eq!(first.len(), 1);
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Connected {
            id: first[0],
            local: bound,
        },
    )?;
    h.pump();
    let t = h.now;
    h.advance_to(t + Duration::from_millis(39_400));
    assert_eq!(connects(&h, bound, server).len(), 1, "waiting for Ti");
    h.advance_to(t + Duration::from_millis(39_600));
    assert!(
        h.commands
            .iter()
            .any(|c| matches!(c, StreamCommand::Reset { id } if *id == first[0])),
        "the connection is reset (RST), not closed"
    );
    let again = connects(&h, bound, server);
    assert_eq!(again.len(), 2, "a new connection to the same server");
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Connected {
            id: again[1],
            local: bound,
        },
    )?;
    h.pump();
    h.advance_to(h.now + Duration::from_millis(39_600));
    assert_eq!(
        connects(&h, bound, server).len(),
        2,
        "one new connection only"
    );
    h.end_of_candidates()?;
    assert!(h.gathering_complete(), "the probe has failed");
    Ok(())
}

/// RFC 8445 section 9 with mt-8's ICE restart: the new generation's server-reflexive
/// candidate comes from a new Binding transaction, not from the address the previous
/// generation learned (the path that made the restart necessary may have a new mapping).
#[test]
fn an_ice_restart_asks_the_server_again() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    h.add_host(HOST)?;
    let request = h.requests_to(server)[0].2.clone();
    h.answer(&request, server, a(HOST), MAPPED);
    assert_eq!(h.srflx().len(), 1);

    h.pc.restart_ice();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer)?;
    h.pump();
    let before = h.srflx().len();
    h.add_host(HOST)?;
    // New transactions start one Ta after the last (RFC 8445 section 5.1.1.2).
    h.advance_to(h.now + Duration::from_millis(50));
    let requests = h.requests_to(server);
    assert_eq!(
        requests.len(),
        2,
        "a new Binding request for the new generation"
    );
    assert_eq!(
        h.srflx().len(),
        before,
        "the old mapped address is not announced again before the server answers"
    );
    h.answer(&requests[1].2.clone(), server, a(HOST), "203.0.113.5:61002");
    let srflx = h.srflx();
    assert!(
        srflx[before..]
            .iter()
            .any(|c| c.candidate.contains("203.0.113.5 61002 typ srflx")),
        "{srflx:?}"
    );
    Ok(())
}

/// The engine's own candidate and the application's: an application that gathers itself,
/// on a base the engine asked about first, adds the same server-reflexive candidate the
/// engine has already announced; it is announced once.
#[test]
fn the_applications_copy_of_the_engines_candidate_is_not_announced_twice() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    h.add_host(HOST)?;
    let request = h.requests_to(server)[0].2.clone();
    h.answer(&request, server, a(HOST), MAPPED);
    h.pc.add_local_candidate(RTCIceCandidateInit {
        candidate:
            "candidate:2 1 udp 1694498815 203.0.113.5 61000 typ srflx raddr 10.0.0.1 rport 4000"
                .to_owned(),
        ..Default::default()
    })?;
    h.end_of_candidates()?;
    assert_eq!(h.srflx().len(), 1, "{:?}", h.srflx());
    assert!(h.gathering_complete());
    Ok(())
}

/// RFC 8305 section 3 for a server's name (RFC 8656 3.9-1): resolved through the driver; an
/// AAAA answer starts the race at once, without waiting for the A answer.
#[test]
fn a_names_aaaa_answer_starts_the_binding_request_at_once() -> Result<()> {
    let mut h = Harness::new(&["stun:stun.example.org:3478"], SettingEngine::default())?;
    h.serve_streams = true;
    h.add_host("[2001:db8::1]:4000")?;
    let query = h
        .commands
        .iter()
        .find_map(|c| match c {
            StreamCommand::Resolve { query, host, port } => {
                assert_eq!((host.as_str(), *port), ("stun.example.org", 3478));
                Some(*query)
            }
            _ => None,
        })
        .expect("the name goes to the driver");
    let v6 = a("[2001:db8::10]:3478");
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::ResolvedFamily {
            query,
            ipv6: true,
            addresses: vec![v6],
        },
    )?;
    h.pump();
    assert_eq!(h.requests_to(v6).len(), 1, "no wait for the A answer");
    Ok(())
}

/// RFC 8305 section 3: an A answer that comes first waits the Resolution Delay (50 ms) for
/// the AAAA answer before the race starts on it.
#[test]
fn a_names_a_answer_first_waits_the_resolution_delay() -> Result<()> {
    let mut h = Harness::new(&["stun:stun.example.org:3478"], SettingEngine::default())?;
    h.serve_streams = true;
    let t0 = h.now;
    h.add_host(HOST)?;
    let query = h
        .commands
        .iter()
        .find_map(|c| match c {
            StreamCommand::Resolve { query, .. } => Some(*query),
            _ => None,
        })
        .expect("the name goes to the driver");
    let v4 = a("192.0.2.10:3478");
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::ResolvedFamily {
            query,
            ipv6: false,
            addresses: vec![v4],
        },
    )?;
    h.pump();
    assert!(h.requests_to(v4).is_empty(), "held for the AAAA answer");
    h.advance_to(t0 + Duration::from_millis(49));
    assert!(h.requests_to(v4).is_empty());
    h.advance_to(t0 + Duration::from_millis(50));
    assert_eq!(h.requests_to(v4).len(), 1, "the Resolution Delay is over");
    Ok(())
}

/// RFC 8445 section 5.1.1.2 (backwards compatibility with RFC 5389 servers) and RFC 8489
/// section 5: a server of RFC 3489 answers with MAPPED-ADDRESS, not XOR-MAPPED-ADDRESS; the
/// engine takes that address.
#[test]
fn a_mapped_address_answer_of_an_old_server_is_taken() -> Result<()> {
    use rtci::stun::addr::MappedAddress;
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    h.add_host(HOST)?;
    let request = h.requests_to(server)[0].2.clone();
    let mut response = Message::new();
    let setters: Vec<Box<dyn Setter>> = vec![
        Box::new(request.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(MappedAddress {
            ip: a(MAPPED).ip(),
            port: a(MAPPED).port(),
        }),
    ];
    response.build(&setters)?;
    h.pc.handle_read(TaggedBytesMut {
        now: h.now,
        transport: TransportContext {
            local_addr: a(HOST),
            peer_addr: server,
            transport_protocol: TransportProtocol::UDP,
            ecn: None,
        },
        message: BytesMut::from(&response.raw[..]),
    })?;
    h.pump();
    let srflx = h.srflx();
    assert_eq!(srflx.len(), 1);
    assert!(srflx[0].candidate.contains("203.0.113.5 61000 typ srflx"));
    Ok(())
}

/// W3C webrtc-pc "set the configuration": "Set the ICE Agent's ICE servers list to
/// iceServers. As defined in [RFC9429], if a new list of servers replaces the ICE Agent's
/// existing ICE servers list, no action will be taken until the next gathering phase." The
/// engine's STUN gathering takes the new server from the next ICE generation on: a host
/// candidate added in the current generation still asks the old server, the restart's
/// generation asks the new one and no longer the old one.
#[test]
fn servers_set_by_set_configuration_are_asked_from_the_next_gathering_phase() -> Result<()> {
    let old = a("192.0.2.10:3478");
    let new = a("192.0.2.11:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    h.add_host(HOST)?;
    let request = h.requests_to(old)[0].2.clone();
    h.answer(&request, old, a(HOST), MAPPED);

    h.pc.set_configuration(
        RTCConfigurationBuilder::new()
            .with_ice_servers(vec![RTCIceServer {
                urls: vec!["stun:192.0.2.11:3478".to_owned()],
                ..Default::default()
            }])
            .build(),
    )?;
    // The current gathering phase keeps its list.
    h.add_host("10.0.0.2:4002")?;
    h.advance_to(h.now + Duration::from_millis(100));
    assert!(
        h.requests_to(new).is_empty(),
        "no action before the next phase"
    );
    assert_eq!(
        h.requests_to(old)
            .iter()
            .filter(|(_, from, _)| *from == a("10.0.0.2:4002"))
            .count(),
        1,
        "the current phase still asks the old server"
    );

    h.pc.restart_ice();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer)?;
    h.pump();
    let old_before = h.requests_to(old).len();
    h.add_host(HOST)?;
    h.advance_to(h.now + Duration::from_millis(100));
    let asked = h.requests_to(new);
    assert_eq!(asked.len(), 1, "the new phase asks the new server");
    assert_eq!(asked[0].1, a(HOST));
    assert_eq!(
        h.requests_to(old).len(),
        old_before,
        "and no longer the old one"
    );
    h.answer(&asked[0].2.clone(), new, a(HOST), "203.0.113.5:61003");
    assert!(
        h.srflx()
            .iter()
            .any(|c| c.candidate.contains("203.0.113.5 61003 typ srflx")),
        "{:?}",
        h.srflx()
    );
    Ok(())
}

/// Answers every name the engine asked the driver for with `addresses`, once each.
fn resolve_all(
    h: &mut Harness,
    answered: &mut std::collections::HashSet<u64>,
    addresses: &[SocketAddr],
) -> Result<()> {
    let queries: Vec<u64> = h
        .commands
        .iter()
        .filter_map(|c| match c {
            StreamCommand::Resolve { query, .. } => Some(*query),
            _ => None,
        })
        .filter(|q| !answered.contains(q))
        .collect();
    assert!(!queries.is_empty(), "the engine resolves the name");
    for query in queries {
        answered.insert(query);
        h.pc.handle_stream_event(
            h.now,
            StreamEvent::Resolved {
                query,
                addresses: addresses.to_vec(),
            },
        )?;
    }
    h.pump();
    Ok(())
}

/// The server of the first Binding request sent from `base` after the first `since` writes.
fn first_server_from(h: &Harness, since: usize, base: SocketAddr) -> Option<SocketAddr> {
    h.sent[since..].iter().find_map(|(_, w)| {
        let mut m = Message::new();
        (w.transport.local_addr == base
            && m.unmarshal_binary(&w.message).is_ok()
            && m.typ == BINDING_REQUEST)
            .then_some(w.transport.peer_addr)
    })
}

/// Answers the last Binding request sent from `base` to `server`.
fn answer_last(h: &mut Harness, base: SocketAddr, server: SocketAddr, mapped: &str) {
    let request = h
        .requests_to(server)
        .into_iter()
        .rev()
        .find(|(_, local, _)| *local == base)
        .map(|(_, _, m)| m)
        .expect("a request from the base");
    h.answer(&request, server, base, mapped);
}

/// A new ICE generation whose gathering starts from `hosts` again.
fn restart_with(h: &mut Harness, hosts: &[&str]) -> Result<()> {
    h.pc.restart_ice();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer)?;
    h.pump();
    for host in hosts {
        h.add_host(host)?;
    }
    Ok(())
}

/// The STUN server's two addresses: the first never answers, the second does.
const SILENT: &str = "192.0.2.10:3478";
const ANSWERS: &str = "192.0.2.11:3478";

/// A name that resolves to `SILENT` then `ANSWERS`, asked from `HOST`: `SILENT` first (the
/// resolver's order), `ANSWERS` 250 ms later (RFC 8305 section 5), which answers.
fn learn_the_answering_address(
    extra_hosts: &[&str],
) -> Result<(Harness, std::collections::HashSet<u64>)> {
    let mut h = Harness::new(
        &["stun:stun.rtc.test:3478"],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build(),
    )?;
    h.serve_streams = true;
    let mut answered = std::collections::HashSet::new();
    h.add_host(HOST)?;
    for host in extra_hosts {
        h.add_host(host)?;
    }
    resolve_all(&mut h, &mut answered, &[a(SILENT), a(ANSWERS)])?;
    h.advance_to(h.now + Duration::from_millis(50));
    assert_eq!(
        first_server_from(&h, 0, a(HOST)),
        Some(a(SILENT)),
        "nothing known yet: the resolver's order"
    );
    Ok((h, answered))
}

/// RFC 8305 section 4: "If the client is stateful and has a history of expected round-trip
/// times (RTTs) for the routes to access each address, it SHOULD add a Destination Address
/// Selection rule ... that prefers addresses with lower RTTs. If the client keeps track of
/// which addresses it used in the past, it SHOULD add another Destination Address Selection
/// rule ..., which prefers used addresses over unused ones." The STUN server's first address
/// never answered, its second did: the next ICE generation's Binding request goes to the
/// second first.
#[test]
fn an_address_that_answered_is_tried_first_by_the_next_generation() -> Result<()> {
    let (mut h, mut answered) = learn_the_answering_address(&[])?;
    h.advance_to(h.now + Duration::from_millis(300));
    answer_last(&mut h, a(HOST), a(ANSWERS), MAPPED);
    assert_eq!(h.srflx().len(), 1, "{:?}", h.srflx());

    let mark = h.sent.len();
    restart_with(&mut h, &[HOST])?;
    resolve_all(&mut h, &mut answered, &[a(SILENT), a(ANSWERS)])?;
    h.advance_to(h.now + Duration::from_millis(100));
    assert_eq!(
        first_server_from(&h, mark, a(HOST)),
        Some(a(ANSWERS)),
        "the address that answered goes first"
    );
    Ok(())
}

/// RFC 8305 section 4: "This historical data MUST NOT be used across different network
/// interfaces". Two interfaces ask the same two addresses: from `HOST` only the second
/// answers (the first after the Connection Attempt Delay), from the other interface the first
/// answers at once. In the next ICE generation each interface goes by its own history: `HOST`
/// starts with the second address, the other with the first.
#[test]
fn the_address_history_of_one_interface_is_not_used_by_another() -> Result<()> {
    const OTHER: &str = "10.0.1.1:4000";
    let (mut h, mut answered) = learn_the_answering_address(&[OTHER])?;
    h.advance_to(h.now + Duration::from_millis(50));
    assert_eq!(
        first_server_from(&h, 0, a(OTHER)),
        Some(a(SILENT)),
        "the other interface starts with the first address too"
    );
    answer_last(&mut h, a(OTHER), a(SILENT), "203.0.113.5:61001");
    h.advance_to(h.now + Duration::from_millis(300));
    answer_last(&mut h, a(HOST), a(ANSWERS), MAPPED);
    assert_eq!(h.srflx().len(), 2, "{:?}", h.srflx());

    let mark = h.sent.len();
    restart_with(&mut h, &[HOST, OTHER])?;
    resolve_all(&mut h, &mut answered, &[a(SILENT), a(ANSWERS)])?;
    h.advance_to(h.now + Duration::from_millis(150));
    assert_eq!(
        first_server_from(&h, mark, a(HOST)),
        Some(a(ANSWERS)),
        "HOST goes by its own history"
    );
    assert_eq!(
        first_server_from(&h, mark, a(OTHER)),
        Some(a(SILENT)),
        "the other interface goes by its own history, not HOST's"
    );
    Ok(())
}

/// RFC 8305 section 4: the history "SHOULD be flushed whenever a device changes the network to
/// which it is attached". After the second address answered, the application gives a host
/// candidate of an interface not seen before: the history is gone, and the next generation
/// starts with the resolver's order again.
#[test]
fn a_new_interface_flushes_the_address_history() -> Result<()> {
    let (mut h, mut answered) = learn_the_answering_address(&[])?;
    h.advance_to(h.now + Duration::from_millis(300));
    answer_last(&mut h, a(HOST), a(ANSWERS), MAPPED);
    h.add_host("10.0.2.1:4000")?;

    let mark = h.sent.len();
    restart_with(&mut h, &[HOST])?;
    resolve_all(&mut h, &mut answered, &[a(SILENT), a(ANSWERS)])?;
    h.advance_to(h.now + Duration::from_millis(100));
    assert_eq!(
        first_server_from(&h, mark, a(HOST)),
        Some(a(SILENT)),
        "the history was flushed"
    );
    Ok(())
}

/// The query the engine sent for the NAT64 prefix (RFC 7050: `ipv4only.arpa`), if any.
fn nat64_query(h: &Harness) -> Option<u64> {
    h.commands.iter().find_map(|c| match c {
        StreamCommand::Resolve { query, host, .. } if host == "ipv4only.arpa" => Some(*query),
        _ => None,
    })
}

const HOST6: &str = "[2001:db8::1]:4000";
/// 192.0.2.10 under the well-known prefix 64:ff9b::/96 (RFC 6052).
const SYNTHESIZED: &str = "[64:ff9b::c000:20a]:3478";

fn nat64_harness() -> Result<Harness> {
    let mut h = Harness::new(
        &["stun:192.0.2.10:3478"],
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .build(),
    )?;
    h.serve_streams = true;
    Ok(h)
}

/// RFC 8445 section 5.1.1.2: "IPv6-only agents SHOULD also utilize IPv6 prefix discovery
/// [RFC7050] to discover the IPv6 prefix used by NAT64 (if any) and generate server-reflexive
/// candidates for each IPv6-only interface, accordingly. The NAT64 server-reflexive candidates
/// are prioritized like IPv4 server-reflexive candidates." RFC 8305 section 7.1: for an IPv4
/// address literal "the device queries the network for the NAT64 prefix ... and then
/// synthesizes an appropriate IPv6 address". An IPv6-only host and a STUN server given by
/// IPv4 address: the engine asks for the AAAA records of ipv4only.arpa (gathering waits), takes
/// the prefix from the synthesized well-known address, sends the Binding request from the IPv6
/// base to the synthesized address, and announces the IPv4 mapped address as a
/// server-reflexive candidate of that base.
#[test]
fn an_ipv6_only_host_reaches_an_ipv4_stun_server_through_nat64() -> Result<()> {
    let mut h = nat64_harness()?;
    h.add_host(HOST6)?;
    let query = nat64_query(&h).expect("the NAT64 prefix is asked for");
    h.end_of_candidates()?;
    assert!(!h.gathering_complete(), "gathering waits for the prefix");
    assert!(h.requests_to(a("192.0.2.10:3478")).is_empty());
    h.pc.handle_stream_event(
        h.now,
        StreamEvent::Resolved {
            query,
            addresses: vec![a("[64:ff9b::c000:aa]:0"), a("[64:ff9b::c000:ab]:0")],
        },
    )?;
    h.pump();
    h.advance_to(h.now + Duration::from_millis(50));
    let requests = h.requests_to(a(SYNTHESIZED));
    assert_eq!(
        requests.len(),
        1,
        "a Binding request to the synthesized address"
    );
    assert_eq!(requests[0].1, a(HOST6), "from the IPv6 base");
    let request = requests[0].2.clone();
    h.answer(&request, a(SYNTHESIZED), a(HOST6), MAPPED);
    let srflx = h.srflx();
    assert!(
        srflx.iter().any(|c| c
            .candidate
            .contains("203.0.113.5 61000 typ srflx raddr 2001:db8::1 rport 4000")),
        "{srflx:?}"
    );
    assert!(h.gathering_complete());
    Ok(())
}

/// RFC 8305 section 7: the NAT64 features "SHOULD only be enabled when the host detects one of
/// these networks": with an IPv4 host candidate the prefix is not asked for, and the server
/// is reached over IPv4. And an unanswered prefix query is given up (2 s): the probe goes on
/// with the IPv4 address alone, which an IPv6 base cannot reach, and gathering ends.
#[test]
fn nat64_is_used_on_an_ipv6_only_host_only_and_an_unanswered_query_is_given_up() -> Result<()> {
    let mut h = nat64_harness()?;
    h.add_host(HOST)?;
    h.add_host(HOST6)?;
    assert!(nat64_query(&h).is_none(), "a host with IPv4 asks nothing");
    h.advance_to(h.now + Duration::from_millis(100));
    assert_eq!(h.requests_to(a("192.0.2.10:3478")).len(), 1, "over IPv4");

    let mut h = nat64_harness()?;
    h.add_host(HOST6)?;
    assert!(nat64_query(&h).is_some());
    h.end_of_candidates()?;
    h.advance_to(h.now + Duration::from_millis(1_900));
    assert!(!h.gathering_complete(), "still waiting");
    h.advance_to(h.now + Duration::from_millis(300));
    assert!(h.requests_to(a(SYNTHESIZED)).is_empty());
    assert!(h.gathering_complete(), "given up; gathering ends");
    Ok(())
}

/// W3C webrtc-pc 5.6 and RFC 9429 section 5.2.2 with the engine's own gathering: the end of
/// gathering waits for the STUN server's answer, and then comes as the specification orders
/// it. Until the answer: no end-of-candidates event, the state not "complete", no
/// `a=end-of-candidates` in the local description. After it: the server-reflexive candidate,
/// an icecandidate event "with an empty string" candidate and the generation's ufrag, the
/// gatherer's and the connection's state "complete", an event with a null candidate, and
/// `a=end-of-candidates` in the local description: the pending one, and (a second run, the
/// offer answered) the current one.
#[test]
fn the_end_of_gathering_waits_for_the_server_and_is_announced_in_order() -> Result<()> {
    use rtci::peer_connection::sdp::RTCSessionDescription;
    let server = a("192.0.2.10:3478");
    for answered in [false, true] {
        let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
        if answered {
            let mut peer = RTCPeerConnectionBuilder::new().build(h.now)?;
            peer.set_remote_description(h.now, h.pc.local_description().expect("the offer"))?;
            let answer = peer.create_answer(None)?;
            peer.set_local_description(h.now, answer.clone())?;
            h.pc.set_remote_description(h.now, RTCSessionDescription::answer(answer.sdp)?)?;
            assert!(h.pc.pending_local_description().is_none());
        }
        let local = |h: &Harness| -> String {
            if answered {
                h.pc.current_local_description().expect("current").sdp
            } else {
                h.pc.pending_local_description().expect("pending").sdp
            }
        };
        let ufrag = local(&h)
            .lines()
            .find_map(|l| l.strip_prefix("a=ice-ufrag:"))
            .map(str::to_owned)
            .expect("a ufrag");
        h.add_host(HOST)?;
        h.end_of_candidates()?;
        let label = |e: &RTCPeerConnectionEvent| -> Option<String> {
            Some(match e {
                RTCPeerConnectionEvent::OnIceCandidateEvent(e) => match &e.candidate {
                    Some(c) if c.end_of_candidates => format!(
                        "end:{}:{}",
                        c.to_json().ok()?.candidate.is_empty(),
                        c.username_fragment.as_deref() == Some(ufrag.as_str())
                    ),
                    Some(c) if c.to_json().ok()?.candidate.contains("typ srflx") => {
                        "srflx".to_owned()
                    }
                    Some(_) => "candidate".to_owned(),
                    None => "null".to_owned(),
                },
                RTCPeerConnectionEvent::OnIceGathererStateChange(s) => format!("gatherer:{s}"),
                RTCPeerConnectionEvent::OnIceGatheringStateChangeEvent(s) => {
                    format!("gathering:{s}")
                }
                _ => return None,
            })
        };
        let before: Vec<String> = h.events.iter().filter_map(&label).collect();
        assert!(
            before
                .iter()
                .all(|l| !l.starts_with("end") && !l.ends_with("complete") && l != "null"),
            "answered {answered}: {before:?}"
        );
        assert_ne!(h.pc.ice_gathering_state(), RTCIceGatheringState::Complete);
        assert!(!local(&h).contains("a=end-of-candidates"), "{}", local(&h));

        let seen = h.events.len();
        let request = h.requests_to(server)[0].2.clone();
        h.answer(&request, server, a(HOST), MAPPED);
        let after: Vec<String> = h.events[seen..].iter().filter_map(&label).collect();
        assert_eq!(
            after,
            [
                "srflx",
                "end:true:true",
                "gatherer:complete",
                "gathering:complete",
                "null"
            ],
            "answered {answered}"
        );
        assert_eq!(h.pc.ice_gathering_state(), RTCIceGatheringState::Complete);
        let sdp = local(&h);
        assert!(sdp.contains("a=end-of-candidates"), "{sdp}");
        assert!(sdp.contains("typ srflx"), "{sdp}");
    }
    Ok(())
}

/// RFC 9429 section 5.7: "Any resources or candidates that were allocated by the abandoned
/// local description are discarded". After a completed exchange (its server-reflexive
/// candidate found), a restart offer asks the server again; the offer is rolled back while the
/// request is on its way. The request is not sent again, and the server's late answer (the
/// NAT mapped the base anew) is announced for no generation: the restored session's local
/// description keeps its own candidate and gains none.
#[test]
fn a_rolled_back_restart_offer_announces_nothing_its_server_answers() -> Result<()> {
    let server = a("192.0.2.10:3478");
    let mut h = Harness::new(&["stun:192.0.2.10:3478"], SettingEngine::default())?;
    let mut peer = RTCPeerConnectionBuilder::new().build(h.now)?;
    let offer = h.pc.local_description().expect("the offer");
    peer.set_remote_description(h.now, offer)?;
    let answer = peer.create_answer(None)?;
    peer.set_local_description(h.now, answer.clone())?;
    h.pc.set_remote_description(h.now, answer)?;
    h.pump();
    h.add_host(HOST)?;
    let request = h.requests_to(server)[0].2.clone();
    h.answer(&request, server, a(HOST), MAPPED);
    assert_eq!(
        h.srflx().len(),
        1,
        "precondition: the first generation's candidate"
    );

    h.pc.restart_ice();
    let offer = h.pc.create_offer(None)?;
    h.pc.set_local_description(h.now, offer)?;
    h.add_host(HOST)?;
    h.advance_to(h.now + Duration::from_millis(50));
    let requests = h.requests_to(server);
    assert_eq!(
        requests.len(),
        2,
        "precondition: the restart asks the server again"
    );

    h.pc.set_local_description(h.now, RTCSessionDescription::rollback(None)?)?;
    h.pump();
    let announced = h.srflx().len();
    let late = success(&requests[1].2, a("203.0.113.5:61002"));
    let _ = h.pc.handle_read(TaggedBytesMut {
        now: h.now,
        transport: TransportContext {
            local_addr: a(HOST),
            peer_addr: server,
            transport_protocol: TransportProtocol::UDP,
            ecn: None,
        },
        message: BytesMut::from(&late[..]),
    });
    h.advance_to(h.now + Duration::from_secs(2));
    assert_eq!(
        h.requests_to(server).len(),
        2,
        "the abandoned generation's request is not sent again"
    );
    assert_eq!(h.srflx().len(), announced, "{:?}", h.srflx());
    let local =
        h.pc.local_description()
            .expect("the current description")
            .sdp;
    assert!(
        local.contains("203.0.113.5 61000 typ srflx") && !local.contains("61002"),
        "{local}"
    );
    Ok(())
}
