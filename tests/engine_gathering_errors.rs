//! `icecandidateerror` for the STUN and TURN servers the engine gathers from itself (W3C
//! webrtc-pc 4.8.3: the event "is fired when an error occurs while gathering candidates",
//! with the server's URL, "the numeric STUN error code returned by the STUN or TURN server",
//! or 701 when "no host candidate can reach the server", once per server URL while
//! gathering). The engine raised nothing for its own gathering: a refused Allocate or an
//! unreachable server was only logged.
//!
//! The TURN server is the in-memory one of `common/turn_server.rs`; an unreachable server is
//! one whose datagrams are dropped. Time is virtual.
//!
//! A server error (500 to 599) is resent before it is reported (RFC 8489 section 6.3.4: the
//! client "MAY resend the request; clients that do so MUST limit the number of times they do
//! this. Unless a specific error code specifies a different value, the number of
//! retransmissions SHOULD be limited to 4"): four times by default, each a new transaction,
//! after 0.5, 1, 2 and 4 s; the `icecandidateerror` comes only after the last.

use anyhow::Result;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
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

const HOST: &str = "10.0.0.1:4000";
const SERVER: &str = "192.0.2.20:3478";
const STUN: &str = "192.0.2.30:3478";

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn peer(now: Instant, server: RTCIceServer) -> Result<RTCPeerConnection> {
    peer_with(now, server, None)
}

/// [`peer`], with `with_stun_server_error_resends(resends)` when given.
fn peer_with(
    now: Instant,
    server: RTCIceServer,
    resends: Option<u32>,
) -> Result<RTCPeerConnection> {
    common::install_crypto_provider();
    let mut setting_engine =
        SettingEngineBuilder::new().ice(|s| s.with_tcp_candidate_gathering(false));
    if let Some(resends) = resends {
        setting_engine = setting_engine.ice(|s| s.with_stun_server_error_resends(resends));
    }
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(vec![server])
                .build(),
        )
        .with_setting_engine(setting_engine.build())
        .build(now)?;
    pc.create_data_channel("errors", None)?;
    let offer = pc.create_offer(None)?;
    pc.set_local_description(now, offer.clone())?;
    let mut answerer = RTCPeerConnectionBuilder::new().build(now)?;
    answerer.set_remote_description(now, offer)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    pc.set_remote_description(now, answer)?;
    let host = a(HOST);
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
    let init: RTCIceCandidateInit = RTCIceCandidate::from(&candidate).to_json()?;
    pc.add_local_candidate(init)?;
    Ok(pc)
}

/// Runs `pc` with the server (`None`: every datagram is dropped) until `until`; returns the
/// events.
fn run(
    pc: &mut RTCPeerConnection,
    mut server: Option<&mut TurnServer>,
    mut now: Instant,
    until: Instant,
) -> Result<Vec<RTCPeerConnectionEvent>> {
    let mut events = vec![];
    loop {
        let mut moved = false;
        while let Some(w) = pc.poll_write() {
            moved = true;
            if let Some(s) = server.as_deref_mut()
                && s.addresses.contains(&w.transport.peer_addr)
            {
                s.client_sent(
                    now,
                    w.transport.local_addr,
                    w.transport.peer_addr,
                    &w.message,
                )?;
            }
        }
        if let Some(s) = server.as_deref_mut() {
            for (from, to, data) in std::mem::take(&mut s.out) {
                moved = true;
                let _ = pc.handle_read(TaggedBytesMut {
                    now,
                    transport: TransportContext {
                        local_addr: to,
                        peer_addr: from,
                        transport_protocol: TransportProtocol::UDP,
                        ecn: None,
                    },
                    message: data[..].into(),
                });
            }
        }
        while let Some(e) = pc.poll_event() {
            moved = true;
            events.push(e);
        }
        if moved {
            continue;
        }
        match pc.poll_timeout() {
            Some(t) if t <= until => {
                now = t.max(now + Duration::from_micros(1));
                pc.handle_timeout(now)?;
            }
            _ => return Ok(events),
        }
    }
}

fn errors(events: &[RTCPeerConnectionEvent]) -> Vec<(String, u16)> {
    events
        .iter()
        .filter_map(|e| match e {
            RTCPeerConnectionEvent::OnIceCandidateErrorEvent(err) => {
                Some((err.url.clone(), err.error_code))
            }
            _ => None,
        })
        .collect()
}

/// A TURN server that refuses the credentials (401 to the Allocate that carries them): an
/// `icecandidateerror` with the server's URL and 401, and `OnTurnRequestRejected` for the
/// Allocate.
#[test]
fn a_turn_server_refusing_the_credentials_raises_icecandidateerror_with_its_code() -> Result<()> {
    let now = Instant::now();
    let mut server = TurnServer::new(
        Auth::Static(vec![("someone-else".to_owned(), "p".to_owned())]),
        vec![a(SERVER)],
        a(SERVER).ip(),
        now,
    );
    let mut pc = peer(
        now,
        RTCIceServer {
            urls: vec![format!("turn:{SERVER}")],
            username: "u1".to_owned(),
            credential: "p1".to_owned(),
        },
    )?;
    let events = run(
        &mut pc,
        Some(&mut server),
        now,
        now + Duration::from_secs(10),
    )?;
    assert_eq!(
        errors(&events),
        vec![("turn:192.0.2.20:3478?transport=udp".to_owned(), 401)],
        "{events:?}"
    );
    assert!(events.iter().any(|e| matches!(
        e,
        RTCPeerConnectionEvent::OnTurnRequestRejected {
            method: "Allocate",
            error_code: 401,
            ..
        }
    )));
    Ok(())
}

/// A TURN server that never answers: 701, once.
#[test]
fn an_unreachable_turn_server_raises_icecandidateerror_701_once() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(
        now,
        RTCIceServer {
            urls: vec![format!("turn:{SERVER}")],
            username: "u1".to_owned(),
            credential: "p1".to_owned(),
        },
    )?;
    let events = run(&mut pc, None, now, now + Duration::from_secs(120))?;
    assert_eq!(
        errors(&events),
        vec![("turn:192.0.2.20:3478?transport=udp".to_owned(), 701)],
        "{events:?}"
    );
    Ok(())
}

/// A STUN server that never answers: 701, once, with its URL.
#[test]
fn an_unreachable_stun_server_raises_icecandidateerror_701_once() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(
        now,
        RTCIceServer {
            urls: vec![format!("stun:{STUN}")],
            ..Default::default()
        },
    )?;
    let events = run(&mut pc, None, now, now + Duration::from_secs(120))?;
    assert_eq!(
        errors(&events),
        vec![("stun:192.0.2.30:3478".to_owned(), 701)],
        "{events:?}"
    );
    Ok(())
}

/// The address the scripted STUN server reports.
const MAPPED: &str = "203.0.113.50:61000";

/// What the scripted STUN server saw and what the peer connection raised, each with its
/// virtual instant.
struct StunRun {
    /// The Binding requests that reached the server: when, and their transaction ids.
    requests: Vec<(Instant, [u8; 12])>,
    events: Vec<(Instant, RTCPeerConnectionEvent)>,
}

impl StunRun {
    fn errors(&self) -> Vec<(String, u16)> {
        let events: Vec<RTCPeerConnectionEvent> =
            self.events.iter().map(|(_, e)| e.clone()).collect();
        errors(&events)
    }

    /// The server-reflexive candidates signalled, as `a=candidate` values.
    fn srflx(&self) -> Vec<String> {
        self.events
            .iter()
            .filter_map(|(_, e)| match e {
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => ev.candidate.as_ref(),
                _ => None,
            })
            .filter_map(|c| c.to_json().ok())
            .map(|c| c.candidate)
            .filter(|c| c.contains("typ srflx"))
            .collect()
    }
}

/// Runs `pc` until `until` against a STUN server at [`STUN`] that answers its `n`-th Binding
/// request (0 for the first) with an error response of code `answer(n)`, or with a success
/// carrying [`MAPPED`] when that is `None`. Answers come at once.
fn run_stun(
    pc: &mut RTCPeerConnection,
    answer: impl Fn(usize) -> Option<u16>,
    mut now: Instant,
    until: Instant,
) -> Result<StunRun> {
    use rtci::stun::error_code::{ErrorCode, ErrorCodeAttribute};
    use rtci::stun::fingerprint::FINGERPRINT;
    use rtci::stun::message::{
        BINDING_REQUEST, CLASS_ERROR_RESPONSE, CLASS_SUCCESS_RESPONSE, METHOD_BINDING, Message,
        MessageType, Setter,
    };
    use rtci::stun::xoraddr::XorMappedAddress;
    let mut run = StunRun {
        requests: vec![],
        events: vec![],
    };
    loop {
        let mut moved = false;
        let mut replies = vec![];
        while let Some(w) = pc.poll_write() {
            moved = true;
            if w.transport.peer_addr != a(STUN) {
                continue;
            }
            let mut request = Message::new();
            request.unmarshal_binary(&w.message)?;
            assert_eq!(request.typ, BINDING_REQUEST);
            let n = run.requests.len();
            run.requests.push((now, request.transaction_id.0));
            let mut setters: Vec<Box<dyn Setter>> = vec![Box::new(request.transaction_id)];
            match answer(n) {
                Some(code) => {
                    setters.push(Box::new(MessageType::new(
                        METHOD_BINDING,
                        CLASS_ERROR_RESPONSE,
                    )));
                    setters.push(Box::new(ErrorCodeAttribute {
                        code: ErrorCode(code),
                        reason: b"Server Error".to_vec(),
                    }));
                }
                None => {
                    let mapped = a(MAPPED);
                    setters.push(Box::new(MessageType::new(
                        METHOD_BINDING,
                        CLASS_SUCCESS_RESPONSE,
                    )));
                    setters.push(Box::new(XorMappedAddress {
                        ip: mapped.ip(),
                        port: mapped.port(),
                    }));
                }
            }
            setters.push(Box::new(FINGERPRINT));
            let mut reply = Message::new();
            reply.build(&setters)?;
            replies.push((w.transport.local_addr, reply.raw));
        }
        for (local, reply) in replies {
            let _ = pc.handle_read(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: local,
                    peer_addr: a(STUN),
                    transport_protocol: TransportProtocol::UDP,
                    ecn: None,
                },
                message: reply[..].into(),
            });
        }
        while let Some(e) = pc.poll_event() {
            moved = true;
            run.events.push((now, e));
        }
        if moved {
            continue;
        }
        match pc.poll_timeout() {
            Some(t) if t <= until => {
                now = t.max(now + Duration::from_micros(1));
                pc.handle_timeout(now)?;
            }
            _ => return Ok(run),
        }
    }
}

fn stun_server() -> RTCIceServer {
    RTCIceServer {
        urls: vec![format!("stun:{STUN}")],
        ..Default::default()
    }
}

/// The waits between successive requests, in milliseconds.
fn gaps_ms(requests: &[(Instant, [u8; 12])]) -> Vec<u128> {
    requests
        .windows(2)
        .map(|w| w[1].0.duration_since(w[0].0).as_millis())
        .collect()
}

/// A STUN server that answers 500 four times and then the address: each answer is followed
/// by a new Binding request under a new transaction id, after 0.5, 1, 2 and 4 s; the
/// candidate is gathered and no `icecandidateerror` is raised. The run ends at 20 s: the
/// binding is learned at 7.5 s, and its first keepalive Binding request (RFC 8445 section
/// 5.1.1.4, every 15 s while ICE has not completed, and nothing completes it here) would follow
/// at 22.5 s.
#[test]
fn a_stun_server_error_is_resent_with_back_off_and_the_candidate_gathered() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(now, stun_server())?;
    let run = run_stun(
        &mut pc,
        |n| (n < 4).then_some(500),
        now,
        now + Duration::from_secs(20),
    )?;
    assert_eq!(run.requests.len(), 5, "the first request and four resends");
    let ids: std::collections::HashSet<[u8; 12]> = run.requests.iter().map(|r| r.1).collect();
    assert_eq!(ids.len(), 5, "each resend has a transaction id of its own");
    let gaps = gaps_ms(&run.requests);
    for (gap, expected) in gaps.iter().zip([500u128, 1000, 2000, 4000]) {
        assert!(
            (expected..expected + 50).contains(gap),
            "the resends back off as retransmissions do: {gaps:?}"
        );
    }
    assert_eq!(run.errors(), vec![], "nothing is reported");
    assert!(
        run.srflx().iter().any(|c| c.contains("203.0.113.50 61000")),
        "the server-reflexive candidate is gathered: {:?}",
        run.srflx()
    );
    Ok(())
}

/// A STUN server that answers 500 every time: five requests in all, then one
/// `icecandidateerror` with the server's code, raised after the last answer; nothing more is
/// sent.
#[test]
fn a_stun_server_answering_500_every_time_is_reported_after_four_resends() -> Result<()> {
    let now = Instant::now();
    let mut pc = peer(now, stun_server())?;
    let run = run_stun(&mut pc, |_| Some(500), now, now + Duration::from_secs(120))?;
    assert_eq!(run.requests.len(), 5, "at most four resends");
    assert_eq!(run.errors(), vec![("stun:192.0.2.30:3478".to_owned(), 500)]);
    let reported = run
        .events
        .iter()
        .find(|(_, e)| matches!(e, RTCPeerConnectionEvent::OnIceCandidateErrorEvent(_)))
        .map(|(t, _)| *t)
        .unwrap();
    assert!(
        reported >= run.requests[4].0,
        "the error comes after the last resend was answered"
    );
    assert!(run.srflx().is_empty());
    Ok(())
}

/// With `with_stun_server_error_resends(0)` the first 500 is reported and nothing is resent;
/// a 4xx is never resent.
#[test]
fn without_resends_or_on_a_4xx_the_first_error_is_reported() -> Result<()> {
    for (resends, code) in [(Some(0), 500u16), (None, 403)] {
        let now = Instant::now();
        let mut pc = peer_with(now, stun_server(), resends)?;
        let run = run_stun(&mut pc, |_| Some(code), now, now + Duration::from_secs(60))?;
        assert_eq!(run.requests.len(), 1, "{resends:?} {code}");
        assert_eq!(
            run.errors(),
            vec![("stun:192.0.2.30:3478".to_owned(), code)]
        );
    }
    Ok(())
}

fn turn_server_url() -> RTCIceServer {
    RTCIceServer {
        urls: vec![format!("turn:{SERVER}")],
        username: "u1".to_owned(),
        credential: "p1".to_owned(),
    }
}

fn server_errors(server: &TurnServer) -> usize {
    server.rejections.iter().filter(|r| r.1 == 500).count()
}

/// The authenticated Allocate answered with 500 twice: resent, the third answer is the
/// allocation, and nothing is reported.
#[test]
fn a_turn_allocate_answered_500_is_resent_and_allocates() -> Result<()> {
    let now = Instant::now();
    let mut server = TurnServer::new(
        Auth::Static(vec![("u1".to_owned(), "p1".to_owned())]),
        vec![a(SERVER)],
        a(SERVER).ip(),
        now,
    );
    server.server_errors_next = 2;
    let mut pc = peer(now, turn_server_url())?;
    let events = run(
        &mut pc,
        Some(&mut server),
        now,
        now + Duration::from_secs(10),
    )?;
    assert_eq!(server_errors(&server), 2, "the server answered 500 twice");
    assert_eq!(errors(&events), vec![], "{events:?}");
    assert_eq!(server.allocations.len(), 1, "the third Allocate allocated");
    Ok(())
}

/// The authenticated Allocate answered with 500 every time: four resends, then one
/// `icecandidateerror` with 500.
#[test]
fn a_turn_allocate_answered_500_every_time_is_reported_after_four_resends() -> Result<()> {
    let now = Instant::now();
    let mut server = TurnServer::new(
        Auth::Static(vec![("u1".to_owned(), "p1".to_owned())]),
        vec![a(SERVER)],
        a(SERVER).ip(),
        now,
    );
    server.server_errors_next = 5;
    let mut pc = peer(now, turn_server_url())?;
    let events = run(
        &mut pc,
        Some(&mut server),
        now,
        now + Duration::from_secs(10),
    )?;
    assert_eq!(server_errors(&server), 5, "the request and four resends");
    assert_eq!(
        errors(&events),
        vec![("turn:192.0.2.20:3478?transport=udp".to_owned(), 500)],
        "{events:?}"
    );
    Ok(())
}
