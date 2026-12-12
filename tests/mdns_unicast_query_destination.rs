//! RFC 6762 section 5.5 through the peer connection: "When a Multicast DNS responder receives
//! a query via direct unicast, it SHOULD respond as it would for "QU" questions", and
//! responders "SHOULD check that the source address in the query packet matches the local
//! subnet for that link [...] and silently ignore the packet if not".
//!
//! The engine sees no IP header. A driver that reads a datagram's destination
//! (`IP_PKTINFO` / `IPV6_PKTINFO`) gives it with the datagram
//! (`RTCPeerConnection::handle_mdns_datagram`), and the link's subnets once
//! (`set_multicast_dns_on_link_subnets`); the default settings apply both. Sans-I/O: no
//! socket is opened.

use bytes::BytesMut;
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const HOST: &str = "10.0.0.1";
const GROUP: &str = "224.0.0.251:5353";

/// A connection in `QueryAndGather` with one host candidate on `HOST`, past its name's
/// announcements; the time it got there and the `.local` name of the candidate.
fn announced(
    now: Instant,
) -> Result<(RTCPeerConnection, Instant, String), Box<dyn std::error::Error>> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_setting_engine(
            SettingEngineBuilder::new()
                .mdns(|s| s.with_mode(rtci::ice::mdns::MulticastDnsMode::QueryAndGather))
                .build(),
        )
        .build(now)?;
    pc.create_data_channel("data", None)?;
    pc.add_local_candidate(RTCIceCandidateInit {
        candidate: format!("candidate:1 1 udp 2130706431 {HOST} 5000 typ host"),
        ..Default::default()
    })?;
    let offer = pc.create_offer(None)?;
    pc.set_local_description(now, offer)?;
    let sdp = pc.pending_local_description().expect("the offer").sdp;
    let name = sdp
        .lines()
        .find(|l| l.starts_with("a=candidate:"))
        .and_then(|l| l.split_whitespace().nth(4))
        .filter(|address| address.ends_with(".local"))
        .unwrap_or_else(|| panic!("the host candidate goes out under an mDNS name: {sdp}"))
        .to_owned();
    // Past the probes and the announcements.
    let mut at = now;
    while at < now + Duration::from_secs(5) {
        pc.handle_timeout(at)?;
        while pc.poll_write().is_some() {}
        while pc.poll_event().is_some() {}
        at = pc
            .poll_timeout()
            .map_or(at + Duration::from_millis(100), |t| {
                t.max(at + Duration::from_millis(1))
            })
            .min(at + Duration::from_millis(100));
    }
    while pc.poll_write().is_some() {}
    Ok((pc, at, name))
}

/// One QM question (class IN, no unicast-response bit) for `name`, ID 0.
fn query(name: &str) -> Vec<u8> {
    let mut query = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).unwrap());
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

/// The datagram as a driver of a wildcard-bound mDNS socket hands it over.
fn datagram(at: Instant, from: &str, query: &[u8]) -> TaggedBytesMut {
    TaggedBytesMut {
        now: at,
        transport: TransportContext {
            local_addr: "0.0.0.0:5353".parse().unwrap(),
            peer_addr: from.parse().unwrap(),
            transport_protocol: TransportProtocol::UDP,
            ecn: None,
        },
        message: BytesMut::from(query),
    }
}

/// The mDNS responses the connection writes now (source port 5353, the QR bit set).
fn responses(pc: &mut RTCPeerConnection) -> Vec<SocketAddr> {
    std::iter::from_fn(|| pc.poll_write())
        .filter(|w| {
            w.transport.local_addr.port() == 5353 && w.message.len() > 2 && w.message[2] & 0x80 != 0
        })
        .map(|w| w.transport.peer_addr)
        .collect()
}

#[test]
fn a_query_given_with_its_unicast_destination_is_answered_by_unicast()
-> Result<(), Box<dyn std::error::Error>> {
    let now = Instant::now();
    let own: IpAddr = HOST.parse()?;

    let (mut pc, at, name) = announced(now)?;
    pc.handle_mdns_datagram(datagram(at, "10.0.0.50:5353", &query(&name)), own)?;
    assert_eq!(
        responses(&mut pc),
        vec!["10.0.0.50:5353".parse::<SocketAddr>()?],
        "answered by unicast, to the asker"
    );

    // The same query given without its destination (`handle_read`) is taken to have arrived
    // on the group, and answered there: the destination decides, no setting.
    let (mut pc, at, name) = announced(now)?;
    pc.handle_read(datagram(at, "10.0.0.50:5353", &query(&name)))?;
    assert_eq!(responses(&mut pc), vec![GROUP.parse::<SocketAddr>()?]);
    Ok(())
}

#[test]
fn a_unicast_query_from_off_the_link_is_ignored() -> Result<(), Box<dyn std::error::Error>> {
    let now = Instant::now();
    let own: IpAddr = HOST.parse()?;

    // By the scope of the source, without subnets: a public address is off the link.
    let (mut pc, at, name) = announced(now)?;
    pc.handle_mdns_datagram(datagram(at, "203.0.113.5:5353", &query(&name)), own)?;
    pc.handle_timeout(at + Duration::from_millis(500))?;
    assert!(responses(&mut pc).is_empty(), "ignored");

    // By the link's subnets, which the driver gives: 10.0.0.0/24 leaves 10.9.9.9 off it.
    let (mut pc, at, name) = announced(now)?;
    pc.set_multicast_dns_on_link_subnets(vec![("10.0.0.0".parse()?, 24)]);
    pc.handle_mdns_datagram(datagram(at, "10.9.9.9:5353", &query(&name)), own)?;
    pc.handle_timeout(at + Duration::from_millis(500))?;
    assert!(
        responses(&mut pc).is_empty(),
        "10.9.9.9 is not on 10.0.0.0/24"
    );
    // An asker on it is answered (the precondition: the name is answered at all).
    let later = at + Duration::from_secs(1);
    pc.handle_mdns_datagram(datagram(later, "10.0.0.50:5353", &query(&name)), own)?;
    assert_eq!(
        responses(&mut pc),
        vec!["10.0.0.50:5353".parse::<SocketAddr>()?]
    );
    Ok(())
}

/// The class field of the last question of the first mDNS query the answerer of a data-channel
/// session sends for a remote `.local` candidate, with
/// `with_multicast_dns_unicast_response(unicast_response)`.
fn first_query_class(unicast_response: bool) -> Result<[u8; 2], Box<dyn std::error::Error>> {
    let now = Instant::now();
    let mut offerer = RTCPeerConnectionBuilder::new().build(now)?;
    offerer.create_data_channel("data", None)?;
    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(now, offer.clone())?;
    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_setting_engine(
            SettingEngineBuilder::new()
                .mdns(|s| s.with_unicast_response(unicast_response))
                .build(),
        )
        .build(now)?;
    answerer.set_remote_description(now, RTCSessionDescription::offer(offer.sdp)?)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer)?;
    answerer.add_remote_candidate(RTCIceCandidateInit {
        candidate:
            "candidate:1 1 udp 2130706431 61b445d2-6503-41ac-96ce-ee3edac00e9f.local 5000 typ host"
                .to_owned(),
        sdp_mid: Some("0".to_owned()),
        ..Default::default()
    })?;
    let mut at = now;
    while at < now + Duration::from_secs(1) {
        answerer.handle_timeout(at)?;
        while let Some(w) = answerer.poll_write() {
            if w.transport.peer_addr == GROUP.parse::<SocketAddr>()? && w.message.len() > 2 {
                assert_eq!(w.message[2] & 0x80, 0, "a query");
                let n = w.message.len();
                return Ok([w.message[n - 2], w.message[n - 1]]);
            }
        }
        while answerer.poll_event().is_some() {}
        at += Duration::from_millis(5);
    }
    panic!("no mDNS query for the .local candidate");
}

/// draft-ietf-mmusic-mdns-ice-candidates 3.2.1: "The ICE agent SHOULD set the unicast-response
/// bit of the corresponding mDNS query message" (RFC 6762 section 5.4: the top bit of the
/// question's class). With the setting the first query asks QU; by default (RFC 6762 section
/// 15.1: the socket may not be the first on port 5353, measured in rtci-mdns
/// `the_unicast_response_bit_costs_a_second_when_another_socket_holds_the_port`) it asks QM.
#[test]
fn with_the_setting_the_first_query_asks_for_a_unicast_response()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(first_query_class(true)?, [0x80, 0x01], "QU, class IN");
    assert_eq!(first_query_class(false)?, [0x00, 0x01], "QM, class IN");
    Ok(())
}
