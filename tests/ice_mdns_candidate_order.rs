//! draft-ietf-mmusic-mdns-ice-candidates section 3.1.2.2: "the ICE agent SHOULD provide its
//! mDNS candidates before its server-reflexive candidates" (the server-reflexive candidate
//! goes without its base address, and the peer must have the mDNS candidate first). With
//! `QueryAndGather` and a STUN server, the host candidate is surfaced under its `.local` name
//! before the server-reflexive one, however fast the server answers.

use rtci::ice::mdns::MulticastDnsMode;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::stun::message::{BINDING_REQUEST, BINDING_SUCCESS, Message, Setter};
use rtci::stun::xoraddr::XorMappedAddress;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HOST: &str = "192.168.77.20:50000";
const STUN_SERVER: &str = "192.0.2.10:3478";

#[test]
fn the_mdns_candidate_is_provided_before_the_server_reflexive_one() -> Result<()> {
    let start = Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(vec![RTCIceServer {
                    urls: vec![format!("stun:{STUN_SERVER}")],
                    ..Default::default()
                }])
                .build(),
        )
        .with_media_engine(media_engine)
        .with_setting_engine(
            SettingEngineBuilder::new()
                .mdns(|s| s.with_mode(MulticastDnsMode::QueryAndGather))
                .build(),
        )
        .build(start)?;
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    let offer = pc.create_offer(None)?;
    pc.set_local_description(start, offer)?;
    let host: SocketAddr = HOST.parse()?;
    pc.add_local_candidate(RTCIceCandidateInit {
        candidate: format!(
            "candidate:1 1 udp 2130706431 {} {} typ host",
            host.ip(),
            host.port()
        ),
        ..Default::default()
    })?;

    let server: SocketAddr = STUN_SERVER.parse()?;
    let mut now = start;
    let mut surfaced: Vec<String> = vec![];
    for _ in 0..400 {
        // The server answers every Binding request at once.
        while let Some(datagram) = pc.poll_write() {
            let mut request = Message::new();
            if datagram.transport.peer_addr != server
                || request.unmarshal_binary(&datagram.message).is_err()
                || request.typ != BINDING_REQUEST
            {
                continue;
            }
            let mut response = Message::new();
            let setters: Vec<Box<dyn Setter>> = vec![
                Box::new(request.transaction_id),
                Box::new(BINDING_SUCCESS),
                Box::new(XorMappedAddress {
                    ip: "203.0.113.5".parse()?,
                    port: 61000,
                }),
            ];
            response.build(&setters)?;
            pc.handle_read(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: datagram.transport.local_addr,
                    peer_addr: server,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: response.raw.as_slice().into(),
            })?;
        }
        while let Some(event) = pc.poll_event() {
            if let RTCPeerConnectionEvent::OnIceCandidateEvent(event) = event
                && let Some(candidate) = event.candidate.filter(|c| !c.end_of_candidates)
                && let Ok(init) = candidate.to_json()
            {
                surfaced.push(init.candidate);
            }
        }
        if surfaced.iter().any(|c| c.contains("typ srflx")) {
            break;
        }
        now += Duration::from_millis(10);
        pc.handle_timeout(now)?;
    }
    let host_at = surfaced
        .iter()
        .position(|c| c.contains("typ host") && c.contains(".local"))
        .ok_or_else(|| format!("an mDNS host candidate: {surfaced:?}"))?;
    let srflx_at = surfaced
        .iter()
        .position(|c| c.contains("typ srflx"))
        .ok_or_else(|| format!("a server-reflexive candidate: {surfaced:?}"))?;
    assert!(host_at < srflx_at, "mDNS first: {surfaced:?}");
    assert!(
        surfaced.iter().all(|c| !c.contains("192.168.77.20")),
        "the address is not exposed: {surfaced:?}"
    );

    // draft-ietf-mmusic-mdns-ice-candidates section 3.1.2.4: the local description carries the
    // candidates as they were given at gathering (the `.local` name, never the address), and so
    // does an offer made now.
    let local = pc.local_description().expect("the offer").sdp;
    let offer = pc.create_offer(None)?.sdp;
    for sdp in [&local, &offer] {
        for candidate in &surfaced {
            assert!(
                sdp.lines().any(|l| l
                    .strip_prefix("a=")
                    .is_some_and(|l| l.starts_with(candidate.as_str()))),
                "{candidate} in\n{sdp}"
            );
        }
        assert!(!sdp.contains("192.168.77.20"), "{sdp}");
    }
    Ok(())
}
