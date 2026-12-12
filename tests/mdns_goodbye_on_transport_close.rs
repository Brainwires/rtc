//! RFC 6762 section 10.1: "In the case where a host knows that certain resource record data is
//! about to become invalid ... the host SHOULD send an unsolicited Multicast DNS response
//! packet ... with the TTL set to zero". A transport an answer closes (its sections bundled
//! with another transport's) takes its ICE agent and its mDNS names with it: the names are
//! not answered for any more, so their goodbyes go out on the group.

use rtci::ice::mdns::MulticastDnsMode;
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::sansio::Protocol;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MDNS_GROUP: &str = "224.0.0.251:5353";

/// The TTL of the first record named `name` in the DNS message `datagram`: the name written
/// in full (labels, no compression), then type, class and the 32-bit TTL.
fn ttl_of(datagram: &[u8], name: &str) -> Option<u32> {
    let mut encoded = vec![];
    for label in name.trim_end_matches('.').split('.') {
        encoded.push(u8::try_from(label.len()).ok()?);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    let at = datagram
        .windows(encoded.len())
        .position(|w| w.eq_ignore_ascii_case(&encoded))?;
    let ttl = datagram.get(at + encoded.len() + 4..at + encoded.len() + 8)?;
    Some(u32::from_be_bytes(ttl.try_into().ok()?))
}

/// What `pc` sends to the mDNS group until `until`, its timers run.
fn group_datagrams(
    pc: &mut RTCPeerConnection,
    now: &mut Instant,
    until: Instant,
) -> Result<Vec<Vec<u8>>> {
    let group: SocketAddr = MDNS_GROUP.parse()?;
    let mut sent = vec![];
    loop {
        while let Some(w) = pc.poll_write() {
            if w.transport.peer_addr == group {
                sent.push(w.message.to_vec());
            }
        }
        while pc.poll_event().is_some() {}
        match pc.poll_timeout() {
            Some(t) if t <= until => {
                *now = t.max(*now + Duration::from_micros(1));
                pc.handle_timeout(*now)?;
            }
            _ => break,
        }
    }
    *now = until;
    pc.handle_timeout(*now)?;
    while let Some(w) = pc.poll_write() {
        if w.transport.peer_addr == group {
            sent.push(w.message.to_vec());
        }
    }
    Ok(sent)
}

fn engine() -> Result<MediaEngine> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    Ok(media_engine)
}

#[test]
fn the_names_of_a_transport_an_answer_closes_say_goodbye() -> Result<()> {
    let start = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(engine()?)
        .with_setting_engine(
            SettingEngineBuilder::new()
                .mdns(|s| s.with_mode(MulticastDnsMode::QueryAndGather))
                .build(),
        )
        .build(start)?;
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    pc.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let offer = pc.create_offer(None)?;
    pc.set_local_description(start, offer)?;
    // `balanced`: the audio and the video section each have a transport (RFC 9429 5.2.1).
    let sections = pc.ice_transport_sections();
    assert_eq!(sections.len(), 2, "{sections:?}");
    for (k, (mid, index)) in sections.iter().enumerate() {
        pc.add_local_candidate(RTCIceCandidateInit {
            candidate: format!(
                "candidate:{k} 1 udp 2130706431 192.168.77.{} {} typ host",
                20 + k,
                50000 + 2 * k
            ),
            sdp_mid: Some(mid.clone()),
            sdp_mline_index: Some(*index),
            ..Default::default()
        })?;
    }
    // The video transport's name, as its candidate went out.
    let video_mid = sections[1].0.clone();
    let mut name = None;
    while let Some(event) = pc.poll_event() {
        if let RTCPeerConnectionEvent::OnIceCandidateEvent(event) = event
            && let Some(candidate) = event.candidate.filter(|c| !c.end_of_candidates)
            && candidate.sdp_mid.as_deref() == Some(video_mid.as_str())
            && candidate.address.ends_with(".local")
        {
            name = Some(candidate.address.clone());
        }
    }
    let name = name.ok_or("the video transport's mDNS candidate")?;

    let mut now = start;
    let announced = group_datagrams(&mut pc, &mut now, start + Duration::from_secs(10))?;
    assert!(
        announced
            .iter()
            .any(|d| ttl_of(d, &name).is_some_and(|ttl| ttl > 0)),
        "{name} announced"
    );
    assert!(
        group_datagrams(&mut pc, &mut now, start + Duration::from_secs(20))?.is_empty(),
        "quiet once announced"
    );

    // A peer that bundles everything: the video section moves to the audio transport, and
    // the video transport is closed.
    let mut answerer = RTCPeerConnectionBuilder::new()
        .with_media_engine(engine()?)
        .build(now)?;
    answerer.set_remote_description(now, pc.local_description().ok_or("the offer")?)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    pc.set_remote_description(now, RTCSessionDescription::answer(answer.sdp)?)?;
    assert_eq!(pc.ice_transport_sections().len(), 1, "one transport left");

    let until = now + Duration::from_secs(1);
    let after = group_datagrams(&mut pc, &mut now, until)?;
    assert!(
        after.iter().any(|d| ttl_of(d, &name) == Some(0)),
        "a goodbye (TTL 0) for {name}: {} datagrams",
        after.len()
    );
    Ok(())
}
