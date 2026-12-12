//! RFC 6762 section 8: "whenever a Multicast DNS responder starts up, wakes up from sleep,
//! receives an indication of a network interface 'Link Change' event, or has any other reason
//! to believe that its network connectivity may have changed in some relevant way, it MUST
//! perform the two startup steps" (probing, then announcing); section 10.2: the
//! announcements after a reconnection; section 10.3: the cache is flushed on a topology
//! change. The application, which owns the sockets, sees the network change and tells the
//! connection with `RTCPeerConnection::network_changed`: the names of its host candidates
//! are probed for and announced again on the mDNS group.

use rtci::ice::mdns::MulticastDnsMode;
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::sansio::Protocol;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MDNS_GROUP: &str = "224.0.0.251:5353";

/// The datagrams `pc` sends to the mDNS group from `*now` until `until`, its timers run.
fn mdns_sent(pc: &mut RTCPeerConnection, now: &mut Instant, until: Instant) -> Result<usize> {
    let group: SocketAddr = MDNS_GROUP.parse()?;
    let mut sent = 0;
    loop {
        while let Some(w) = pc.poll_write() {
            if w.transport.peer_addr == group {
                sent += 1;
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
            sent += 1;
        }
    }
    Ok(sent)
}

#[test]
fn a_network_change_probes_and_announces_the_names_again() -> Result<()> {
    let start = Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let mut pc = RTCPeerConnectionBuilder::new()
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
    pc.add_local_candidate(RTCIceCandidateInit {
        candidate: "candidate:1 1 udp 2130706431 192.168.77.20 50000 typ host".to_owned(),
        ..Default::default()
    })?;

    let mut now = start;
    let first = mdns_sent(&mut pc, &mut now, start + Duration::from_secs(10))?;
    assert!(first >= 2, "probed for and announced at start-up: {first}");
    let quiet = mdns_sent(&mut pc, &mut now, start + Duration::from_secs(20))?;
    assert_eq!(quiet, 0, "nothing more once announced");

    pc.network_changed();
    let again = mdns_sent(&mut pc, &mut now, start + Duration::from_secs(30))?;
    assert!(
        again >= first,
        "probed for and announced again after the change: {again} (at start-up {first})"
    );
    Ok(())
}
