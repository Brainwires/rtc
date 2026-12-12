//! ECN (RFC 3168) and L4S (RFC 9331) on RTP media, with RFC 8888 congestion control feedback.
//!
//! The engine is sans-I/O, so the application's socket layer carries the IP header's ECN
//! codepoint in `TransportContext::ecn`: it names the codepoint each received datagram arrived
//! with, and the engine names the codepoint each datagram to send is to carry. With ECN on
//! (`CongestionSettings::with_ecn`), `ack ccfb` and `a=ecn-capable-rtp` negotiated (RFC 6679
//! section 6.1), RTP media goes out ECT(1)
//! once ECN is initiated (RFC 8888 section 7, RFC 6679 section 7.2.1: a few probes first,
//! every packet once the feedback shows they arrive marked; marking stops when the path
//! clears it or drops marked packets, section 7.4) and nothing else is marked; the receiver counts ECT(1) / CE receptions, reports each packet's
//! marking back in RFC 8888 feedback, and the sender turns the reports into remote-inbound
//! statistics (marks, losses, recoveries, bleached ECT(1)).
//!
//! Two `rtci` peers on a simulated network that can mark CE, bleach ECT(1), delay and drop
//! packets; virtual time, no sockets.

mod jsep_common;

use anyhow::{Result, bail};
use bytes::{Bytes, BytesMut};
use rtci::interceptor::{EcnFailure, EcnInitiation, Registry};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    configure_congestion_control_feedback, configure_nack, configure_rtcp_reports,
};
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_RTX, MIME_TYPE_VP8, MediaEngine,
};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol;
use rtci::shared::{EcnCodepoint, TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::statistics::StatsSelector;
use rtci::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use serde_json::Value;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const CONNECT_WITHIN: Duration = Duration::from_secs(10);
const VP8_PT: u8 = 96;
const RTX_PT: u8 = 97;
/// RTP packets the sender writes, one per 20 ms of virtual time.
const PACKETS: u16 = 100;
const FIRST_SEQ: u16 = 7000;

fn codec(mime_type: &str, sdp_fmtp_line: &str) -> RTCRtpCodec {
    RTCRtpCodec {
        mime_type: mime_type.to_owned(),
        clock_rate: 90000,
        channels: 0,
        sdp_fmtp_line: sdp_fmtp_line.to_owned(),
        rtcp_feedback: vec![],
    }
}

/// How a peer is configured.
#[derive(Clone, Copy)]
struct Setup {
    /// `CongestionSettings::with_ecn`.
    ecn: bool,
    /// `configure_congestion_control_feedback` (`ack ccfb` and the RFC 8888 recorder).
    ccfb: bool,
    /// `configure_nack` (NACK + RTX repair).
    nack: bool,
    /// `CongestionSettings::with_ecn_initiation(EcnInitiation::LeapOfFaith)`.
    leap_of_faith: bool,
    /// `CongestionSettings::with_ecn_without_signalling(true)`.
    unsignalled: bool,
}

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    connected: bool,
    states: Vec<RTCPeerConnectionState>,
    /// `OnEcnFailure` events: (SSRC, failure).
    ecn_failures: Vec<(u32, EcnFailure)>,
}

impl Peer {
    fn new(addr: &str, setup: Setup) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: codec(MIME_TYPE_VP8, ""),
                payload_type: VP8_PT,
            },
            RtpCodecKind::Video,
        )?;
        media_engine.register_codec(
            RTCRtpCodecParameters {
                rtp_codec: codec(MIME_TYPE_RTX, &format!("apt={VP8_PT}")),
                payload_type: RTX_PT,
            },
            RtpCodecKind::Video,
        )?;
        let mut registry = configure_rtcp_reports(Registry::new());
        if setup.nack {
            registry = configure_nack(registry, &mut media_engine);
        }
        if setup.ccfb {
            registry = configure_congestion_control_feedback(registry, &mut media_engine);
        }
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .congestion(|s| {
                        s.with_ecn(setup.ecn)
                            .with_ecn_without_signalling(setup.unsignalled)
                            .with_ecn_initiation(if setup.leap_of_faith {
                                EcnInitiation::LeapOfFaith
                            } else {
                                EcnInitiation::RtpAndRtcp
                            })
                    })
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(Instant::now())?;
        Ok(Self {
            pc,
            addr: addr.parse()?,
            connected: false,
            states: Vec::new(),
            ecn_failures: Vec::new(),
        })
    }

    fn candidate(&self) -> Result<RTCIceCandidateInit> {
        let candidate = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: self.addr.ip().to_string(),
                port: self.addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        Ok(RTCIceCandidate::from(&candidate).to_json()?)
    }
}

/// The SSRC and sequence number of an SRTP packet on the wire (its RTP header is in the clear),
/// or `None` for anything else (RTCP, DTLS, STUN).
fn wire_rtp(datagram: &[u8]) -> Option<(u32, u16)> {
    if datagram.len() < 12 || datagram[0] >> 6 != 2 || (192..=223).contains(&datagram[1]) {
        return None;
    }
    let seq = u16::from_be_bytes([datagram[2], datagram[3]]);
    let ssrc = u32::from_be_bytes([datagram[8], datagram[9], datagram[10], datagram[11]]);
    Some((ssrc, seq))
}

/// A datagram the network holds back, delivered at `at`.
struct Held {
    at: Instant,
    to: SocketAddr,
    from: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: BytesMut,
}

/// What the network did to the sender's media stream, by sequence number.
#[derive(Default)]
struct Path {
    /// Marked CE on the way (a congested L4S queue).
    mark_ce: HashSet<u16>,
    /// ECN bits cleared on the way (a router that bleaches).
    bleach: HashSet<u16>,
    /// Delivered this long after it was sent, behind the packets after it.
    delay: Option<(u16, Duration)>,
    /// Never delivered.
    drop: HashSet<u16>,
    /// Dropped once; a retransmission goes through.
    drop_once: Option<u16>,
    /// Every packet sent ECT has its ECN field cleared (a bleaching router on the path).
    bleach_ect: bool,
    /// Every packet sent ECT is dropped (a middlebox that discards ECN-capable traffic).
    drop_ect: bool,
}

/// A datagram on the wire: whether the sender sent it, its SSRC and sequence number if it is
/// RTP, and the ECN codepoint it was sent with.
type Sent = (bool, Option<(u32, u16)>, Option<EcnCodepoint>);

struct World {
    peers: [Peer; 2],
    now: Instant,
    /// The SSRC of the sender's media stream, once known.
    media_ssrc: Option<u32>,
    path: Path,
    held: Vec<Held>,
    /// (from the sender, SSRC and sequence number if RTP, the ECN codepoint it was sent with)
    /// for every datagram either peer sent.
    sent: Vec<Sent>,
    /// The answer's SDP.
    answer: String,
}

impl World {
    fn deliver(
        &mut self,
        to: SocketAddr,
        from: SocketAddr,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
    ) {
        let Some(peer) = self.peers.iter_mut().find(|p| p.addr == to) else {
            return;
        };
        let _ = peer.pc.handle_read(TaggedBytesMut {
            now: self.now,
            transport: TransportContext {
                local_addr: to,
                peer_addr: from,
                ecn,
                transport_protocol: TransportProtocol::UDP,
            },
            message: data,
        });
    }

    fn pump(&mut self) -> Result<()> {
        loop {
            let mut in_flight = Vec::new();
            let now = self.now;
            let (due, held): (Vec<Held>, Vec<Held>) = std::mem::take(&mut self.held)
                .into_iter()
                .partition(|h| h.at <= now);
            self.held = held;
            for h in due {
                self.deliver(h.to, h.from, h.ecn, h.data);
            }
            for (i, peer) in self.peers.iter_mut().enumerate() {
                while let Some(msg) = peer.pc.poll_write() {
                    in_flight.push((i, msg.transport, msg.message));
                }
            }
            if in_flight.is_empty() {
                break;
            }
            for (i, transport, data) in in_flight {
                let rtp = wire_rtp(&data);
                self.sent.push((i == 0, rtp, transport.ecn));
                let mut ecn = transport.ecn;
                if i == 0
                    && let Some((ssrc, seq)) = rtp
                    && Some(ssrc) == self.media_ssrc
                {
                    if self.path.drop.contains(&seq) || (self.path.drop_ect && ecn.is_some()) {
                        continue;
                    }
                    if self.path.bleach_ect {
                        ecn = None;
                    }
                    if self.path.drop_once == Some(seq) {
                        self.path.drop_once = None;
                        continue;
                    }
                    if self.path.mark_ce.contains(&seq) {
                        ecn = Some(EcnCodepoint::Ce);
                    }
                    if self.path.bleach.contains(&seq) {
                        ecn = None;
                    }
                    if let Some((delayed, by)) = self.path.delay
                        && delayed == seq
                    {
                        self.path.delay = None;
                        self.held.push(Held {
                            at: self.now + by,
                            to: transport.peer_addr,
                            from: transport.local_addr,
                            ecn,
                            data,
                        });
                        continue;
                    }
                }
                self.deliver(transport.peer_addr, transport.local_addr, ecn, data);
            }
        }
        for peer in self.peers.iter_mut() {
            while let Some(event) = peer.pc.poll_event() {
                if let RTCPeerConnectionEvent::OnEcnFailure { ssrc, failure } = event {
                    peer.ecn_failures.push((ssrc, failure));
                } else if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) = event {
                    if state == RTCPeerConnectionState::Failed {
                        bail!("a peer's connection failed: {:?}", peer.states);
                    }
                    peer.connected = state == RTCPeerConnectionState::Connected;
                    peer.states.push(state);
                }
            }
            while peer.pc.poll_read().is_some() {}
        }
        Ok(())
    }

    /// Moves virtual time to `until`, firing every deadline (and held datagram) on the way.
    fn run_until(&mut self, until: Instant) -> Result<()> {
        while self.now < until {
            let mut next = until;
            for peer in self.peers.iter_mut() {
                if let Some(deadline) = peer.pc.poll_timeout() {
                    next = next.min(deadline);
                }
            }
            for h in &self.held {
                next = next.min(h.at);
            }
            self.now = next.max(self.now + Duration::from_millis(1)).min(until);
            for peer in self.peers.iter_mut() {
                peer.pc.handle_timeout(self.now)?;
            }
            self.pump()?;
        }
        Ok(())
    }

    /// The offerer (`sender`) sends video to the answerer (`receiver`), connected over host
    /// candidates. Returns the world, the sender and the offer's SDP.
    fn connected(sender: Setup, receiver: Setup) -> Result<(Self, RTCRtpSenderId, String)> {
        Self::connected_with(sender, receiver, |answer| answer)
    }

    /// [`connected`](Self::connected), the answer's SDP passed through `edit` before the
    /// offerer applies it.
    fn connected_with(
        sender: Setup,
        receiver: Setup,
        edit: fn(String) -> String,
    ) -> Result<(Self, RTCRtpSenderId, String)> {
        let mut world = World {
            peers: [
                Peer::new("10.0.0.1:5000", sender)?,
                Peer::new("10.0.0.2:5000", receiver)?,
            ],
            now: Instant::now(),
            media_ssrc: None,
            path: Path::default(),
            held: Vec::new(),
            sent: Vec::new(),
            answer: String::new(),
        };
        let transceiver = world.peers[0].pc.add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                    .with_streams(vec![])
                    .with_send_encodings(vec![RTCRtpEncodingParameters {
                        active: true,
                        ..Default::default()
                    }]),
            ),
        )?;
        let sender_id = world.peers[0]
            .pc
            .rtp_transceiver(transceiver)
            .and_then(|t| t.sender())
            .expect("a sendonly transceiver has a sender");

        let now = world.now;
        let offer = world.peers[0].pc.create_offer(None)?;
        let offer_sdp = offer.sdp.clone();
        world.peers[0]
            .pc
            .set_local_description(now, offer.clone())?;
        world.peers[1].pc.set_remote_description(now, offer)?;
        let answer = world.peers[1].pc.create_answer(None)?;
        world.answer = answer.sdp.clone();
        world.peers[1]
            .pc
            .set_local_description(now, answer.clone())?;
        let answer = rtci::peer_connection::sdp::RTCSessionDescription::answer(edit(answer.sdp))?;
        world.peers[0].pc.set_remote_description(now, answer)?;
        for i in 0..2 {
            let candidate = world.peers[i].candidate()?;
            world.peers[i].pc.add_local_candidate(candidate.clone())?;
            world.peers[1 - i].pc.add_remote_candidate(candidate)?;
        }

        let start = world.now;
        loop {
            world.pump()?;
            if world.peers.iter().all(|p| p.connected) {
                break;
            }
            if world.now.duration_since(start) >= CONNECT_WITHIN {
                bail!(
                    "not connected after {CONNECT_WITHIN:?}: {:?} / {:?}",
                    world.peers[0].states,
                    world.peers[1].states
                );
            }
            let next = world
                .peers
                .iter_mut()
                .filter_map(|p| p.pc.poll_timeout())
                .min()
                .unwrap_or(world.now);
            world.run_until(next.max(world.now + Duration::from_millis(1)))?;
        }
        let ssrc = world.sender_stream(sender_id).0;
        world.media_ssrc = Some(ssrc);
        Ok((world, sender_id, offer_sdp))
    }

    /// The sender's (media SSRC, RTX SSRC).
    fn sender_stream(&mut self, sender: RTCRtpSenderId) -> (u32, Option<u32>) {
        let mut sender = self.peers[0].pc.rtp_sender(sender).expect("sender");
        let parameters = sender.get_parameters();
        let encoding = &parameters.encodings[0];
        (
            encoding.rtp_coding_parameters.ssrc.expect("an SSRC"),
            encoding
                .rtp_coding_parameters
                .rtx
                .as_ref()
                .map(|rtx| rtx.ssrc),
        )
    }

    /// Writes `PACKETS` RTP packets, 20 ms apart, then lets RTCP run for `settle`.
    fn send_media(&mut self, sender: RTCRtpSenderId, settle: Duration) -> Result<()> {
        self.send_media_from(sender, 0, settle)
    }

    /// [`send_media`](Self::send_media) from the `start`-th packet of the stream on.
    fn send_media_from(
        &mut self,
        sender: RTCRtpSenderId,
        start: u16,
        settle: Duration,
    ) -> Result<()> {
        let (ssrc, _) = self.sender_stream(sender);
        for n in start..start + PACKETS {
            let now = self.now;
            self.peers[0]
                .pc
                .rtp_sender(sender)
                .expect("sender")
                .write_rtp(
                    now,
                    rtci::rtp::Packet {
                        header: rtci::rtp::header::Header {
                            version: 2,
                            payload_type: VP8_PT,
                            sequence_number: FIRST_SEQ.wrapping_add(n),
                            timestamp: u32::from(n) * 1800,
                            ssrc,
                            marker: true,
                            ..Default::default()
                        },
                        payload: Bytes::from(vec![0x10u8; 200]),
                    },
                )?;
            self.pump()?;
            self.run_until(now + Duration::from_millis(20))?;
        }
        let until = self.now + settle;
        self.run_until(until)
    }

    fn stats(&mut self, peer: usize) -> RTCStatsReport {
        let now = self.now;
        self.peers[peer].pc.get_stats(now, StatsSelector::None)
    }
}

/// The `outbound-rtp`, `inbound-rtp` or `remote-inbound-rtp` object for `ssrc`, as the JSON
/// webrtc-stats defines (a member left out reads as `null`).
fn stats_json(report: &RTCStatsReport, typ: &str, ssrc: u32) -> Option<Value> {
    report.iter().find_map(|entry| {
        let json = match entry {
            RTCStatsReportEntry::OutboundRtp(s) => serde_json::to_value(s),
            RTCStatsReportEntry::InboundRtp(s) => serde_json::to_value(s),
            RTCStatsReportEntry::RemoteInboundRtp(s) => serde_json::to_value(s),
            _ => return None,
        }
        .ok()?;
        (json["type"] == typ && json["ssrc"] == ssrc).then_some(json)
    })
}

const ECN_CCFB: Setup = Setup {
    ecn: true,
    ccfb: true,
    nack: false,
    leap_of_faith: false,
    unsignalled: false,
};

/// The media packets the sender put on the wire, in order: (sequence number, sent ECT(1)).
fn media_on_the_wire(world: &World, ssrc: u32) -> Vec<(u16, bool)> {
    world
        .sent
        .iter()
        .filter_map(|(from_sender, rtp, ecn)| match rtp {
            Some((s, seq)) if *from_sender && *s == ssrc => {
                Some((*seq, *ecn == Some(EcnCodepoint::Ect1)))
            }
            _ => None,
        })
        .collect()
}

/// The sequence number from which every media packet went out ECT(1), if they all did from
/// some point on.
fn marked_from(media: &[(u16, bool)]) -> Option<u16> {
    let last_unmarked = media.iter().rposition(|(_, marked)| !marked);
    match last_unmarked {
        None => media.first().map(|(seq, _)| *seq),
        Some(i) => media.get(i + 1).map(|(seq, _)| *seq),
    }
}

/// The whole path: ECT(1) on the wire for media only, CE marks and bleaching counted by the
/// receiver from what its socket layer reports, and reported back over RFC 8888 so the sender's
/// remote-inbound object has the same marks, the bleached packets, the losses and the recovery.
/// The path does its marking once the stream is past the initiation (RFC 6679 section 7.2.1),
/// when every packet is ECT(1); a Not-ECT probe-phase packet is not "bleached".
#[test]
fn media_is_sent_ect1_and_both_sides_count_what_the_path_did() -> Result<()> {
    let (mut world, sender, offer) = World::connected(ECN_CCFB, ECN_CCFB)?;
    assert!(
        offer.contains("a=rtcp-fb:* ack ccfb"),
        "the offer negotiates RFC 8888 feedback:\n{offer}"
    );
    let (ssrc, _) = world.sender_stream(sender);

    world.path.mark_ce = (50..55).map(|n| FIRST_SEQ + n).collect();
    world.path.bleach = (60..63).map(|n| FIRST_SEQ + n).collect();
    world.path.delay = Some((FIRST_SEQ + 70, Duration::from_millis(400)));
    world.path.drop = HashSet::from([FIRST_SEQ + 80]);
    world.send_media(sender, Duration::from_secs(1))?;

    // On the wire: the RTP packets of the stream ECT(1) once initiated, before the path's
    // marking starts; nothing else marked, in either direction (STUN, DTLS, SRTCP).
    let media = media_on_the_wire(&world, ssrc);
    assert_eq!(media.len(), usize::from(PACKETS));
    let from = marked_from(&media).expect("media is sent ECT(1)");
    assert!(
        from.wrapping_sub(FIRST_SEQ) < 50,
        "every packet ECT(1) from #{} on",
        from.wrapping_sub(FIRST_SEQ)
    );
    let marked = media.iter().filter(|(_, m)| *m).count() as u64;
    let others: Vec<_> = world
        .sent
        .iter()
        .filter(|(_, rtp, _)| rtp.is_none())
        .collect();
    assert!(!others.is_empty());
    assert!(
        others.iter().all(|(_, _, ecn)| ecn.is_none()),
        "STUN, DTLS and RTCP are not marked"
    );

    // Delivered: 100 sent, 1 lost (an ECT(1) one); of the ECT(1) packets, 5 arrive CE, 3
    // bleached, the rest ECT(1).
    let sender_stats = world.stats(0);
    let outbound = stats_json(&sender_stats, "outbound-rtp", ssrc).expect("outbound-rtp");
    assert_eq!(outbound["packetsSentWithEct1"], marked, "{outbound}");

    let inbound = stats_json(&world.stats(1), "inbound-rtp", ssrc).expect("inbound-rtp");
    assert_eq!(inbound["packetsReceivedWithCe"], 5, "{inbound}");
    assert_eq!(inbound["packetsReceivedWithEct1"], marked - 9, "{inbound}");
    assert_eq!(
        inbound["packetsReportedAsLost"], 2,
        "the delayed packet and the dropped one were reported lost: {inbound}"
    );
    assert_eq!(
        inbound["packetsReportedAsLostButRecovered"], 1,
        "the delayed packet was reported received later: {inbound}"
    );

    let remote = stats_json(&sender_stats, "remote-inbound-rtp", ssrc).expect("remote-inbound-rtp");
    assert_eq!(remote["packetsReceivedWithCe"], 5, "{remote}");
    assert_eq!(remote["packetsReceivedWithEct1"], marked - 9, "{remote}");
    assert_eq!(remote["packetsReportedAsLost"], 2, "{remote}");
    assert_eq!(remote["packetsReportedAsLostButRecovered"], 1, "{remote}");
    assert_eq!(remote["packetsWithBleachedEct1Marking"], 3, "{remote}");
    Ok(())
}

/// A retransmission is RTP media too: the RTX packet that repairs a loss goes out ECT(1).
#[test]
fn a_retransmission_is_sent_ect1() -> Result<()> {
    let setup = Setup {
        nack: true,
        ..ECN_CCFB
    };
    let (mut world, sender, _) = World::connected(setup, setup)?;
    let (_, rtx_ssrc) = world.sender_stream(sender);
    let rtx_ssrc = rtx_ssrc.expect("RTX is negotiated");
    // Past the initiation, when the stream marks every packet: an RTX packet is never a probe.
    world.path.drop_once = Some(FIRST_SEQ + 60);
    world.send_media(sender, Duration::from_millis(500))?;

    let rtx: Vec<_> = world
        .sent
        .iter()
        .filter(|(from_sender, rtp, _)| *from_sender && rtp.is_some_and(|(s, _)| s == rtx_ssrc))
        .collect();
    assert!(!rtx.is_empty(), "the lost packet was resent over RTX");
    assert!(
        rtx.iter()
            .all(|(_, _, ecn)| *ecn == Some(EcnCodepoint::Ect1))
    );
    Ok(())
}

/// ECN is off by default: nothing is marked and the ECN members are left out (the engine
/// cannot see the IP header itself), while the RFC 8888 members, which come from the feedback,
/// are there as soon as `ack ccfb` is negotiated.
#[test]
fn without_ecn_nothing_is_marked_and_the_ecn_counts_are_left_out() -> Result<()> {
    let setup = Setup {
        ecn: false,
        ..ECN_CCFB
    };
    let (mut world, sender, _) = World::connected(setup, setup)?;
    let (ssrc, _) = world.sender_stream(sender);
    world.path.drop = HashSet::from([FIRST_SEQ + 50]);
    world.send_media(sender, Duration::from_millis(500))?;

    assert!(world.sent.iter().all(|(_, _, ecn)| ecn.is_none()));

    let sender_stats = world.stats(0);
    let outbound = stats_json(&sender_stats, "outbound-rtp", ssrc).expect("outbound-rtp");
    assert_eq!(outbound["packetsSentWithEct1"], Value::Null, "{outbound}");
    let inbound = stats_json(&world.stats(1), "inbound-rtp", ssrc).expect("inbound-rtp");
    assert_eq!(inbound["packetsReceivedWithEct1"], Value::Null, "{inbound}");
    assert_eq!(inbound["packetsReceivedWithCe"], Value::Null, "{inbound}");
    assert_eq!(inbound["packetsReportedAsLost"], 1, "{inbound}");
    assert_eq!(inbound["packetsReportedAsLostButRecovered"], 0, "{inbound}");

    let remote = stats_json(&sender_stats, "remote-inbound-rtp", ssrc).expect("remote-inbound-rtp");
    assert_eq!(remote["packetsReportedAsLost"], 1, "{remote}");
    assert_eq!(remote["packetsReceivedWithEct1"], 0, "{remote}");
    assert_eq!(remote["packetsWithBleachedEct1Marking"], 0, "{remote}");
    Ok(())
}

/// Whether `sdp` has an `a=rtcp-xr` line listing `ecn-sum` (RFC 6679 section 6.3).
fn states_ecn_summary(sdp: &str) -> bool {
    sdp.lines()
        .filter_map(|l| l.strip_prefix("a=rtcp-xr:"))
        .any(|formats| formats.split_whitespace().any(|f| f == "ecn-sum"))
}

/// The answer without RFC 6679's ECN reports: no `ecn-sum`, no `nack ecn`.
fn without_rfc6679_reports(answer: String) -> String {
    answer
        .split("\r\n")
        .filter(|l| *l != "a=rtcp-fb:* nack ecn")
        .map(|l| match l.strip_prefix("a=rtcp-xr:") {
            Some(formats) => format!(
                "a=rtcp-xr:{}",
                formats
                    .split_whitespace()
                    .filter(|f| *f != "ecn-sum")
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            None => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// ECN without feedback that reports the marks marks nothing: neither RFC 8888 nor RFC 6679's
/// own reports. The offer carries no `ack ccfb`; the answer is stripped of the RFC 6679
/// reports (`ecn-sum`, `nack ecn`), and the RFC 8888 members are left out.
#[test]
fn without_ccfb_media_is_not_marked() -> Result<()> {
    let setup = Setup {
        ccfb: false,
        ..ECN_CCFB
    };
    let (mut world, sender, offer) = World::connected_with(setup, setup, without_rfc6679_reports)?;
    assert!(!offer.contains("ack ccfb"), "{offer}");
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_secs(2))?;

    assert!(world.sent.iter().all(|(_, _, ecn)| ecn.is_none()));
    let sender_stats = world.stats(0);
    let outbound = stats_json(&sender_stats, "outbound-rtp", ssrc).expect("outbound-rtp");
    assert_eq!(outbound["packetsSentWithEct1"], 0, "{outbound}");
    let inbound = stats_json(&world.stats(1), "inbound-rtp", ssrc).expect("inbound-rtp");
    assert_eq!(inbound["packetsReceivedWithEct1"], 0, "{inbound}");
    assert_eq!(inbound["packetsReportedAsLost"], Value::Null, "{inbound}");

    let remote = stats_json(&sender_stats, "remote-inbound-rtp", ssrc)
        .expect("remote-inbound-rtp (from receiver reports)");
    assert_eq!(remote["packetsReportedAsLost"], Value::Null, "{remote}");
    assert_eq!(
        remote["packetsWithBleachedEct1Marking"],
        Value::Null,
        "{remote}"
    );
    Ok(())
}

/// Only one side configured for RFC 8888: `ack ccfb` is not negotiated. The answerer then
/// takes RFC 6679's ECN feedback packet instead (`nack ecn`, RFC 8888 section 7: one of the
/// two); with that and the summary also left out of the answer, the sender marks nothing even
/// with ECN on.
#[test]
fn ccfb_offered_but_not_answered_marks_nothing() -> Result<()> {
    let answerer = Setup {
        ccfb: false,
        ..ECN_CCFB
    };
    let (_, _, offer) = World::connected(ECN_CCFB, answerer)?;
    assert!(offer.contains("ack ccfb"));
    let (mut world, sender, _) =
        World::connected_with(ECN_CCFB, answerer, without_rfc6679_reports)?;
    assert!(
        world.answer.contains("a=rtcp-fb:* nack ecn"),
        "{}",
        world.answer
    );
    world.send_media(sender, Duration::from_millis(200))?;
    assert!(world.sent.iter().all(|(_, _, ecn)| ecn.is_none()));
    Ok(())
}

/// RFC 8888 section 7 / RFC 6679 section 7.2.1: ECN starts with a few ECT probes, "a small
/// fraction of its RTP traffic", never every packet; once RFC 8888 feedback shows the probes
/// arrived ECT, every packet is sent ECT(1) (section 7.3.1).
#[test]
fn ecn_is_initiated_with_a_few_probes_before_all_media_is_marked() -> Result<()> {
    let (mut world, sender, _) = World::connected(ECN_CCFB, ECN_CCFB)?;
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_millis(500))?;

    let media = media_on_the_wire(&world, ssrc);
    let from = marked_from(&media).expect("all media marked once initiated");
    let initiating: Vec<bool> = media
        .iter()
        .take_while(|(seq, _)| *seq != from)
        .map(|(_, m)| *m)
        .collect();
    assert!(initiating.len() >= 5, "an initiation phase: {initiating:?}");
    let probes = initiating.iter().filter(|m| **m).count();
    assert!(probes >= 2, "probes: {initiating:?}");
    assert!(
        probes * 4 <= initiating.len(),
        "a small fraction: {initiating:?}"
    );
    assert!(
        initiating.windows(2).all(|w| !(w[0] && w[1])),
        "never two probes in a row: {initiating:?}"
    );
    assert!(
        from.wrapping_sub(FIRST_SEQ) < 50,
        "initiated within a second: from #{}",
        from.wrapping_sub(FIRST_SEQ)
    );
    Ok(())
}

/// RFC 6679 section 7.4 (RFC 8888 section 7): a path that clears the ECN field is detected
/// from the feedback (the probes come back Not-ECT) and the sender stops marking.
#[test]
fn a_path_that_bleaches_ect_ends_the_marking() -> Result<()> {
    let (mut world, sender, _) = World::connected(ECN_CCFB, ECN_CCFB)?;
    let (ssrc, _) = world.sender_stream(sender);
    world.path.bleach_ect = true;
    world.send_media(sender, Duration::from_millis(500))?;

    let media = media_on_the_wire(&world, ssrc);
    let probes: Vec<u16> = media
        .iter()
        .filter(|(_, m)| *m)
        .map(|(seq, _)| seq.wrapping_sub(FIRST_SEQ))
        .collect();
    assert!(!probes.is_empty(), "initiation was attempted");
    assert!(
        media[40..].iter().all(|(_, m)| !m),
        "nothing marked once the feedback showed the bleaching; probes {probes:?}"
    );
    let remote = stats_json(&world.stats(0), "remote-inbound-rtp", ssrc).expect("remote-inbound");
    assert_eq!(
        remote["packetsWithBleachedEct1Marking"],
        probes.len(),
        "only the probes were sent ECT(1): {remote}"
    );
    // RFC 6679 section 7.2.1: the failure is logged "to enable follow up", and the
    // application is told.
    let failures = &world.peers[0].ecn_failures;
    assert!(
        !failures.is_empty()
            && failures
                .iter()
                .all(|failure| *failure == (ssrc, EcnFailure::ProbeArrivedNotEct)),
        "the failed initiation is reported to the application: {failures:?}"
    );
    Ok(())
}

/// RFC 6679 section 7.2.1: the initiation fails when the receiver "should have received
/// multiple (>3) ECT-marked RTP packets" and none arrived; the media itself, sent Not-ECT,
/// goes on arriving.
#[test]
fn a_path_that_drops_ect_packets_ends_the_marking() -> Result<()> {
    let (mut world, sender, _) = World::connected(ECN_CCFB, ECN_CCFB)?;
    let (ssrc, _) = world.sender_stream(sender);
    world.path.drop_ect = true;
    world.send_media(sender, Duration::from_millis(500))?;

    let media = media_on_the_wire(&world, ssrc);
    let probes = media.iter().filter(|(_, m)| *m).count();
    assert!(
        probes > 3,
        "more than three probes before giving up: {probes}"
    );
    assert!(
        probes * 4 <= media.len(),
        "the probes were a small fraction: {probes} of {}",
        media.len()
    );
    assert!(
        media[media.len() - 40..].iter().all(|(_, m)| !m),
        "nothing marked at the end"
    );
    let inbound = stats_json(&world.stats(1), "inbound-rtp", ssrc).expect("inbound-rtp");
    assert_eq!(
        inbound["packetsReceived"],
        media.len() - probes,
        "every Not-ECT packet arrived: {inbound}"
    );
    let failures = &world.peers[0].ecn_failures;
    assert!(
        !failures.is_empty()
            && failures
                .iter()
                .all(|(s, failure)| *s == ssrc && failure.is_initiation_failure()),
        "the failed initiation reaches the application: {failures:?}"
    );
    Ok(())
}

/// The leap-of-faith initiation (RFC 6679 section 7.2.3), a setting: every packet is ECT(1)
/// from the first, as browsers that send L4S do, and failure detection still applies.
#[test]
fn leap_of_faith_initiation_marks_from_the_first_packet_and_still_stops_on_bleaching() -> Result<()>
{
    let setup = Setup {
        leap_of_faith: true,
        ..ECN_CCFB
    };
    let (mut world, sender, _) = World::connected(setup, setup)?;
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_millis(200))?;
    let media = media_on_the_wire(&world, ssrc);
    assert!(media.iter().all(|(_, m)| *m), "every packet ECT(1)");

    world.path.bleach_ect = true;
    let before = media.len();
    world.send_media_from(sender, PACKETS, Duration::from_millis(200))?;
    let media = media_on_the_wire(&world, ssrc);
    assert!(
        media[before..].iter().any(|(_, m)| *m),
        "marked until the feedback showed the bleaching"
    );
    assert!(
        media[media.len() - 30..].iter().all(|(_, m)| !m),
        "and not after"
    );
    Ok(())
}

/// RFC 8888 section 7: "the SDP offer generated MUST include an "a=ecn-capable-rtp:"
/// attribute to negotiate ECN support, along with an "a=rtcp-fb:" attribute with the "ack"
/// parameter "ccfb"". RFC 6679 section 6.1.1: the offer lists the initiation methods in
/// decreasing preference, the answer "its single preferred choice". The answer's method is
/// the one used: leap of faith offered first and answered marks from the first packet.
#[test]
fn ecn_is_negotiated_with_ecn_capable_rtp_beside_ccfb() -> Result<()> {
    let (world, _, offer) = World::connected(ECN_CCFB, ECN_CCFB)?;
    assert!(offer.contains("a=rtcp-fb:* ack ccfb"), "{offer}");
    assert!(
        offer.contains("a=ecn-capable-rtp: rtp,leap ect=1\r\n"),
        "the offer states its methods, the configured one first:\n{offer}"
    );
    // RFC 6679 section 6.1: "This attribute MUST NOT be used as an SDP session-level
    // attribute"; it is in the media sections.
    let session_part = offer.split("\r\nm=").next().unwrap_or_default();
    assert!(!session_part.contains("a=ecn-capable-rtp"), "{offer}");
    assert!(
        world.answer.contains("a=ecn-capable-rtp: rtp ect=1\r\n"),
        "the answer picks one:\n{}",
        world.answer
    );

    let leap = Setup {
        leap_of_faith: true,
        ..ECN_CCFB
    };
    let (mut world, sender, offer) = World::connected(leap, ECN_CCFB)?;
    assert!(
        offer.contains("a=ecn-capable-rtp: leap,rtp ect=1\r\n"),
        "{offer}"
    );
    assert!(
        world.answer.contains("a=ecn-capable-rtp: leap ect=1\r\n"),
        "the answerer takes the offer's first method it implements:\n{}",
        world.answer
    );
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_millis(200))?;
    let media = media_on_the_wire(&world, ssrc);
    assert!(
        media.iter().all(|(_, m)| *m),
        "leap of faith negotiated: every packet ECT(1)"
    );
    Ok(())
}

/// RFC 6679 section 7.1: with ECN signalled, "the "rtcp-xr" attribute with the "ecn-sum"
/// parameter MUST also be used", and `nack ecn` "MUST be used whenever the initialisation
/// method ... requires timely sender-side knowledge of received CE markings": the offer
/// states both beside `a=ecn-capable-rtp`. The answerer keeps the summary, and of the two
/// per-packet feedback forms answers `ack ccfb` only (RFC 8888 section 7).
#[test]
fn an_ecn_offer_states_the_ecn_summary_and_the_ecn_feedback_packet() -> Result<()> {
    let (world, _, offer) = World::connected(ECN_CCFB, ECN_CCFB)?;
    assert!(states_ecn_summary(&offer), "{offer}");
    assert!(offer.contains("a=rtcp-fb:* nack ecn\r\n"), "{offer}");
    assert!(offer.contains("a=rtcp-fb:* ack ccfb\r\n"), "{offer}");
    assert!(states_ecn_summary(&world.answer), "{}", world.answer);
    assert!(
        world.answer.contains("a=ecn-capable-rtp:"),
        "{}",
        world.answer
    );
    assert!(!world.answer.contains("nack ecn"), "{}", world.answer);

    // Without ECN on, none of it.
    let off = Setup {
        ecn: false,
        ..ECN_CCFB
    };
    let (_, _, offer) = World::connected(off, off)?;
    assert!(!states_ecn_summary(&offer), "{offer}");
    assert!(!offer.contains("nack ecn"), "{offer}");
    Ok(())
}

/// RFC 6679 section 7.1 without RFC 8888: both sides with ECN and no `ack ccfb` negotiate
/// RFC 6679's own reports (`ecn-sum` and `nack ecn` in the offer and the answer), and the
/// sender marks its media on them.
#[test]
fn without_ccfb_ecn_runs_on_the_rfc6679_reports() -> Result<()> {
    let setup = Setup {
        ccfb: false,
        ..ECN_CCFB
    };
    let (mut world, sender, offer) = World::connected(setup, setup)?;
    assert!(!offer.contains("ack ccfb"), "{offer}");
    assert!(states_ecn_summary(&offer), "{offer}");
    assert!(offer.contains("a=rtcp-fb:* nack ecn\r\n"), "{offer}");
    assert!(states_ecn_summary(&world.answer), "{}", world.answer);
    assert!(
        world.answer.contains("a=rtcp-fb:* nack ecn\r\n"),
        "{}",
        world.answer
    );
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_secs(2))?;
    let marked = world
        .sent
        .iter()
        .filter(|(from_sender, rtp, ecn)| {
            *from_sender && rtp.is_some_and(|(s, _)| s == ssrc) && ecn.is_some()
        })
        .count();
    assert!(marked > 0, "media is marked on RFC 6679 reports");
    Ok(())
}

/// RFC 6679 section 6.1.1: "If the attribute is removed in the answer, then ECN MUST NOT be
/// used in any direction for that media flow". An answerer without ECN leaves it out, and the
/// offerer, with ECN on and `ack ccfb` negotiated, marks nothing.
#[test]
fn an_answer_without_ecn_capable_rtp_marks_nothing() -> Result<()> {
    let receiver = Setup {
        ecn: false,
        ..ECN_CCFB
    };
    let (mut world, sender, offer) = World::connected(ECN_CCFB, receiver)?;
    assert!(offer.contains("a=ecn-capable-rtp:"), "{offer}");
    assert!(
        !world.answer.contains("a=ecn-capable-rtp"),
        "{}",
        world.answer
    );
    assert!(world.answer.contains("ack ccfb"), "{}", world.answer);
    world.send_media(sender, Duration::from_millis(500))?;
    assert!(world.sent.iter().all(|(_, _, ecn)| ecn.is_none()));
    Ok(())
}

/// `with_ecn_without_signalling(true)`, what browsers that send L4S do: no
/// `a=ecn-capable-rtp`, and a stream with `ack ccfb` marks all the same.
#[test]
fn without_signalling_ecn_is_used_on_ccfb_alone() -> Result<()> {
    let setup = Setup {
        unsignalled: true,
        ..ECN_CCFB
    };
    let (mut world, sender, offer) = World::connected(setup, setup)?;
    assert!(!offer.contains("a=ecn-capable-rtp"), "{offer}");
    assert!(!world.answer.contains("a=ecn-capable-rtp"));
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_millis(500))?;
    let media = media_on_the_wire(&world, ssrc);
    let from = marked_from(&media).expect("media is sent ECT(1)");
    assert!(from.wrapping_sub(FIRST_SEQ) < 50);
    Ok(())
}

/// RFC 6679 section 6.1: `ect=` is the receiver's preference, "with "0" being implied if not
/// specified", and "It is RECOMMENDED that ECT(0) marking be used": a peer whose answer states
/// no `ect=` gets ECT(0) on the wire; this endpoint's own descriptions ask for ECT(1), the L4S
/// identifier its RFC 8888 receiver reports for (above).
#[test]
fn a_peer_that_states_no_ect_value_gets_ect0() -> Result<()> {
    let (mut world, sender, _) = World::connected_with(ECN_CCFB, ECN_CCFB, |answer| {
        answer.replace(" ect=1\r\n", "\r\n")
    })?;
    let (ssrc, _) = world.sender_stream(sender);
    world.send_media(sender, Duration::from_millis(500))?;
    let marks: Vec<_> = world
        .sent
        .iter()
        .filter(|(from_sender, rtp, ecn)| {
            *from_sender && rtp.is_some_and(|(s, _)| s == ssrc) && ecn.is_some()
        })
        .map(|(_, _, ecn)| *ecn)
        .collect();
    assert!(!marks.is_empty(), "media is marked");
    assert!(
        marks.iter().all(|e| *e == Some(EcnCodepoint::Ect0)),
        "{marks:?}"
    );
    Ok(())
}

/// RFC 6679 section 7.2: one RTP session initiates ECN one way, and RFC 8859 section 7.4
/// puts `a=ecn-capable-rtp` in the IDENTICAL category: a BUNDLE group (one RTP session) states
/// one value, in every bundled RTP section or, in an answer or a subsequent offer, in the
/// tagged one only (RFC 9143 section 7.1.3). An offer whose bundled sections list different
/// methods breaks that and is refused (RFC 8859 section 4.3); one that states it in the
/// tagged section only is answered with the same value in every bundled section.
#[test]
fn a_bundle_group_answers_one_initiation_method() -> Result<()> {
    let section = |mid: &str, methods: Option<&str>| {
        format!(
            "m=video 9 UDP/TLS/RTP/SAVPF 96\n{}a=mid:{mid}\na=sendrecv\n\
             a=rtpmap:96 VP8/90000\na=rtcp-fb:* ack ccfb\n{}",
            jsep_common::TRANSPORT,
            methods.map_or(String::new(), |m| format!("a=ecn-capable-rtp: {m}\n"))
        )
    };
    let offer = |second: Option<&str>| {
        jsep_common::crlf(&format!(
            "{}a=group:BUNDLE 0 1\n{}{}",
            jsep_common::SESSION,
            section("0", Some("leap,rtp")),
            section("1", second)
        ))
    };
    let mut pc = Peer::new("10.0.0.5:5000", ECN_CCFB)?.pc;
    let refused = pc
        .set_remote_description(
            Instant::now(),
            rtci::peer_connection::sdp::RTCSessionDescription::offer(offer(Some("rtp")))?,
        )
        .expect_err("bundled sections with different a=ecn-capable-rtp values");
    assert!(refused.to_string().contains("ecn-capable-rtp"), "{refused}");

    let mut pc = Peer::new("10.0.0.5:5000", ECN_CCFB)?.pc;
    pc.set_remote_description(
        Instant::now(),
        rtci::peer_connection::sdp::RTCSessionDescription::offer(offer(None))?,
    )?;
    let answer = pc.create_answer(None)?.sdp;
    let methods: Vec<&str> = answer
        .lines()
        .filter_map(|l| l.strip_prefix("a=ecn-capable-rtp:"))
        .collect();
    assert_eq!(methods, vec![" leap ect=1", " leap ect=1"], "{answer}");
    Ok(())
}

/// RFC 6679 section 6.1.3: "RTP/AVPF or a profile based on it MUST be signalled": a section
/// offered with ECN in the RTP/SAVP profile (no timely feedback) is answered without
/// `a=ecn-capable-rtp`, while an RTP/SAVPF section of the same offer is answered with it.
#[test]
fn a_section_without_the_feedback_profile_is_answered_without_ecn() -> Result<()> {
    let section = |mid: &str, proto: &str| {
        format!(
            "m=video 9 UDP/TLS/RTP/{proto} 96\n{}a=mid:{mid}\na=sendrecv\n\
             a=rtpmap:96 VP8/90000\na=rtcp-fb:* ack ccfb\na=ecn-capable-rtp: rtp\n",
            jsep_common::TRANSPORT
        )
    };
    let offer = jsep_common::crlf(&format!(
        "{}{}{}",
        jsep_common::SESSION,
        section("0", "SAVPF"),
        section("1", "SAVP")
    ));
    let mut pc = Peer::new("10.0.0.5:5000", ECN_CCFB)?.pc;
    pc.set_remote_description(
        Instant::now(),
        rtci::peer_connection::sdp::RTCSessionDescription::offer(offer)?,
    )?;
    let answer = pc.create_answer(None)?.sdp;
    let sections: Vec<&str> = answer.split("\r\nm=").skip(1).collect();
    assert_eq!(sections.len(), 2, "{answer}");
    assert!(sections[0].contains("a=ecn-capable-rtp:"), "{answer}");
    assert!(!sections[1].contains("a=ecn-capable-rtp"), "{answer}");
    Ok(())
}
