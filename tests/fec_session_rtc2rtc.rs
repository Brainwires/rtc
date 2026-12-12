//! ULPFEC as a separate stream (RFC 5109 sections 7.2, 14.1 and 14.3), between two `rtci`
//! peers on a simulated UDP network in virtual time.
//!
//! The offerer asks for a FEC session of its own for its video (`add_fec_session`): a second
//! m= section that lists only `ulpfec`, outside the BUNDLE group and so on a transport of its
//! own, grouped with the video section. The answerer takes it
//! (`with_separate_fec_sessions(true)`) or refuses it (the default, RFC 8854 section 5.2).
//! Accepted, the FEC travels between the second pair of addresses, each FEC packet with the
//! SSRC of the media stream it protects, and repairs what the media path lost.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use rtci::interceptor::{
    Interceptor, Packet, Registry, Slot, StreamInfo, TaggedPacket, UlpfecReceiveBuilder,
    UlpfecSendBuilder,
};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    CongestionFeedback, DefaultInterceptorOptions, configure_ulpfec_sessions,
    configure_ulpfec_sessions_with, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp::header::Header;
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{
    RTCFecGroupSemantics, RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId,
    RTCRtpTransceiverInit,
};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::statistics::StatsSelector;
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CONNECT_WITHIN: Duration = Duration::from_secs(10);

/// An SRTP packet as it travelled: the RTP header is in the clear (RFC 3711 section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OnTheWire {
    from: SocketAddr,
    to: SocketAddr,
    ssrc: u32,
    payload_type: u8,
    sequence_number: u16,
    marker: bool,
    lost: bool,
}

/// The id a FEC session's offer gives the transport-wide sequence number extension.
const TRANSPORT_CC_ID: u8 = 1;

/// What a peer's chain read of the per-packet congestion feedback about its own FEC streams.
#[derive(Debug, Default)]
struct FeedbackSeen {
    /// The SSRCs the chain knows this peer's FEC session streams by.
    fec_streams: Vec<u32>,
    /// Transport-wide congestion control feedback naming one of them.
    transport_cc: usize,
    /// RFC 8888 reports with a block for one of them.
    ccfb: usize,
    /// For each FEC packet this peer sent, as it left the chain (after the transport-wide
    /// sequence number was written; the wire may encrypt the extension, RFC 9335), the
    /// transport-wide sequence number it carries.
    sent: Vec<Option<u16>>,
}

/// Records, wire-most in the chain, the congestion feedback that arrives about this peer's
/// FEC session streams.
struct FeedbackRecorder {
    seen: Arc<Mutex<FeedbackSeen>>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl rtci::sansio::Protocol<TaggedPacket, TaggedPacket, ()> for FeedbackRecorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = rtci::interceptor::Error;
    type Time = Instant;

    fn handle_read(
        &mut self,
        msg: TaggedPacket,
    ) -> std::result::Result<(), rtci::interceptor::Error> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            let mut seen = self.seen.lock().unwrap();
            for packet in packets {
                let any = packet.as_any();
                if let Some(cc) = any
                    .downcast_ref::<rtci::rtcp::transport_feedbacks::transport_layer_cc::TransportLayerCc>()
                    && seen.fec_streams.contains(&cc.media_ssrc)
                {
                    seen.transport_cc += 1;
                }
                if let Some(report) = any
                    .downcast_ref::<rtci::rtcp::transport_feedbacks::cc_feedback_report::CcFeedbackReport>()
                    && report
                        .report_blocks
                        .iter()
                        .any(|block| seen.fec_streams.contains(&block.media_ssrc))
                {
                    seen.ccfb += 1;
                }
            }
        }
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<TaggedPacket> {
        self.read_queue.pop_front()
    }

    fn handle_write(
        &mut self,
        msg: TaggedPacket,
    ) -> std::result::Result<(), rtci::interceptor::Error> {
        if let Packet::Rtp(packet) = &msg.message.packet {
            let mut seen = self.seen.lock().unwrap();
            if seen.fec_streams.contains(&packet.header.ssrc) {
                let number = packet
                    .header
                    .get_extension(TRANSPORT_CC_ID)
                    .filter(|value| value.len() == 2)
                    .map(|value| u16::from_be_bytes([value[0], value[1]]));
                seen.sent.push(number);
            }
        }
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.write_queue.pop_front()
    }

    fn handle_timeout(
        &mut self,
        _now: Instant,
    ) -> std::result::Result<(), rtci::interceptor::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Instant> {
        None
    }
}

impl Interceptor for FeedbackRecorder {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        if info.mime_type.ends_with("/ulpfec") {
            self.seen.lock().unwrap().fec_streams.push(info.ssrc);
        }
    }
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

struct Peer {
    pc: RTCPeerConnection,
    ip: IpAddr,
    /// The local addresses this peer gathered on, one per transport, in the order of
    /// `ice_transport_sections`.
    addrs: Vec<SocketAddr>,
    /// The mid of the section each address was gathered for.
    mids: Vec<String>,
    connected: bool,
    /// The RTP packets the application was given.
    rtp: Vec<rtci::rtp::Packet>,
    tracks: usize,
    /// The SSRCs of `OnUnassociatedRtpDiscarded` events (RFC 8830 section 3.1).
    unassociated: Vec<u32>,
    /// The congestion feedback the chain read about this peer's FEC streams.
    feedback: Arc<Mutex<FeedbackSeen>>,
}

/// The ULPFEC interceptors of a peer's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FecChain {
    /// `configure_ulpfec_sessions_with(.., None)`: the amount of FEC follows the reported loss
    /// (none while no loss is reported: RFC 8854 section 8), whatever the round trip. The
    /// video has RTX and the simulated round trip is short, so with the default latency
    /// budget the loss would be left to retransmission; the tests of this chain are of the FEC.
    Helper,
    /// `configure_ulpfec_sessions` as it comes: the default latency budget.
    HelperWithLatencyBudget,
    /// One FEC packet for each frame, whatever loss is reported.
    FixedAmount,
    /// No ULPFEC interceptor at all.
    None,
}

impl Peer {
    /// A peer with the default interceptors and `chain`; `accept`: whether it takes an
    /// offered FEC session.
    fn new(ip: &str, accept: bool, chain: FecChain) -> Result<Self> {
        Self::with_feedback(ip, accept, chain, CongestionFeedback::default())
    }

    /// `new`, with the per-packet congestion feedback the standard interceptors offer.
    fn with_feedback(
        ip: &str,
        accept: bool,
        chain: FecChain,
        congestion_feedback: CongestionFeedback,
    ) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        let mut options = DefaultInterceptorOptions::default();
        options.congestion_feedback = congestion_feedback;
        let (registry, _) = register_default_interceptors_with_options(
            Registry::new(),
            &mut media_engine,
            &options,
        )?;
        let registry = match chain {
            FecChain::FixedAmount => {
                let mut encoder = UlpfecSendBuilder::stream()
                    .with_flush_on_marker(true)
                    .with_adaptive_rate(false)
                    .build();
                let tap = encoder.wire_tap();
                registry
                    .with(Slot::FecEncoder, encoder)
                    .with(Slot::FecWireImage, tap)
                    .with(Slot::FecDecoder, UlpfecReceiveBuilder::sessions().build())
            }
            FecChain::Helper => configure_ulpfec_sessions_with(registry, None),
            FecChain::HelperWithLatencyBudget => configure_ulpfec_sessions(registry),
            FecChain::None => registry,
        };
        let feedback = Arc::new(Mutex::new(FeedbackSeen::default()));
        let registry = registry.with(
            Slot::from(400),
            FeedbackRecorder {
                seen: feedback.clone(),
                read_queue: VecDeque::new(),
                write_queue: VecDeque::new(),
            },
        );
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .ice(|s| s.with_unique_transport_credentials(true))
                    .sdp(|s| s.with_separate_fec_sessions(accept))
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(Instant::now())?;
        Ok(Self {
            pc,
            ip: ip.parse()?,
            addrs: vec![],
            mids: vec![],
            connected: false,
            rtp: vec![],
            tracks: 0,
            unassociated: vec![],
            feedback,
        })
    }

    fn host_candidate(addr: SocketAddr, mid: &str, index: u16) -> Result<RTCIceCandidateInit> {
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
        let mut init = RTCIceCandidate::from(&candidate).to_json()?;
        init.sdp_mid = Some(mid.to_owned());
        init.sdp_mline_index = Some(index);
        Ok(init)
    }

    /// The address this peer gathered for the transport of the section `mid`.
    fn addr_of(&self, mid: &str) -> Result<SocketAddr> {
        let index = self
            .mids
            .iter()
            .position(|m| m == mid)
            .with_context(|| format!("no transport was gathered for the section {mid}"))?;
        Ok(self.addrs[index])
    }
}

struct World {
    peers: [Peer; 2],
    now: Instant,
    /// Every SRTP packet written, delivered or lost.
    srtp: Vec<OnTheWire>,
    /// The (from, to, SSRC of the first packet's sender) of every SRTCP datagram: the first
    /// eight octets of an SRTCP packet are in the clear (RFC 3711 section 3.4).
    rtcp: Vec<(SocketAddr, SocketAddr, u32)>,
    /// The (from address, sequence number) of RTP packets the network loses.
    lose: HashSet<(SocketAddr, u16)>,
    /// From this address only the first transmission of each packet of this payload type
    /// gets through: retransmissions (RFC 4588, on the RTX payload type or as a repeat) are
    /// lost, so that whatever repairs a loss is FEC.
    only_first_transmissions: Option<(SocketAddr, u8)>,
    /// When set, `lose` takes only packets of this payload type: an RTX packet whose sequence
    /// number happens to be one of them gets through.
    lose_only_payload_type: Option<u8>,
}

impl World {
    /// The offerer and an answerer that takes an offered FEC session, or not.
    fn new(answerer_accepts: bool) -> Result<Self> {
        Self::with_chains(answerer_accepts, FecChain::Helper, FecChain::Helper)
    }

    /// `new`, with the ULPFEC interceptors of the offerer and of the answerer.
    fn with_chains(answerer_accepts: bool, offerer: FecChain, answerer: FecChain) -> Result<Self> {
        Self::with_peers(
            Peer::new("10.0.0.1", false, offerer)?,
            Peer::new("10.0.0.2", answerer_accepts, answerer)?,
        )
    }

    fn with_peers(offerer: Peer, answerer: Peer) -> Result<Self> {
        Ok(Self {
            peers: [offerer, answerer],
            now: Instant::now(),
            srtp: vec![],
            rtcp: vec![],
            lose: HashSet::new(),
            only_first_transmissions: None,
            lose_only_payload_type: None,
        })
    }

    /// Every transport of each peer that has not gathered yet gathers a host candidate on a
    /// port of its own and trickles it, with its section, to the other peer.
    fn gather(&mut self) -> Result<()> {
        for i in 0..2 {
            let sections = self.peers[i].pc.ice_transport_sections();
            let known = self.peers[i].addrs.len();
            for (k, (mid, index)) in sections.into_iter().enumerate().skip(known) {
                let addr = SocketAddr::new(self.peers[i].ip, 5000 + k as u16);
                self.peers[i].addrs.push(addr);
                self.peers[i].mids.push(mid.clone());
                let candidate = Peer::host_candidate(addr, &mid, index)?;
                self.peers[i].pc.add_local_candidate(candidate.clone())?;
                self.peers[1 - i].pc.add_remote_candidate(candidate)?;
            }
        }
        Ok(())
    }

    fn step(&mut self) -> Result<bool> {
        let mut in_flight = vec![];
        for peer in self.peers.iter_mut() {
            while let Some(msg) = peer.pc.poll_write() {
                in_flight.push((
                    msg.transport.local_addr,
                    msg.transport.peer_addr,
                    msg.message,
                ));
            }
        }
        let delivered = !in_flight.is_empty();
        for (from, to, data) in in_flight {
            // RFC 7983: a first octet of 128..=191 is RTP or RTCP; RTCP has a packet type of
            // 192..=223 (RFC 5761 section 4).
            let rtp_or_rtcp = data.len() >= 12 && (128..=191).contains(&data[0]);
            if rtp_or_rtcp && (192..=223).contains(&data[1]) {
                let ssrc = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                self.rtcp.push((from, to, ssrc));
            } else if rtp_or_rtcp {
                let sequence_number = u16::from_be_bytes([data[2], data[3]]);
                let payload_type = data[1] & 0x7F;
                let repair = self
                    .only_first_transmissions
                    .is_some_and(|(media, media_type)| {
                        from == media
                            && (payload_type != media_type
                                || self.srtp.iter().any(|sent| {
                                    sent.from == from
                                        && sent.payload_type == payload_type
                                        && sent.sequence_number == sequence_number
                                }))
                    });
                let lost = repair
                    || (self.lose.contains(&(from, sequence_number))
                        && self
                            .lose_only_payload_type
                            .is_none_or(|lost_type| lost_type == payload_type));
                self.srtp.push(OnTheWire {
                    from,
                    to,
                    ssrc: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                    payload_type,
                    sequence_number,
                    marker: data[1] & 0x80 != 0,
                    lost,
                });
                if lost {
                    continue;
                }
            }
            let Some(peer) = self.peers.iter_mut().find(|p| p.addrs.contains(&to)) else {
                continue;
            };
            peer.pc.handle_read(TaggedBytesMut {
                now: self.now,
                transport: TransportContext {
                    local_addr: to,
                    peer_addr: from,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: data,
            })?;
        }
        for peer in self.peers.iter_mut() {
            while let Some(event) = peer.pc.poll_event() {
                match event {
                    RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                        if state == RTCPeerConnectionState::Failed {
                            bail!("a peer's connection failed");
                        }
                        peer.connected = state == RTCPeerConnectionState::Connected;
                    }
                    RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(_)) => peer.tracks += 1,
                    RTCPeerConnectionEvent::OnUnassociatedRtpDiscarded(ssrc) => {
                        peer.unassociated.push(ssrc);
                    }
                    _ => {}
                }
            }
            while let Some(message) = peer.pc.poll_read() {
                if let RTCMessage::RtpPacket(_, packet) = message.message {
                    peer.rtp.push(packet);
                }
            }
        }
        Ok(delivered)
    }

    fn run(&mut self, what: &str, done: impl Fn(&[Peer; 2]) -> bool) -> Result<()> {
        let start = self.now;
        loop {
            let delivered = self.step()?;
            if done(&self.peers) {
                return Ok(());
            }
            if delivered {
                continue;
            }
            if self.now.duration_since(start) >= CONNECT_WITHIN {
                bail!("{what}: not done within {CONNECT_WITHIN:?}");
            }
            self.tick(None)?;
        }
    }

    /// Runs for `by` of virtual time, whatever happens.
    fn advance(&mut self, by: Duration) -> Result<()> {
        let until = self.now + by;
        while self.now < until {
            if self.step()? {
                continue;
            }
            self.tick(Some(until))?;
        }
        Ok(())
    }

    fn tick(&mut self, until: Option<Instant>) -> Result<()> {
        let next = self
            .peers
            .iter_mut()
            .filter_map(|p| p.pc.poll_timeout())
            .min()
            .unwrap_or(self.now + Duration::from_millis(50));
        let next = until.map_or(next, |until| next.min(until));
        self.now = next.max(self.now + Duration::from_millis(1));
        for peer in self.peers.iter_mut() {
            peer.pc.handle_timeout(self.now)?;
        }
        Ok(())
    }

    /// The offerer adds a video sender and a FEC session for it, grouped with `semantics`.
    fn add_video_with_fec_session(
        &mut self,
        semantics: RTCFecGroupSemantics,
    ) -> Result<(RTCRtpSenderId, RTCRtpTransceiverId, RTCRtpTransceiverId)> {
        let (sender, video) = self.add_video()?;
        let session = self.peers[0].pc.add_fec_session(video, semantics)?;
        Ok((sender, video, session))
    }

    /// The offerer adds a video sender.
    fn add_video(&mut self) -> Result<(RTCRtpSenderId, RTCRtpTransceiverId)> {
        let pc = &mut self.peers[0].pc;
        let video = pc.add_transceiver_from_kind(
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
        let sender = pc
            .rtp_transceiver(video)
            .and_then(|t| t.sender())
            .context("a sendonly transceiver has a sender")?;
        Ok((sender, video))
    }

    /// One offer from peer 0 and its answer; returns both.
    fn negotiate(&mut self) -> Result<(String, String)> {
        self.negotiate_with(|answer| answer)
    }

    /// `negotiate`, the answer going through `edit` before peer 0 sees it.
    fn negotiate_with(&mut self, edit: impl Fn(String) -> String) -> Result<(String, String)> {
        self.negotiate_editing(|offer| offer, edit)
    }

    /// `negotiate`, the offer going through `edit_offer` before peer 1 sees it and the answer
    /// through `edit_answer` before peer 0 sees it. Returns what each peer sent.
    fn negotiate_editing(
        &mut self,
        edit_offer: impl Fn(String) -> String,
        edit_answer: impl Fn(String) -> String,
    ) -> Result<(String, String)> {
        let now = self.now;
        let offer = self.peers[0].pc.create_offer(None)?;
        self.peers[0].pc.set_local_description(now, offer.clone())?;
        self.peers[1].pc.set_remote_description(
            now,
            RTCSessionDescription::offer(edit_offer(offer.sdp.clone()))?,
        )?;
        let answer = self.peers[1].pc.create_answer(None)?;
        self.peers[1]
            .pc
            .set_local_description(now, answer.clone())?;
        let answer = RTCSessionDescription::answer(edit_answer(answer.sdp))?;
        self.peers[0]
            .pc
            .set_remote_description(now, answer.clone())?;
        Ok((offer.sdp, answer.sdp))
    }

    fn sender_ssrc(&mut self, sender: RTCRtpSenderId) -> u32 {
        self.peers[0]
            .pc
            .rtp_sender(sender)
            .expect("sender")
            .get_parameters()
            .encodings[0]
            .rtp_coding_parameters
            .ssrc
            .expect("an SSRC")
    }

    fn media_payload_type(&mut self, sender: RTCRtpSenderId) -> u8 {
        self.peers[0]
            .pc
            .rtp_sender(sender)
            .expect("sender")
            .get_parameters()
            .rtp_parameters
            .codecs[0]
            .payload_type
    }

    /// The offerer writes one video packet: `frame` is its timestamp's frame, `last` whether
    /// it ends the frame.
    fn send_video(
        &mut self,
        sender: RTCRtpSenderId,
        sequence_number: u16,
        frame: u32,
        last: bool,
    ) -> Result<()> {
        let now = self.now;
        let header = Header {
            version: 2,
            payload_type: self.media_payload_type(sender),
            sequence_number,
            timestamp: frame * 3000,
            ssrc: self.sender_ssrc(sender),
            marker: last,
            ..Default::default()
        };
        self.peers[0]
            .pc
            .rtp_sender(sender)
            .expect("sender")
            .write_rtp(
                now,
                rtci::rtp::Packet {
                    header,
                    payload: video_payload(sequence_number),
                },
            )?;
        Ok(())
    }
}

/// A payload that differs from packet to packet and in length, so that a rebuilt packet is
/// only right when the FEC really covered it.
fn video_payload(sequence_number: u16) -> Bytes {
    let length = 200 + usize::from(sequence_number % 7) * 31;
    Bytes::from(
        (0..length)
            .map(|index| {
                // A VP8 payload descriptor (RFC 7741 section 4.2: no extension, so no temporal
                // layer): the FEC encoders protect base-layer packets only (RFC 8854 section 8).
                if index == 0 {
                    0x10
                } else {
                    (index as u8).wrapping_mul(17) ^ (sequence_number as u8).wrapping_mul(3)
                }
            })
            .collect::<Vec<u8>>(),
    )
}

/// The m= sections of a description, each with its lines.
fn sections(sdp: &str) -> Vec<Vec<&str>> {
    let mut sections: Vec<Vec<&str>> = vec![];
    for line in sdp.lines() {
        if line.starts_with("m=") {
            sections.push(vec![]);
        }
        if let Some(section) = sections.last_mut() {
            section.push(line);
        }
    }
    sections
}

fn session_lines(sdp: &str) -> Vec<&str> {
    sdp.lines()
        .take_while(|line| !line.starts_with("m="))
        .collect()
}

fn value<'a>(section: &[&'a str], attribute: &str) -> Option<&'a str> {
    section
        .iter()
        .find_map(|line| line.strip_prefix(&format!("a={attribute}:")))
}

/// RFC 5109 section 14.1: the FEC stream has "their m line", a dynamic payload type bound by
/// an rtpmap to "ulpfec", and is grouped with the media section; it is not multiplexed with
/// the media in one RTP session, so it is outside the BUNDLE group, with transport parameters
/// of its own. Section 14.3: the answerer accepts "by including the same grouping in the
/// answer". Both group semantics (RFC 5956 `FEC-FR`, the default; RFC 4756 `FEC`).
#[test]
fn a_fec_session_is_offered_as_a_section_of_its_own_and_accepted_with_the_same_grouping()
-> Result<()> {
    for (semantics, token) in [
        (RTCFecGroupSemantics::FecFr, "FEC-FR"),
        (RTCFecGroupSemantics::Fec, "FEC"),
    ] {
        let mut world = World::new(true)?;
        let (_, video, session) = world.add_video_with_fec_session(semantics)?;
        assert_eq!(world.peers[0].pc.fec_session_of(video), Some(session));
        assert_eq!(world.peers[0].pc.fec_session_protects(session), Some(video));
        let (offer, answer) = world.negotiate()?;

        for (what, sdp, direction) in [
            ("offer", &offer, "a=sendonly"),
            ("answer", &answer, "a=recvonly"),
        ] {
            let media = sections(sdp);
            assert_eq!(media.len(), 2, "{what}: {sdp}");
            let (video, fec) = (&media[0], &media[1]);
            let (video_mid, fec_mid) = (
                value(video, "mid").context("mid")?,
                value(fec, "mid").context("mid")?,
            );
            let session = session_lines(sdp);
            // Grouped, the media section first.
            assert!(
                session.contains(&format!("a=group:{token} {video_mid} {fec_mid}").as_str()),
                "{what}: {sdp}"
            );
            // A second RTP session: not in the BUNDLE group, and never bundle-only.
            assert!(
                session.contains(&format!("a=group:BUNDLE {video_mid}").as_str()),
                "{what}: {sdp}"
            );
            assert!(!fec.contains(&"a=bundle-only"), "{what}: {sdp}");
            // Its own m= line: one dynamic payload type, bound to ulpfec at the media's rate.
            assert_eq!(fec[0], "m=video 9 UDP/TLS/RTP/SAVPF 127", "{what}: {sdp}");
            assert_eq!(
                value(fec, "rtpmap"),
                Some("127 ulpfec/90000"),
                "{what}: {sdp}"
            );
            assert_eq!(
                fec.iter().filter(|l| l.starts_with("a=rtpmap:")).count(),
                1,
                "{what}: {sdp}"
            );
            assert!(fec.contains(&direction), "{what}: {sdp}");
            assert!(fec.contains(&"a=rtcp-mux"), "{what}: {sdp}");
            // Transport parameters of its own.
            let ufrag = value(fec, "ice-ufrag").context("the FEC section has ICE credentials")?;
            assert_ne!(Some(ufrag), value(video, "ice-ufrag"), "{what}: {sdp}");
            assert!(value(fec, "fingerprint").is_some(), "{what}: {sdp}");
            assert!(value(fec, "setup").is_some(), "{what}: {sdp}");
            // It describes no source: the FEC stream has the media stream's SSRC.
            assert!(
                !fec.iter()
                    .any(|l| l.starts_with("a=ssrc") || l.starts_with("a=msid")),
                "{what}: {sdp}"
            );
            // The media section is an ordinary one, with no ulpfec format of its own.
            assert!(!video.iter().any(|l| l.contains("ulpfec")), "{what}: {sdp}");
        }

        // The answerer has the session as a transceiver that protects the video's.
        let answerer = &world.peers[1].pc;
        assert_eq!(answerer.fec_session_of(0), Some(1));
        assert_eq!(answerer.fec_session_protects(1), Some(0));
        // Two transports on each side.
        assert_eq!(world.peers[0].pc.ice_transport_sections().len(), 2);
        assert_eq!(world.peers[1].pc.ice_transport_sections().len(), 2);
        // Nothing left to negotiate, and a second offer keeps the shape.
        let (again, answered_again) = world.negotiate()?;
        for sdp in [&again, &answered_again] {
            assert!(
                session_lines(sdp)
                    .iter()
                    .any(|l| l.starts_with(&format!("a=group:{token} "))),
                "{sdp}"
            );
            assert_eq!(
                sections(sdp)[1][0],
                "m=video 9 UDP/TLS/RTP/SAVPF 127",
                "{sdp}"
            );
        }
    }
    Ok(())
}

/// RFC 8854 section 5.2: "Answerers SHOULD reject any FEC-only "m=" lines, unless they
/// specifically know how to handle such a thing"; RFC 5109 section 14.3: "the answerer MAY
/// refuse the separate FEC session by setting the port to 0, and remove the "a=group"
/// attribute", which "does not prevent the media sessions from being accepted and used
/// without FEC". The default answerer does that to this engine's own offer, and the offerer
/// goes on without FEC.
#[test]
fn by_default_an_offered_fec_session_is_refused_and_the_media_goes_on_without_fec() -> Result<()> {
    let mut world = World::new(false)?;
    let (sender, video, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, answer) = world.negotiate()?;
    assert!(offer.contains("a=group:FEC-FR "), "{offer}");
    let media = sections(&answer);
    assert_eq!(media.len(), 2, "{answer}");
    assert!(media[0][0].starts_with("m=video 9 "), "{answer}");
    assert!(
        media[1][0].starts_with("m=video 0 "),
        "the FEC section is refused: {answer}"
    );
    assert!(!answer.contains("a=group:FEC"), "{answer}");
    assert_eq!(
        world.peers[0].pc.fec_session_of(video),
        None,
        "the refused session's transceiver is stopped"
    );

    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    for sequence_number in 0..10u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
    }
    world.advance(Duration::from_millis(500))?;
    assert_eq!(world.peers[1].rtp.len(), 10);
    // Everything travels between the one pair of addresses, and none of it is FEC. (The
    // stream's RTX flow may carry padding there: bandwidth probes.)
    let media_from = world.peers[0].addrs[0];
    assert_eq!(world.peers[0].addrs.len(), 1, "one transport is left");
    assert!(
        world
            .srtp
            .iter()
            .all(|packet| packet.from == media_from && packet.payload_type != 127),
        "no FEC leaves: {:?}",
        world.srtp
    );
    assert_eq!(
        world
            .srtp
            .iter()
            .filter(|packet| packet.ssrc == ssrc && packet.payload_type == media_payload_type)
            .count(),
        10
    );
    Ok(())
}

/// RFC 5109 section 7.2 on the wire: the FEC packets travel between the FEC section's pair of
/// addresses with "the same [SSRC] as the SSRC value of the media stream" they protect, the
/// FEC section's payload type, the marker 0 and sequence numbers of their own that count up
/// by one; the media stream keeps its transport and its sequence numbers. Section 9: a media
/// packet the media path lost is rebuilt from the FEC of the other transport and delivered.
/// The FEC session is an RTP session with RTCP of its own, under the same SSRC.
#[test]
fn the_fec_travels_in_its_own_session_under_the_media_ssrc_and_repairs_a_loss() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::FixedAmount)?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, _) = world.negotiate()?;
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    let fec_to = world.peers[1].addr_of(&mids[1])?;
    assert_ne!(media_from, fec_from);

    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    // Four frames of five packets; the network loses one packet of each of the first three,
    // and every retransmission, so that only FEC can bring them back.
    let lost = [1u16, 8, 14];
    for sequence_number in lost {
        world.lose.insert((media_from, sequence_number));
    }
    world.only_first_transmissions = Some((media_from, media_payload_type));
    for sequence_number in 0..20u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
        world.advance(Duration::from_millis(2))?;
    }
    world.advance(Duration::from_millis(300))?;

    // The media: on its own transport, every sequence number once, three of them lost.
    let media: Vec<&OnTheWire> = world
        .srtp
        .iter()
        .filter(|packet| packet.from == media_from && packet.payload_type == media_payload_type)
        .collect();
    let first_pass: Vec<u16> = media.iter().map(|p| p.sequence_number).take(20).collect();
    assert_eq!(
        first_pass,
        (0..20).collect::<Vec<u16>>(),
        "{:?}",
        world.srtp
    );
    assert!(media.iter().all(|packet| packet.ssrc == ssrc));
    assert_eq!(
        media.iter().filter(|p| !p.lost).count(),
        17,
        "seventeen media packets arrived: {:?}",
        world.srtp
    );

    // The FEC: on the FEC section's transport and nowhere else.
    let fec: Vec<&OnTheWire> = world
        .srtp
        .iter()
        .filter(|packet| packet.from == fec_from)
        .collect();
    assert_eq!(
        fec.len(),
        4,
        "one FEC packet for each frame: {:?}",
        world.srtp
    );
    for packet in &fec {
        assert_eq!(packet.to, fec_to);
        assert_eq!(
            packet.ssrc, ssrc,
            "the SSRC of the media stream it protects"
        );
        assert_eq!(packet.payload_type, 127, "the FEC section's payload type");
        assert!(!packet.marker, "the marker is 0");
    }
    for pair in fec.windows(2) {
        assert_eq!(
            pair[1].sequence_number,
            pair[0].sequence_number.wrapping_add(1),
            "one higher than the FEC packet before"
        );
    }
    assert!(
        world
            .srtp
            .iter()
            .filter(|packet| packet.from == media_from)
            .all(|packet| packet.payload_type != 127),
        "no FEC in the media's session: {:?}",
        world.srtp
    );

    // What the receiving application got: every packet of the three frames that lost one,
    // the lost ones rebuilt, octet for octet.
    let received = &world.peers[1].rtp;
    for sequence_number in 0..15u16 {
        let packet = received
            .iter()
            .find(|packet| packet.header.sequence_number == sequence_number)
            .with_context(|| format!("packet {sequence_number} was not delivered"))?;
        assert_eq!(packet.header.ssrc, ssrc);
        assert_eq!(packet.header.payload_type, media_payload_type);
        assert_eq!(packet.payload, video_payload(sequence_number));
    }
    assert!(
        received
            .iter()
            .all(|packet| packet.header.payload_type != 127),
        "FEC is not delivered to the application"
    );
    assert!(
        received.iter().all(|packet| packet.header.ssrc == ssrc),
        "nor anything under another SSRC"
    );
    assert_eq!(
        world.peers[1].tracks, 1,
        "one track: the FEC session has none"
    );

    // The FEC session's RTCP: its sender reports are the media SSRC's, on the FEC transport.
    world.advance(Duration::from_secs(3))?;
    assert!(
        world
            .rtcp
            .iter()
            .any(|(from, to, sender)| *from == fec_from && *to == fec_to && *sender == ssrc),
        "RTCP of the FEC session under the media SSRC: {:?}",
        world.rtcp
    );
    Ok(())
}

/// webrtc-stats 7.1: "FEC streams do not show up as separate RTCInboundRtpStreamStats
/// objects but affect the packetsReceived, bytesReceived, fecPacketsReceived and
/// fecBytesReceived counters of the relevant RTCInboundRtpStreamStats objects". A FEC session's
/// stream is such a stream: its packets count for the media stream they protect, the one
/// that rebuilt nothing counts as discarded (8.5 `fecPacketsDiscarded`: "all the source
/// packets protected by the FEC packet were received"), and the engine's own counts say what
/// was sent and rebuilt.
#[test]
fn the_fec_of_a_session_is_counted_for_the_stream_it_protects() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::FixedAmount)?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, _) = world.negotiate()?;
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;

    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    // Four frames of five packets, one packet of each of the first three lost for good.
    for sequence_number in [1u16, 8, 14] {
        world.lose.insert((media_from, sequence_number));
    }
    world.only_first_transmissions = Some((media_from, media_payload_type));
    for sequence_number in 0..20u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
        world.advance(Duration::from_millis(2))?;
    }
    world.advance(Duration::from_millis(300))?;
    let fec_on_the_wire = world
        .srtp
        .iter()
        .filter(|packet| packet.from == fec_from)
        .count();
    assert_eq!(fec_on_the_wire, 4, "{:?}", world.srtp);

    let now = world.now;
    let report = world.peers[1].pc.get_stats(now, StatsSelector::None);
    let inbound = report
        .inbound_rtp_streams()
        .find(|stream| stream.received_rtp_stream_stats.rtp_stream_stats.ssrc == ssrc)
        .context("an inbound-rtp for the media stream")?;
    assert_eq!(
        inbound.fec_packets_received, 4,
        "every FEC packet of the session"
    );
    assert!(inbound.fec_bytes_received > 0);
    assert!(inbound.fec_bytes_received < inbound.bytes_received);
    assert_eq!(
        inbound.received_rtp_stream_stats.packets_received,
        17 + 4,
        "the media that arrived and the FEC"
    );
    assert_eq!(
        inbound.fec_packets_discarded,
        Some(1),
        "the last frame lost nothing: its FEC was not needed"
    );
    assert_eq!(
        report
            .inbound_rtp_streams()
            .filter(|stream| stream.received_rtp_stream_stats.rtp_stream_stats.ssrc == ssrc)
            .count(),
        1,
        "no object of its own"
    );

    let received = world.peers[1].pc.fec_stats().received;
    assert_eq!(received.len(), 1, "{received:?}");
    assert_eq!(received[0].ssrc, ssrc);
    assert_eq!(received[0].fec_packets_received, 4);
    assert_eq!(received[0].fec_packets_in_red, 0);
    assert_eq!(received[0].packets_recovered, 3);
    assert_eq!(received[0].discarded_unneeded, 1);
    assert_eq!(received[0].fec_packets_discarded, 1);

    let sent = world.peers[0].pc.fec_stats().sent;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        sent[0].ssrc, ssrc,
        "counted for the media stream, not the alias"
    );
    assert_eq!(sent[0].fec_packets_sent, 4);
    assert_eq!(sent[0].fec_bytes_sent, inbound.fec_bytes_received);
    Ok(())
}

/// The chain `configure_ulpfec_sessions` builds, between two peers: the amount of FEC follows
/// the loss the receiver reports (RFC 8854 section 8: "SHOULD only transmit the amount of FEC
/// needed to protect against the observed packet loss"; RFC 5109 section 12). While the
/// receiver reports no loss, no FEC leaves; once its reports show loss, FEC travels in the FEC
/// session and repairs what is lost from then on.
#[test]
fn with_the_default_helper_the_amount_of_fec_follows_the_reported_loss() -> Result<()> {
    let mut world = World::new(true)?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, _) = world.negotiate()?;
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    world.only_first_transmissions = Some((media_from, media_payload_type));

    // Ten frames a second of five packets (about 140 kbit/s, inside the congestion
    // controller's start estimate). Five seconds without loss, then fifteen in which the
    // network loses the third packet of every fourth frame (a twentieth of the packets) and
    // every retransmission.
    const QUIET: u16 = 50;
    const FRAMES: u16 = 200;
    let lossy = |frame: u16| frame >= QUIET && frame.is_multiple_of(4);
    let mut fec_by_frame = vec![0usize; usize::from(FRAMES)];
    for frame in 0..FRAMES {
        if lossy(frame) {
            world.lose.insert((media_from, frame * 5 + 2));
        }
        let before = world.srtp.iter().filter(|p| p.from == fec_from).count();
        for index in 0..5u16 {
            world.send_video(sender, frame * 5 + index, u32::from(frame), index == 4)?;
        }
        world.advance(Duration::from_millis(100))?;
        fec_by_frame[usize::from(frame)] =
            world.srtp.iter().filter(|p| p.from == fec_from).count() - before;
    }
    world.advance(Duration::from_millis(500))?;

    // No loss reported: no FEC, in the last second before the loss began.
    assert_eq!(
        fec_by_frame[usize::from(QUIET) - 10..usize::from(QUIET)]
            .iter()
            .sum::<usize>(),
        0,
        "FEC that helps nothing is not sent: {fec_by_frame:?}"
    );
    // Loss reported: FEC, in the last four seconds at least one packet for each lost one.
    assert!(
        fec_by_frame[usize::from(FRAMES) - 40..]
            .iter()
            .sum::<usize>()
            >= 10,
        "FEC once the loss is known: {fec_by_frame:?}"
    );
    let fec: Vec<&OnTheWire> = world
        .srtp
        .iter()
        .filter(|packet| packet.from == fec_from)
        .collect();
    assert!(
        fec.iter()
            .all(|packet| packet.ssrc == ssrc && packet.payload_type == 127),
        "{fec:?}"
    );
    assert!(
        world
            .srtp
            .iter()
            .filter(|packet| packet.from == media_from)
            .all(|packet| packet.payload_type != 127),
        "no FEC in the media's session"
    );
    // The last four seconds: every frame complete, the lost packets rebuilt octet for octet.
    let received = &world.peers[1].rtp;
    for frame in FRAMES - 40..FRAMES {
        for index in 0..5u16 {
            let sequence_number = frame * 5 + index;
            let packet = received
                .iter()
                .find(|packet| packet.header.sequence_number == sequence_number)
                .with_context(|| {
                    format!(
                        "packet {sequence_number} was not delivered; FEC packets sent while \
                         each frame left: {fec_by_frame:?}"
                    )
                })?;
            assert_eq!(packet.payload, video_payload(sequence_number));
        }
    }
    Ok(())
}

/// RFC 8854 section 8: "WebRTC implementations SHOULD prefer using RTX or Flexible FEC
/// retransmissions instead of FEC when the connection RTT is within the application's latency
/// budget". `configure_ulpfec_sessions` as it comes has the default budget (150 ms,
/// `FEC_DEFAULT_LATENCY_BUDGET`); the simulated round trip is far shorter and the video has
/// RTX, so once the RTCP session has measured the round trip, the loss the receiver reports is
/// left to retransmission: no FEC leaves, and RTX brings every lost packet back. The same call
/// with no budget (`configure_ulpfec_sessions_with(.., None)`, the application paying for
/// proactive FEC) sends FEC for the same loss, which shows the FEC session works.
#[test]
fn within_the_latency_budget_the_loss_is_left_to_rtx_and_no_fec_is_sent() -> Result<()> {
    const QUIET: u16 = 50;
    const FRAMES: u16 = 200;
    // Five seconds without loss (the round trip is measured), then fifteen in which the
    // network loses the third packet of every fourth frame, first transmissions only.
    fn lossy_call(chain: FecChain) -> Result<(Vec<usize>, usize, World)> {
        let mut world = World::with_chains(true, chain, chain)?;
        let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
        let (offer, _) = world.negotiate()?;
        let mids: Vec<String> = sections(&offer)
            .iter()
            .filter_map(|section| value(section, "mid").map(str::to_owned))
            .collect();
        world.gather()?;
        world.run("connect", |p| p[0].connected && p[1].connected)?;
        let media_from = world.peers[0].addr_of(&mids[0])?;
        let fec_from = world.peers[0].addr_of(&mids[1])?;
        world.lose_only_payload_type = Some(world.media_payload_type(sender));
        let mut fec_by_frame = vec![0usize; usize::from(FRAMES)];
        for frame in 0..FRAMES {
            if frame >= QUIET && frame % 4 == 0 {
                world.lose.insert((media_from, frame * 5 + 2));
            }
            let before = world.srtp.iter().filter(|p| p.from == fec_from).count();
            for index in 0..5u16 {
                world.send_video(sender, frame * 5 + index, u32::from(frame), index == 4)?;
            }
            world.advance(Duration::from_millis(100))?;
            fec_by_frame[usize::from(frame)] =
                world.srtp.iter().filter(|p| p.from == fec_from).count() - before;
        }
        world.advance(Duration::from_millis(500))?;
        let lost = world
            .srtp
            .iter()
            .filter(|packet| packet.from == media_from && packet.lost)
            .count();
        Ok((fec_by_frame, lost, world))
    }
    let last = |fec_by_frame: &[usize]| {
        fec_by_frame[usize::from(FRAMES) - 40..]
            .iter()
            .sum::<usize>()
    };

    let (proactive, lost, _) = lossy_call(FecChain::Helper)?;
    assert!(lost >= 30, "the network lost media packets: {lost}");
    assert!(
        last(&proactive) >= 10,
        "without a budget the loss is met with FEC: {proactive:?}"
    );

    let (fec_by_frame, lost, world) = lossy_call(FecChain::HelperWithLatencyBudget)?;
    assert!(lost >= 30, "the network lost media packets: {lost}");
    assert_eq!(
        last(&fec_by_frame),
        0,
        "within the latency budget no FEC is sent for the loss: {fec_by_frame:?}"
    );
    // Retransmission repaired it: every packet of the last four seconds was delivered whole.
    let received = &world.peers[1].rtp;
    for frame in FRAMES - 40..FRAMES {
        for index in 0..5u16 {
            let sequence_number = frame * 5 + index;
            let packet = received
                .iter()
                .find(|packet| packet.header.sequence_number == sequence_number)
                .with_context(|| format!("packet {sequence_number} was not delivered"))?;
            assert_eq!(packet.payload, video_payload(sequence_number));
        }
    }
    Ok(())
}

/// RFC 5109 section 14.3: "If the answerer accepts the usage of FEC, the answerer simply
/// accepts the FEC RTP session and the grouping in the offer by including the same grouping in
/// the answer." An answer that keeps the FEC section and leaves the group out has not agreed
/// what the section protects: the offerer sends no FEC in it.
#[test]
fn an_answer_without_the_grouping_sets_up_no_fec() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::FixedAmount)?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, answer) = world.negotiate_with(|answer| {
        answer
            .lines()
            .filter(|line| !line.starts_with("a=group:FEC-FR"))
            .map(|line| format!("{line}\r\n"))
            .collect()
    })?;
    assert!(offer.contains("a=group:FEC-FR "), "{offer}");
    assert!(!answer.contains("a=group:FEC"), "{answer}");
    assert!(
        sections(&answer)[1][0].starts_with("m=video 9 "),
        "{answer}"
    );
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    for sequence_number in 0..20u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
    }
    world.advance(Duration::from_millis(300))?;
    assert_eq!(world.peers[1].rtp.len(), 20, "the media goes on");
    assert!(
        world.srtp.iter().all(|packet| packet.from == media_from),
        "nothing but the media's session carries RTP: {:?}",
        world
            .srtp
            .iter()
            .filter(|packet| packet.from == fec_from)
            .collect::<Vec<_>>()
    );
    assert!(world.srtp.iter().all(|packet| packet.payload_type != 127));
    Ok(())
}

/// What arrives in a FEC session is that session's and nothing else: a peer that accepted
/// one and has no FEC decoder in its chain gives its application the media and only the
/// media (no packet of the FEC payload type, no second track), and what was lost stays lost.
#[test]
fn fec_of_a_session_never_reaches_the_application_as_media() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::None)?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, _) = world.negotiate()?;
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    world.lose.insert((media_from, 1));
    world.only_first_transmissions = Some((media_from, media_payload_type));
    for sequence_number in 0..20u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
        world.advance(Duration::from_millis(2))?;
    }
    world.advance(Duration::from_secs(2))?;

    assert_eq!(
        world
            .srtp
            .iter()
            .filter(|packet| packet.from == fec_from && !packet.lost)
            .count(),
        4,
        "the FEC arrived"
    );
    let received = &world.peers[1].rtp;
    assert_eq!(received.len(), 19, "{received:?}");
    assert!(received.iter().all(
        |packet| packet.header.ssrc == ssrc && packet.header.payload_type == media_payload_type
    ));
    assert!(
        !received
            .iter()
            .any(|packet| packet.header.sequence_number == 1),
        "nothing rebuilt the lost packet"
    );
    assert_eq!(world.peers[1].tracks, 1);
    Ok(())
}

/// A FEC session added to a call that is already up (RFC 9143 section 7.5.2 for its section:
/// a new section outside the BUNDLE group): the next offer gives it a transport of its own,
/// which the application gathers for, and the stream that was already being sent is
/// protected there from then on.
#[test]
fn a_fec_session_added_to_an_established_call_gets_a_transport_of_its_own() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::FixedAmount)?;
    let (sender, video) = world.add_video()?;
    world.negotiate()?;
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    for sequence_number in 0..5u16 {
        world.send_video(sender, sequence_number, 0, sequence_number == 4)?;
    }
    world.advance(Duration::from_millis(200))?;
    assert_eq!(world.peers[1].rtp.len(), 5);
    assert_eq!(world.peers[0].pc.ice_transport_sections().len(), 1);

    world.peers[0]
        .pc
        .add_fec_session(video, RTCFecGroupSemantics::FecFr)?;
    let (offer, answer) = world.negotiate()?;
    for sdp in [&offer, &answer] {
        let media = sections(sdp);
        assert_eq!(media.len(), 2, "{sdp}");
        let (video_mid, fec_mid) = (
            value(&media[0], "mid").context("mid")?,
            value(&media[1], "mid").context("mid")?,
        );
        let session = session_lines(sdp);
        assert!(
            session.contains(&format!("a=group:FEC-FR {video_mid} {fec_mid}").as_str()),
            "{sdp}"
        );
        assert!(
            session.contains(&format!("a=group:BUNDLE {video_mid}").as_str()),
            "{sdp}"
        );
        assert!(media[1][0].starts_with("m=video 9 "), "{sdp}");
        assert!(value(&media[1], "ice-ufrag").is_some(), "{sdp}");
    }
    assert_eq!(
        world.peers[0].pc.ice_transport_sections().len(),
        2,
        "the FEC section has a transport of its own"
    );
    assert_eq!(world.peers[1].pc.ice_transport_sections().len(), 2);
    world.gather()?;
    world.advance(Duration::from_secs(3))?;
    assert!(world.peers[0].connected && world.peers[1].connected);

    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    assert_ne!(media_from, fec_from);
    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    world.lose.insert((media_from, 7));
    world.only_first_transmissions = Some((media_from, media_payload_type));
    for sequence_number in 5..15u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
        world.advance(Duration::from_millis(2))?;
    }
    world.advance(Duration::from_millis(300))?;

    let fec: Vec<&OnTheWire> = world
        .srtp
        .iter()
        .filter(|packet| packet.from == fec_from)
        .collect();
    assert_eq!(
        fec.len(),
        2,
        "one FEC packet for each frame: {:?}",
        world.srtp
    );
    assert!(
        fec.iter()
            .all(|packet| packet.ssrc == ssrc && packet.payload_type == 127)
    );
    let rebuilt = world.peers[1]
        .rtp
        .iter()
        .find(|packet| packet.header.sequence_number == 7)
        .context("the lost packet was not rebuilt")?;
    assert_eq!(rebuilt.payload, video_payload(7));
    Ok(())
}

/// `sdp` with every line `rewrite` maps to `Some` replaced, and those it maps to `None` left
/// out; lines it returns unchanged are kept.
fn rewrite_lines(sdp: &str, rewrite: impl Fn(&str) -> Option<String>) -> String {
    sdp.lines()
        .filter_map(|line| rewrite(line).map(|line| format!("{line}\r\n")))
        .collect()
}

/// FEC that names an SSRC the protected receiver does not hold is discarded, silently.
///
/// The offerer sends two videos and a FEC session for the first. The answerer is told (its
/// copy of the offer is edited) that the session protects the second video, so every FEC
/// packet that arrives in the session names an SSRC (the first video's) that the receiver the
/// session protects does not hold. Such a packet repairs nothing and counts for nothing: it
/// is not FEC for the first video, which loses what the network lost, nor for the second
/// (webrtc-stats 7.1 counts a FEC stream's packets on "the relevant" inbound stream, and here
/// there is none), and it is not unassociated media either (RFC 8830 section 3.1: its
/// transport and payload type name the FEC section; `discarded_rtp_packets` and
/// `OnUnassociatedRtpDiscarded` are for media no stream took).
#[test]
fn fec_naming_an_ssrc_the_protected_receiver_does_not_hold_is_discarded_silently() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::FixedAmount)?;
    let (first, first_video) = world.add_video()?;
    let (second, _) = world.add_video()?;
    world.peers[0]
        .pc
        .add_fec_session(first_video, RTCFecGroupSemantics::FecFr)?;
    let offer = world.peers[0].pc.create_offer(None)?.sdp;
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    assert_eq!(mids.len(), 3, "{offer}");
    let as_sent = format!("a=group:FEC-FR {} {}", mids[0], mids[2]);
    let as_seen = format!("a=group:FEC-FR {} {}", mids[1], mids[2]);
    let (offer, answer) = world.negotiate_editing(
        |offer| rewrite_lines(&offer, |line| Some(line.replace(&as_sent, &as_seen))),
        |answer| rewrite_lines(&answer, |line| Some(line.replace(&as_seen, &as_sent))),
    )?;
    assert!(offer.contains(&as_sent), "{offer}");
    assert!(answer.contains(&as_sent), "{answer}");
    assert_eq!(world.peers[0].pc.fec_session_protects(2), Some(0));
    assert_eq!(
        world.peers[1].pc.fec_session_protects(2),
        Some(1),
        "the answerer protects the second video"
    );

    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[2])?;
    let first_ssrc = world.sender_ssrc(first);
    let second_ssrc = world.sender_ssrc(second);
    let media_payload_type = world.media_payload_type(first);
    world.lose.insert((media_from, 8));
    world.only_first_transmissions = Some((media_from, media_payload_type));
    for sequence_number in 0..20u16 {
        let frame = u32::from(sequence_number / 5);
        let last = sequence_number % 5 == 4;
        world.send_video(first, sequence_number, frame, last)?;
        world.send_video(second, sequence_number.wrapping_add(1000), frame, last)?;
        world.advance(Duration::from_millis(2))?;
    }
    world.advance(Duration::from_millis(300))?;

    let fec: Vec<&OnTheWire> = world
        .srtp
        .iter()
        .filter(|packet| packet.from == fec_from && !packet.lost)
        .collect();
    assert_eq!(fec.len(), 4, "one FEC packet per frame: {:?}", world.srtp);
    assert!(fec.iter().all(|packet| packet.ssrc == first_ssrc));

    let received = &world.peers[1].rtp;
    assert!(
        !received
            .iter()
            .any(|p| p.header.ssrc == first_ssrc && p.header.sequence_number == 8),
        "nothing was rebuilt from FEC for a stream the session does not protect"
    );
    assert_eq!(
        received
            .iter()
            .filter(|p| p.header.ssrc == first_ssrc)
            .count(),
        19
    );
    assert_eq!(
        received
            .iter()
            .filter(|p| p.header.ssrc == second_ssrc)
            .count(),
        20
    );
    assert!(received.iter().all(|p| p.header.payload_type != 127));
    assert_eq!(world.peers[1].tracks, 2, "no track for the FEC");
    assert_eq!(world.peers[1].pc.discarded_rtp_packets(), 0);
    assert!(
        world.peers[1].unassociated.is_empty(),
        "{:?}",
        world.peers[1].unassociated
    );

    let now = world.now;
    let report = world.peers[1].pc.get_stats(now, StatsSelector::None);
    for ssrc in [first_ssrc, second_ssrc] {
        let inbound = report
            .inbound_rtp_streams()
            .find(|stream| stream.received_rtp_stream_stats.rtp_stream_stats.ssrc == ssrc)
            .context("an inbound-rtp for each video")?;
        assert_eq!(inbound.fec_packets_received, 0, "SSRC {ssrc}");
        assert_eq!(
            inbound.received_rtp_stream_stats.packets_received,
            if ssrc == first_ssrc { 19 } else { 20 },
            "SSRC {ssrc}: the media alone"
        );
    }
    let fec_stats = world.peers[1].pc.fec_stats().received;
    assert!(
        fec_stats
            .iter()
            .all(|stream| stream.fec_packets_received == 0 && stream.packets_recovered == 0),
        "{fec_stats:?}"
    );
    Ok(())
}

/// FEC that arrives before the first media packet of a stream whose SSRC the offer does not
/// declare (RFC 8843 section 9.2: the stream is found by its `mid` when its first packet
/// comes) is dropped as `conf/srtp-2-unsignalled-rtx` drops RTX that comes early: there is
/// nothing to repair yet, and it is not unassociated media (RFC 8830 section 3.1). The first
/// frame's media is lost whole, so its FEC packet reaches the answerer before any media of
/// the stream; once the media arrives and the stream is bound, the FEC of the frames after it
/// rebuilds what they lose and counts for the stream.
#[test]
fn fec_before_the_first_media_packet_of_an_undeclared_stream_is_dropped_silently() -> Result<()> {
    let mut world = World::with_chains(true, FecChain::FixedAmount, FecChain::FixedAmount)?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    // The answerer's copy of the offer declares no SSRC.
    let (offer, _) = world.negotiate_editing(
        |offer| {
            rewrite_lines(&offer, |line| {
                (!line.starts_with("a=ssrc:") && !line.starts_with("a=ssrc-group:"))
                    .then(|| line.to_owned())
            })
        },
        |answer| answer,
    )?;
    assert!(offer.contains("a=ssrc:"), "{offer}");
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let media_from = world.peers[0].addr_of(&mids[0])?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    let ssrc = world.sender_ssrc(sender);
    let media_payload_type = world.media_payload_type(sender);
    // The first frame is lost whole; then one packet of each of the next two frames.
    for sequence_number in [0u16, 1, 2, 3, 4, 8, 14] {
        world.lose.insert((media_from, sequence_number));
    }
    world.only_first_transmissions = Some((media_from, media_payload_type));
    for sequence_number in 0..20u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
        world.advance(Duration::from_millis(2))?;
    }
    world.advance(Duration::from_millis(300))?;

    // The first FEC packet left before any media packet that arrived.
    let first_fec = world
        .srtp
        .iter()
        .position(|packet| packet.from == fec_from)
        .context("FEC was sent")?;
    let first_media = world
        .srtp
        .iter()
        .position(|packet| packet.from == media_from && packet.ssrc == ssrc && !packet.lost)
        .context("media arrived")?;
    assert!(first_fec < first_media, "{:?}", world.srtp);
    assert_eq!(
        world
            .srtp
            .iter()
            .filter(|packet| packet.from == fec_from && !packet.lost)
            .count(),
        4,
        "{:?}",
        world.srtp
    );

    // Dropped silently.
    assert_eq!(world.peers[1].pc.discarded_rtp_packets(), 0);
    assert!(
        world.peers[1].unassociated.is_empty(),
        "{:?}",
        world.peers[1].unassociated
    );
    // The stream that came afterwards is repaired: every packet from 5 on, 8 and 14 rebuilt.
    let received = &world.peers[1].rtp;
    for sequence_number in 5..20u16 {
        let packet = received
            .iter()
            .find(|packet| packet.header.sequence_number == sequence_number)
            .with_context(|| format!("packet {sequence_number} was not delivered"))?;
        assert_eq!(packet.header.ssrc, ssrc);
        assert_eq!(packet.payload, video_payload(sequence_number));
    }
    assert!(
        received.iter().all(|p| p.header.sequence_number >= 5),
        "nothing of the first frame"
    );
    assert_eq!(world.peers[1].tracks, 1);
    // Only the FEC that came after the stream counts for it.
    let now = world.now;
    let report = world.peers[1].pc.get_stats(now, StatsSelector::None);
    let inbound = report
        .inbound_rtp_streams()
        .find(|stream| stream.received_rtp_stream_stats.rtp_stream_stats.ssrc == ssrc)
        .context("an inbound-rtp for the media stream")?;
    assert_eq!(inbound.fec_packets_received, 3);
    let fec_stats = world.peers[1].pc.fec_stats().received;
    assert_eq!(fec_stats.len(), 1, "{fec_stats:?}");
    assert_eq!(fec_stats[0].fec_packets_received, 3);
    assert_eq!(fec_stats[0].packets_recovered, 2);
    Ok(())
}

/// A FEC session's congestion feedback. The FEC session is an RTP session on a transport of
/// its own (RFC 5109 section 14.1, which keeps it separate for "the use of different network
/// paths"), with a congestion controller of its own: RFC 8836 section 2 controls each path, and
/// the media's controller cannot see this one. So its section states what the media sections
/// state for that: the transport-wide sequence number extension with `a=rtcp-fb:<pt>
/// transport-cc` (draft-holmer-rmcat-transport-wide-cc-extensions-01 sections 3 and 4) and
/// `a=rtcp-fb:<pt> ack ccfb` (RFC 8888 section 6). The answer keeps "only one of the offered
/// congestion control feedback mechanisms" (RFC 8888 section 6), RFC 8888 as for the media,
/// and the sender's chain gets RFC 8888 reports about its FEC stream from the FEC session's
/// transport.
#[test]
fn a_fec_session_carries_its_own_congestion_feedback() -> Result<()> {
    let (seen, numbers) = fec_session_feedback(CongestionFeedback::Negotiated, |offer, answer| {
        let twcc = rtci::sdp::extmap::TRANSPORT_CC_URI;
        let fec = &sections(offer)[1];
        assert_eq!(
            extmaps(fec),
            vec![format!("a=extmap:{TRANSPORT_CC_ID} {twcc}")],
            "{offer}"
        );
        assert!(fec.contains(&"a=rtcp-fb:127 transport-cc"), "{offer}");
        assert!(fec.contains(&"a=rtcp-fb:127 ack ccfb"), "{offer}");
        let fec = &sections(answer)[1];
        assert!(extmaps(fec).is_empty(), "{answer}");
        assert!(!fec.contains(&"a=rtcp-fb:127 transport-cc"), "{answer}");
        assert!(fec.contains(&"a=rtcp-fb:127 ack ccfb"), "{answer}");
    })?;
    assert!(
        seen.ccfb > 0,
        "RFC 8888 reports about the FEC stream: {seen:?}"
    );
    assert_eq!(seen.transport_cc, 0, "{seen:?}");
    assert!(numbers.iter().all(Option::is_none), "{numbers:?}");
    Ok(())
}

/// The same with transport-wide congestion control only, as browsers offer it
/// (`CongestionFeedback::Twcc` at both ends): the FEC section offers and answers the
/// extension and `transport-cc`, every FEC packet carries a transport-wide sequence number of
/// the FEC session's own sequence, and transport-cc feedback about the FEC stream reaches the
/// sender.
#[test]
fn a_fec_session_carries_its_own_transport_wide_sequence() -> Result<()> {
    let (seen, numbers) = fec_session_feedback(CongestionFeedback::Twcc, |offer, answer| {
        let twcc = rtci::sdp::extmap::TRANSPORT_CC_URI;
        for (what, sdp) in [("offer", offer), ("answer", answer)] {
            let fec = &sections(sdp)[1];
            assert_eq!(
                extmaps(fec),
                vec![format!("a=extmap:{TRANSPORT_CC_ID} {twcc}")],
                "{what}: {sdp}"
            );
            assert!(fec.contains(&"a=rtcp-fb:127 transport-cc"), "{what}: {sdp}");
            assert!(!fec.contains(&"a=rtcp-fb:127 ack ccfb"), "{what}: {sdp}");
        }
    })?;
    assert!(
        seen.transport_cc > 0,
        "transport-cc feedback about the FEC stream: {seen:?}"
    );
    let numbers: Vec<u16> = numbers
        .into_iter()
        .collect::<Option<_>>()
        .context("every FEC packet carries a transport-wide sequence number")?;
    for pair in numbers.windows(2) {
        assert_eq!(
            pair[1],
            pair[0].wrapping_add(1),
            "the session's own sequence: {numbers:?}"
        );
    }
    Ok(())
}

fn extmaps(section: &[&str]) -> Vec<String> {
    section
        .iter()
        .filter(|l| l.starts_with("a=extmap:"))
        .map(|l| (*l).to_owned())
        .collect()
}

/// Two peers with `congestion_feedback` and a FEC session from the offerer, `check`ed on the
/// offer and the answer; twenty frames, one FEC packet each. Returns the feedback the offerer's
/// chain read about its FEC stream and the transport-wide sequence number each FEC packet left
/// the chain with.
fn fec_session_feedback(
    congestion_feedback: CongestionFeedback,
    check: impl Fn(&str, &str),
) -> Result<(FeedbackSeen, Vec<Option<u16>>)> {
    let mut world = World::with_peers(
        Peer::with_feedback(
            "10.0.0.1",
            false,
            FecChain::FixedAmount,
            congestion_feedback,
        )?,
        Peer::with_feedback("10.0.0.2", true, FecChain::FixedAmount, congestion_feedback)?,
    )?;
    let (sender, _, _) = world.add_video_with_fec_session(RTCFecGroupSemantics::FecFr)?;
    let (offer, answer) = world.negotiate()?;
    check(&offer, &answer);
    let mids: Vec<String> = sections(&offer)
        .iter()
        .filter_map(|section| value(section, "mid").map(str::to_owned))
        .collect();
    world.gather()?;
    world.run("connect", |p| p[0].connected && p[1].connected)?;
    let fec_from = world.peers[0].addr_of(&mids[1])?;
    for sequence_number in 0..100u16 {
        world.send_video(
            sender,
            sequence_number,
            u32::from(sequence_number / 5),
            sequence_number % 5 == 4,
        )?;
        world.advance(Duration::from_millis(10))?;
    }
    world.advance(Duration::from_secs(1))?;
    let on_the_wire = world
        .srtp
        .iter()
        .filter(|packet| packet.from == fec_from)
        .count();
    assert_eq!(on_the_wire, 20, "one FEC packet per frame");
    let mut seen = std::mem::take(&mut *world.peers[0].feedback.lock().unwrap());
    assert_eq!(seen.fec_streams.len(), 1, "{seen:?}");
    assert_eq!(seen.sent.len(), 20, "{seen:?}");
    let numbers = std::mem::take(&mut seen.sent);
    Ok((seen, numbers))
}
