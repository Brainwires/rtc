//! FlexFEC-03 end to end: the encoder protects, the path loses, the decoder rebuilds.
//!
//! The two halves of [`play-from-disk-fec`](../examples/play-from-disk-fec) and
//! [`save-to-disk-fec`](../examples/save-to-disk-fec) in one process, with the assertion those
//! examples can only gesture at: **every media packet the sender discarded arrives at the
//! receiver, and arrives marked as rebuilt.**
//!
//! # Why sequence numbers rather than counts
//!
//! A recovered packet is re-injected where the decoder finishes rebuilding it, not where it would
//! have arrived, so the inbound stream is not in sequence order. Counting is therefore not enough —
//! "we dropped 10 and received 200" holds just as well if FEC rebuilt the wrong ten. Both sides
//! report the sequence numbers they acted on and the test compares the two *sets*, which is order
//! independent and says exactly which packets were involved.
//!
//! # Why the chain is this small
//!
//! Neither side calls `register_default_interceptors`. With the NACK pair in the chain the receiver
//! would ask for the missing packets and the sender would retransmit them, so the packets would
//! come back and the test would pass with the FEC decoder doing nothing at all. Retransmission is a
//! perfectly good recovery mechanism; it is just not the one under test.
//!
//! # Why the amount of FEC is fixed
//!
//! Both encoders follow the loss the receiver reports by default (draft-03 and RFC 8627 section
//! 8, `FecRate`): a receiver report that shows no loss turns the repair packets off until one
//! shows some. The RTCP session runs in every connection (RFC 8834 section 4.1), so whether the
//! first receiver report lands before the first drop decided whether the first protected block
//! had a repair packet at all: the test failed most runs on the first loss. It is about recovery,
//! so it sends one repair packet per block throughout (`with_adaptive_rate(false)`).

use anyhow::Result;
use bytes::BytesMut;
use rtci::Error;
use rtci::interceptor::{
    Attribute, FlexFec03ReceiveBuilder, FlexFec03SendBuilder, FlexFecProtection,
    FlexFecReceiveBuilder, FlexFecSendBuilder, Interceptor, Packet, Registry, Slot, StreamInfo,
    TaggedPacket,
};
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_FLEX_FEC, MIME_TYPE_FLEX_FEC03, MIME_TYPE_VP8, MediaEngine,
};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::{RTCIceConnectionState, RTCPeerConnectionState};
use rtci::peer_connection::transport::RTCDtlsRole;
use rtci::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RTCRtpFecParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit, SSRC};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

mod common;

const VP8_PT: u8 = 96;
const FLEX_FEC_PT: u8 = 49;

const MEDIA_SSRC: SSRC = 0x1111_1111;
const FEC_SSRC: SSRC = 0x2222_2222;

/// One repair packet per ten media packets recovers a single loss anywhere in the block.
const NUM_MEDIA_PACKETS: u32 = 10;
const NUM_FEC_PACKETS: u32 = 1;

/// Drop one media packet in twenty.
///
/// Chosen against the repair rate above, not for realism: at most one loss lands in any block of
/// ten, so every loss is recoverable and the test can demand *all* of them back. At one in five —
/// what `play-from-disk-fec` defaults to — most blocks lose two and the correct expectation would
/// be a fraction, which is a much weaker thing to assert.
const DROP_ONE_IN: u64 = 20;

/// Enough to exercise twenty FEC blocks, so a systematic failure cannot hide behind one lucky one.
const MEDIA_PACKETS_TO_SEND: u16 = 200;

/// The drop filter stands in for the network: below every built-in slot, so the packet is gone only
/// after everything on the sending side has already accounted for it.
const DROP_FILTER_SLOT: usize = 400;

/// The recorder sits immediately application-ward of `Slot::FecDecoder` (10_300) — the earliest
/// point at which [`Attribute::RecoveredByFec`] exists to be read.
const RECOVERY_RECORDER_SLOT: usize = 10_450;

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Discards one media packet in `drop_one_in` and reports the sequence number it discarded.
///
/// Repair packets are exempt: dropping those would be testing something else. They are identified
/// by the FEC SSRC the stream negotiated, learned at bind.
struct DropFilter {
    fec_ssrcs: Vec<SSRC>,
    media_packets: u64,
    dropped_tx: UnboundedSender<u16>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl DropFilter {
    fn new(dropped_tx: UnboundedSender<u16>) -> Self {
        Self {
            fec_ssrcs: Vec::new(),
            media_packets: 0,
            dropped_tx,
            read_queue: VecDeque::new(),
            write_queue: VecDeque::new(),
        }
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for DropFilter {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = rtci::interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        let Packet::Rtp(ref rtp_packet) = msg.message.packet else {
            self.write_queue.push_back(msg);
            return Ok(());
        };

        if self.fec_ssrcs.contains(&rtp_packet.header.ssrc) {
            self.write_queue.push_back(msg);
            return Ok(());
        }

        self.media_packets += 1;
        if self.media_packets.is_multiple_of(DROP_ONE_IN) {
            let _ = self.dropped_tx.send(rtp_packet.header.sequence_number);
            // Not queued: nothing below this point ever sees it, exactly as if the path had lost it.
            return Ok(());
        }

        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }

    fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        None
    }
}

impl Interceptor for DropFilter {
    fn bind_local_stream(&mut self, info: &StreamInfo) {
        if let Some(ssrc_fec) = info.ssrc_fec {
            self.fec_ssrcs.push(ssrc_fec);
        }
    }
    fn unbind_local_stream(&mut self, info: &StreamInfo) {
        if let Some(ssrc_fec) = info.ssrc_fec {
            self.fec_ssrcs.retain(|ssrc| *ssrc != ssrc_fec);
        }
    }
    fn bind_remote_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _info: &StreamInfo) {}
}

/// Reports every inbound media packet's sequence number, and whether the decoder rebuilt it.
struct RecoveryRecorder {
    fec_ssrcs: Vec<SSRC>,
    arrivals_tx: UnboundedSender<(u16, bool)>,
    read_queue: VecDeque<TaggedPacket>,
    write_queue: VecDeque<TaggedPacket>,
}

impl RecoveryRecorder {
    fn new(arrivals_tx: UnboundedSender<(u16, bool)>) -> Self {
        Self {
            fec_ssrcs: Vec::new(),
            arrivals_tx,
            read_queue: VecDeque::new(),
            write_queue: VecDeque::new(),
        }
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for RecoveryRecorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = rtci::interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtp(ref rtp_packet) = msg.message.packet
            && !self.fec_ssrcs.contains(&rtp_packet.header.ssrc)
        {
            let _ = self.arrivals_tx.send((
                rtp_packet.header.sequence_number,
                msg.message.has(&Attribute::RecoveredByFec),
            ));
        }
        self.read_queue.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read_queue.pop_front()
    }

    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Self::Error> {
        self.write_queue.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write_queue.pop_front()
    }

    fn handle_timeout(&mut self, _now: Instant) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        None
    }
}

impl Interceptor for RecoveryRecorder {
    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        if let Some(ssrc_fec) = info.ssrc_fec {
            self.fec_ssrcs.push(ssrc_fec);
        }
    }
    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        if let Some(ssrc_fec) = info.ssrc_fec {
            self.fec_ssrcs.retain(|ssrc| *ssrc != ssrc_fec);
        }
    }
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
}

fn video_codec() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_VP8.to_owned(),
            clock_rate: 90000,
            channels: 0,
            sdp_fmtp_line: "".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: VP8_PT,
    }
}

/// Which FlexFEC the two peers negotiate and run.
#[derive(Clone, Copy, PartialEq)]
enum Fec {
    /// draft-ietf-payload-flexible-fec-scheme-03, `video/flexfec-03`.
    Draft03,
    /// RFC 8627, `video/flexfec`.
    Rfc8627,
}

impl Fec {
    fn mime_type(self) -> &'static str {
        match self {
            Fec::Draft03 => MIME_TYPE_FLEX_FEC03,
            Fec::Rfc8627 => MIME_TYPE_FLEX_FEC,
        }
    }

    /// The `a=rtpmap` line the negotiation must carry.
    fn rtpmap(self) -> String {
        match self {
            Fec::Draft03 => format!("a=rtpmap:{FLEX_FEC_PT} flexfec-03/90000"),
            Fec::Rfc8627 => format!("a=rtpmap:{FLEX_FEC_PT} flexfec/90000"),
        }
    }

    fn encoder(self, registry: Registry) -> Registry {
        match self {
            Fec::Draft03 => registry.with(
                Slot::FecEncoder,
                // The payloads here are not VP8 (no payload descriptor): no temporal layer is to be read from
                // them, so every packet is protected (`with_base_layer_only(false)`; RFC 8854 section 8).
                FlexFec03SendBuilder::new()
                    .with_base_layer_only(false)
                    .with_num_media_packets(NUM_MEDIA_PACKETS)
                    .with_num_fec_packets(NUM_FEC_PACKETS)
                    .with_adaptive_rate(false)
                    .build(),
            ),
            // One row packet per ten: the same overhead and the same one loss per block.
            Fec::Rfc8627 => registry.with(
                Slot::FecEncoder,
                FlexFecSendBuilder::new()
                    .with_base_layer_only(false)
                    .with_protection(FlexFecProtection::Row {
                        l: NUM_MEDIA_PACKETS as u8,
                    })
                    .with_adaptive_rate(false)
                    .build(),
            ),
        }
    }

    fn decoder(self, registry: Registry) -> Registry {
        match self {
            Fec::Draft03 => registry.with(Slot::FecDecoder, FlexFec03ReceiveBuilder::new().build()),
            Fec::Rfc8627 => registry.with(Slot::FecDecoder, FlexFecReceiveBuilder::new().build()),
        }
    }
}

fn fec_codec(fec: Fec) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: fec.mime_type().to_owned(),
            clock_rate: 90000,
            channels: 0,
            sdp_fmtp_line: "repair-window=10000000".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: FLEX_FEC_PT,
    }
}

fn media_engine(fec: Fec) -> Result<MediaEngine> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_codec(video_codec(), RtpCodecKind::Video)?;
    media_engine.register_codec(fec_codec(fec), RtpCodecKind::Video)?;
    Ok(media_engine)
}

#[tokio::test]
async fn flexfec03_recovers_every_dropped_packet() -> Result<()> {
    recovers_every_dropped_packet(Fec::Draft03).await
}

/// The same path with `video/flexfec` negotiated: the RFC 8627 coder binds on both sides (the
/// draft-03 one would recover nothing from its packets), and every dropped packet comes back.
#[tokio::test]
async fn rfc_8627_flexfec_recovers_every_dropped_packet() -> Result<()> {
    recovers_every_dropped_packet(Fec::Rfc8627).await
}

/// RFC 3711 section 10: "FEC [is] applied before SRTP processing on the sender side, and
/// after SRTP processing on the receiver side". The loss happens on the wire this time: SRTP
/// packets of the media SSRC are dropped after protection, as a network loses them. Their
/// payload is rebuilt plaintext only because the repair packets were made from the plaintext
/// RTP before SRTP protected both (and travel as SRTP themselves), and the receiver rebuilds
/// after SRTP has authenticated and decrypted what arrived. FEC over the ciphertext on one
/// side and over plaintext on the other recovers nothing that verifies.
#[tokio::test]
async fn fec_is_made_before_srtp_and_applied_after_it() -> Result<()> {
    run_fec(Fec::Rfc8627, true).await
}

async fn recovers_every_dropped_packet(fec: Fec) -> Result<()> {
    run_fec(fec, false).await
}

/// Whether `datagram` is an SRTP packet (RFC 7983: first byte 128 to 191, not RTCP) of
/// `ssrc`; then its sequence number.
fn srtp_sequence_number(datagram: &[u8], ssrc: SSRC) -> Option<u16> {
    let is_rtp = datagram.len() >= 12
        && (128..=191).contains(&datagram[0])
        && !(200..=204).contains(&datagram[1]);
    (is_rtp && datagram[8..12] == ssrc.to_be_bytes())
        .then(|| u16::from_be_bytes([datagram[2], datagram[3]]))
}

async fn run_fec(fec: Fec, drop_on_the_wire: bool) -> Result<()> {
    common::install_crypto_provider();
    env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .is_test(true)
        .try_init()
        .ok();

    let (dropped_tx, mut dropped_rx) = unbounded_channel::<u16>();
    let (arrivals_tx, mut arrivals_rx) = unbounded_channel::<(u16, bool)>();

    // ---- receiver (answerer) ----
    let answerer_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let answerer_local_addr = answerer_socket.local_addr()?;

    let mut answerer_media_engine = media_engine(fec)?;
    let answerer_registry = fec.decoder(Registry::new()).with(
        Slot::from(RECOVERY_RECORDER_SLOT),
        RecoveryRecorder::new(arrivals_tx),
    );

    let mut answerer_pc = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_setting_engine(
            SettingEngineBuilder::new()
                .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                .build(),
        )
        .with_media_engine(std::mem::take(&mut answerer_media_engine))
        .with_interceptor_registry(answerer_registry)
        .build(Instant::now())?;

    answerer_pc.add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(RTCRtpTransceiverInit {
            direction: RTCRtpTransceiverDirection::Recvonly,
            ..Default::default()
        }),
    )?;
    answerer_pc.add_local_candidate(
        RTCIceCandidate::from(&host_candidate(&answerer_local_addr)?).to_json()?,
    )?;

    // ---- sender (offerer) ----
    let offerer_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let offerer_local_addr = offerer_socket.local_addr()?;

    let mut offerer_media_engine = media_engine(fec)?;
    let offerer_registry = if drop_on_the_wire {
        fec.encoder(Registry::new())
    } else {
        fec.encoder(Registry::new()).with(
            Slot::from(DROP_FILTER_SLOT),
            DropFilter::new(dropped_tx.clone()),
        )
    };

    let mut offerer_pc = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_setting_engine(
            SettingEngineBuilder::new()
                .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                .build(),
        )
        .with_media_engine(std::mem::take(&mut offerer_media_engine))
        .with_interceptor_registry(offerer_registry)
        .build(Instant::now())?;

    let sender_id = offerer_pc.add_track(MediaStreamTrack::new(
        "stream".to_owned(),
        "video".to_owned(),
        "video".to_owned(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(MEDIA_SSRC),
                fec: Some(RTCRtpFecParameters { ssrc: FEC_SSRC }),
                ..Default::default()
            },
            codec: video_codec().rtp_codec,
            ..Default::default()
        }],
    ))?;
    offerer_pc.add_local_candidate(
        RTCIceCandidate::from(&host_candidate(&offerer_local_addr)?).to_json()?,
    )?;

    // ---- negotiate ----
    let offer = offerer_pc.create_offer(None)?;
    assert!(
        offer.sdp.contains(&fec.rtpmap()),
        "the offer must carry the repair codec, or nothing below tests FEC:\n{}",
        offer.sdp
    );
    assert!(
        offer
            .sdp
            .contains(&format!("a=fmtp:{FLEX_FEC_PT} repair-window=10000000")),
        "the required repair-window parameter goes in a=fmtp:\n{}",
        offer.sdp
    );
    assert!(
        offer
            .sdp
            .contains(&format!("a=ssrc-group:FEC-FR {MEDIA_SSRC} {FEC_SSRC}")),
        "the offer must group the repair flow with the media it repairs:\n{}",
        offer.sdp
    );

    offerer_pc.set_local_description(Instant::now(), offer.clone())?;
    answerer_pc.set_remote_description(Instant::now(), offer)?;
    let answer = answerer_pc.create_answer(None)?;
    assert!(
        answer.sdp.contains(&fec.rtpmap()),
        "the answerer must select the repair codec, or its decoder never binds:\n{}",
        answer.sdp
    );
    answerer_pc.set_local_description(Instant::now(), answer.clone())?;
    offerer_pc.set_remote_description(Instant::now(), answer)?;

    // ---- run ----
    let mut offerer_buf = vec![0u8; 2000];
    let mut answerer_buf = vec![0u8; 2000];
    let mut offerer_connected = false;
    let mut answerer_connected = false;
    let mut packets_sent: u16 = 0;
    let mut last_send = Instant::now();
    let mut finished_sending_at: Option<Instant> = None;

    let payload = bytes::Bytes::from(vec![0xAB; 200]);
    let start = Instant::now();
    let deadline = Duration::from_secs(30);

    while start.elapsed() < deadline {
        while let Some(msg) = offerer_pc.poll_write() {
            if drop_on_the_wire
                && let Some(sequence_number) = srtp_sequence_number(&msg.message, MEDIA_SSRC)
                && u64::from(sequence_number) % DROP_ONE_IN == 3
            {
                let _ = dropped_tx.send(sequence_number);
                continue;
            }
            offerer_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await?;
        }
        while let Some(msg) = answerer_pc.poll_write() {
            answerer_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await?;
        }

        while let Some(event) = offerer_pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(
                    RTCIceConnectionState::Failed,
                ) => return Err(anyhow::anyhow!("offerer ICE failed")),
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    if state == RTCPeerConnectionState::Failed {
                        return Err(anyhow::anyhow!("offerer peer connection failed"));
                    }
                    offerer_connected |= state == RTCPeerConnectionState::Connected;
                }
                _ => {}
            }
        }
        while let Some(event) = answerer_pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(
                    RTCIceConnectionState::Failed,
                ) => return Err(anyhow::anyhow!("answerer ICE failed")),
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    if state == RTCPeerConnectionState::Failed {
                        return Err(anyhow::anyhow!("answerer peer connection failed"));
                    }
                    answerer_connected |= state == RTCPeerConnectionState::Connected;
                }
                _ => {}
            }
        }

        // The application-facing stream is drained but not asserted on: `RTCMessage::RtpPacket`
        // carries no attributes, which is exactly why `RecoveryRecorder` exists.
        while let Some(TaggedRTCMessage { message, .. }) = answerer_pc.poll_read() {
            if let RTCMessage::RtpPacket(_, _) = message {}
        }

        if offerer_connected
            && answerer_connected
            && packets_sent < MEDIA_PACKETS_TO_SEND
            && last_send.elapsed() >= Duration::from_millis(2)
        {
            packets_sent += 1;
            last_send = Instant::now();

            let mut rtp_sender = offerer_pc
                .rtp_sender(sender_id)
                .ok_or(Error::ErrRTPSenderNotExisted)?;
            rtp_sender.write_rtp(
                Instant::now(),
                rtp::packet::Packet {
                    header: rtp::header::Header {
                        version: 2,
                        payload_type: VP8_PT,
                        // The identity under test. One per packet, from 1, so a reported
                        // sequence number names exactly one send.
                        sequence_number: packets_sent,
                        timestamp: u32::from(packets_sent) * 3000,
                        ssrc: MEDIA_SSRC,
                        ..Default::default()
                    },
                    payload: payload.clone(),
                },
            )?;

            if packets_sent == MEDIA_PACKETS_TO_SEND {
                finished_sending_at = Some(Instant::now());
            }
        }

        // Give the tail of the stream time to land: the last block's repair packet is emitted
        // after its tenth media packet, so recovery of a loss in that block necessarily trails
        // the last send.
        if finished_sending_at.is_some_and(|at| at.elapsed() > Duration::from_secs(2)) {
            break;
        }

        let next = offerer_pc
            .poll_timeout()
            .unwrap_or(Instant::now() + IDLE_TIMEOUT)
            .min(
                answerer_pc
                    .poll_timeout()
                    .unwrap_or(Instant::now() + IDLE_TIMEOUT),
            );
        let delay = next
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if delay.is_zero() {
            offerer_pc.handle_timeout(Instant::now())?;
            answerer_pc.handle_timeout(Instant::now())?;
            continue;
        }

        let timer = tokio::time::sleep(delay.min(Duration::from_millis(2)));
        tokio::pin!(timer);

        tokio::select! {
            _ = timer.as_mut() => {
                offerer_pc.handle_timeout(Instant::now())?;
                answerer_pc.handle_timeout(Instant::now())?;
            }
            res = offerer_socket.recv_from(&mut offerer_buf) => {
                let (n, peer_addr) = res?;
                offerer_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: offerer_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&offerer_buf[..n]),
                })?;
            }
            res = answerer_socket.recv_from(&mut answerer_buf) => {
                let (n, peer_addr) = res?;
                answerer_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: answerer_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&answerer_buf[..n]),
                })?;
            }
        }
    }

    offerer_pc.close()?;
    answerer_pc.close()?;

    // ---- collect ----
    let mut dropped = BTreeSet::new();
    while let Ok(sequence_number) = dropped_rx.try_recv() {
        dropped.insert(sequence_number);
    }

    let mut arrived = BTreeSet::new();
    let mut recovered = BTreeSet::new();
    while let Ok((sequence_number, was_recovered)) = arrivals_rx.try_recv() {
        if was_recovered {
            recovered.insert(sequence_number);
        } else {
            arrived.insert(sequence_number);
        }
    }

    log::info!(
        "sent {packets_sent}, dropped {}, arrived {}, recovered {}",
        dropped.len(),
        arrived.len(),
        recovered.len()
    );

    assert_eq!(
        MEDIA_PACKETS_TO_SEND, packets_sent,
        "the connection did not stay up long enough to send the whole stream"
    );

    // Guards the rest: with nothing dropped, every assertion below holds vacuously and the test
    // would pass on a build where FEC does nothing whatsoever.
    let expected_drops = usize::from(MEDIA_PACKETS_TO_SEND) / DROP_ONE_IN as usize;
    assert_eq!(
        expected_drops,
        dropped.len(),
        "the drop filter should have discarded one packet in {DROP_ONE_IN}"
    );

    // And nothing else went astray, so the recovery above is the whole story rather than one
    // effect among several.
    let all: BTreeSet<u16> = (1..=MEDIA_PACKETS_TO_SEND).collect();
    let delivered: BTreeSet<u16> = arrived.union(&recovered).copied().collect();
    assert_eq!(
        all,
        delivered,
        "packets neither delivered nor recovered: {:?}",
        all.difference(&delivered).collect::<Vec<_>>()
    );

    // Set equality in both directions: every dropped packet came back rebuilt, and nothing else
    // was rebuilt.
    //
    // The second half is the one with history. Until stream establishment moved into the
    // interceptor handler, sequence number 1 was always rebuilt as well — a duplicate of a packet
    // that had arrived perfectly well — because the packet that resolved the stream's codec had
    // already traversed the chain by the time the decoder was bound to it. See
    // `handler/stream_establishment.rs`.
    assert_eq!(
        dropped,
        recovered,
        "every dropped sequence number must be recovered, and only those:\n\
         dropped:   {dropped:?}\n\
         recovered: {recovered:?}\n\
         never recovered: {:?}\n\
         rebuilt but never lost: {:?}",
        dropped.difference(&recovered).collect::<Vec<_>>(),
        recovered.difference(&dropped).collect::<Vec<_>>()
    );

    // A recovered packet must not also have arrived: that would mean the decoder rebuilt something
    // it did not need to, and the sets above would agree for the wrong reason.
    assert!(
        arrived.is_disjoint(&recovered),
        "a packet was both received and recovered: {:?}",
        arrived.intersection(&recovered).collect::<Vec<_>>()
    );

    Ok(())
}

fn host_candidate(addr: &std::net::SocketAddr) -> Result<rtci::ice::candidate::Candidate> {
    Ok(CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: addr.ip().to_string(),
            port: addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?)
}
