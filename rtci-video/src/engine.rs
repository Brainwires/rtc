//! The glue between the pipelines and the `rtci` peer connection (feature `engine`):
//! [`VideoReceiver`] for an `RTCRtpReceiver`, [`VideoSender`] for an `RTCRtpSender`.
//!
//! ```rust,ignore
//! // On RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) for video:
//! let mut video = VideoReceiver::new(&mut pc, init.receiver_id, ReceiveConfig::default())?;
//! // For each RTCMessage::RtpPacket(track, packet) of its track:
//! video.handle_rtp(now, &packet);
//! // Whenever poll_timeout says, and after packets:
//! video.poll(&mut pc, now)?;                       // timers, PLI
//! while let Some((ssrc, request)) = video.poll_frame(now) {
//!     let outcome = decode(&request.frame);       // the application's decoder
//!     video.on_decoded(&mut pc, now, ssrc, request.token, outcome);
//! }
//! // At each picture's render time:
//! video.on_rendered(ssrc, now);
//! // Now and then:
//! video.update_stats(&mut pc, now);               // getStats()
//! ```

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use rtci::media_stream::MediaStreamTrackId;
use rtci::peer_connection::RTCPeerConnection;
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtcp::payload_feedbacks::reference_picture_selection_indication::ReferencePictureSelectionIndication;
use rtci::rtp::codec::dependency_descriptor::{
    DEPENDENCY_DESCRIPTOR_URI, DependencyDescriptorReader,
};
use rtci::rtp::extension::video_orientation_extension::VideoOrientationExtension;
use rtci::rtp_transceiver::RTCRtpReceiverId;
use rtci::rtp_transceiver::rtp_sender::RTCRtpCodecParameters;
use rtci::statistics::DecoderStatsUpdate;
use shared::marshal::Unmarshal;

use crate::frame::{Codec, VideoPacket};
use crate::keyframe::KeyFrameReason;
use crate::receive::{
    DecodeOutcome, DecodeRequest, DecodedPicture, ReceiveConfig, ReceivePipeline,
};
use crate::stats::ReceiveStats;

pub use crate::engine_send::{DEFAULT_RTP_MTU, RtpStart, VideoSender};

/// The playout-delay extension's URI (a webrtc.org experiment, no RFC).
pub const PLAYOUT_DELAY_URI: &str = "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay";

/// How many frames' orientations a stream remembers (see [`VideoReceiver::video_orientation`]):
/// more than a jitter buffer holds at any frame rate WebRTC uses.
const MAX_ORIENTATIONS: usize = 512;

/// Errors of the glue.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The receiver (or sender) is gone.
    #[error("no such receiver or sender")]
    NoReceiver,
    /// The RTP sender has no SSRC assigned.
    #[error("the sender has no SSRC")]
    NoSsrc,
    /// The RTP sender has no negotiated video codec.
    #[error("no negotiated video codec")]
    NoNegotiatedVideoCodec,
    /// The engine refused an operation.
    #[error("engine: {0}")]
    Engine(#[from] rtci::Error),
    /// The encoder failed ([`VideoSender`]).
    #[error(transparent)]
    Encode(#[from] crate::encoder::EncodeError),
}

struct Stream {
    pipeline: ReceivePipeline,
    descriptors: DependencyDescriptorReader,
    /// The NACK horizon last given to the engine.
    horizon_sent: Option<u16>,
    /// The Coordination of Video Orientation element of the latest frames that carried one,
    /// by RTP timestamp, oldest first.
    orientations: VecDeque<(u32, VideoOrientationExtension)>,
}

/// The receive pipelines of one video `RTCRtpReceiver`: one per SSRC it receives.
pub struct VideoReceiver {
    receiver: RTCRtpReceiverId,
    track: MediaStreamTrackId,
    config: ReceiveConfig,
    codecs: HashMap<u8, Codec>,
    pli: bool,
    /// The payload types for which `nack rpsi` was negotiated and whose format names a
    /// picture by its Picture ID (VP8, VP9).
    rpsi: HashSet<u8>,
    dd_id: Option<u8>,
    playout_delay_id: Option<u8>,
    video_orientation_id: Option<u8>,
    streams: HashMap<u32, Stream>,
    plis_sent: u32,
    rpsis_sent: u32,
    rtt: Option<Duration>,
}

impl VideoReceiver {
    /// Binds to `receiver` after negotiation.
    ///
    /// # Errors
    ///
    /// [`Error::NoReceiver`] when the receiver is gone.
    pub fn new(
        pc: &mut RTCPeerConnection,
        receiver: RTCRtpReceiverId,
        config: ReceiveConfig,
    ) -> Result<Self, Error> {
        let mut r = pc.rtp_receiver(receiver).ok_or(Error::NoReceiver)?;
        let track = r.track().track_id().clone();
        let params = r.get_parameters().rtp_parameters.clone();
        let mut codecs = HashMap::new();
        let mut pli = false;
        for c in &params.codecs {
            if let Some(codec) = Codec::from_mime_type(&c.rtp_codec.mime_type) {
                codecs.insert(c.payload_type, codec);
                pli |= c
                    .rtp_codec
                    .rtcp_feedback
                    .iter()
                    .any(|fb| fb.typ == "nack" && fb.parameter == "pli");
            }
        }
        let rpsi = rpsi_payload_types(&params.codecs);
        let ext = |uri: &str| {
            params
                .header_extensions
                .iter()
                .find(|e| e.uri == uri)
                .and_then(|e| u8::try_from(e.id).ok())
        };
        Ok(Self {
            receiver,
            track,
            codecs,
            pli,
            rpsi,
            dd_id: ext(DEPENDENCY_DESCRIPTOR_URI),
            playout_delay_id: ext(PLAYOUT_DELAY_URI),
            video_orientation_id: ext(rtci::rtp::extension::VIDEO_ORIENTATION_URI),
            streams: HashMap::new(),
            config,
            plis_sent: 0,
            rpsis_sent: 0,
            rtt: None,
        })
    }

    /// The track whose packets this receiver takes.
    pub fn track_id(&self) -> &MediaStreamTrackId {
        &self.track
    }

    /// PLIs sent.
    pub fn plis_sent(&self) -> u32 {
        self.plis_sent
    }

    /// Reference Picture Selection Indications sent (see [`poll`](Self::poll)).
    pub fn rpsis_sent(&self) -> u32 {
        self.rpsis_sent
    }

    /// The pipeline of `ssrc`.
    pub fn pipeline(&mut self, ssrc: u32) -> Option<&mut ReceivePipeline> {
        self.streams.get_mut(&ssrc).map(|s| &mut s.pipeline)
    }

    /// The SSRCs received.
    pub fn ssrcs(&self) -> Vec<u32> {
        self.streams.keys().copied().collect()
    }

    /// Takes an RTP packet of this receiver's track (`RTCMessage::RtpPacket`) that arrived at
    /// `now`. Packets of a payload type that is not a video codec (RTX, FEC: the engine has
    /// already repaired from them) are ignored.
    pub fn handle_rtp(&mut self, now: Instant, packet: &rtci::rtp::Packet) {
        let h = &packet.header;
        let Some(&codec) = self.codecs.get(&h.payload_type) else {
            return;
        };
        let config = self.config.clone();
        let rtt = self.rtt;
        let stream = self.streams.entry(h.ssrc).or_insert_with(|| {
            let mut pipeline = ReceivePipeline::new(codec, now, config);
            if let Some(rtt) = rtt {
                pipeline.set_rtt(rtt);
            }
            Stream {
                pipeline,
                descriptors: DependencyDescriptorReader::new(),
                horizon_sent: None,
                orientations: VecDeque::new(),
            }
        });
        if let Some(orientation) = self
            .video_orientation_id
            .and_then(|id| h.get_extension(id))
            .and_then(|b| VideoOrientationExtension::unmarshal(&mut b.as_ref()).ok())
        {
            // One entry per frame: the frame's last element counts.
            if let Some(i) = stream
                .orientations
                .iter()
                .rposition(|(ts, _)| *ts == h.timestamp)
            {
                stream.orientations[i].1 = orientation;
            } else {
                if stream.orientations.len() == MAX_ORIENTATIONS {
                    stream.orientations.pop_front();
                }
                stream.orientations.push_back((h.timestamp, orientation));
            }
        }
        let mut dependency_descriptor = None;
        if let Some(id) = self.dd_id
            && let Some(bytes) = h.get_extension(id)
        {
            match stream.descriptors.read(&bytes) {
                Ok(Some(dd)) => dependency_descriptor = Some(dd),
                Ok(None) | Err(_) => {
                    stream.pipeline.on_missing_structure(now);
                    return;
                }
            }
        }
        let playout_delay_ms = self.playout_delay_id.and_then(|id| {
            let b = h.get_extension(id)?;
            if b.len() < 3 {
                return None;
            }
            let min = (u32::from(b[0]) << 4) | (u32::from(b[1]) >> 4);
            let max = ((u32::from(b[1]) & 0x0f) << 8) | u32::from(b[2]);
            Some((min, max))
        });
        stream.pipeline.insert_packet(VideoPacket {
            arrival: now,
            sequence_number: h.sequence_number,
            timestamp: h.timestamp,
            marker: h.marker,
            payload_type: h.payload_type,
            ssrc: h.ssrc,
            payload: packet.payload.clone(),
            dependency_descriptor,
            playout_delay_ms,
            retransmitted: false,
        });
    }

    /// The orientation of the frame of `ssrc` with the RTP timestamp `rtp_timestamp` (a
    /// [`DecodeRequest`]'s `frame.frame.rtp_timestamp`): the Coordination of Video Orientation
    /// element (`urn:3gpp:video-orientation`, 3GPP TS 26.114 section 7.4.5) its packets
    /// carried, when the receiver negotiated the extension. RFC 7742 section 4: "All
    /// implementations SHOULD support interpretation of the R0 and R1 bits and MAY support the
    /// other CVO bits"; all of them are read (camera, flip, rotation).
    ///
    /// `None` when the frame carried none (or is older than the last 512 frames that did): the
    /// orientation is unchanged, and the renderer keeps the one it last applied. Turning the
    /// decoded picture (and mirroring it when `flip`) is the renderer's.
    pub fn video_orientation(
        &self,
        ssrc: u32,
        rtp_timestamp: u32,
    ) -> Option<VideoOrientationExtension> {
        self.streams
            .get(&ssrc)?
            .orientations
            .iter()
            .rev()
            .find(|(ts, _)| *ts == rtp_timestamp)
            .map(|(_, orientation)| *orientation)
    }

    /// The NACK horizon last given to the engine for `ssrc` (see [`poll`](Self::poll)).
    pub fn nack_horizon(&self, ssrc: u32) -> Option<u16> {
        self.streams.get(&ssrc).and_then(|s| s.horizon_sent)
    }

    /// Runs the timers due at `now`, sends the key-frame requests due (PLI, when `nack pli`
    /// was negotiated, and, when `nack rpsi` was negotiated for the VP8 or VP9 format and a
    /// picture was decoded, a Reference Picture Selection Indication naming the last one: RFC
    /// 8834 section 5.1.4, "Receivers that detect that encoder-decoder synchronization has
    /// been lost SHOULD generate an RPSI feedback message if the codec being used supports
    /// reference-picture selection") and, with [`ReceiveConfig::nack_horizon`], moves each stream's NACK
    /// horizon on to the oldest packet still useful (`RTCRtpReceiver::set_nack_horizon`).
    /// Returns the reasons of the requests made.
    ///
    /// # Errors
    ///
    /// [`Error::Engine`] when the engine refuses the RTCP or the horizon.
    pub fn poll(
        &mut self,
        pc: &mut RTCPeerConnection,
        now: Instant,
    ) -> Result<Vec<KeyFrameReason>, Error> {
        let mut reasons = Vec::new();
        let mut packets: Vec<Box<dyn rtci::rtcp::Packet>> = Vec::new();
        for (&ssrc, s) in &mut self.streams {
            s.pipeline.handle_timeout(now);
            if let Some(reason) = s.pipeline.poll_key_frame_request() {
                reasons.push(reason);
                let feedback = key_frame_feedback(
                    ssrc,
                    self.pli,
                    &self.rpsi,
                    s.pipeline.last_decoded_picture(),
                );
                self.plis_sent += feedback.plis;
                self.rpsis_sent += feedback.rpsis;
                packets.extend(feedback.packets);
            }
        }
        if !packets.is_empty() {
            let mut r = pc.rtp_receiver(self.receiver).ok_or(Error::NoReceiver)?;
            r.write_rtcp(now, packets).map_err(Error::Engine)?;
        }
        if self.config.nack_horizon {
            let mut moved = Vec::new();
            for (&ssrc, s) in &mut self.streams {
                // The pipeline's extended sequence number, back to the 16 bits on the wire.
                let horizon = s.pipeline.nack_horizon().map(|seq| seq as u16);
                if horizon.is_some() && horizon != s.horizon_sent {
                    s.horizon_sent = horizon;
                    moved.push((ssrc, horizon));
                }
            }
            if !moved.is_empty() {
                let mut r = pc.rtp_receiver(self.receiver).ok_or(Error::NoReceiver)?;
                for (ssrc, horizon) in moved {
                    r.set_nack_horizon(now, ssrc, horizon)
                        .map_err(Error::Engine)?;
                }
            }
        }
        Ok(reasons)
    }

    /// The next picture due, of any of the receiver's streams.
    pub fn poll_frame(&mut self, now: Instant) -> Option<(u32, DecodeRequest)> {
        self.streams
            .iter_mut()
            .find_map(|(&ssrc, s)| s.pipeline.poll_frame(now).map(|r| (ssrc, r)))
    }

    /// The decoder's outcome; a decoded picture's size goes to the receiver's track
    /// (`report_received_frame`).
    pub fn on_decoded(
        &mut self,
        pc: &mut RTCPeerConnection,
        now: Instant,
        ssrc: u32,
        token: u64,
        outcome: DecodeOutcome,
    ) {
        if let Some(s) = self.streams.get_mut(&ssrc) {
            s.pipeline.on_decoded(now, token, outcome);
        }
        if let DecodeOutcome::Decoded { width, height, .. } = outcome
            && let Some(mut r) = pc.rtp_receiver(self.receiver)
        {
            r.report_received_frame(now, width, height);
        }
    }

    /// The decoder's `nuh_layer_id` and `PicOrderCntVal` of the H.265 picture of `ssrc` it
    /// just decoded, for the RPSI a later key-frame request sends
    /// ([`ReceivePipeline::set_hevc_picture_order`]).
    pub fn set_hevc_picture_order(&mut self, ssrc: u32, nuh_layer_id: u8, pic_order_cnt_val: u32) {
        if let Some(s) = self.streams.get_mut(&ssrc) {
            s.pipeline
                .set_hevc_picture_order(nuh_layer_id, pic_order_cnt_val);
        }
    }

    /// A picture of `ssrc` was rendered at `now`.
    pub fn on_rendered(&mut self, ssrc: u32, now: Instant) {
        if let Some(s) = self.streams.get_mut(&ssrc) {
            s.pipeline.on_rendered(now);
        }
    }

    /// The round-trip time, for the jitter estimate.
    pub fn set_rtt(&mut self, rtt: Duration) {
        self.rtt = Some(rtt);
        for s in self.streams.values_mut() {
            s.pipeline.set_rtt(rtt);
        }
    }

    /// When [`poll`](Self::poll) or [`poll_frame`](Self::poll_frame) is next needed.
    pub fn poll_timeout(&self, now: Instant) -> Option<Instant> {
        self.streams
            .values()
            .map(|s| s.pipeline.poll_timeout(now))
            .min()
    }

    /// The statistics of `ssrc`.
    pub fn stats(&mut self, ssrc: u32, now: Instant) -> Option<ReceiveStats> {
        self.streams.get_mut(&ssrc).map(|s| s.pipeline.stats(now))
    }

    /// Follows the receiver's `jitterBufferTarget` and hands the statistics to the engine's
    /// `getStats()`.
    pub fn update_stats(&mut self, pc: &mut RTCPeerConnection, now: Instant) {
        let target = pc
            .rtp_receiver(self.receiver)
            .and_then(|r| r.jitter_buffer_target());
        for (&ssrc, s) in &mut self.streams {
            s.pipeline.set_jitter_buffer_target(target);
            let st = s.pipeline.stats(now);
            pc.update_decoder_stats(
                ssrc,
                DecoderStatsUpdate {
                    frames_received: Some(st.frames_received),
                    frames_assembled_from_multiple_packets: Some(
                        st.frames_assembled_from_multiple_packets,
                    ),
                    total_assembly_time: Some(st.total_assembly_time),
                    frames_dropped: Some(st.frames_dropped),
                    frames_per_second: Some(st.frames_per_second),
                    frames_decoded: Some(st.frames_decoded),
                    key_frames_decoded: Some(st.key_frames_decoded),
                    frames_rendered: Some(st.frames_rendered),
                    frame_width: st.frame_size.map(|s| s.0),
                    frame_height: st.frame_size.map(|s| s.1),
                    qp_sum: st.qp_sum,
                    total_decode_time: Some(st.total_decode_time),
                    total_inter_frame_delay: Some(st.total_inter_frame_delay),
                    total_squared_inter_frame_delay: Some(st.total_squared_inter_frame_delay),
                    total_processing_delay: Some(st.total_processing_delay),
                    pause_count: Some(st.pause_count),
                    total_pauses_duration: Some(st.total_pauses_duration),
                    freeze_count: Some(st.freeze_count),
                    total_freezes_duration: Some(st.total_freezes_duration),
                    packets_discarded: Some(st.packets_discarded),
                    jitter_buffer_delay: Some(st.jitter_buffer_delay),
                    jitter_buffer_target_delay: Some(st.jitter_buffer_target_delay),
                    jitter_buffer_minimum_delay: Some(st.jitter_buffer_minimum_delay),
                    jitter_buffer_emitted_count: Some(st.jitter_buffer_emitted_count),
                    ..Default::default()
                },
            );
        }
    }
}

/// The payload types of `codecs` for which `nack rpsi` was negotiated (RFC 4585 section 4.2:
/// feedback is sent only as negotiated) and whose payload format names a reference picture
/// with an RPSI: VP8 (RFC 7741 section 5.1) and VP9 (RFC 9628 section 5.1) by the Picture ID,
/// H.265 (RFC 7798 section 8.3) by the PicOrderCntVal. H.264 (RFC 6184) and AV1 define none.
fn rpsi_payload_types(codecs: &[RTCRtpCodecParameters]) -> HashSet<u8> {
    codecs
        .iter()
        .filter(|c| {
            matches!(
                Codec::from_mime_type(&c.rtp_codec.mime_type),
                Some(Codec::Vp8 | Codec::Vp9 | Codec::H265)
            ) && c
                .rtp_codec
                .rtcp_feedback
                .iter()
                .any(|fb| fb.typ == "nack" && fb.parameter == "rpsi")
        })
        .map(|c| c.payload_type)
        .collect()
}

/// What a key-frame request of stream `ssrc` sends.
struct KeyFrameFeedback {
    packets: Vec<Box<dyn rtci::rtcp::Packet>>,
    plis: u32,
    rpsis: u32,
}

/// The feedback for a key-frame request of stream `ssrc`: a PLI when `nack pli` was negotiated
/// (`pli`), and an RPSI naming `picture`, the last picture decoded, when `nack rpsi` was
/// negotiated for its payload type (`rpsi`). RFC 8834 section 5.1.4: receivers that detect a
/// loss of encoder-decoder synchronization "SHOULD generate an RPSI feedback message if the
/// codec being used supports reference-picture selection"; RFC 7741 section 5.1: it signals "a
/// preferred reference picture when a loss has been detected by the decoder -- preferably then
/// a reference that the decoder knows is perfect". The PLI goes too, for a sender that cannot
/// act on the RPSI.
fn key_frame_feedback(
    ssrc: u32,
    pli: bool,
    rpsi: &HashSet<u8>,
    picture: Option<DecodedPicture>,
) -> KeyFrameFeedback {
    let mut feedback = KeyFrameFeedback {
        packets: Vec::new(),
        plis: 0,
        rpsis: 0,
    };
    if pli {
        feedback.packets.push(Box::new(PictureLossIndication {
            sender_ssrc: 0,
            media_ssrc: ssrc,
        }));
        feedback.plis += 1;
    }
    let indication = picture
        .filter(|p| rpsi.contains(&p.payload_type()))
        .and_then(|picture| match picture {
            DecodedPicture::PictureId {
                payload_type,
                picture_id,
                extended,
            } => ReferencePictureSelectionIndication::picture_id(
                0,
                ssrc,
                payload_type,
                picture_id,
                extended,
            )
            .ok(),
            DecodedPicture::Hevc {
                payload_type,
                nuh_layer_id,
                pic_order_cnt_val,
            } => ReferencePictureSelectionIndication::hevc(
                0,
                ssrc,
                payload_type,
                nuh_layer_id,
                pic_order_cnt_val,
            )
            .ok(),
        });
    if let Some(indication) = indication {
        feedback.packets.push(Box::new(indication));
        feedback.rpsis += 1;
    }
    feedback
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci::rtp_transceiver::rtp_sender::{RTCPFeedback, RTCRtpCodec};

    fn codec(
        payload_type: u8,
        mime_type: &str,
        feedback: &[(&str, &str)],
    ) -> RTCRtpCodecParameters {
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: mime_type.to_owned(),
                clock_rate: 90_000,
                channels: 0,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: feedback
                    .iter()
                    .map(|&(typ, parameter)| RTCPFeedback {
                        typ: typ.to_owned(),
                        parameter: parameter.to_owned(),
                    })
                    .collect(),
            },
            payload_type,
        }
    }

    /// RFC 4585 section 4.2: an RPSI only where `nack rpsi` was negotiated, and only for a
    /// payload format that names a picture with it (VP8, VP9 by the Picture ID; H.265 by the
    /// PicOrderCntVal).
    #[test]
    fn rpsi_is_sent_for_the_vp8_and_vp9_formats_that_negotiated_it() {
        let codecs = [
            codec(
                96,
                "video/VP8",
                &[("nack", ""), ("nack", "pli"), ("nack", "rpsi")],
            ),
            codec(98, "video/VP9", &[("nack", "rpsi")]),
            codec(100, "video/VP8", &[("nack", "pli")]),
            codec(102, "video/H264", &[("nack", "rpsi")]),
            codec(104, "video/AV1", &[("nack", "rpsi")]),
            codec(106, "video/H265", &[("nack", "rpsi")]),
            codec(108, "video/H265", &[("nack", "pli")]),
        ];
        let mut negotiated: Vec<u8> = rpsi_payload_types(&codecs).into_iter().collect();
        negotiated.sort_unstable();
        assert_eq!(negotiated, vec![96, 98, 106]);
    }

    /// RFC 8834 section 5.1.4: "Receivers that detect that encoder-decoder synchronization has
    /// been lost SHOULD generate an RPSI feedback message if the codec being used supports
    /// reference-picture selection"; RFC 7741 section 5.1: the native bit string is the Picture
    /// ID of a picture the decoder decoded. The key-frame request names the last one decoded,
    /// with the PLI when `nack pli` was negotiated too.
    #[test]
    fn a_key_frame_request_names_the_last_decoded_picture_in_an_rpsi() {
        let rpsi: HashSet<u8> = [96, 106].into_iter().collect();
        let picture = DecodedPicture::PictureId {
            payload_type: 96,
            picture_id: 0x1234,
            extended: true,
        };

        let feedback = key_frame_feedback(7, true, &rpsi, Some(picture));
        assert_eq!((feedback.plis, feedback.rpsis), (1, 1));
        assert_eq!(feedback.packets.len(), 2);
        let pli = feedback.packets[0]
            .as_any()
            .downcast_ref::<PictureLossIndication>()
            .expect("a PLI first");
        assert_eq!(pli.media_ssrc, 7);
        let indication = feedback.packets[1]
            .as_any()
            .downcast_ref::<ReferencePictureSelectionIndication>()
            .expect("then an RPSI");
        assert_eq!(indication.media_ssrc, 7);
        assert_eq!(indication.payload_type, 96);
        assert_eq!(indication.vp8_vp9_picture_id(), Some(0x1234));
        assert_eq!(indication.native_rpsi_bits(), 15);

        // A 7-bit Picture ID stays 7 bits; without `nack pli` the RPSI goes alone.
        let short = DecodedPicture::PictureId {
            payload_type: 96,
            picture_id: 5,
            extended: false,
        };
        let feedback = key_frame_feedback(7, false, &rpsi, Some(short));
        assert_eq!((feedback.plis, feedback.rpsis), (0, 1));
        let indication = feedback.packets[0]
            .as_any()
            .downcast_ref::<ReferencePictureSelectionIndication>()
            .expect("an RPSI");
        assert_eq!(indication.vp8_vp9_picture_id(), Some(5));
        assert_eq!(indication.native_rpsi_bits(), 7);

        // No RPSI before a picture was decoded, nor for a format that did not negotiate it.
        let feedback = key_frame_feedback(7, true, &rpsi, None);
        assert_eq!((feedback.plis, feedback.rpsis), (1, 0));
        let other = DecodedPicture::PictureId {
            payload_type: 100,
            picture_id: 0x1234,
            extended: true,
        };
        let feedback = key_frame_feedback(7, true, &rpsi, Some(other));
        assert_eq!((feedback.plis, feedback.rpsis), (1, 0));
        assert_eq!(feedback.packets.len(), 1);

        // H.265 (RFC 7798 section 8.3): the layer and the PicOrderCntVal the decoder gave.
        let hevc = DecodedPicture::Hevc {
            payload_type: 106,
            nuh_layer_id: 0,
            pic_order_cnt_val: 42,
        };
        let feedback = key_frame_feedback(9, true, &rpsi, Some(hevc));
        assert_eq!((feedback.plis, feedback.rpsis), (1, 1));
        let indication = feedback.packets[1]
            .as_any()
            .downcast_ref::<ReferencePictureSelectionIndication>()
            .expect("an RPSI");
        assert_eq!(indication.payload_type, 106);
        assert_eq!(indication.hevc_picture(), Some((0, 42)));
    }
}
