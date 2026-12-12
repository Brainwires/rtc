//! The receive pipeline of one video stream: packets in, pictures to decode out at their time,
//! key-frame requests and statistics on the way.
//!
//! The release rule is libwebrtc's `video/frame_decode_timing.cc` (a222406d): the next
//! decodable picture is released when `render_time - decode_time - render_delay` has come; a
//! picture already more than 5 ms past that (`kMaxAllowedFrameDelay`,
//! `frame_decode_timing.h:34`) is dropped when a later one is decodable; while a key frame is
//! needed the first decodable key frame goes at once (`ForceKeyFrameReleaseImmediately`); on
//! the low-latency path pictures go as soon as they are decodable. At most
//! `max_pending_decodes` pictures are out with the decoder (libwebrtc
//! `kMaxPendingPostDecodeFrames`, `video_receive_stream2.cc:780`).

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::BytesMut;

use crate::assembly::{DEFAULT_MAX_PACKETS, PacketBuffer};
use crate::buffer::{DEFAULT_MAX_FRAMES, DecodableUnit, FrameBuffer};
use crate::frame::{Codec, CodecHeader, EncodedFrame, VideoPacket};
use crate::keyframe::{KeyFramePolicy, KeyFrameReason, waits_for};
use crate::payload::read_position;
use crate::reference::ReferenceFinder;
use crate::render::{CHROME_MIN_FREEZE_SAMPLES, RenderStats};
use crate::stats::ReceiveStats;
use crate::timing::{MAX_VIDEO_DELAY, Timing};

/// libwebrtc `kMaxAllowedFrameDelay`.
pub const MAX_ALLOWED_FRAME_DELAY: Duration = Duration::from_millis(5);

/// Settings of a receive pipeline.
#[derive(Debug, Clone)]
pub struct ReceiveConfig {
    /// Packets the packet buffer holds.
    pub max_packets: usize,
    /// Frames the frame buffer holds.
    pub max_frames: usize,
    /// The sender's `rtx-time` (RFC 4588 8.1), which shortens the key-frame waits.
    pub rtx_time: Option<Duration>,
    /// Pictures out with the decoder at once.
    pub max_pending_decodes: usize,
    /// Intervals before freezes are judged (1: W3C; 5: libwebrtc).
    pub min_freeze_samples: usize,
    /// A packet that arrives this long after a packet with a higher sequence number is taken
    /// as a retransmission (the engine folds RTX back before the application sees it, so the
    /// arrival pattern is all there is). `None`: never.
    pub retransmission_lateness: Option<Duration>,
    /// How long frames that cannot be decoded may wait for retransmissions before a key frame
    /// is asked for, in round-trip times, at least [`MIN_REPAIR_WINDOW`] (long enough for a
    /// retransmission that is lost again to be asked for and arrive: shorter, random loss
    /// turns into a stream of key frames, each bigger and lost more often). `None`: libwebrtc's
    /// behaviour, only the decode timeout (3 s, or three times `rtx-time`).
    pub repair_window_rtts: Option<f64>,
    /// Tell the engine's NACK generator, after each released picture, the oldest sequence
    /// number still useful ([`ReceivePipeline::nack_horizon`], through
    /// `RTCRtpReceiver::set_nack_horizon`), so that it stops asking for packets of pictures
    /// already released or given up (RFC 4588 6.3; libwebrtc does the same through
    /// `NackRequester::ClearUpTo`). `false`: the generator's own limits only.
    pub nack_horizon: bool,
}

/// The shortest repair window.
pub const MIN_REPAIR_WINDOW: Duration = Duration::from_secs(1);

impl Default for ReceiveConfig {
    fn default() -> Self {
        Self {
            max_packets: DEFAULT_MAX_PACKETS,
            max_frames: DEFAULT_MAX_FRAMES,
            rtx_time: None,
            max_pending_decodes: 2,
            min_freeze_samples: 1,
            retransmission_lateness: Some(Duration::from_millis(50)),
            repair_window_rtts: Some(5.0),
            nack_horizon: true,
        }
    }
}

impl ReceiveConfig {
    /// libwebrtc's choices where they differ from the W3C definitions (the `Chrome`
    /// behaviour profile): freezes judged from the fifth interval.
    pub fn chrome() -> Self {
        Self {
            min_freeze_samples: CHROME_MIN_FREEZE_SAMPLES,
            repair_window_rtts: None,
            ..Self::default()
        }
    }
}

/// A picture to decode.
#[derive(Debug, Clone)]
pub struct DecodeRequest {
    /// Hand back with the outcome.
    pub token: u64,
    /// The picture: one frame, or every spatial layer of a picture joined (the last frame's
    /// id and references, the first frame's other metadata).
    pub frame: EncodedFrame,
    /// When it should be rendered; `None` for at once (low-latency path).
    pub render_time: Option<Instant>,
}

/// What the decoder made of a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeOutcome {
    /// Decoded.
    Decoded {
        /// Width.
        width: u32,
        /// Height.
        height: u32,
        /// QP, when known.
        qp: Option<u32>,
        /// How long decoding took.
        decode_time: Duration,
        /// The decoder decoded it and still asks for a key frame.
        request_key_frame: bool,
    },
    /// Not decoded.
    Failed,
}

#[derive(Debug, Clone)]
struct Pending {
    first_arrival: Instant,
    last_arrival: Instant,
    multi_packet: bool,
    keyframe: bool,
    /// The VP8 or VP9 Picture ID the picture carried, with its payload type.
    picture: Option<DecodedPicture>,
    /// The payload type of an H.265 picture (named by the decoder's PicOrderCntVal).
    hevc: Option<u8>,
}

/// A picture the decoder decoded, as a Reference Picture Selection Indication names it (RFC
/// 4585 section 6.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodedPicture {
    /// VP8 (RFC 7741 section 5.1) or VP9 (RFC 9628 section 5.1): the native bit string "is
    /// simply the (7- or 15-bit) Picture ID of the received frame".
    PictureId {
        /// The payload type the picture came with (the RPSI's, in whose context the Picture
        /// ID is read).
        payload_type: u8,
        /// The Picture ID of its payload descriptor.
        picture_id: u16,
        /// Whether the descriptor carried it in 15 bits (the M bit).
        extended: bool,
    },
    /// H.265 (RFC 7798 section 8.3): `nuh_layer_id` and `PicOrderCntVal`, which the decoder
    /// derives ([`ReceivePipeline::set_hevc_picture_order`]).
    Hevc {
        /// The payload type the picture came with.
        payload_type: u8,
        /// The picture's `nuh_layer_id` (6 bits).
        nuh_layer_id: u8,
        /// The picture's `PicOrderCntVal`.
        pic_order_cnt_val: u32,
    },
}

impl DecodedPicture {
    /// The payload type the picture came with.
    pub fn payload_type(&self) -> u8 {
        match *self {
            DecodedPicture::PictureId { payload_type, .. }
            | DecodedPicture::Hevc { payload_type, .. } => payload_type,
        }
    }
}

/// The receive pipeline of one stream.
#[derive(Debug)]
pub struct ReceivePipeline {
    config: ReceiveConfig,
    codec: Codec,
    packets: PacketBuffer,
    finder: ReferenceFinder,
    frames: FrameBuffer,
    timing: Timing,
    keyframes: KeyFramePolicy,
    render: RenderStats,
    stats: ReceiveStats,
    /// Arrival times of the recent packets, by extended sequence number.
    arrivals: BTreeMap<i64, Instant>,
    pending: BTreeMap<u64, Pending>,
    next_token: u64,
    decoded_at: VecDeque<Instant>,
    playout_delay_ext: Option<(Duration, Duration)>,
    jitter_buffer_target: Option<Duration>,
    sync_delay: Option<Duration>,
    /// Packets at or before this are no longer useful (their frames were released or
    /// dropped): the NACK horizon.
    released_to: Option<i64>,
    frames_dropped_by_finder: u64,
    rtt: Option<Duration>,
    /// The last picture with a Picture ID (or a PicOrderCntVal the decoder gave) that the
    /// decoder decoded without asking for a key frame.
    last_decoded_picture: Option<DecodedPicture>,
    /// The payload type of the last H.265 picture decoded without a request for a key frame,
    /// until the decoder gives its PicOrderCntVal.
    hevc_awaiting_order: Option<u8>,
}

impl ReceivePipeline {
    /// A pipeline for a stream of `codec`, starting at `now`.
    pub fn new(codec: Codec, now: Instant, config: ReceiveConfig) -> Self {
        Self {
            packets: PacketBuffer::new(codec, config.max_packets),
            finder: ReferenceFinder::new(),
            frames: FrameBuffer::new(config.max_frames),
            timing: Timing::new(now),
            keyframes: KeyFramePolicy::new(now, waits_for(config.rtx_time)),
            render: RenderStats::new(config.min_freeze_samples),
            stats: ReceiveStats::default(),
            arrivals: BTreeMap::new(),
            pending: BTreeMap::new(),
            next_token: 0,
            decoded_at: VecDeque::new(),
            playout_delay_ext: None,
            jitter_buffer_target: None,
            sync_delay: None,
            released_to: None,
            frames_dropped_by_finder: 0,
            rtt: None,
            last_decoded_picture: None,
            hevc_awaiting_order: None,
            codec,
            config,
        }
    }

    /// The codec.
    pub fn codec(&self) -> Codec {
        self.codec
    }

    /// The timing state.
    pub fn timing(&self) -> &Timing {
        &self.timing
    }

    /// The last picture the decoder decoded without asking for a key frame, named as an RPSI
    /// names it: a reference "that the decoder knows is perfect" (RFC 7741 section 5.1), the
    /// one a Reference Picture Selection Indication names when the decoder has lost
    /// synchronization (RFC 8834 section 5.1.4). VP8 and VP9 pictures by the Picture ID of
    /// their payload descriptor; H.265 pictures by the PicOrderCntVal the decoder gave
    /// ([`set_hevc_picture_order`](Self::set_hevc_picture_order)). `None` before one, and for
    /// a format with no RPSI form (H.264, AV1).
    pub fn last_decoded_picture(&self) -> Option<DecodedPicture> {
        self.last_decoded_picture
    }

    /// The decoder's `nuh_layer_id` and `PicOrderCntVal` of the H.265 picture it just decoded
    /// (call it after [`on_decoded`](Self::on_decoded)): the payload format carries neither in
    /// a form the pipeline reads (the POC comes from the slice header and the SPS), and an
    /// H.265 RPSI names the picture by them (RFC 7798 section 8.3). It names the last picture
    /// decoded from then on, unless that picture failed or the decoder asked for a key frame
    /// after it. A `nuh_layer_id` over 63 is ignored.
    pub fn set_hevc_picture_order(&mut self, nuh_layer_id: u8, pic_order_cnt_val: u32) {
        if nuh_layer_id > 0x3f {
            return;
        }
        if let Some(payload_type) = self.hevc_awaiting_order.take() {
            self.last_decoded_picture = Some(DecodedPicture::Hevc {
                payload_type,
                nuh_layer_id,
                pic_order_cnt_val,
            });
        }
    }

    /// Whether only a key frame can be decoded next.
    pub fn keyframe_required(&self) -> bool {
        self.keyframes.keyframe_required()
    }

    /// The oldest sequence number still useful: packets before it belong to frames released
    /// or given up, and need not be asked for again (RFC 4588 6.3).
    pub fn nack_horizon(&self) -> Option<i64> {
        self.released_to.map(|s| s + 1)
    }

    /// The round-trip time, for the jitter estimate's retransmission term and the repair
    /// window.
    pub fn set_rtt(&mut self, rtt: Duration) {
        self.rtt = Some(rtt);
        self.timing.update_rtt(rtt);
    }

    /// The repair window in use, if any.
    pub fn repair_window(&self) -> Option<Duration> {
        let k = self.config.repair_window_rtts?;
        let rtt = self.rtt.unwrap_or(Duration::from_millis(100));
        Some(rtt.mul_f64(k).max(MIN_REPAIR_WINDOW))
    }

    /// The application's `jitterBufferTarget` (W3C webrtc-extensions), raising the minimum
    /// playout delay.
    pub fn set_jitter_buffer_target(&mut self, target: Option<Duration>) {
        self.jitter_buffer_target = target;
        self.update_playout_delay();
    }

    /// Extra delay from A/V synchronisation.
    pub fn set_sync_delay(&mut self, delay: Option<Duration>) {
        self.sync_delay = delay;
        self.update_playout_delay();
    }

    fn update_playout_delay(&mut self) {
        let (ext_min, ext_max) = self
            .playout_delay_ext
            .unwrap_or((Duration::ZERO, MAX_VIDEO_DELAY));
        let min = ext_min
            .max(self.jitter_buffer_target.unwrap_or_default())
            .max(self.sync_delay.unwrap_or_default());
        self.timing.min_playout_delay = min;
        self.timing.max_playout_delay = ext_max.max(min);
    }

    /// A Dependency Descriptor could not be read: its structure was never received.
    pub fn on_missing_structure(&mut self, now: Instant) {
        self.keyframes.on_missing_structure(now);
    }

    /// Takes a packet.
    pub fn insert_packet(&mut self, mut packet: VideoPacket) {
        let now = packet.arrival;
        let seq = self.packets.peek_sequence(packet.sequence_number);
        // The gap this packet fills became visible when the first packet after it arrived: a
        // packet that comes `retransmission_lateness` after that was asked for again.
        if let Some(lateness) = self.config.retransmission_lateness
            && let Some((_, seen)) = self.arrivals.range(seq + 1..).next()
            && now.saturating_duration_since(*seen) >= lateness
        {
            packet.retransmitted = true;
            let late = now.saturating_duration_since(*seen).as_secs_f64();
            self.stats.total_repair_delay += late;
            self.stats.max_repair_delay = self.stats.max_repair_delay.max(late);
        }
        self.arrivals.insert(seq, now);
        while self.arrivals.len() > 2048 {
            self.arrivals.pop_first();
        }
        if packet.retransmitted {
            self.stats.packets_retransmitted += 1;
        }
        if !packet.payload.is_empty() {
            let key = read_position(self.codec, packet.marker, &packet.payload)
                .is_some_and(|p| p.keyframe);
            self.keyframes.on_packet(now, key);
        }
        if let Some((min, max)) = packet.playout_delay_ms {
            let ext = (
                Duration::from_millis(u64::from(min) * 10),
                Duration::from_millis(u64::from(max) * 10),
            );
            if self.playout_delay_ext != Some(ext) {
                self.playout_delay_ext = Some(ext);
                self.update_playout_delay();
            }
        }
        let outcome = self.packets.insert(packet);
        if outcome.duplicate {
            self.stats.packets_duplicated += 1;
        }
        if outcome.late {
            self.stats.packets_discarded += 1;
        }
        if outcome.buffer_cleared {
            self.keyframes.on_buffer_cleared(now);
        }
        for _ in 0..outcome.unparsable_frames {
            self.keyframes.on_unparsable(now);
        }
        let mut encoded = Vec::new();
        if let Some(seq) = outcome.padding {
            encoded.extend(self.finder.padding(seq));
        }
        for frame in outcome.frames {
            self.stats.frames_received += 1;
            self.keyframes.on_frame_assembled(now, frame.keyframe);
            self.timing.on_complete_frame(
                frame.rtp_timestamp,
                frame.last_arrival,
                frame.retransmitted,
                frame.end_of_picture,
            );
            encoded.extend(self.finder.manage(frame));
        }
        self.frames_dropped_by_finder = self.finder.dropped();
        for f in encoded {
            let _ = self.frames.insert(f);
        }
    }

    fn release_time(
        &self,
        unit: &DecodableUnit,
        now: Instant,
    ) -> (Option<Instant>, Option<Instant>) {
        let render = self.timing.render_time(unit.rtp_timestamp, now);
        let release = render.map(|r| {
            r.checked_sub(self.timing.decode_time + self.timing.render_delay)
                .unwrap_or(r)
        });
        (render, release)
    }

    /// The next picture to decode, if one is due at `now`.
    pub fn poll_frame(&mut self, now: Instant) -> Option<DecodeRequest> {
        if self.pending.len() >= self.config.max_pending_decodes {
            return None;
        }
        let keyframe_only = self.keyframes.keyframe_required();
        loop {
            let unit = self.frames.next_decodable(keyframe_only)?;
            let (mut render, release) = self.release_time(&unit, now);
            if !keyframe_only && let Some(release) = release {
                if let Some(r) = render
                    && (r > now + MAX_VIDEO_DELAY
                        || r + MAX_VIDEO_DELAY < now
                        || self.timing.target_delay() > MAX_VIDEO_DELAY)
                {
                    log::warn!("bad render timing: timing reset");
                    self.timing.reset(now);
                    render = self.timing.render_time(unit.rtp_timestamp, now);
                } else if release > now {
                    return None;
                } else if now - release > MAX_ALLOWED_FRAME_DELAY && unit.more_decodable {
                    self.frames.drop_unit(&unit);
                    continue;
                }
            }
            return Some(self.release(now, unit, render));
        }
    }

    fn release(
        &mut self,
        now: Instant,
        unit: DecodableUnit,
        render: Option<Instant>,
    ) -> DecodeRequest {
        let frames = self.frames.extract(&unit);
        let first_arrival = frames
            .iter()
            .map(|f| f.frame.first_arrival)
            .min()
            .unwrap_or(now);
        let last_arrival = frames
            .iter()
            .map(|f| f.frame.last_arrival)
            .max()
            .unwrap_or(now);
        let retransmitted = frames.iter().any(|f| f.frame.retransmitted);
        let size: usize = frames.iter().map(|f| f.frame.data.len()).sum();
        let packets: usize = frames.iter().map(|f| f.frame.packet_count).sum();
        let last_seq = frames
            .iter()
            .map(|f| f.frame.last_sequence)
            .max()
            .unwrap_or(0);
        self.timing
            .on_decodable(now, unit.rtp_timestamp, size, last_arrival, retransmitted);
        if !retransmitted && let Some(r) = render {
            self.timing.update_current_delay(r, now);
        }
        let s = &mut self.stats;
        s.jitter_buffer_delay += now.saturating_duration_since(first_arrival).as_secs_f64();
        s.jitter_buffer_target_delay += self.timing.stats_target_delay().as_secs_f64();
        s.jitter_buffer_minimum_delay += self.timing.minimum_delay.as_secs_f64();
        s.jitter_buffer_emitted_count += 1;
        self.keyframes.on_released(now);
        self.released_to = Some(self.released_to.map_or(last_seq, |r| r.max(last_seq)));
        self.packets.clear_to(last_seq);
        self.finder.clear_to(last_seq);
        let keyframe = frames.first().is_some_and(|f| f.is_keyframe());
        let frame = combine(frames);
        let picture = match frame.frame.header {
            CodecHeader::Vp8 {
                picture_id: Some((picture_id, extended)),
                ..
            }
            | CodecHeader::Vp9 {
                picture_id: Some((picture_id, extended)),
                ..
            } => Some(DecodedPicture::PictureId {
                payload_type: frame.frame.payload_type,
                picture_id,
                extended,
            }),
            _ => None,
        };
        let hevc = (frame.frame.codec == Codec::H265).then_some(frame.frame.payload_type);
        let token = self.next_token;
        self.next_token += 1;
        self.pending.insert(
            token,
            Pending {
                first_arrival,
                last_arrival,
                multi_packet: packets > 1,
                keyframe,
                picture,
                hevc,
            },
        );
        DecodeRequest {
            token,
            frame,
            render_time: render,
        }
    }

    /// The decoder's outcome for the picture of `token`, at `now`.
    pub fn on_decoded(&mut self, now: Instant, token: u64, outcome: DecodeOutcome) {
        let Some(p) = self.pending.remove(&token) else {
            return;
        };
        match outcome {
            DecodeOutcome::Decoded {
                width,
                height,
                qp,
                decode_time,
                request_key_frame,
            } => {
                let s = &mut self.stats;
                s.frames_decoded += 1;
                if p.keyframe {
                    s.key_frames_decoded += 1;
                }
                s.total_decode_time += decode_time.as_secs_f64();
                s.total_processing_delay +=
                    now.saturating_duration_since(p.first_arrival).as_secs_f64();
                if p.multi_packet {
                    s.frames_assembled_from_multiple_packets += 1;
                    s.total_assembly_time += p
                        .last_arrival
                        .saturating_duration_since(p.first_arrival)
                        .as_secs_f64();
                }
                if let Some(qp) = qp {
                    *s.qp_sum.get_or_insert(0) += u64::from(qp);
                }
                s.frame_size = Some((width, height));
                if request_key_frame {
                    self.hevc_awaiting_order = None;
                } else if p.picture.is_some() {
                    self.last_decoded_picture = p.picture;
                } else {
                    self.hevc_awaiting_order = p.hevc;
                }
                self.decoded_at.push_back(now);
                self.timing.on_decode_time(now, decode_time);
                self.keyframes
                    .on_decoded(now, true, p.keyframe, request_key_frame);
            }
            DecodeOutcome::Failed => {
                self.hevc_awaiting_order = None;
                self.stats.decode_errors += 1;
                self.keyframes.on_decoded(now, false, p.keyframe, false);
            }
        }
    }

    /// A picture was rendered at `now`.
    pub fn on_rendered(&mut self, now: Instant) {
        self.render.on_rendered(now);
    }

    /// Runs the timers due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.keyframes.on_timeout(now);
        if let Some(window) = self.repair_window()
            && (!self.frames.is_empty() || !self.packets.is_empty())
            && self
                .frames
                .next_decodable(self.keyframes.keyframe_required())
                .is_none()
        {
            self.keyframes.on_stalled(now, window);
        }
    }

    /// When the pipeline next needs [`handle_timeout`](Self::handle_timeout) or
    /// [`poll_frame`](Self::poll_frame).
    pub fn poll_timeout(&self, now: Instant) -> Instant {
        let mut t = self.keyframes.deadline();
        if let Some(window) = self.repair_window()
            && (!self.frames.is_empty() || !self.packets.is_empty())
        {
            t = t.min((self.keyframes.waiting_since() + window).max(now));
        }
        if self.pending.len() < self.config.max_pending_decodes
            && let Some(unit) = self
                .frames
                .next_decodable(self.keyframes.keyframe_required())
        {
            match self.release_time(&unit, now).1 {
                Some(r) if !self.keyframes.keyframe_required() => t = t.min(r),
                _ => t = t.min(now),
            }
        }
        t
    }

    /// A key-frame request due now, with its reason: send a PLI.
    pub fn poll_key_frame_request(&mut self) -> Option<KeyFrameReason> {
        let reason = self.keyframes.poll_request()?;
        *self.stats.key_frame_requests.entry(reason).or_default() += 1;
        Some(reason)
    }

    /// The statistics at `now`.
    pub fn stats(&mut self, now: Instant) -> ReceiveStats {
        while let Some(t) = self.decoded_at.front() {
            if now.saturating_duration_since(*t) > Duration::from_secs(1) {
                self.decoded_at.pop_front();
            } else {
                break;
            }
        }
        let mut s = self.stats.clone();
        s.frames_per_second = self.decoded_at.len() as f64;
        s.frames_dropped = (self.frames.dropped_frames() + self.frames_dropped_by_finder) as u32;
        s.packets_discarded += self.frames.dropped_packets();
        let r = &self.render;
        s.frames_rendered = r.frames_rendered;
        s.total_inter_frame_delay = r.total_inter_frame_delay;
        s.total_squared_inter_frame_delay = r.total_squared_inter_frame_delay;
        s.freeze_count = r.freeze_count;
        s.total_freezes_duration = r.total_freezes_duration;
        s.pause_count = r.pause_count;
        s.total_pauses_duration = r.total_pauses_duration;
        s.longest_render_interval = r.longest_interval.as_secs_f64();
        s
    }
}

/// Joins the frames of one picture: the bitstreams in order, the last frame's id, the
/// references from outside the picture, every frame's id in `layer_ids`, the first frame's
/// other metadata.
fn combine(mut frames: Vec<EncodedFrame>) -> EncodedFrame {
    if frames.len() == 1 {
        return frames.pop().expect("one frame");
    }
    let ids: Vec<i64> = frames.iter().map(|f| f.id).collect();
    let id = *ids.last().expect("a picture has a frame");
    let mut references: Vec<i64> = frames
        .iter()
        .flat_map(|f| f.references.iter().copied())
        .filter(|r| !ids.contains(r))
        .collect();
    references.sort_unstable();
    references.dedup();
    let last = frames.last().expect("a picture has a frame");
    let mut data = BytesMut::new();
    let mut packets = 0;
    let mut last_arrival = last.frame.last_arrival;
    for f in &frames {
        data.extend_from_slice(&f.frame.data);
        packets += f.frame.packet_count;
        last_arrival = last_arrival.max(f.frame.last_arrival);
    }
    let mut first = frames.swap_remove(0);
    first.id = id;
    first.references = references;
    first.layer_ids = ids;
    first.frame.data = data.freeze();
    first.frame.packet_count = packets;
    first.frame.last_arrival = last_arrival;
    first.frame.end_of_picture = true;
    first
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::vp8_packet;

    const FRAME: Duration = Duration::from_millis(33);

    /// One-packet VP8 frames: frame `n` at `t0 + n * 33 ms`, sequence number `n`.
    fn frame(t0: Instant, n: u16, key: bool) -> VideoPacket {
        vp8_packet(
            t0 + FRAME * u32::from(n),
            n,
            u32::from(n) * 3000,
            true,
            !key,
            true,
            n,
        )
    }

    fn drain(p: &mut ReceivePipeline, now: Instant) -> (usize, Vec<KeyFrameReason>) {
        p.handle_timeout(now);
        let mut released = 0;
        while let Some(r) = p.poll_frame(now) {
            released += 1;
            p.on_decoded(
                now,
                r.token,
                DecodeOutcome::Decoded {
                    width: 320,
                    height: 240,
                    qp: None,
                    decode_time: Duration::from_millis(1),
                    request_key_frame: false,
                },
            );
        }
        let mut reasons = Vec::new();
        while let Some(r) = p.poll_key_frame_request() {
            reasons.push(r);
        }
        (released, reasons)
    }

    fn picture_id(picture: Option<DecodedPicture>) -> Option<u16> {
        match picture? {
            DecodedPicture::PictureId { picture_id, .. } => Some(picture_id),
            _ => None,
        }
    }

    /// RFC 7741 section 5.1: an RPSI names "a reference that the decoder knows is perfect".
    /// The pipeline remembers the last picture the decoder decoded without asking for a key
    /// frame, by the Picture ID and payload type its descriptor carried; a picture that failed
    /// or that the decoder asked a key frame after does not replace it.
    #[test]
    fn the_last_picture_decoded_is_remembered_by_its_picture_id() {
        let t0 = Instant::now();
        let decoded = |request_key_frame| DecodeOutcome::Decoded {
            width: 320,
            height: 240,
            qp: None,
            decode_time: Duration::from_millis(1),
            request_key_frame,
        };
        // Steps time a millisecond at a time from `from` until a picture is released, and
        // gives the decoder's `outcome` for it; the time it was released.
        let decode_next = |p: &mut ReceivePipeline, from: Instant, outcome: DecodeOutcome| {
            for ms in 0..2000 {
                let now = from + Duration::from_millis(ms);
                p.handle_timeout(now);
                if let Some(request) = p.poll_frame(now) {
                    p.on_decoded(now, request.token, outcome);
                    return now;
                }
            }
            panic!("no picture released");
        };
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::default());
        assert_eq!(p.last_decoded_picture(), None);
        // Frame 0 (key, Picture ID 0) and frame 1 decode.
        p.insert_packet(frame(t0, 0, true));
        p.insert_packet(frame(t0, 1, false));
        let at = decode_next(&mut p, t0, decoded(false));
        assert_eq!(
            p.last_decoded_picture(),
            Some(DecodedPicture::PictureId {
                payload_type: 96,
                picture_id: 0,
                extended: true,
            })
        );
        let at = decode_next(&mut p, at, decoded(false));
        assert_eq!(picture_id(p.last_decoded_picture()), Some(1));
        // Frame 2 fails to decode: it does not replace frame 1. Nor does a picture after which
        // the decoder asks for a key frame (a second pipeline).
        p.insert_packet(frame(t0, 2, false));
        let at = decode_next(&mut p, at, DecodeOutcome::Failed);
        assert_eq!(picture_id(p.last_decoded_picture()), Some(1));
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::default());
        p.insert_packet(frame(t0, 0, true));
        decode_next(&mut p, at, decoded(true));
        assert_eq!(p.last_decoded_picture(), None);
    }

    /// RFC 7798 section 8.3: an H.265 RPSI names the picture by its `nuh_layer_id` and
    /// `PicOrderCntVal`, which the decoder derives and gives after decoding it. Given for a
    /// picture that decoded, it names that one; given again with nothing decoded since, or
    /// after a picture that failed, it changes nothing.
    #[test]
    fn an_h265_picture_is_named_by_the_picture_order_its_decoder_gives() {
        let t0 = Instant::now();
        let packet = |n: u16, key: bool| VideoPacket {
            arrival: t0 + FRAME * u32::from(n),
            sequence_number: n,
            timestamp: u32::from(n) * 3000,
            marker: true,
            payload_type: 102,
            ssrc: 1,
            // An IDR_W_RADL (19) or TRAIL_R (1) NAL unit header, then a slice.
            payload: bytes::Bytes::from(vec![if key { 19 << 1 } else { 1 << 1 }, 1, 0xaf, 0x55]),
            dependency_descriptor: None,
            playout_delay_ms: None,
            retransmitted: false,
        };
        let decode_next = |p: &mut ReceivePipeline, from: Instant, outcome: DecodeOutcome| {
            for ms in 0..2000 {
                let now = from + Duration::from_millis(ms);
                p.handle_timeout(now);
                if let Some(request) = p.poll_frame(now) {
                    p.on_decoded(now, request.token, outcome);
                    return now;
                }
            }
            panic!("no picture released");
        };
        let decoded = DecodeOutcome::Decoded {
            width: 320,
            height: 240,
            qp: None,
            decode_time: Duration::from_millis(1),
            request_key_frame: false,
        };
        let hevc = |poc| {
            Some(DecodedPicture::Hevc {
                payload_type: 102,
                nuh_layer_id: 0,
                pic_order_cnt_val: poc,
            })
        };
        let mut p = ReceivePipeline::new(Codec::H265, t0, ReceiveConfig::default());
        p.insert_packet(packet(0, true));
        p.insert_packet(packet(1, false));
        let at = decode_next(&mut p, t0, decoded);
        assert_eq!(
            p.last_decoded_picture(),
            None,
            "no Picture ID: the decoder names it"
        );
        p.set_hevc_picture_order(0, 0);
        assert_eq!(p.last_decoded_picture(), hevc(0));
        let at = decode_next(&mut p, at, decoded);
        p.set_hevc_picture_order(0, 1);
        assert_eq!(p.last_decoded_picture(), hevc(1));
        p.set_hevc_picture_order(0, 7);
        assert_eq!(p.last_decoded_picture(), hevc(1), "nothing decoded since");
        p.insert_packet(packet(2, false));
        decode_next(&mut p, at, DecodeOutcome::Failed);
        p.set_hevc_picture_order(0, 2);
        assert_eq!(p.last_decoded_picture(), hevc(1), "the picture failed");
    }

    #[test]
    fn a_lost_first_key_frame_is_asked_for_at_the_first_delta_frame_and_at_most_every_200_ms() {
        let t0 = Instant::now();
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::default());
        let mut requests = Vec::new();
        // Frame 0 (the key frame) is lost; delta frames follow for a second.
        for n in 1..31u16 {
            let now = t0 + FRAME * u32::from(n);
            p.insert_packet(frame(t0, n, false));
            for ms in 0..33 {
                let t = now + Duration::from_millis(ms);
                let (released, reasons) = drain(&mut p, t);
                assert_eq!(released, 0, "nothing decodable without a key frame");
                requests.extend(reasons.into_iter().map(|r| (t, r)));
            }
        }
        assert_eq!(requests[0], (t0 + FRAME, KeyFrameReason::FirstFrameNotKey));
        for w in requests.windows(2) {
            assert!(
                w[1].0 - w[0].0 >= Duration::from_millis(200),
                "{requests:?}"
            );
        }
        assert!(requests.len() >= 3, "{requests:?}");
        // The key frame arrives: it and the frames after it decode.
        p.insert_packet(frame(t0, 31, true));
        p.insert_packet(frame(t0, 32, false));
        let (released, _) = drain(&mut p, t0 + FRAME * 40);
        assert!(released >= 1);
        assert!(!p.keyframe_required());
    }

    #[test]
    fn frames_stuck_behind_an_unrepaired_gap_ask_for_a_key_frame_after_the_repair_window() {
        let t0 = Instant::now();
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::default());
        p.set_rtt(Duration::from_millis(100));
        let window = p.repair_window().unwrap();
        assert_eq!(
            window,
            Duration::from_millis(1000).max(Duration::from_millis(500))
        );
        p.insert_packet(frame(t0, 0, true));
        drain(&mut p, t0 + Duration::from_millis(100));
        // Frame 1 never arrives; 2.. keep coming.
        let mut first_request = None;
        for n in 2..90u16 {
            p.insert_packet(frame(t0, n, false));
            for ms in 0..33 {
                let t = t0 + FRAME * u32::from(n) + Duration::from_millis(ms);
                let (released, reasons) = drain(&mut p, t);
                assert_eq!(released, 0);
                if first_request.is_none() && reasons.contains(&KeyFrameReason::RepairWindow) {
                    first_request = Some(t);
                }
            }
        }
        let at = first_request.expect("a key frame asked for");
        // The wait starts at the last release (about 100 ms in).
        let waited = at - (t0 + Duration::from_millis(100));
        assert!(
            waited >= window && waited < window + Duration::from_millis(50),
            "{waited:?}"
        );
    }

    #[test]
    fn libwebrtc_behaviour_waits_for_the_decode_timeout_instead() {
        let t0 = Instant::now();
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::chrome());
        assert_eq!(p.repair_window(), None);
        p.insert_packet(frame(t0, 0, true));
        drain(&mut p, t0 + Duration::from_millis(100));
        let mut first = None;
        for n in 2..150u16 {
            p.insert_packet(frame(t0, n, false));
            let t = t0 + FRAME * u32::from(n);
            let (_, reasons) = drain(&mut p, t);
            if first.is_none() && !reasons.is_empty() {
                first = Some((t, reasons[0]));
            }
        }
        let (t, reason) = first.expect("the decode timeout asks");
        assert_eq!(reason, KeyFrameReason::Timeout);
        assert!(t - (t0 + Duration::from_millis(100)) >= Duration::from_secs(3));
    }

    #[test]
    fn a_picture_is_held_until_its_render_time_less_decode_and_render_delay() {
        let t0 = Instant::now();
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::default());
        p.set_jitter_buffer_target(Some(Duration::from_millis(100)));
        p.insert_packet(frame(t0, 0, true));
        drain(&mut p, t0);
        for n in 1..60u16 {
            let arrival = t0 + FRAME * u32::from(n);
            p.insert_packet(frame(t0, n, false));
            if n < 40 {
                drain(&mut p, arrival + Duration::from_millis(200));
                continue;
            }
            // Render at arrival + 100 ms; released 10 ms (render delay) and the decode time
            // estimate (1 ms decodes) before that.
            assert!(
                p.poll_frame(arrival).is_none(),
                "frame {n} released on arrival"
            );
            assert!(
                p.poll_frame(arrival + Duration::from_millis(80)).is_none(),
                "frame {n}"
            );
            let r = p
                .poll_frame(arrival + Duration::from_millis(95))
                .unwrap_or_else(|| panic!("frame {n} due"));
            let render = r.render_time.expect("not the low-latency path");
            let lead = render.saturating_duration_since(arrival);
            assert!(
                lead >= Duration::from_millis(95) && lead <= Duration::from_millis(105),
                "{lead:?}"
            );
            p.on_decoded(
                arrival,
                r.token,
                DecodeOutcome::Decoded {
                    width: 1,
                    height: 1,
                    qp: None,
                    decode_time: Duration::from_millis(1),
                    request_key_frame: false,
                },
            );
        }
    }

    #[test]
    fn a_packet_late_against_the_packet_after_its_gap_counts_as_a_retransmission() {
        let t0 = Instant::now();
        let mut p = ReceivePipeline::new(Codec::Vp8, t0, ReceiveConfig::default());
        let packet = |seq: u16, at_ms: u64| {
            vp8_packet(
                t0 + Duration::from_millis(at_ms),
                seq,
                u32::from(seq) * 3000,
                true,
                seq != 0,
                true,
                seq,
            )
        };
        p.insert_packet(packet(0, 0));
        // 1 is overtaken by 2 and arrives 10 ms after it: reordering.
        p.insert_packet(packet(2, 66));
        p.insert_packet(packet(1, 76));
        // 4 overtakes 3, which comes 80 ms after 4: a retransmission.
        p.insert_packet(packet(4, 132));
        p.insert_packet(packet(3, 212));
        let s = p.stats(t0 + Duration::from_millis(300));
        assert_eq!(s.packets_retransmitted, 1);
        assert!(
            (s.max_repair_delay - 0.080).abs() < 1e-6,
            "{}",
            s.max_repair_delay
        );
    }
}
