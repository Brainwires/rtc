//! Sans-I/O WebRTC RTP <-> MoQ Object bridge.
//!
//! Converts an inbound WebRTC / WHIP RTP packet stream ([`rtp::packet::Packet`]) into
//! keyframe-aligned [`MoqObject`]s ready for [`crate::relay::MoqRelay`] fan-out, and
//! reconstructs [`rtp::packet::Packet`]s on the subscriber edge with optional SSRC,
//! payload type, and contiguous sequence-number rewriting.
//!
//! # Framing
//!
//! Each bridged [`MoqObject`] starts a new MoQ **Group** (`group_id += 1, object_id = 0`)
//! on every video keyframe (or periodically after `max_objects_per_group` objects for audio
//! streams such as Opus). By default (`aggregate_by_marker = true`), multi-packet video
//! frames sharing an RTP timestamp are aggregated into a single [`MoqObject`] while
//! preserving each constituent RTP packet's payload boundary and marker bit so
//! [`MoqToRtpDepacketizer`] can reconstruct valid MTU-sized RTP packets losslessly.

use bytes::Bytes;
use rtp::header::Header;
use rtp::packet::Packet;

use crate::error::{MoqError, Result};
use crate::varint::{
    decode_bytes, decode_u8_cursor, decode_varint_cursor, encode_bytes, encode_varint,
};
use crate::wire::{MoqObject, ObjectStatus};

/// Magic/version tag prefixing `rtci-moq` RTP bridge payloads.
const BRIDGE_MAGIC_V1: u8 = 0xD1;
const FLAG_KEYFRAME: u8 = 0x01;
const FLAG_MARKER: u8 = 0x02;
const MAX_PACKETS_PER_FRAME: usize = 4096;
const MAX_BRIDGE_PACKET_PAYLOAD: usize = 4 * 1024 * 1024;

/// Codec hint used by [`RtpToMoqPacketizer::push_rtp_auto`] for automatic keyframe detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BridgeCodec {
    /// VP8 RTP payload format (RFC 7741: checks `S` start-of-partition and `P == 0` keyframe bit).
    Vp8,
    /// H.264 / AVC RTP payload format (RFC 6184: detects IDR NALU type 5, SPS type 7, STAP-A, and FU-A IDR).
    H264,
    /// Opus audio (RFC 7587: every frame is independently decodable; rotates groups via `max_objects_per_group`).
    Opus,
    /// Generic RTP codec (does not inspect payload bytes; relies on `max_objects_per_group` or explicit `push_rtp`).
    Generic,
}

/// Configuration for [`RtpToMoqPacketizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RtpBridgeConfig {
    /// Track alias stamped onto emitted [`MoqObject`]s.
    pub track_alias: u64,
    /// Subgroup identifier stamped onto emitted [`MoqObject`]s.
    pub subgroup_id: u64,
    /// Publisher priority (`0` = highest, `255` = lowest).
    pub publisher_priority: u8,
    /// Optional automatic group rotation threshold (`0` = rotate only on keyframes).
    ///
    /// For audio tracks (e.g., 20 ms Opus frames), setting `50` starts a new MoQ group
    /// every 1 second so late joiners have bounded catch-up latency.
    pub max_objects_per_group: u64,
    /// When `true` (default), RTP packets sharing the same `timestamp` are buffered into a
    /// single [`MoqObject`] until `header.marker` is set or the RTP timestamp changes.
    pub aggregate_by_marker: bool,
}

impl Default for RtpBridgeConfig {
    fn default() -> Self {
        Self {
            track_alias: 0,
            subgroup_id: 0,
            publisher_priority: 128,
            max_objects_per_group: 0,
            aggregate_by_marker: true,
        }
    }
}

impl RtpBridgeConfig {
    /// Creates a new [`RtpBridgeConfig`] for `track_alias`.
    #[must_use]
    pub fn new(track_alias: u64) -> Self {
        Self {
            track_alias,
            ..Self::default()
        }
    }

    /// Sets the MoQ subgroup identifier.
    #[must_use]
    pub fn with_subgroup_id(mut self, subgroup_id: u64) -> Self {
        self.subgroup_id = subgroup_id;
        self
    }

    /// Sets the publisher priority (`0` = highest, `255` = lowest).
    #[must_use]
    pub fn with_publisher_priority(mut self, priority: u8) -> Self {
        self.publisher_priority = priority;
        self
    }

    /// Sets the automatic group rotation interval (`0` = keyframe-only).
    #[must_use]
    pub fn with_max_objects_per_group(mut self, max_objects: u64) -> Self {
        self.max_objects_per_group = max_objects;
        self
    }

    /// Enables or disables frame aggregation across RTP packets sharing a timestamp.
    #[must_use]
    pub fn with_aggregate_by_marker(mut self, aggregate: bool) -> Self {
        self.aggregate_by_marker = aggregate;
        self
    }
}

/// Decoded header metadata from a bridged [`MoqObject`] payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MoqRtpMetadata {
    /// Whether this object begins a video keyframe / GOP.
    pub is_keyframe: bool,
    /// Whether the final RTP packet in this object carried the RTP marker bit.
    pub marker: bool,
    /// Original RTP payload type.
    pub payload_type: u8,
    /// Original 32-bit RTP timestamp.
    pub rtp_timestamp: u32,
    /// Original 32-bit RTP SSRC.
    pub ssrc: u32,
    /// Number of constituent RTP packets packed inside this object.
    pub packet_count: usize,
}

#[derive(Debug, Clone)]
struct PendingFrame {
    timestamp: u32,
    payload_type: u8,
    ssrc: u32,
    is_keyframe: bool,
    packets: Vec<(u16, bool, Bytes)>,
}

/// Converts an inbound WebRTC RTP packet stream into keyframe-aligned [`MoqObject`]s.
#[derive(Debug, Clone)]
pub struct RtpToMoqPacketizer {
    config: RtpBridgeConfig,
    group_id: u64,
    next_object_id: u64,
    has_emitted: bool,
    pending: Option<PendingFrame>,
}

impl RtpToMoqPacketizer {
    /// Creates a new [`RtpToMoqPacketizer`] with `config`.
    #[must_use]
    pub fn new(config: RtpBridgeConfig) -> Self {
        Self {
            config,
            group_id: 0,
            next_object_id: 0,
            has_emitted: false,
            pending: None,
        }
    }

    /// Returns the current MoQ `group_id`.
    #[must_use]
    pub const fn current_group_id(&self) -> u64 {
        self.group_id
    }

    /// Returns the next MoQ `object_id` that will be assigned within the current group.
    #[must_use]
    pub const fn next_object_id(&self) -> u64 {
        self.next_object_id
    }

    /// Ingests an RTP packet with an explicit `is_keyframe` flag.
    ///
    /// Returns zero, one, or two emitted [`MoqObject`]s (two can occur if a timestamp change
    /// flushes a previously buffered frame and the new packet also completes immediately).
    pub fn push_rtp(&mut self, packet: &Packet, is_keyframe: bool) -> Result<Vec<MoqObject>> {
        let mut emitted = Vec::new();

        if !self.config.aggregate_by_marker {
            let frame = PendingFrame {
                timestamp: packet.header.timestamp,
                payload_type: packet.header.payload_type,
                ssrc: packet.header.ssrc,
                is_keyframe,
                packets: vec![(
                    packet.header.sequence_number,
                    packet.header.marker,
                    packet.payload.clone(),
                )],
            };
            emitted.push(self.emit_frame(frame)?);
            return Ok(emitted);
        }

        // If a frame with a different timestamp is buffered, flush it first.
        if let Some(ref pending) = self.pending
            && pending.timestamp != packet.header.timestamp
            && let Some(flushed) = self.pending.take()
        {
            emitted.push(self.emit_frame(flushed)?);
        }

        let entry = self.pending.get_or_insert_with(|| PendingFrame {
            timestamp: packet.header.timestamp,
            payload_type: packet.header.payload_type,
            ssrc: packet.header.ssrc,
            is_keyframe: false,
            packets: Vec::new(),
        });
        entry.is_keyframe |= is_keyframe;
        if entry.packets.len() >= MAX_PACKETS_PER_FRAME {
            return Err(MoqError::InvalidBridgePayload(
                "aggregated RTP frame exceeds maximum packet count",
            ));
        }
        entry.packets.push((
            packet.header.sequence_number,
            packet.header.marker,
            packet.payload.clone(),
        ));

        if packet.header.marker
            && let Some(complete) = self.pending.take()
        {
            emitted.push(self.emit_frame(complete)?);
        }

        Ok(emitted)
    }

    /// Ingests an RTP packet using automatic codec-aware keyframe detection.
    pub fn push_rtp_auto(&mut self, packet: &Packet, codec: BridgeCodec) -> Result<Vec<MoqObject>> {
        let is_keyframe = detect_keyframe(&packet.payload, codec);
        self.push_rtp(packet, is_keyframe)
    }

    /// Flushes any buffered incomplete RTP frame as a [`MoqObject`].
    pub fn flush(&mut self) -> Result<Option<MoqObject>> {
        match self.pending.take() {
            Some(frame) => Ok(Some(self.emit_frame(frame)?)),
            None => Ok(None),
        }
    }

    fn emit_frame(&mut self, frame: PendingFrame) -> Result<MoqObject> {
        let rotate_on_count = self.config.max_objects_per_group > 0
            && self.next_object_id >= self.config.max_objects_per_group;

        if self.has_emitted && (frame.is_keyframe || rotate_on_count) {
            self.group_id += 1;
            self.next_object_id = 0;
        }

        let object_id = self.next_object_id;
        self.next_object_id += 1;
        self.has_emitted = true;

        let marker = frame.packets.last().is_some_and(|(_, m, _)| *m);
        let mut flags = 0u8;
        if frame.is_keyframe {
            flags |= FLAG_KEYFRAME;
        }
        if marker {
            flags |= FLAG_MARKER;
        }

        let mut buf =
            Vec::with_capacity(16 + frame.packets.iter().map(|p| p.2.len() + 6).sum::<usize>());
        buf.push(BRIDGE_MAGIC_V1);
        buf.push(flags);
        buf.push(frame.payload_type);
        buf.extend_from_slice(&frame.timestamp.to_be_bytes());
        buf.extend_from_slice(&frame.ssrc.to_be_bytes());
        encode_varint(frame.packets.len() as u64, &mut buf)?;
        for (seq, pkt_marker, payload) in &frame.packets {
            buf.extend_from_slice(&seq.to_be_bytes());
            buf.push(u8::from(*pkt_marker));
            encode_bytes(payload, &mut buf)?;
        }

        Ok(MoqObject::new(
            self.config.track_alias,
            self.group_id,
            self.config.subgroup_id,
            object_id,
            self.config.publisher_priority,
            Bytes::from(buf),
        ))
    }
}

/// Reconstructs WebRTC [`rtp::packet::Packet`]s from bridged [`MoqObject`]s.
#[derive(Debug, Clone, Default)]
pub struct MoqToRtpDepacketizer {
    override_ssrc: Option<u32>,
    override_payload_type: Option<u8>,
    next_seq: Option<u16>,
}

impl MoqToRtpDepacketizer {
    /// Creates a new [`MoqToRtpDepacketizer`] preserving original SSRC, payload type, and sequence numbers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rewrites the SSRC of every emitted RTP packet (useful for downstream WebRTC/WHEP egress).
    #[must_use]
    pub fn with_ssrc(mut self, ssrc: u32) -> Self {
        self.override_ssrc = Some(ssrc);
        self
    }

    /// Rewrites the payload type of every emitted RTP packet.
    #[must_use]
    pub fn with_payload_type(mut self, payload_type: u8) -> Self {
        self.override_payload_type = Some(payload_type);
        self
    }

    /// Rewrites output RTP sequence numbers contiguously starting at `initial_seq`.
    #[must_use]
    pub fn with_rewrite_sequence_numbers(mut self, initial_seq: u16) -> Self {
        self.next_seq = Some(initial_seq);
        self
    }

    /// Decodes a bridged [`MoqObject`] into its constituent [`rtp::packet::Packet`]s.
    ///
    /// Status-only objects (e.g., [`ObjectStatus::EndOfGroup`]) produce an empty `Vec`.
    pub fn push_moq_object(&mut self, object: &MoqObject) -> Result<Vec<Packet>> {
        if object.status != ObjectStatus::Normal || object.payload.is_empty() {
            return Ok(Vec::new());
        }

        let mut cursor = object.payload.as_ref();
        let meta = decode_header(&mut cursor)?;
        let mut packets = Vec::with_capacity(meta.packet_count);
        for _ in 0..meta.packet_count {
            if cursor.len() < 3 {
                return Err(MoqError::UnexpectedEof {
                    needed: 3,
                    available: cursor.len(),
                });
            }
            let orig_seq = u16::from_be_bytes([cursor[0], cursor[1]]);
            let pkt_marker = match cursor[2] {
                0 => false,
                1 => true,
                _ => {
                    return Err(MoqError::InvalidBridgePayload(
                        "RTP packet marker byte must be 0 or 1",
                    ));
                }
            };
            cursor = &cursor[3..];
            let payload_slice = decode_bytes(&mut cursor, MAX_BRIDGE_PACKET_PAYLOAD)?;

            let sequence_number = match self.next_seq {
                Some(seq) => {
                    self.next_seq = Some(seq.wrapping_add(1));
                    seq
                }
                None => orig_seq,
            };

            let header = Header {
                marker: pkt_marker,
                payload_type: self.override_payload_type.unwrap_or(meta.payload_type),
                sequence_number,
                timestamp: meta.rtp_timestamp,
                ssrc: self.override_ssrc.unwrap_or(meta.ssrc),
                ..Header::default()
            };
            packets.push(Packet {
                header,
                payload: Bytes::copy_from_slice(payload_slice),
            });
        }

        if !cursor.is_empty() {
            return Err(MoqError::InvalidBridgePayload(
                "trailing bytes after bridged RTP packets",
            ));
        }

        Ok(packets)
    }
}

/// Inspects the [`MoqRtpMetadata`] header of a bridged [`MoqObject`] payload without
/// allocating reconstructed RTP packets.
pub fn decode_rtp_metadata(payload: &[u8]) -> Result<MoqRtpMetadata> {
    let mut cursor = payload;
    decode_header(&mut cursor)
}

fn decode_header(cursor: &mut &[u8]) -> Result<MoqRtpMetadata> {
    if cursor.len() < 11 {
        return Err(MoqError::UnexpectedEof {
            needed: 11,
            available: cursor.len(),
        });
    }
    let magic = decode_u8_cursor(cursor)?;
    if magic != BRIDGE_MAGIC_V1 {
        return Err(MoqError::InvalidBridgePayload(
            "unknown RTP bridge payload magic/version",
        ));
    }
    let flags = decode_u8_cursor(cursor)?;
    let payload_type = decode_u8_cursor(cursor)?;
    let rtp_timestamp = u32::from_be_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]);
    let ssrc = u32::from_be_bytes([cursor[4], cursor[5], cursor[6], cursor[7]]);
    *cursor = &cursor[8..];

    let count_u64 = decode_varint_cursor(cursor)?;
    let packet_count = usize::try_from(count_u64)
        .map_err(|_| MoqError::InvalidBridgePayload("RTP packet count overflows usize"))?;
    if packet_count == 0 || packet_count > MAX_PACKETS_PER_FRAME {
        return Err(MoqError::InvalidBridgePayload(
            "RTP packet count must be in 1..=4096",
        ));
    }

    Ok(MoqRtpMetadata {
        is_keyframe: (flags & FLAG_KEYFRAME) != 0,
        marker: (flags & FLAG_MARKER) != 0,
        payload_type,
        rtp_timestamp,
        ssrc,
        packet_count,
    })
}

/// Performs lightweight RFC-compliant keyframe inspection on an RTP payload.
#[must_use]
pub fn detect_keyframe(payload: &[u8], codec: BridgeCodec) -> bool {
    match codec {
        BridgeCodec::Vp8 => detect_vp8_keyframe(payload),
        BridgeCodec::H264 => detect_h264_keyframe(payload),
        BridgeCodec::Opus | BridgeCodec::Generic => false,
    }
}

/// RFC 7741 §4.2 VP8 payload descriptor + frame header keyframe detection.
fn detect_vp8_keyframe(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let b0 = payload[0];
    let x_bit = (b0 & 0x80) != 0;
    let s_bit = (b0 & 0x10) != 0;
    let part_id = b0 & 0x0F;
    if !s_bit || part_id != 0 {
        return false;
    }
    let mut offset = 1usize;
    if x_bit {
        if payload.len() <= offset {
            return false;
        }
        let ext = payload[offset];
        offset += 1;
        let i_bit = (ext & 0x80) != 0;
        let l_bit = (ext & 0x40) != 0;
        let t_bit = (ext & 0x20) != 0;
        let k_bit = (ext & 0x10) != 0;
        if i_bit {
            if payload.len() <= offset {
                return false;
            }
            let m_bit = (payload[offset] & 0x80) != 0;
            offset += if m_bit { 2 } else { 1 };
        }
        if l_bit {
            offset += 1;
        }
        if t_bit || k_bit {
            offset += 1;
        }
    }
    if payload.len() <= offset {
        return false;
    }
    // RFC 6386 §9.1: VP8 uncompressed data chunk bit 0 is P (0 = keyframe, 1 = interframe).
    (payload[offset] & 0x01) == 0
}

/// RFC 6184 H.264 RTP keyframe detection (Single NALU IDR/SPS, STAP-A, or FU-A start IDR).
fn detect_h264_keyframe(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let nal_type = payload[0] & 0x1F;
    match nal_type {
        // IDR slice (5) or SPS (7)
        5 | 7 => true,
        // STAP-A (24): walk length-prefixed NALUs
        24 => {
            let mut pos = 1usize;
            while pos + 2 < payload.len() {
                let nalu_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
                pos += 2;
                if nalu_len == 0 || pos + nalu_len > payload.len() {
                    break;
                }
                let inner_type = payload[pos] & 0x1F;
                if inner_type == 5 || inner_type == 7 {
                    return true;
                }
                pos += nalu_len;
            }
            false
        }
        // FU-A (28): check S-bit and inner NALU type
        28 => {
            if payload.len() < 2 {
                return false;
            }
            let fu_header = payload[1];
            let start_bit = (fu_header & 0x80) != 0;
            let inner_type = fu_header & 0x1F;
            start_bit && (inner_type == 5 || inner_type == 7)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rtp_pkt(
        seq: u16,
        ts: u32,
        marker: bool,
        pt: u8,
        ssrc: u32,
        payload: &'static [u8],
    ) -> Packet {
        Packet {
            header: Header {
                marker,
                payload_type: pt,
                sequence_number: seq,
                timestamp: ts,
                ssrc,
                ..Header::default()
            },
            payload: Bytes::from_static(payload),
        }
    }

    #[test]
    fn multi_packet_video_frame_roundtrips_with_gop_rotation() {
        let mut packer =
            RtpToMoqPacketizer::new(RtpBridgeConfig::new(7).with_publisher_priority(16));
        let mut depacker = MoqToRtpDepacketizer::new();

        // Keyframe 0 split across 2 RTP packets (ts=90_000).
        let p0 = rtp_pkt(100, 90_000, false, 96, 0x1234, b"idr-part-1");
        let p1 = rtp_pkt(101, 90_000, true, 96, 0x1234, b"idr-part-2");
        assert!(packer.push_rtp(&p0, true).unwrap().is_empty());
        let objs0 = packer.push_rtp(&p1, false).unwrap();
        assert_eq!(objs0.len(), 1);
        assert_eq!(objs0[0].location(), (0, 0));

        // Delta frame (ts=93_000, single packet).
        let p2 = rtp_pkt(102, 93_000, true, 96, 0x1234, b"delta-frame");
        let objs1 = packer.push_rtp(&p2, false).unwrap();
        assert_eq!(objs1.len(), 1);
        assert_eq!(objs1[0].location(), (0, 1));

        // Next keyframe rotates to group 1, object 0!
        let p3 = rtp_pkt(103, 96_000, true, 96, 0x1234, b"idr-gop-1");
        let objs2 = packer.push_rtp(&p3, true).unwrap();
        assert_eq!(objs2.len(), 1);
        assert_eq!(objs2[0].location(), (1, 0));

        // Verify metadata inspection and exact RTP reconstruction.
        let meta0 = decode_rtp_metadata(&objs0[0].payload).unwrap();
        assert!(meta0.is_keyframe);
        assert!(meta0.marker);
        assert_eq!(meta0.packet_count, 2);
        assert_eq!(meta0.rtp_timestamp, 90_000);

        let rec0 = depacker.push_moq_object(&objs0[0]).unwrap();
        assert_eq!(rec0, vec![p0, p1]);
        let rec1 = depacker.push_moq_object(&objs1[0]).unwrap();
        assert_eq!(rec1, vec![p2]);
        let rec2 = depacker.push_moq_object(&objs2[0]).unwrap();
        assert_eq!(rec2, vec![p3]);
    }

    #[test]
    fn auto_keyframe_detection_for_vp8_h264_and_opus_rotation() {
        // VP8: S=1, PID=0 (0x10), followed by P=0 (0x00) -> keyframe; P=1 (0x01) -> interframe.
        assert!(detect_keyframe(&[0x10, 0x00, 0xAA], BridgeCodec::Vp8));
        assert!(!detect_keyframe(&[0x10, 0x01, 0xAA], BridgeCodec::Vp8));

        // H.264: Single IDR (0x65), FU-A Start IDR (0x7C, 0x85), FU-A Non-Start IDR (0x7C, 0x05), P-slice (0x41).
        assert!(detect_keyframe(&[0x65, 0x88], BridgeCodec::H264));
        assert!(detect_keyframe(&[0x7C, 0x85, 0x00], BridgeCodec::H264));
        assert!(!detect_keyframe(&[0x7C, 0x05, 0x00], BridgeCodec::H264));
        assert!(!detect_keyframe(&[0x41, 0x9A], BridgeCodec::H264));

        // Opus periodic group rotation every 2 packets.
        let mut opus_packer = RtpToMoqPacketizer::new(
            RtpBridgeConfig::new(2)
                .with_max_objects_per_group(2)
                .with_aggregate_by_marker(false),
        );
        let mut locs = Vec::new();
        for i in 0..5u16 {
            let p = rtp_pkt(i, u32::from(i) * 960, false, 111, 0xCAFE, b"opus");
            let objs = opus_packer.push_rtp_auto(&p, BridgeCodec::Opus).unwrap();
            locs.push(objs[0].location());
        }
        assert_eq!(locs, vec![(0, 0), (0, 1), (1, 0), (1, 1), (2, 0)]);
    }

    #[test]
    fn depacketizer_rewrites_ssrc_payload_type_and_sequence_numbers() {
        let mut packer = RtpToMoqPacketizer::new(RtpBridgeConfig::new(1));
        let pkt = rtp_pkt(500, 180_000, true, 96, 0xAAAA_BBBB, b"payload");
        let obj = packer.push_rtp(&pkt, true).unwrap().pop().unwrap();

        let mut depacker = MoqToRtpDepacketizer::new()
            .with_ssrc(0x1111_2222)
            .with_payload_type(102)
            .with_rewrite_sequence_numbers(10);

        let out = depacker.push_moq_object(&obj).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].header.ssrc, 0x1111_2222);
        assert_eq!(out[0].header.payload_type, 102);
        assert_eq!(out[0].header.sequence_number, 10);
        assert_eq!(out[0].header.timestamp, 180_000);
        assert_eq!(out[0].payload, Bytes::from_static(b"payload"));
    }

    #[test]
    fn malformed_bridge_payload_returns_typed_error() {
        let mut depacker = MoqToRtpDepacketizer::new();
        let bad = MoqObject::new(1, 0, 0, 0, 0, Bytes::from_static(&[0xFF; 16]));
        assert!(matches!(
            depacker.push_moq_object(&bad),
            Err(MoqError::InvalidBridgePayload(_))
        ));

        let short = MoqObject::new(1, 0, 0, 0, 0, Bytes::from_static(&[BRIDGE_MAGIC_V1, 0]));
        assert!(matches!(
            depacker.push_moq_object(&short),
            Err(MoqError::UnexpectedEof { .. })
        ));
    }
}
