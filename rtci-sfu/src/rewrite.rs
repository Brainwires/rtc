//! One continuous outgoing stream out of whatever incoming stream is forwarded at the moment.
//!
//! A subscriber's video sender has one SSRC; behind it the SFU forwards one simulcast layer
//! after another (each its own incoming SSRC, sequence numbers and timestamps), or one SVC
//! stream with some frames left out. The receiver must see one stream: sequence numbers that go
//! up by one per packet with no gap it would ask to have repaired, timestamps that never go
//! back, and codec picture / frame identifiers (VP8 PictureID/TL0PICIDX, VP9
//! PictureID/TL0PICIDX, or AV1 Dependency Descriptor `frame_number`) that count on cleanly.

use std::time::Instant;

use rtci::rtp;

use crate::dd::DdRewriter;
use crate::vp8::{Vp8Ids, picture_id_modulus as vp8_modulus};
use crate::vp9::{Vp9Ids, picture_id_modulus as vp9_modulus};

/// How far back (in sequence numbers) a late packet is still mapped.
const MAX_LATE: u64 = 1 << 14;

/// Codec-specific descriptor rewriting mode for [`StreamRewriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CodecRewriter {
    /// Rewrite RTP sequence numbers and timestamps only (H.264, H.265, audio).
    #[default]
    None,
    /// Rewrite VP8 payload descriptor `PictureID` and `TL0PICIDX`.
    Vp8,
    /// Rewrite VP9 payload descriptor `PictureID` and `TL0PICIDX`.
    Vp9,
    /// Rewrite the AOM Dependency Descriptor RTP header extension at `ext_id`.
    DependencyDescriptor {
        /// Negotiated RTP header extension ID for the Dependency Descriptor.
        ext_id: u8,
    },
}

/// The last packet sent on the outgoing stream.
#[derive(Debug, Clone, Copy)]
struct Last {
    sequence_number: u16,
    timestamp: u32,
    at: Instant,
    picture_id: Option<u16>,
    tl0_pic_idx: Option<u8>,
}

/// The incoming stream being forwarded.
#[derive(Debug, Clone)]
struct Source {
    ssrc: u32,
    /// The extended sequence number of the switch packet: nothing older is forwarded.
    first: u64,
    /// The highest extended sequence number seen.
    highest: u64,
    /// From which extended sequence number on which offset applies (out = in - offset),
    /// ascending.
    offsets: Vec<(u64, u16)>,
    timestamp_offset: u32,
    picture_id_offset: u16,
    tl0_offset: u8,
}

impl Source {
    /// The extended sequence number of `sequence_number`, the one nearest the highest seen.
    fn extend(&self, sequence_number: u16) -> u64 {
        let delta = i64::from(sequence_number.wrapping_sub(self.highest as u16) as i16);
        (self.highest as i64 + delta) as u64
    }

    fn offset(&self, extended: u64) -> u16 {
        self.offsets
            .iter()
            .rev()
            .find(|(from, _)| *from <= extended)
            .map_or(0, |(_, offset)| *offset)
    }
}

/// Rewrites what the SFU forwards to one subscriber into one continuous stream (module
/// documentation).
#[derive(Debug, Clone)]
pub struct StreamRewriter {
    clock_rate: u32,
    last: Option<Last>,
    source: Option<Source>,
    codec: CodecRewriter,
    dd: DdRewriter,
}

impl StreamRewriter {
    /// A rewriter for a stream whose RTP clock runs at `clock_rate`; `vp8`: the payloads carry
    /// the VP8 payload descriptor, whose PictureID and TL0PICIDX are rewritten too.
    pub fn new(clock_rate: u32, vp8: bool) -> Self {
        Self::with_codec(
            clock_rate,
            if vp8 {
                CodecRewriter::Vp8
            } else {
                CodecRewriter::None
            },
        )
    }

    /// Creates a rewriter with an explicit [`CodecRewriter`] mode (VP8, VP9, AV1 Dependency
    /// Descriptor, or plain RTP).
    pub fn with_codec(clock_rate: u32, codec: CodecRewriter) -> Self {
        Self {
            clock_rate: clock_rate.max(1),
            last: None,
            source: None,
            codec,
            dd: DdRewriter::new(),
        }
    }

    /// Returns the active [`CodecRewriter`] mode.
    #[must_use]
    pub fn codec(&self) -> CodecRewriter {
        self.codec
    }

    /// Borrows the internal [`DdRewriter`] (for inspecting structure or overriding active
    /// decode targets).
    #[must_use]
    pub fn dd_rewriter(&self) -> &DdRewriter {
        &self.dd
    }

    /// Mutably borrows the internal [`DdRewriter`].
    pub fn dd_rewriter_mut(&mut self) -> &mut DdRewriter {
        &mut self.dd
    }

    /// The SSRC of the incoming stream being forwarded.
    #[must_use]
    pub fn source(&self) -> Option<u32> {
        self.source.as_ref().map(|s| s.ssrc)
    }

    /// The sequence number of the last packet sent.
    #[must_use]
    pub fn last_sequence_number(&self) -> Option<u16> {
        self.last.map(|l| l.sequence_number)
    }

    /// Forgets the incoming stream (its publisher left); the outgoing stream goes on from its
    /// last packet at the next [`switch`](Self::switch).
    pub fn reset_source(&mut self) {
        self.source = None;
        self.dd.reset_source();
    }

    /// Starts forwarding `packet`'s stream from `packet` on (the first packet of a key frame),
    /// arrived at `now`, and rewrites `packet`.
    pub fn switch(&mut self, now: Instant, packet: &mut rtp::Packet) {
        let header = &packet.header;
        let (out_sequence, out_timestamp) = match self.last {
            Some(last) => {
                let elapsed = now.saturating_duration_since(last.at);
                let ticks = (elapsed.as_secs_f64() * f64::from(self.clock_rate)).round();
                let ticks = (ticks as u64).clamp(1, u64::from(u32::MAX / 2)) as u32;
                (
                    last.sequence_number.wrapping_add(1),
                    last.timestamp.wrapping_add(ticks),
                )
            }
            None => (header.sequence_number, header.timestamp),
        };
        let first = (1u64 << 32) + u64::from(header.sequence_number);
        let mut source = Source {
            ssrc: header.ssrc,
            first,
            highest: first,
            offsets: vec![(first, header.sequence_number.wrapping_sub(out_sequence))],
            timestamp_offset: header.timestamp.wrapping_sub(out_timestamp),
            picture_id_offset: 0,
            tl0_offset: 0,
        };
        match self.codec {
            CodecRewriter::Vp8 => {
                if let Some(ids) = Vp8Ids::read(&packet.payload) {
                    if let Some((picture_id, fifteen)) = ids.picture_id {
                        let modulus = vp8_modulus(fifteen);
                        let out = self
                            .last
                            .and_then(|l| l.picture_id)
                            .map_or(picture_id, |p| (p + 1) % modulus);
                        source.picture_id_offset = (picture_id + modulus - out) % modulus;
                    }
                    if let Some(tl0) = ids.tl0_pic_idx {
                        let out = self
                            .last
                            .and_then(|l| l.tl0_pic_idx)
                            .map_or(tl0, |t| t.wrapping_add(1));
                        source.tl0_offset = tl0.wrapping_sub(out);
                    }
                }
            }
            CodecRewriter::Vp9 => {
                if let Some(ids) = Vp9Ids::read(&packet.payload) {
                    if let Some((picture_id, fifteen)) = ids.picture_id {
                        let modulus = vp9_modulus(fifteen);
                        let out = self
                            .last
                            .and_then(|l| l.picture_id)
                            .map_or(picture_id, |p| (p + 1) % modulus);
                        source.picture_id_offset = (picture_id + modulus - out) % modulus;
                    }
                    if let Some(tl0) = ids.tl0_pic_idx {
                        let out = self
                            .last
                            .and_then(|l| l.tl0_pic_idx)
                            .map_or(tl0, |t| t.wrapping_add(1));
                        source.tl0_offset = tl0.wrapping_sub(out);
                    }
                }
            }
            CodecRewriter::DependencyDescriptor { .. } => {
                self.dd.reset_source();
            }
            CodecRewriter::None => {}
        }
        self.source = Some(source);
        let forwarded = self.rewrite_inner(now, packet, true);
        debug_assert!(forwarded, "the switch packet is forwarded");
    }

    /// Rewrites a packet of the stream being forwarded. `false` (and the packet untouched)
    /// when it is not that stream's, or is older than the switch point.
    pub fn rewrite(&mut self, now: Instant, packet: &mut rtp::Packet) -> bool {
        self.rewrite_inner(now, packet, false)
    }

    fn rewrite_inner(&mut self, now: Instant, packet: &mut rtp::Packet, is_switch: bool) -> bool {
        let Some(source) = self.source.as_mut() else {
            return false;
        };
        if packet.header.ssrc != source.ssrc {
            return false;
        }
        let extended = source.extend(packet.header.sequence_number);
        if extended < source.first || extended + MAX_LATE < source.highest {
            return false;
        }
        if extended > source.highest {
            source.highest = extended;
            let keep_from = source.highest.saturating_sub(MAX_LATE);
            while source.offsets.len() > 1 && source.offsets[1].0 <= keep_from {
                source.offsets.remove(0);
            }
        }
        let sequence_number = (extended as u16).wrapping_sub(source.offset(extended));
        let timestamp = packet
            .header
            .timestamp
            .wrapping_sub(source.timestamp_offset);
        let mut picture_id = None;
        let mut tl0_pic_idx = None;
        match self.codec {
            CodecRewriter::Vp8 => {
                if let Some(ids) = Vp8Ids::read(&packet.payload) {
                    let pid = ids.picture_id.map(|(p, fifteen)| {
                        let modulus = vp8_modulus(fifteen);
                        (p + modulus - source.picture_id_offset % modulus) % modulus
                    });
                    let tl0 = ids.tl0_pic_idx.map(|t| t.wrapping_sub(source.tl0_offset));
                    if pid.is_some() || tl0.is_some() {
                        let mut payload = packet.payload.to_vec();
                        ids.write(&mut payload, pid.unwrap_or(0), tl0.unwrap_or(0));
                        packet.payload = payload.into();
                    }
                    picture_id = pid;
                    tl0_pic_idx = tl0;
                }
            }
            CodecRewriter::Vp9 => {
                if let Some(ids) = Vp9Ids::read(&packet.payload) {
                    let pid = ids.picture_id.map(|(p, fifteen)| {
                        let modulus = vp9_modulus(fifteen);
                        (p + modulus - source.picture_id_offset % modulus) % modulus
                    });
                    let tl0 = ids.tl0_pic_idx.map(|t| t.wrapping_sub(source.tl0_offset));
                    if pid.is_some() || tl0.is_some() {
                        let mut payload = packet.payload.to_vec();
                        ids.write(&mut payload, pid.unwrap_or(0), tl0.unwrap_or(0));
                        packet.payload = payload.into();
                    }
                    picture_id = pid;
                    tl0_pic_idx = tl0;
                }
            }
            CodecRewriter::DependencyDescriptor { ext_id } => {
                self.dd.rewrite_packet(packet, ext_id, is_switch);
            }
            CodecRewriter::None => {}
        }
        packet.header.sequence_number = sequence_number;
        packet.header.timestamp = timestamp;
        let newer = self
            .last
            .is_none_or(|l| sequence_number.wrapping_sub(l.sequence_number) as i16 > 0);
        if newer {
            self.last = Some(Last {
                sequence_number,
                timestamp,
                at: now,
                picture_id: picture_id.or(self.last.and_then(|l| l.picture_id)),
                tl0_pic_idx: tl0_pic_idx.or(self.last.and_then(|l| l.tl0_pic_idx)),
            });
        }
        true
    }

    /// The stream being forwarded leaves `packet` out (SVC: a frame of a layer this subscriber
    /// does not get). A packet in order closes its gap: the packets after it move down by one.
    /// A late one changes nothing (its place was kept, the receiver may ask for it).
    pub fn skip(&mut self, packet: &rtp::Packet) {
        let Some(source) = self.source.as_mut() else {
            return;
        };
        if packet.header.ssrc != source.ssrc {
            return;
        }
        let extended = source.extend(packet.header.sequence_number);
        if extended < source.first || extended < source.highest {
            return;
        }
        source.highest = extended;
        let offset = source.offset(extended).wrapping_add(1);
        source.offsets.push((extended + 1, offset));

        if let CodecRewriter::DependencyDescriptor { ext_id } = self.codec
            && let Some(raw) = packet.header.get_extension(ext_id)
            && let Ok((_, _, _, in_fn)) =
                rtci::rtp::codec::dependency_descriptor::DependencyDescriptor::unmarshal_mandatory(
                    &raw,
                )
        {
            self.dd.skip_frame(in_fn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::time::Duration;

    fn packet(ssrc: u32, sequence_number: u16, timestamp: u32) -> rtp::Packet {
        rtp::Packet {
            header: rtp::header::Header {
                ssrc,
                sequence_number,
                timestamp,
                ..Default::default()
            },
            payload: Bytes::from_static(&[0x10, 0x00]),
        }
    }

    fn vp8(ssrc: u32, sequence_number: u16, timestamp: u32, pid: u16, tl0: u8) -> rtp::Packet {
        let mut p = packet(ssrc, sequence_number, timestamp);
        p.payload = Bytes::from(vec![
            0x90,
            0xc0,
            0x80 | (pid >> 8) as u8,
            pid as u8,
            tl0,
            0x00,
        ]);
        p
    }

    fn vp9(ssrc: u32, sequence_number: u16, timestamp: u32, pid: u16, tl0: u8) -> rtp::Packet {
        let mut p = packet(ssrc, sequence_number, timestamp);
        p.payload = Bytes::from(vec![
            0xAC,
            0x80 | ((pid >> 8) as u8 & 0x7f),
            pid as u8,
            0x00,
            tl0,
            0x00,
        ]);
        p
    }

    #[test]
    fn vp8_switch_continues_sequence_timestamp_and_picture_id() {
        let t0 = Instant::now();
        let mut r = StreamRewriter::new(90_000, true);
        let mut first = vp8(1, 1000, 50_000, 100, 7);
        r.switch(t0, &mut first);
        assert_eq!(first.header.sequence_number, 1000);
        let mut next = vp8(2, 500, 999_000, 12, 3);
        r.switch(t0 + Duration::from_millis(33), &mut next);
        assert_eq!(next.header.sequence_number, 1001);
        let ids = Vp8Ids::read(&next.payload).unwrap();
        assert_eq!(ids.picture_id.unwrap().0, 101);
        assert_eq!(ids.tl0_pic_idx.unwrap(), 8);
    }

    #[test]
    fn vp9_switch_continues_picture_id_and_tl0() {
        let t0 = Instant::now();
        let mut r = StreamRewriter::with_codec(90_000, CodecRewriter::Vp9);
        let mut first = vp9(1, 10, 1000, 200, 5);
        r.switch(t0, &mut first);
        let mut second = vp9(2, 900, 70_000, 4, 20);
        r.switch(t0 + Duration::from_millis(33), &mut second);
        assert_eq!(second.header.sequence_number, 11);
        let ids = Vp9Ids::read(&second.payload).unwrap();
        assert_eq!(ids.picture_id.unwrap().0, 201);
        assert_eq!(ids.tl0_pic_idx.unwrap(), 6);
    }

    #[test]
    fn skip_closes_sequence_gap() {
        let t0 = Instant::now();
        let mut r = StreamRewriter::new(90_000, false);
        let mut p0 = packet(1, 100, 1000);
        r.switch(t0, &mut p0);
        let p1 = packet(1, 101, 4000);
        r.skip(&p1);
        let mut p2 = packet(1, 102, 7000);
        assert!(r.rewrite(t0 + Duration::from_millis(66), &mut p2));
        assert_eq!(p2.header.sequence_number, 101);
    }
}
