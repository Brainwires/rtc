//! Sans-I/O MPEG-TS (ISO/IEC 13818-1) 188-byte packet demuxer.
//!
//! Parses PAT (`PID 0x0000`), PMT stream-type tables (H.264 `0x1B`, H.265 `0x24`, AAC `0x0F`,
//! and Opus-in-private-stream `0x06` with registration descriptor `"Opus"` or DVB extension
//! descriptor `0x7F`/`0x80`), reassembles PES packets with 33-bit 90 kHz PTS/DTS extraction,
//! and routes H.264 Annex-B NALUs directly through [`H264Packetizer`] to emit WebRTC
//! [`rtp::packet::Packet`]s.

use std::collections::{BTreeMap, VecDeque};

use bytes::{Bytes, BytesMut};
use rtp::header::{Header, RTP_VERSION};
use rtp::packet::Packet;

use crate::error::{IngestError, Result};
use crate::h264::{DEFAULT_MTU, H264Packetizer};
use crate::{IngestCodec, IngestEvent, IngestTrack};

/// Fixed MPEG-TS packet length in bytes.
pub const TS_PACKET_SIZE: usize = 188;

/// Required MPEG-TS sync byte (`0x47`, ASCII `'G'`).
pub const TS_SYNC_BYTE: u8 = 0x47;

/// Program Association Table (PAT) PID.
pub const PAT_PID: u16 = 0x0000;

/// PMT stream type for ITU-T H.264 / AVC video.
pub const STREAM_TYPE_H264: u8 = 0x1B;

/// PMT stream type for ITU-T H.265 / HEVC video.
pub const STREAM_TYPE_H265: u8 = 0x24;

/// PMT stream type for ADTS AAC audio.
pub const STREAM_TYPE_AAC_ADTS: u8 = 0x0F;

/// PMT stream type for ITU-T Rec. H.222.0 private data (used for Opus in MPEG-TS).
pub const STREAM_TYPE_PRIVATE_DATA: u8 = 0x06;

/// Maximum buffered size of a single PES packet (8 MiB).
const MAX_PES_SIZE: usize = 8 * 1024 * 1024;

/// Decodes a 33-bit 90 kHz PTS or DTS timestamp from its 5-byte PES wire representation.
pub fn parse_pes_timestamp(b: &[u8]) -> Result<u64> {
    if b.len() < 5 {
        return Err(IngestError::MpegTsMalformedPacket {
            reason: "PES timestamp field shorter than 5 bytes",
        });
    }
    let p32_30 = u64::from((b[0] >> 1) & 0x07) << 30;
    let p29_22 = u64::from(b[1]) << 22;
    let p21_15 = u64::from((b[2] >> 1) & 0x7F) << 15;
    let p14_7 = u64::from(b[3]) << 7;
    let p6_0 = u64::from((b[4] >> 1) & 0x7F);
    Ok(p32_30 | p29_22 | p21_15 | p14_7 | p6_0)
}

/// Encodes a 33-bit 90 kHz PTS or DTS timestamp into its 5-byte PES wire representation.
///
/// `prefix_4bits` is `0b0010` for PTS-only, `0b0011` for PTS-with-DTS, or `0b0001` for DTS.
pub fn encode_pes_timestamp(prefix_4bits: u8, ts: u64) -> [u8; 5] {
    let ts = ts & ((1u64 << 33) - 1);
    let b0 = ((prefix_4bits & 0x0F) << 4) | ((((ts >> 30) & 0x07) as u8) << 1) | 0x01;
    let b1 = ((ts >> 22) & 0xFF) as u8;
    let b2 = ((((ts >> 15) & 0x7F) as u8) << 1) | 0x01;
    let b3 = ((ts >> 7) & 0xFF) as u8;
    let b4 = (((ts & 0x7F) as u8) << 1) | 0x01;
    [b0, b1, b2, b3, b4]
}

/// Parsed PES packet metadata and elementary stream payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PesPacket {
    /// PES stream ID byte (e.g. `0xE0` for video, `0xC0`/`0xBD` for audio).
    pub stream_id: u8,
    /// Optional 33-bit Presentation Time Stamp in 90 kHz ticks.
    pub pts: Option<u64>,
    /// Optional 33-bit Decoding Time Stamp in 90 kHz ticks.
    pub dts: Option<u64>,
    /// Elementary stream payload bytes.
    pub payload: Bytes,
}

/// Parses a complete PES packet buffer into a [`PesPacket`].
pub fn parse_pes_packet(data: &[u8]) -> Result<PesPacket> {
    if data.len() < 9 {
        return Err(IngestError::MpegTsMalformedPacket {
            reason: "PES packet shorter than 9-byte header",
        });
    }
    if data[0] != 0x00 || data[1] != 0x00 || data[2] != 0x01 {
        return Err(IngestError::MpegTsMalformedPacket {
            reason: "PES packet missing 00 00 01 start code prefix",
        });
    }

    let stream_id = data[3];
    let pts_dts_flags = (data[7] >> 6) & 0x03;
    let header_data_len = usize::from(data[8]);
    let payload_start = 9 + header_data_len;
    if payload_start > data.len() {
        return Err(IngestError::MpegTsMalformedPacket {
            reason: "PES header_data_length exceeds packet length",
        });
    }

    let (pts, dts) = match pts_dts_flags {
        0b10 => {
            if header_data_len < 5 {
                return Err(IngestError::MpegTsMalformedPacket {
                    reason: "PES PTS flag set but header_data_length < 5",
                });
            }
            (Some(parse_pes_timestamp(&data[9..14])?), None)
        }
        0b11 => {
            if header_data_len < 10 {
                return Err(IngestError::MpegTsMalformedPacket {
                    reason: "PES PTS+DTS flags set but header_data_length < 10",
                });
            }
            (
                Some(parse_pes_timestamp(&data[9..14])?),
                Some(parse_pes_timestamp(&data[14..19])?),
            )
        }
        _ => (None, None),
    };

    Ok(PesPacket {
        stream_id,
        pts,
        dts,
        payload: Bytes::copy_from_slice(&data[payload_start..]),
    })
}

#[derive(Debug)]
struct ElementaryStreamState {
    track: IngestTrack,
    pes_buf: BytesMut,
    expected_pes_len: Option<usize>,
    last_pts: u64,
    h264: Option<H264Packetizer>,
    seq_num: u16,
}

/// Sans-I/O 188-byte MPEG-TS demuxer producing [`IngestEvent`]s.
#[derive(Debug)]
pub struct MpegTsDemuxer {
    mtu: usize,
    pmt_pid: Option<u16>,
    streams: BTreeMap<u16, ElementaryStreamState>,
    tracks: Vec<IngestTrack>,
    recv_buf: BytesMut,
    events: VecDeque<IngestEvent>,
}

impl Default for MpegTsDemuxer {
    fn default() -> Self {
        Self::new()
    }
}

impl MpegTsDemuxer {
    /// Creates a new MPEG-TS demuxer with the default RTP MTU ([`DEFAULT_MTU`]).
    pub fn new() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            pmt_pid: None,
            streams: BTreeMap::new(),
            tracks: Vec::new(),
            recv_buf: BytesMut::new(),
            events: VecDeque::new(),
        }
    }

    /// Sets the RTP MTU used when packetizing elementary streams (such as H.264).
    pub fn with_mtu(mut self, mtu: usize) -> Result<Self> {
        // Validate MTU through H264Packetizer bounds check.
        let _ = H264Packetizer::new(IngestCodec::H264.default_payload_type(), 0, mtu)?;
        self.mtu = mtu;
        Ok(self)
    }

    /// Returns the PMT PID discovered from the PAT, if any.
    pub fn pmt_pid(&self) -> Option<u16> {
        self.pmt_pid
    }

    /// Returns all tracks discovered from the PMT.
    pub fn tracks(&self) -> &[IngestTrack] {
        &self.tracks
    }

    /// Feeds raw MPEG-TS stream bytes (arbitrary chunk alignment) into the demuxer.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.recv_buf.extend_from_slice(data);

        while self.recv_buf.len() >= TS_PACKET_SIZE {
            if self.recv_buf[0] != TS_SYNC_BYTE {
                let bad = self.recv_buf[0];
                self.recv_buf.clear();
                return Err(IngestError::MpegTsSyncLost { byte: bad });
            }
            let packet = self.recv_buf.split_to(TS_PACKET_SIZE);
            self.process_ts_packet(&packet)?;
        }

        Ok(())
    }

    /// Flushes any buffered in-progress PES packets (e.g. at end-of-stream or SRT shutdown).
    pub fn flush(&mut self) -> Result<()> {
        let pids: Vec<u16> = self.streams.keys().copied().collect();
        for pid in pids {
            self.emit_pes_for_pid(pid)?;
        }
        Ok(())
    }

    /// Returns the next [`IngestEvent`] emitted by the demuxer.
    pub fn poll_event(&mut self) -> Option<IngestEvent> {
        self.events.pop_front()
    }

    fn process_ts_packet(&mut self, pkt: &[u8]) -> Result<()> {
        let pusi = (pkt[1] & 0x40) != 0;
        let pid = (u16::from(pkt[1] & 0x1F) << 8) | u16::from(pkt[2]);
        let adaptation_control = (pkt[3] >> 4) & 0x03;

        let has_adaptation = (adaptation_control & 0x02) != 0;
        let has_payload = (adaptation_control & 0x01) != 0;
        if !has_payload {
            return Ok(());
        }

        let mut offset = 4usize;
        if has_adaptation {
            let af_len = usize::from(pkt[4]);
            offset = 5 + af_len;
            if offset > TS_PACKET_SIZE {
                return Err(IngestError::MpegTsMalformedPacket {
                    reason: "adaptation field length exceeds 188-byte TS packet",
                });
            }
        }
        if offset == TS_PACKET_SIZE {
            return Ok(());
        }

        let payload = &pkt[offset..];

        if pid == PAT_PID {
            self.parse_pat(payload, pusi)?;
        } else if Some(pid) == self.pmt_pid {
            self.parse_pmt(payload, pusi)?;
        } else if self.streams.contains_key(&pid) {
            self.feed_elementary_stream(pid, payload, pusi)?;
        }

        Ok(())
    }

    fn parse_pat(&mut self, payload: &[u8], pusi: bool) -> Result<()> {
        let section = extract_psi_section(payload, pusi)?;
        if section.len() < 12 || section[0] != 0x00 {
            return Err(IngestError::MpegTsMalformedPacket {
                reason: "invalid PAT table_id or truncated header",
            });
        }
        let section_len = (usize::from(section[1] & 0x0F) << 8) | usize::from(section[2]);
        let total_len = 3 + section_len;
        if total_len > section.len() || section_len < 9 {
            return Err(IngestError::MpegTsMalformedPacket {
                reason: "PAT section_length out of bounds",
            });
        }

        // Program entries start at offset 8 and end 4 bytes before total_len (CRC-32).
        let entries_end = total_len - 4;
        let mut pos = 8usize;
        while pos + 4 <= entries_end {
            let program_num = u16::from_be_bytes([section[pos], section[pos + 1]]);
            let pid = (u16::from(section[pos + 2] & 0x1F) << 8) | u16::from(section[pos + 3]);
            if program_num != 0 {
                self.pmt_pid = Some(pid);
                break;
            }
            pos += 4;
        }
        Ok(())
    }

    fn parse_pmt(&mut self, payload: &[u8], pusi: bool) -> Result<()> {
        let section = extract_psi_section(payload, pusi)?;
        if section.len() < 16 || section[0] != 0x02 {
            return Err(IngestError::MpegTsMalformedPacket {
                reason: "invalid PMT table_id or truncated header",
            });
        }
        let section_len = (usize::from(section[1] & 0x0F) << 8) | usize::from(section[2]);
        let total_len = 3 + section_len;
        if total_len > section.len() || section_len < 13 {
            return Err(IngestError::MpegTsMalformedPacket {
                reason: "PMT section_length out of bounds",
            });
        }

        let program_info_len = (usize::from(section[10] & 0x0F) << 8) | usize::from(section[11]);
        let mut pos = 12 + program_info_len;
        let entries_end = total_len - 4;
        if pos > entries_end {
            return Err(IngestError::MpegTsMalformedPacket {
                reason: "PMT program_info_length exceeds section",
            });
        }

        while pos + 5 <= entries_end {
            let stream_type = section[pos];
            let es_pid = (u16::from(section[pos + 1] & 0x1F) << 8) | u16::from(section[pos + 2]);
            let es_info_len =
                (usize::from(section[pos + 3] & 0x0F) << 8) | usize::from(section[pos + 4]);
            pos += 5;
            if pos + es_info_len > entries_end {
                return Err(IngestError::MpegTsMalformedPacket {
                    reason: "PMT elementary stream descriptor length exceeds section",
                });
            }
            let descriptors = &section[pos..pos + es_info_len];
            pos += es_info_len;

            if let Some(codec) = detect_pmt_codec(stream_type, descriptors)
                && !self.streams.contains_key(&es_pid)
            {
                let track_id = self.tracks.len() as u8;
                let ssrc = 0x5453_0000 + u32::from(es_pid);
                let track = IngestTrack {
                    track_id,
                    codec,
                    clock_rate: codec.default_clock_rate(),
                    payload_type: codec.default_payload_type(),
                    ssrc,
                    fmtp: None,
                };
                let h264 = if codec == IngestCodec::H264 {
                    Some(H264Packetizer::new(track.payload_type, ssrc, self.mtu)?)
                } else {
                    None
                };
                self.tracks.push(track.clone());
                self.events
                    .push_back(IngestEvent::TrackDiscovered(track.clone()));
                self.streams.insert(
                    es_pid,
                    ElementaryStreamState {
                        track,
                        pes_buf: BytesMut::new(),
                        expected_pes_len: None,
                        last_pts: 0,
                        h264,
                        seq_num: 0,
                    },
                );
            }
        }

        Ok(())
    }

    fn feed_elementary_stream(&mut self, pid: u16, payload: &[u8], pusi: bool) -> Result<()> {
        if pusi {
            // Emit previous PES packet for this PID before starting the new one.
            self.emit_pes_for_pid(pid)?;
            let Some(st) = self.streams.get_mut(&pid) else {
                return Ok(());
            };
            st.pes_buf.clear();
            st.expected_pes_len = None;
            st.pes_buf.extend_from_slice(payload);
        } else {
            let Some(st) = self.streams.get_mut(&pid) else {
                return Ok(());
            };
            if st.pes_buf.is_empty() {
                // Ignore mid-PES fragments arriving before the first PUSI.
                return Ok(());
            }
            if st.pes_buf.len() + payload.len() > MAX_PES_SIZE {
                st.pes_buf.clear();
                return Err(IngestError::FrameTooLarge {
                    size: st.pes_buf.len() + payload.len(),
                    limit: MAX_PES_SIZE,
                });
            }
            st.pes_buf.extend_from_slice(payload);
        }

        // If PES declares an explicit non-zero packet length and we already have all bytes,
        // emit immediately without waiting for the next PUSI.
        let ready = if let Some(st) = self.streams.get_mut(&pid) {
            if st.expected_pes_len.is_none() && st.pes_buf.len() >= 6 {
                let declared = u16::from_be_bytes([st.pes_buf[4], st.pes_buf[5]]);
                if declared > 0 {
                    st.expected_pes_len = Some(6 + usize::from(declared));
                }
            }
            st.expected_pes_len
                .is_some_and(|exp| st.pes_buf.len() >= exp)
        } else {
            false
        };

        if ready {
            self.emit_pes_for_pid(pid)?;
        }

        Ok(())
    }

    fn emit_pes_for_pid(&mut self, pid: u16) -> Result<()> {
        let Some(st) = self.streams.get_mut(&pid) else {
            return Ok(());
        };
        if st.pes_buf.is_empty() {
            return Ok(());
        }

        let raw = if let Some(exp) = st.expected_pes_len.take() {
            let take = exp.min(st.pes_buf.len());
            let bytes = st.pes_buf.split_to(take);
            st.pes_buf.clear();
            bytes
        } else {
            st.pes_buf.split()
        };

        let pes = parse_pes_packet(&raw)?;
        if let Some(pts) = pes.pts {
            st.last_pts = pts;
        }
        let pts_90k = st.last_pts;
        let rtp_ts = if st.track.clock_rate == 90_000 {
            (pts_90k & 0xFFFF_FFFF) as u32
        } else {
            ((pts_90k * u64::from(st.track.clock_rate)) / 90_000) as u32
        };

        let track_id = st.track.track_id;
        let codec = st.track.codec;
        let payload_type = st.track.payload_type;
        let ssrc = st.track.ssrc;

        match codec {
            IngestCodec::H264 => {
                if let Some(h264) = &mut st.h264 {
                    let packets = h264.packetize_annex_b(&pes.payload, rtp_ts)?;
                    for packet in packets {
                        self.events
                            .push_back(IngestEvent::RtpPacket { track_id, packet });
                    }
                }
            }
            IngestCodec::Opus => {
                let opus_frame = strip_mpegts_opus_au_header(&pes.payload);
                if !opus_frame.is_empty() {
                    let seq = st.seq_num;
                    st.seq_num = st.seq_num.wrapping_add(1);
                    let packet = Packet {
                        header: Header {
                            version: RTP_VERSION,
                            marker: true,
                            payload_type,
                            sequence_number: seq,
                            timestamp: rtp_ts,
                            ssrc,
                            ..Header::default()
                        },
                        payload: Bytes::copy_from_slice(opus_frame),
                    };
                    self.events
                        .push_back(IngestEvent::RtpPacket { track_id, packet });
                }
            }
            _ => {
                if !pes.payload.is_empty() {
                    let max_payload = self.mtu.saturating_sub(12).max(1);
                    let chunks: Vec<&[u8]> = pes.payload.chunks(max_payload).collect();
                    let total = chunks.len();
                    for (idx, chunk) in chunks.into_iter().enumerate() {
                        let seq = st.seq_num;
                        st.seq_num = st.seq_num.wrapping_add(1);
                        let packet = Packet {
                            header: Header {
                                version: RTP_VERSION,
                                marker: idx + 1 == total,
                                payload_type,
                                sequence_number: seq,
                                timestamp: rtp_ts,
                                ssrc,
                                ..Header::default()
                            },
                            payload: Bytes::copy_from_slice(chunk),
                        };
                        self.events
                            .push_back(IngestEvent::RtpPacket { track_id, packet });
                    }
                }
            }
        }

        Ok(())
    }
}

fn extract_psi_section(payload: &[u8], pusi: bool) -> Result<&[u8]> {
    if payload.is_empty() {
        return Err(IngestError::MpegTsMalformedPacket {
            reason: "empty PSI section payload",
        });
    }
    if pusi {
        let pointer = usize::from(payload[0]);
        let start = 1 + pointer;
        if start >= payload.len() {
            return Err(IngestError::MpegTsMalformedPacket {
                reason: "PSI pointer_field exceeds payload",
            });
        }
        Ok(&payload[start..])
    } else {
        Ok(payload)
    }
}

fn detect_pmt_codec(stream_type: u8, descriptors: &[u8]) -> Option<IngestCodec> {
    match stream_type {
        STREAM_TYPE_H264 => Some(IngestCodec::H264),
        STREAM_TYPE_H265 => Some(IngestCodec::H265),
        STREAM_TYPE_AAC_ADTS => Some(IngestCodec::Aac),
        STREAM_TYPE_PRIVATE_DATA => {
            if has_opus_descriptor(descriptors) {
                Some(IngestCodec::Opus)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn has_opus_descriptor(descriptors: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos + 2 <= descriptors.len() {
        let tag = descriptors[pos];
        let len = usize::from(descriptors[pos + 1]);
        pos += 2;
        if pos + len > descriptors.len() {
            break;
        }
        let data = &descriptors[pos..pos + len];
        // Registration descriptor (0x05) with format_identifier "Opus"
        if tag == 0x05 && data.len() >= 4 && &data[..4] == b"Opus" {
            return true;
        }
        // DVB extension descriptor (0x7F) with Opus extension tag (0x80)
        if tag == 0x7F && !data.is_empty() && data[0] == 0x80 {
            return true;
        }
        pos += len;
    }
    false
}

/// Strips an optional MPEG-TS Opus Access Unit header (`0x7F 0xE0..`) per ETSI TS 101 154 /
/// Opus-in-MPEG-TS draft; returns raw bytes unchanged if no AU header prefix is present.
fn strip_mpegts_opus_au_header(data: &[u8]) -> &[u8] {
    if data.len() < 3 || data[0] != 0x7F || (data[1] & 0xE0) != 0xE0 {
        return data;
    }
    let flags = data[1];
    let mut pos = 2usize;
    let mut payload_size = 0usize;
    while pos < data.len() {
        let b = data[pos];
        pos += 1;
        payload_size += usize::from(b);
        if b != 0xFF {
            break;
        }
    }
    // Optional start_trim (bit 4), end_trim (bit 3), control_extension (bit 2).
    if (flags & 0x10) != 0 {
        pos = pos.saturating_add(2);
    }
    if (flags & 0x08) != 0 {
        pos = pos.saturating_add(2);
    }
    if (flags & 0x04) != 0 && pos < data.len() {
        let ext_len = usize::from(data[pos]);
        pos = pos.saturating_add(1 + ext_len);
    }
    if pos + payload_size <= data.len() {
        &data[pos..pos + payload_size]
    } else if pos <= data.len() {
        &data[pos..]
    } else {
        data
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    /// Builds a single 188-byte MPEG-TS packet padded with an adaptation field if needed.
    pub fn build_ts_packet(pid: u16, pusi: bool, cc: u8, payload: &[u8]) -> [u8; TS_PACKET_SIZE] {
        let mut pkt = [0xFFu8; TS_PACKET_SIZE];
        pkt[0] = TS_SYNC_BYTE;
        pkt[1] = (if pusi { 0x40 } else { 0 }) | (((pid >> 8) as u8) & 0x1F);
        pkt[2] = (pid & 0xFF) as u8;

        let max_payload = TS_PACKET_SIZE - 4;
        if payload.len() >= max_payload {
            pkt[3] = 0x10 | (cc & 0x0F); // payload only
            pkt[4..].copy_from_slice(&payload[..max_payload]);
        } else {
            // Use adaptation field stuffing to reach exact 188 bytes.
            let stuff_total = max_payload - payload.len();
            pkt[3] = 0x30 | (cc & 0x0F); // adaptation + payload
            if stuff_total == 1 {
                pkt[4] = 0; // adaptation_field_length = 0 (1 byte total)
                pkt[5..5 + payload.len()].copy_from_slice(payload);
            } else {
                let af_len = stuff_total - 1;
                pkt[4] = af_len as u8;
                pkt[5] = 0x00; // adaptation flags = 0
                pkt[5 + af_len..5 + af_len + payload.len()].copy_from_slice(payload);
            }
        }
        pkt
    }

    /// Builds a valid PAT TS packet mapping program 1 to `pmt_pid`.
    pub fn build_pat_packet(pmt_pid: u16) -> [u8; TS_PACKET_SIZE] {
        let mut sec = Vec::new();
        sec.push(0x00); // pointer_field
        sec.push(0x00); // table_id = PAT
        let section_len: u16 = 5 + 4 + 4; // header + 1 entry + CRC
        sec.push(0xB0 | ((section_len >> 8) as u8));
        sec.push((section_len & 0xFF) as u8);
        sec.extend_from_slice(&[0x00, 0x01, 0xC1, 0x00, 0x00]); // tsid, ver, sec, last_sec
        sec.extend_from_slice(&[0x00, 0x01]); // program_number = 1
        sec.push(0xE0 | (((pmt_pid >> 8) as u8) & 0x1F));
        sec.push((pmt_pid & 0xFF) as u8);
        sec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC placeholder
        build_ts_packet(PAT_PID, true, 0, &sec)
    }

    /// Builds a valid PMT TS packet declaring elementary streams `(stream_type, pid, descriptors)`.
    pub fn build_pmt_packet(pmt_pid: u16, streams: &[(u8, u16, &[u8])]) -> [u8; TS_PACKET_SIZE] {
        let mut body = Vec::new();
        for &(st, pid, desc) in streams {
            body.push(st);
            body.push(0xE0 | (((pid >> 8) as u8) & 0x1F));
            body.push((pid & 0xFF) as u8);
            body.push(0xF0 | (((desc.len() >> 8) as u8) & 0x0F));
            body.push((desc.len() & 0xFF) as u8);
            body.extend_from_slice(desc);
        }

        let mut sec = Vec::new();
        sec.push(0x00); // pointer_field
        sec.push(0x02); // table_id = PMT
        let section_len = (5 + 4 + body.len() + 4) as u16;
        sec.push(0xB0 | ((section_len >> 8) as u8));
        sec.push((section_len & 0xFF) as u8);
        sec.extend_from_slice(&[0x00, 0x01, 0xC1, 0x00, 0x00]); // prog, ver, sec, last
        let pcr_pid = streams.first().map_or(0x1FFF, |s| s.1);
        sec.push(0xE0 | (((pcr_pid >> 8) as u8) & 0x1F));
        sec.push((pcr_pid & 0xFF) as u8);
        sec.extend_from_slice(&[0xF0, 0x00]); // program_info_length = 0
        sec.extend_from_slice(&body);
        sec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC placeholder
        build_ts_packet(pmt_pid, true, 0, &sec)
    }

    /// Builds a PES packet with a 33-bit PTS (and optional DTS) and splits it into TS packets.
    pub fn build_pes_ts_packets(
        pid: u16,
        stream_id: u8,
        pts: u64,
        dts: Option<u64>,
        es_payload: &[u8],
    ) -> Vec<u8> {
        let mut pes = Vec::new();
        pes.extend_from_slice(&[0x00, 0x00, 0x01, stream_id]);
        pes.extend_from_slice(&[0x00, 0x00]); // unbounded PES length (standard for video)
        pes.push(0x80);
        if let Some(dts_val) = dts {
            pes.push(0xC0); // PTS + DTS
            pes.push(10);
            pes.extend_from_slice(&encode_pes_timestamp(0b0011, pts));
            pes.extend_from_slice(&encode_pes_timestamp(0b0001, dts_val));
        } else {
            pes.push(0x80); // PTS only
            pes.push(5);
            pes.extend_from_slice(&encode_pes_timestamp(0b0010, pts));
        }
        pes.extend_from_slice(es_payload);

        let mut out = Vec::new();
        let max_chunk = TS_PACKET_SIZE - 4;
        for (idx, chunk) in pes.chunks(max_chunk).enumerate() {
            let pkt = build_ts_packet(pid, idx == 0, (idx & 0x0F) as u8, chunk);
            out.extend_from_slice(&pkt);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    #[test]
    fn pes_33bit_pts_roundtrip() {
        let pts = 0x1_2345_6789u64; // > 32 bits to verify full 33-bit decoding
        let encoded = encode_pes_timestamp(0b0010, pts);
        assert_eq!(parse_pes_timestamp(&encoded).unwrap(), pts);
    }

    #[test]
    fn demuxes_pat_pmt_h264_and_opus_with_exact_90khz_pts() {
        let mut demux = MpegTsDemuxer::new();
        let pmt_pid = 0x0100;
        let video_pid = 0x0101;
        let audio_pid = 0x0102;

        // Opus registration descriptor: tag=0x05, len=4, "Opus".
        let opus_desc = [0x05, 0x04, b'O', b'p', b'u', b's'];
        let pat = build_pat_packet(pmt_pid);
        let pmt = build_pmt_packet(
            pmt_pid,
            &[
                (STREAM_TYPE_H264, video_pid, &[]),
                (STREAM_TYPE_PRIVATE_DATA, audio_pid, &opus_desc),
            ],
        );

        let annex_b = [
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F, // SPS
            0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, // IDR
        ];
        let video_ts = build_pes_ts_packets(video_pid, 0xE0, 270_000, Some(266_400), &annex_b);
        let audio_ts = build_pes_ts_packets(audio_pid, 0xBD, 90_000, None, &[0xFC, 0x10, 0x20]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&pat);
        stream.extend_from_slice(&pmt);
        stream.extend_from_slice(&video_ts);
        stream.extend_from_slice(&audio_ts);

        // Feed in arbitrary non-188-aligned chunks.
        for chunk in stream.chunks(53) {
            demux.feed(chunk).unwrap();
        }
        demux.flush().unwrap();

        let events: Vec<_> = std::iter::from_fn(|| demux.poll_event()).collect();
        assert_eq!(demux.pmt_pid(), Some(pmt_pid));
        assert_eq!(demux.tracks().len(), 2);
        assert_eq!(demux.tracks()[0].codec, IngestCodec::H264);
        assert_eq!(demux.tracks()[1].codec, IngestCodec::Opus);

        let video_pkts: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                IngestEvent::RtpPacket {
                    track_id: 0,
                    packet,
                } => Some(packet),
                _ => None,
            })
            .collect();
        assert_eq!(video_pkts.len(), 3);
        assert_eq!(video_pkts[0].header.timestamp, 270_000);
        assert!(video_pkts[2].header.marker);

        let audio_pkts: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                IngestEvent::RtpPacket {
                    track_id: 1,
                    packet,
                } => Some(packet),
                _ => None,
            })
            .collect();
        assert_eq!(audio_pkts.len(), 1);
        // 90_000 ticks at 90 kHz == 48_000 ticks at 48 kHz.
        assert_eq!(audio_pkts[0].header.timestamp, 48_000);
        assert_eq!(audio_pkts[0].payload.as_ref(), &[0xFC, 0x10, 0x20]);
    }

    #[test]
    fn rejects_invalid_sync_byte_and_malformed_pes() {
        let mut demux = MpegTsDemuxer::new();
        let bad = [0x00u8; TS_PACKET_SIZE];
        assert!(matches!(
            demux.feed(&bad),
            Err(IngestError::MpegTsSyncLost { byte: 0x00 })
        ));
        assert!(matches!(
            parse_pes_packet(&[0x00, 0x00, 0x02, 0xE0, 0, 0, 0x80, 0, 0]),
            Err(IngestError::MpegTsMalformedPacket { .. })
        ));
    }

    #[test]
    fn multi_ts_packet_pes_and_opus_au_header_stripping() {
        let mut demux = MpegTsDemuxer::new().with_mtu(120).unwrap();
        let pmt_pid = 0x0100;
        let video_pid = 0x0101;
        let audio_pid = 0x0102;
        let dvb_opus_desc = [0x7F, 0x02, 0x80, 0x02];

        demux.feed(&build_pat_packet(pmt_pid)).unwrap();
        demux
            .feed(&build_pmt_packet(
                pmt_pid,
                &[
                    (STREAM_TYPE_H264, video_pid, &[]),
                    (STREAM_TYPE_PRIVATE_DATA, audio_pid, &dvb_opus_desc),
                ],
            ))
            .unwrap();

        // Build a large IDR frame spanning 3 MPEG-TS packets (> 400 bytes).
        let mut big_annex_b = vec![0x00, 0x00, 0x00, 0x01, 0x65];
        big_annex_b.extend((0..420usize).map(|i| ((i * 5) & 0xFF) as u8));
        let video_ts1 = build_pes_ts_packets(video_pid, 0xE0, 90_000, None, &big_annex_b);
        let video_ts2 = build_pes_ts_packets(video_pid, 0xE0, 93_000, None, &[0, 0, 1, 0x41, 0x55]);

        // Opus-in-MPEG-TS with 0x7F 0xE0 AU header (payload size = 3 bytes).
        let opus_au = [0x7F, 0xE0, 0x03, 0xFC, 0x11, 0x22];
        let audio_ts = build_pes_ts_packets(audio_pid, 0xBD, 180_000, None, &opus_au);

        demux.feed(&video_ts1).unwrap();
        demux.feed(&video_ts2).unwrap();
        demux.feed(&audio_ts).unwrap();
        demux.flush().unwrap();

        let events: Vec<_> = std::iter::from_fn(|| demux.poll_event()).collect();
        let first_au_pkts: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                IngestEvent::RtpPacket {
                    track_id: 0,
                    packet,
                } if packet.header.timestamp == 90_000 => Some(packet),
                _ => None,
            })
            .collect();
        assert!(first_au_pkts.len() >= 4);
        assert!(first_au_pkts.last().unwrap().header.marker);

        let opus_pkt = events
            .iter()
            .find_map(|e| match e {
                IngestEvent::RtpPacket {
                    track_id: 1,
                    packet,
                } => Some(packet),
                _ => None,
            })
            .unwrap();
        assert_eq!(opus_pkt.payload.as_ref(), &[0xFC, 0x11, 0x22]);
        assert_eq!(opus_pkt.header.timestamp, 96_000);
    }

    #[test]
    fn rejects_oversized_adaptation_field() {
        let mut demux = MpegTsDemuxer::new();
        let mut bad_af = [0u8; TS_PACKET_SIZE];
        bad_af[0] = TS_SYNC_BYTE;
        bad_af[3] = 0x30; // adaptation + payload
        bad_af[4] = 200; // exceeds 188 - 5
        assert!(matches!(
            demux.feed(&bad_af),
            Err(IngestError::MpegTsMalformedPacket { .. })
        ));
    }
}
