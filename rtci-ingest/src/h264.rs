//! RFC 6184 H.264 RTP packetizer.
//!
//! Converts Annex-B (`00 00 01` / `00 00 00 01`) or AVCC (length-prefixed) H.264 NAL units
//! into MTU-bounded [`rtp::packet::Packet`]s using Single NAL Unit packets and FU-A
//! fragmentation ([RFC 6184 §5.6, §5.8]).
//!
//! SPS (type 7) and PPS (type 8) parameter sets are automatically cached — either from an
//! ISO/IEC 14496-15 `AVCDecoderConfigurationRecord` (`parse_avcc_config`) or inline from the
//! bitstream — and injected immediately before IDR keyframes (type 5) whenever the access unit
//! does not already carry them.
//!
//! [RFC 6184 §5.6, §5.8]: https://datatracker.ietf.org/doc/html/rfc6184

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use rtp::header::{Header, RTP_VERSION};
use rtp::packet::Packet;

use crate::error::{IngestError, Result};

/// Default RTP MTU (in bytes, including the 12-byte fixed RTP header).
pub const DEFAULT_MTU: usize = 1200;

/// Minimum allowed RTP MTU (12-byte RTP header + 2-byte FU-A header + 2 payload bytes).
pub const MIN_MTU: usize = 16;

/// Size of the fixed RTP header without CSRCs or header extensions.
const RTP_HEADER_SIZE: usize = 12;

/// Size of the FU-A header (FU indicator + FU header).
const FUA_HEADER_SIZE: usize = 2;

/// NAL unit type 1: coded slice of a non-IDR picture.
pub const NALU_TYPE_NON_IDR: u8 = 1;
/// NAL unit type 5: coded slice of an IDR picture.
pub const NALU_TYPE_IDR: u8 = 5;
/// NAL unit type 6: supplemental enhancement information (SEI).
pub const NALU_TYPE_SEI: u8 = 6;
/// NAL unit type 7: sequence parameter set (SPS).
pub const NALU_TYPE_SPS: u8 = 7;
/// NAL unit type 8: picture parameter set (PPS).
pub const NALU_TYPE_PPS: u8 = 8;
/// NAL unit type 9: access unit delimiter (AUD).
pub const NALU_TYPE_AUD: u8 = 9;
/// NAL unit type 12: filler data.
pub const NALU_TYPE_FILLER: u8 = 12;
/// RFC 6184 NAL type 28: FU-A fragmentation unit.
pub const NALU_TYPE_FU_A: u8 = 28;

/// FU header start bit (`S`).
const FU_START_BIT: u8 = 0x80;
/// FU header end bit (`E`).
const FU_END_BIT: u8 = 0x40;
/// Mask for the 5-bit NAL unit type in the NAL header byte.
const NALU_TYPE_MASK: u8 = 0x1F;
/// Mask for the `F` and `NRI` bits (`0b1110_0000`) in the NAL header byte.
const NALU_F_NRI_MASK: u8 = 0xE0;

/// Splits an Annex-B byte stream into individual NAL units with start codes stripped.
///
/// Recognizes both 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes, as well as
/// extra leading zero padding bytes before a start code. If `data` contains no start code and
/// is non-empty, it is returned as a single NAL unit slice.
pub fn split_annex_b(data: &[u8]) -> Vec<&[u8]> {
    fn next_start_code(buf: &[u8], start: usize) -> Option<(usize, usize)> {
        let rel = memchr::memmem::find(&buf[start..], &[0x00, 0x00, 0x01])?;
        let at = start + rel;
        let first_zero = buf[start..at]
            .iter()
            .rposition(|&b| b != 0)
            .map_or(start, |nz| start + nz + 1);
        Some((first_zero, at + 3 - first_zero))
    }

    if data.is_empty() {
        return Vec::new();
    }

    let Some((mut code_start, mut code_len)) = next_start_code(data, 0) else {
        return vec![data];
    };

    let mut nalus = Vec::new();
    loop {
        let nalu_start = code_start + code_len;
        match next_start_code(data, nalu_start) {
            Some((next_start, next_len)) => {
                if next_start > nalu_start {
                    nalus.push(&data[nalu_start..next_start]);
                }
                code_start = next_start;
                code_len = next_len;
            }
            None => {
                if nalu_start < data.len() {
                    nalus.push(&data[nalu_start..]);
                }
                return nalus;
            }
        }
    }
}

/// Splits an AVCC length-prefixed buffer into individual NAL unit slices.
///
/// `length_size` must be in `1..=4` (typically `4`, from `lengthSizeMinusOne + 1` in the
/// `AVCDecoderConfigurationRecord`).
pub fn split_avcc(data: &[u8], length_size: usize) -> Result<Vec<&[u8]>> {
    if !(1..=4).contains(&length_size) {
        return Err(IngestError::H264InvalidNalu {
            reason: "AVCC NALU length size must be 1..=4 bytes",
        });
    }

    let mut nalus = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        if data.len() - offset < length_size {
            return Err(IngestError::H264InvalidNalu {
                reason: "truncated AVCC NALU length prefix",
            });
        }

        let mut len = 0usize;
        for &b in &data[offset..offset + length_size] {
            len = (len << 8) | usize::from(b);
        }
        offset += length_size;

        if data.len() - offset < len {
            return Err(IngestError::H264InvalidNalu {
                reason: "AVCC NALU length exceeds remaining buffer",
            });
        }

        if len > 0 {
            nalus.push(&data[offset..offset + len]);
        }
        offset += len;
    }

    Ok(nalus)
}

/// Stateful RFC 6184 H.264 RTP packetizer with SPS/PPS caching and IDR injection.
#[derive(Debug, Clone)]
pub struct H264Packetizer {
    payload_type: u8,
    ssrc: u32,
    mtu: usize,
    sequence_number: u16,
    avcc_length_size: usize,
    sps: Option<Bytes>,
    pps: Option<Bytes>,
}

impl H264Packetizer {
    /// Creates a new packetizer for the given RTP payload type, SSRC, and MTU.
    ///
    /// `mtu` includes the 12-byte fixed RTP header and must be at least [`MIN_MTU`].
    pub fn new(payload_type: u8, ssrc: u32, mtu: usize) -> Result<Self> {
        if mtu < MIN_MTU {
            return Err(IngestError::MtuTooSmall {
                mtu,
                minimum: MIN_MTU,
            });
        }
        Ok(Self {
            payload_type,
            ssrc,
            mtu,
            sequence_number: 0,
            avcc_length_size: 4,
            sps: None,
            pps: None,
        })
    }

    /// Sets the initial RTP sequence number.
    pub fn with_initial_sequence(mut self, sequence_number: u16) -> Self {
        self.sequence_number = sequence_number;
        self
    }

    /// Returns the next RTP sequence number that will be assigned.
    pub fn sequence_number(&self) -> u16 {
        self.sequence_number
    }

    /// Returns the configured RTP payload type.
    pub fn payload_type(&self) -> u8 {
        self.payload_type
    }

    /// Returns the configured RTP SSRC.
    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Returns the configured MTU in bytes.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Returns the AVCC NALU length-prefix size in bytes (`1..=4`).
    pub fn avcc_length_size(&self) -> usize {
        self.avcc_length_size
    }

    /// Manually sets the cached Sequence Parameter Set (SPS) NALU (without start code).
    pub fn set_sps(&mut self, sps: Bytes) {
        if !sps.is_empty() {
            self.sps = Some(sps);
        }
    }

    /// Manually sets the cached Picture Parameter Set (PPS) NALU (without start code).
    pub fn set_pps(&mut self, pps: Bytes) {
        if !pps.is_empty() {
            self.pps = Some(pps);
        }
    }

    /// Returns the cached SPS NALU, if any.
    pub fn sps(&self) -> Option<&Bytes> {
        self.sps.as_ref()
    }

    /// Returns the cached PPS NALU, if any.
    pub fn pps(&self) -> Option<&Bytes> {
        self.pps.as_ref()
    }

    /// Parses an ISO/IEC 14496-15 `AVCDecoderConfigurationRecord` (e.g. from an FLV AVC sequence
    /// header), caching its SPS/PPS NALUs and updating the AVCC NALU length-prefix size.
    pub fn parse_avcc_config(&mut self, config: &[u8]) -> Result<()> {
        if config.len() < 7 {
            return Err(IngestError::H264InvalidNalu {
                reason: "AVCDecoderConfigurationRecord shorter than 7 bytes",
            });
        }
        if config[0] != 1 {
            return Err(IngestError::H264InvalidNalu {
                reason: "unsupported AVCDecoderConfigurationRecord version (expected 1)",
            });
        }

        self.avcc_length_size = usize::from(config[4] & 0x03) + 1;
        let num_sps = usize::from(config[5] & 0x1F);
        let mut pos = 6usize;

        for _ in 0..num_sps {
            if config.len() - pos < 2 {
                return Err(IngestError::H264InvalidNalu {
                    reason: "truncated SPS length in AVCDecoderConfigurationRecord",
                });
            }
            let len = usize::from(u16::from_be_bytes([config[pos], config[pos + 1]]));
            pos += 2;
            if config.len() - pos < len {
                return Err(IngestError::H264InvalidNalu {
                    reason: "truncated SPS bytes in AVCDecoderConfigurationRecord",
                });
            }
            if len > 0 {
                self.sps = Some(Bytes::copy_from_slice(&config[pos..pos + len]));
            }
            pos += len;
        }

        if pos >= config.len() {
            return Err(IngestError::H264InvalidNalu {
                reason: "missing PPS count in AVCDecoderConfigurationRecord",
            });
        }

        let num_pps = usize::from(config[pos]);
        pos += 1;

        for _ in 0..num_pps {
            if config.len() - pos < 2 {
                return Err(IngestError::H264InvalidNalu {
                    reason: "truncated PPS length in AVCDecoderConfigurationRecord",
                });
            }
            let len = usize::from(u16::from_be_bytes([config[pos], config[pos + 1]]));
            pos += 2;
            if config.len() - pos < len {
                return Err(IngestError::H264InvalidNalu {
                    reason: "truncated PPS bytes in AVCDecoderConfigurationRecord",
                });
            }
            if len > 0 {
                self.pps = Some(Bytes::copy_from_slice(&config[pos..pos + len]));
            }
            pos += len;
        }

        Ok(())
    }

    /// Formats the cached SPS/PPS as a base64 `sprop-parameter-sets` value (`<sps>,<pps>`).
    pub fn sprop_parameter_sets(&self) -> Option<String> {
        let sps = self.sps.as_ref()?;
        let pps = self.pps.as_ref()?;
        Some(format!(
            "{},{}",
            BASE64_STANDARD.encode(sps),
            BASE64_STANDARD.encode(pps)
        ))
    }

    /// Formats an RFC 6184 SDP `a=fmtp` string from cached SPS/PPS parameters.
    pub fn fmtp(&self) -> Option<String> {
        let sps = self.sps.as_ref()?;
        let mut parts = vec![
            "level-asymmetry-allowed=1".to_string(),
            "packetization-mode=1".to_string(),
        ];
        if sps.len() >= 4 {
            parts.push(format!(
                "profile-level-id={:02x}{:02x}{:02x}",
                sps[1], sps[2], sps[3]
            ));
        }
        if let Some(sprop) = self.sprop_parameter_sets() {
            parts.push(format!("sprop-parameter-sets={sprop}"));
        }
        Some(parts.join(";"))
    }

    /// Packetizes an Annex-B H.264 access unit into MTU-bounded RTP packets.
    pub fn packetize_annex_b(&mut self, data: &[u8], timestamp: u32) -> Result<Vec<Packet>> {
        let nalus = split_annex_b(data);
        self.packetize_nalus(&nalus, timestamp)
    }

    /// Packetizes an AVCC length-prefixed H.264 access unit into MTU-bounded RTP packets.
    pub fn packetize_avcc(&mut self, data: &[u8], timestamp: u32) -> Result<Vec<Packet>> {
        let nalus = split_avcc(data, self.avcc_length_size)?;
        self.packetize_nalus(&nalus, timestamp)
    }

    /// Packetizes a slice of raw H.264 NAL units (without start codes or length prefixes)
    /// belonging to a single access unit at the given 90 kHz RTP `timestamp`.
    pub fn packetize_nalus(&mut self, nalus: &[&[u8]], timestamp: u32) -> Result<Vec<Packet>> {
        let mut ordered: Vec<Bytes> = Vec::with_capacity(nalus.len() + 2);
        let mut saw_sps = false;
        let mut saw_pps = false;
        let mut has_vcl = false;

        for &nalu in nalus {
            if nalu.is_empty() {
                continue;
            }
            let nalu_type = nalu[0] & NALU_TYPE_MASK;
            match nalu_type {
                NALU_TYPE_AUD | NALU_TYPE_FILLER => continue,
                NALU_TYPE_SPS => {
                    let bytes = Bytes::copy_from_slice(nalu);
                    self.sps = Some(bytes.clone());
                    saw_sps = true;
                    ordered.push(bytes);
                }
                NALU_TYPE_PPS => {
                    let bytes = Bytes::copy_from_slice(nalu);
                    self.pps = Some(bytes.clone());
                    saw_pps = true;
                    ordered.push(bytes);
                }
                NALU_TYPE_IDR => {
                    if !saw_sps && let Some(sps) = &self.sps {
                        ordered.push(sps.clone());
                        saw_sps = true;
                    }
                    if !saw_pps && let Some(pps) = &self.pps {
                        ordered.push(pps.clone());
                        saw_pps = true;
                    }
                    has_vcl = true;
                    ordered.push(Bytes::copy_from_slice(nalu));
                }
                1..=4 => {
                    has_vcl = true;
                    ordered.push(Bytes::copy_from_slice(nalu));
                }
                _ => {
                    ordered.push(Bytes::copy_from_slice(nalu));
                }
            }
        }

        let max_payload = self.mtu - RTP_HEADER_SIZE;
        let max_fua_chunk = max_payload - FUA_HEADER_SIZE;
        let mut packets = Vec::new();

        for nalu in ordered {
            if nalu.len() <= max_payload {
                packets.push(self.build_packet(timestamp, false, nalu));
            } else {
                let header_byte = nalu[0];
                let fu_indicator = (header_byte & NALU_F_NRI_MASK) | NALU_TYPE_FU_A;
                let nalu_type = header_byte & NALU_TYPE_MASK;
                let body = &nalu[1..];
                let total_chunks = body.len().div_ceil(max_fua_chunk);

                for (idx, chunk) in body.chunks(max_fua_chunk).enumerate() {
                    let mut fu_header = nalu_type;
                    if idx == 0 {
                        fu_header |= FU_START_BIT;
                    }
                    if idx + 1 == total_chunks {
                        fu_header |= FU_END_BIT;
                    }

                    let mut payload = BytesMut::with_capacity(FUA_HEADER_SIZE + chunk.len());
                    payload.put_u8(fu_indicator);
                    payload.put_u8(fu_header);
                    payload.extend_from_slice(chunk);

                    packets.push(self.build_packet(timestamp, false, payload.freeze()));
                }
            }
        }

        if has_vcl && let Some(last) = packets.last_mut() {
            last.header.marker = true;
        }

        Ok(packets)
    }

    fn build_packet(&mut self, timestamp: u32, marker: bool, payload: Bytes) -> Packet {
        let seq = self.sequence_number;
        self.sequence_number = self.sequence_number.wrapping_add(1);

        Packet {
            header: Header {
                version: RTP_VERSION,
                marker,
                payload_type: self.payload_type,
                sequence_number: seq,
                timestamp,
                ssrc: self.ssrc,
                ..Header::default()
            },
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtp::codec::h264::H264Packet;
    use rtp::packetizer::Depacketizer;

    #[test]
    fn split_annex_b_handles_3_and_4_byte_start_codes() {
        let stream = [
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, // SPS
            0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, // IDR
        ];
        let nalus = split_annex_b(&stream);
        assert_eq!(nalus.len(), 3);
        assert_eq!(nalus[0], &[0x67, 0x42, 0x00, 0x1E]);
        assert_eq!(nalus[1], &[0x68, 0xCE, 0x3C, 0x80]);
        assert_eq!(nalus[2], &[0x65, 0x88, 0x84]);
    }

    #[test]
    fn avcc_config_caches_sps_pps_and_injects_before_idr() {
        let sps = [0x67, 0x42, 0xC0, 0x1F, 0xD9, 0x01];
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let mut avcc = Vec::new();
        avcc.extend_from_slice(&[1, 0x42, 0xC0, 0x1F, 0xFF, 0xE1]);
        avcc.extend_from_slice(&(sps.len() as u16).to_be_bytes());
        avcc.extend_from_slice(&sps);
        avcc.push(1);
        avcc.extend_from_slice(&(pps.len() as u16).to_be_bytes());
        avcc.extend_from_slice(&pps);

        let mut pkt = H264Packetizer::new(96, 0x1234_5678, 1200).unwrap();
        pkt.parse_avcc_config(&avcc).unwrap();
        assert_eq!(pkt.sps().unwrap().as_ref(), &sps);
        assert_eq!(pkt.pps().unwrap().as_ref(), &pps);
        assert!(pkt.fmtp().unwrap().contains("profile-level-id=42c01f"));

        // Send IDR alone in AVCC framing -> SPS + PPS should be prepended.
        let idr = [0x65, 0x88, 0x84, 0x21];
        let mut frame = Vec::new();
        frame.extend_from_slice(&(idr.len() as u32).to_be_bytes());
        frame.extend_from_slice(&idr);

        let packets = pkt.packetize_avcc(&frame, 90_000).unwrap();
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[0].payload.as_ref(), &sps);
        assert!(!packets[0].header.marker);
        assert_eq!(packets[1].payload.as_ref(), &pps);
        assert!(!packets[1].header.marker);
        assert_eq!(packets[2].payload.as_ref(), &idr);
        assert!(packets[2].header.marker);
        assert_eq!(packets[2].header.timestamp, 90_000);
        assert_eq!(packets[0].header.sequence_number, 0);
        assert_eq!(packets[1].header.sequence_number, 1);
        assert_eq!(packets[2].header.sequence_number, 2);
    }

    #[test]
    fn fua_fragmentation_and_depacketizer_roundtrip() {
        let mut pkt = H264Packetizer::new(96, 0xABCD_EF01, 64).unwrap();
        // Build a 150-byte IDR NALU (exceeds max_payload = 52 bytes).
        let mut idr = vec![0x65];
        idr.extend((0..149u8).map(|i| i.wrapping_mul(3)));

        let packets = pkt.packetize_nalus(&[&idr], 180_000).unwrap();
        assert!(packets.len() >= 3);

        // Verify MTU bound, FU-A headers, S/E bits, and marker bit.
        for (idx, p) in packets.iter().enumerate() {
            assert!(p.payload.len() <= 64 - 12);
            assert_eq!(p.payload[0], (0x65 & 0xE0) | NALU_TYPE_FU_A);
            let is_start = (p.payload[1] & FU_START_BIT) != 0;
            let is_end = (p.payload[1] & FU_END_BIT) != 0;
            assert_eq!(is_start, idx == 0);
            assert_eq!(is_end, idx + 1 == packets.len());
            assert_eq!(p.payload[1] & NALU_TYPE_MASK, NALU_TYPE_IDR);
            assert_eq!(p.header.marker, idx + 1 == packets.len());
        }

        // Round-trip through rtci-rtp's RFC 6184 depacketizer.
        let mut depkt = H264Packet::default();
        let mut reconstructed = Vec::new();
        for p in &packets {
            let out = depkt.depacketize(&p.payload).unwrap();
            reconstructed.extend_from_slice(&out);
        }
        assert_eq!(split_annex_b(&reconstructed), vec![idr.as_slice()]);
    }

    #[test]
    fn rejects_invalid_mtu_and_truncated_avcc() {
        assert!(matches!(
            H264Packetizer::new(96, 1, 12),
            Err(IngestError::MtuTooSmall { .. })
        ));
        assert!(matches!(
            split_avcc(&[0x00, 0x00, 0x00, 0x10, 0x65], 4),
            Err(IngestError::H264InvalidNalu { .. })
        ));
        let mut pkt = H264Packetizer::new(96, 1, 1200).unwrap();
        assert!(matches!(
            pkt.parse_avcc_config(&[1, 0, 0]),
            Err(IngestError::H264InvalidNalu { .. })
        ));
    }

    #[test]
    fn skips_aud_filler_and_does_not_inject_sps_pps_before_non_idr() {
        let mut pkt = H264Packetizer::new(96, 0x42, 1200).unwrap();
        let au1 = [
            0x00, 0x00, 0x00, 0x01, 0x09, 0x10, // AUD (skipped)
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, // SPS
            0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0x00, 0x00, 0x01, 0x0C, 0xFF, 0xFF, // Filler (skipped)
            0x00, 0x00, 0x01, 0x65, 0x88, 0x84, // IDR (SPS/PPS already in AU -> no dup)
        ];
        let p1 = pkt.packetize_annex_b(&au1, 3_000).unwrap();
        assert_eq!(p1.len(), 3);
        assert!(p1[2].header.marker);

        // Non-IDR P-frame: should NOT inject SPS/PPS.
        let au2 = [0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x22];
        let p2 = pkt.packetize_annex_b(&au2, 6_000).unwrap();
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].payload.as_ref(), &[0x41, 0x9A, 0x22]);
        assert!(p2[0].header.marker);

        // Subsequent IDR without inline SPS/PPS: cached SPS/PPS are injected.
        let au3 = [0x00, 0x00, 0x01, 0x65, 0x88, 0x99];
        let p3 = pkt.packetize_annex_b(&au3, 9_000).unwrap();
        assert_eq!(p3.len(), 3);
        assert_eq!(p3[0].payload[0] & NALU_TYPE_MASK, NALU_TYPE_SPS);
        assert_eq!(p3[1].payload[0] & NALU_TYPE_MASK, NALU_TYPE_PPS);
        assert_eq!(p3[2].payload[0] & NALU_TYPE_MASK, NALU_TYPE_IDR);
        assert!(p3[2].header.marker);
    }

    #[test]
    fn avcc_two_byte_length_prefix() {
        let nalus = split_avcc(&[0x00, 0x03, 0x65, 0xAA, 0xBB, 0x00, 0x02, 0x41, 0xCC], 2).unwrap();
        assert_eq!(nalus, vec![&[0x65, 0xAA, 0xBB][..], &[0x41, 0xCC][..]]);
        assert!(matches!(
            split_avcc(&[0x00], 5),
            Err(IngestError::H264InvalidNalu { .. })
        ));
    }
}
