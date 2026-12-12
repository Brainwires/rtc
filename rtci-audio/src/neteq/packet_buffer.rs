//! Wrap-safe RTP packet buffer with CN/DTX detection and in-band FEC lookahead.

use std::collections::BTreeMap;
use std::time::Duration;

/// Static RTP payload type for RFC 3389 Comfort Noise (8 kHz).
pub const COMFORT_NOISE_PT: u8 = 13;

/// Computes the signed wrap-safe 32-bit RTP timestamp difference `a - b`.
#[must_use]
pub const fn ts_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

/// Returns `true` if 32-bit RTP timestamp `a` precedes `b` in modular 32-bit arithmetic.
#[must_use]
pub const fn ts_lt(a: u32, b: u32) -> bool {
    ts_diff(a, b) < 0
}

/// Returns `true` if 32-bit RTP timestamp `a` precedes or equals `b` in modular 32-bit arithmetic.
#[must_use]
pub const fn ts_le(a: u32, b: u32) -> bool {
    ts_diff(a, b) <= 0
}

/// An encoded audio packet supplied to [`NetEq::push_packet`](super::NetEq::push_packet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetEqPacket {
    /// 16-bit RTP sequence number.
    pub sequence_number: u16,
    /// 32-bit RTP timestamp (in codec/stream clock ticks).
    pub timestamp: u32,
    /// 7-bit RTP payload type.
    pub payload_type: u8,
    /// RTP marker bit (typically set at the start of a talkspurt).
    pub marker: bool,
    /// Raw encoded audio (or RFC 3389 SID) payload bytes.
    pub payload: Vec<u8>,
}

impl From<&rtci_rtp::Packet> for NetEqPacket {
    fn from(pkt: &rtci_rtp::Packet) -> Self {
        Self {
            sequence_number: pkt.header.sequence_number,
            timestamp: pkt.header.timestamp,
            payload_type: pkt.header.payload_type,
            marker: pkt.header.marker,
            payload: pkt.payload.to_vec(),
        }
    }
}

/// A packet stored in [`PacketBuffer`] along with arrival metadata and FEC/CN classification.
#[derive(Debug, Clone)]
pub struct BufferedPacket {
    /// Extended monotonic 64-bit RTP timestamp (unwrapped from 32-bit `packet.timestamp`).
    pub ext_timestamp: u64,
    /// Caller-supplied monotonic arrival time.
    pub arrival_time: Duration,
    /// Original packet contents.
    pub packet: NetEqPacket,
    /// Whether this packet is an RFC 3389 Comfort Noise (SID) packet.
    pub is_cn: bool,
    /// Whether this packet is a 1-byte Opus (or codec) DTX placeholder packet.
    pub is_dtx: bool,
    /// Whether this packet carries in-band FEC (LBRR) redundancy.
    pub has_fec: bool,
    /// Whether this packet's in-band FEC has already been consumed to recover a lost frame.
    pub fec_used: bool,
}

/// Outcome of inserting a packet into [`PacketBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InsertStatus {
    /// Packet was stored in the buffer.
    Inserted,
    /// Packet was discarded because an entry with the same timestamp already existed.
    Duplicate,
    /// Packet was discarded because its timestamp was older than the current playout horizon.
    Late,
    /// Buffer reached capacity and evicted one or more oldest packets before inserting.
    FlushedOldest {
        /// Number of evicted packets.
        evicted: usize,
        /// Number of evicted packets whose unused in-band FEC was discarded.
        evicted_unused_fec: usize,
    },
}

/// Wrap-safe timestamp-ordered packet buffer with RFC 3389 CN / Opus DTX classification and
/// in-band FEC lookahead.
#[derive(Debug)]
pub struct PacketBuffer {
    packets: BTreeMap<u64, BufferedPacket>,
    max_packets: usize,
    cn_payload_types: Vec<u8>,
    /// Reference extended timestamp used to unwrap 32-bit RTP timestamps across wraparound.
    unwrapper_ref: Option<u64>,
}

impl PacketBuffer {
    /// Creates an empty packet buffer holding at most `max_packets` packets.
    #[must_use]
    pub fn new(max_packets: usize, cn_payload_types: Vec<u8>) -> Self {
        Self {
            packets: BTreeMap::new(),
            max_packets: max_packets.max(2),
            cn_payload_types,
            unwrapper_ref: None,
        }
    }

    /// Returns the number of buffered packets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Returns `true` if no packets are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Clears all buffered packets and resets the timestamp unwrapper.
    pub fn clear(&mut self) {
        self.packets.clear();
        self.unwrapper_ref = None;
    }

    /// Returns `true` if `payload_type` is configured as RFC 3389 Comfort Noise (including
    /// [`COMFORT_NOISE_PT`] = 13 by default).
    #[must_use]
    pub fn is_cn_payload_type(&self, payload_type: u8) -> bool {
        self.cn_payload_types.contains(&payload_type)
    }

    /// Unwraps a 32-bit RTP timestamp into a monotonic 64-bit extended timestamp.
    pub fn unwrap_timestamp(&mut self, ts: u32) -> u64 {
        let ext = match self.unwrapper_ref {
            None => (1u64 << 32) + u64::from(ts),
            Some(ref_ts) => {
                let delta = ts_diff(ts, ref_ts as u32);
                ref_ts.wrapping_add_signed(i64::from(delta))
            }
        };
        if self.unwrapper_ref.is_none_or(|r| ext > r) {
            self.unwrapper_ref = Some(ext);
        }
        ext
    }

    /// Inserts a packet arriving at `arrival_time`, rejecting duplicates and packets strictly older
    /// than `playout_ts` (if playout has started).
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        arrival_time: Duration,
        packet: NetEqPacket,
        playout_ts: Option<u64>,
        has_fec: bool,
        is_dtx: bool,
    ) -> (InsertStatus, u64) {
        let ext_ts = self.unwrap_timestamp(packet.timestamp);

        if playout_ts.is_some_and(|p| ext_ts < p) {
            return (InsertStatus::Late, ext_ts);
        }

        if self.packets.contains_key(&ext_ts) {
            return (InsertStatus::Duplicate, ext_ts);
        }

        let is_cn = self.is_cn_payload_type(packet.payload_type);
        let is_dtx_effective = !is_cn && (is_dtx || packet.payload.len() == 1);

        let mut evicted = 0usize;
        let mut evicted_unused_fec = 0usize;
        while self.packets.len() >= self.max_packets {
            if let Some((_, old)) = self.packets.pop_first() {
                evicted += 1;
                if old.has_fec && !old.fec_used {
                    evicted_unused_fec += 1;
                }
            } else {
                break;
            }
        }

        self.packets.insert(
            ext_ts,
            BufferedPacket {
                ext_timestamp: ext_ts,
                arrival_time,
                packet,
                is_cn,
                is_dtx: is_dtx_effective,
                has_fec: has_fec && !is_cn && !is_dtx_effective,
                fec_used: false,
            },
        );

        let status = if evicted > 0 {
            InsertStatus::FlushedOldest {
                evicted,
                evicted_unused_fec,
            }
        } else {
            InsertStatus::Inserted
        };
        (status, ext_ts)
    }

    /// Peeks at the earliest buffered packet without removing it.
    #[must_use]
    pub fn peek_next(&self) -> Option<&BufferedPacket> {
        self.packets.first_key_value().map(|(_, p)| p)
    }

    /// Pops and returns the earliest buffered packet.
    pub fn pop_next(&mut self) -> Option<BufferedPacket> {
        self.packets.pop_first().map(|(_, p)| p)
    }

    /// Discards all packets strictly older than `horizon_ts`, returning
    /// `(discarded_packets, discarded_unused_fec)`.
    pub fn discard_old_packets(&mut self, horizon_ts: u64) -> (usize, usize) {
        let mut discarded = 0usize;
        let mut unused_fec = 0usize;
        while let Some((&ts, _)) = self.packets.first_key_value() {
            if ts < horizon_ts {
                if let Some((_, pkt)) = self.packets.pop_first() {
                    discarded += 1;
                    if pkt.has_fec && !pkt.fec_used {
                        unused_fec += 1;
                    }
                }
            } else {
                break;
            }
        }
        (discarded, unused_fec)
    }

    /// Looks ahead for a buffered packet carrying unused in-band FEC that protects the missing
    /// frame at `missing_ts` (within `max_fec_span` RTP ticks ahead of `missing_ts`).
    #[must_use]
    pub fn peek_next_for_fec(&self, missing_ts: u64, max_fec_span: u64) -> Option<&BufferedPacket> {
        self.packets
            .range((missing_ts + 1)..=missing_ts.saturating_add(max_fec_span))
            .map(|(_, p)| p)
            .find(|p| p.has_fec && !p.fec_used)
    }

    /// Marks the buffered packet at `ext_timestamp` as having had its in-band FEC consumed.
    pub fn mark_fec_used(&mut self, ext_timestamp: u64) {
        if let Some(pkt) = self.packets.get_mut(&ext_timestamp) {
            pkt.fec_used = true;
        }
    }

    /// Estimates the buffered speech duration in samples per channel using `default_frame_samples`
    /// per non-CN buffered packet.
    #[must_use]
    pub fn buffered_samples(&self, default_frame_samples: usize) -> usize {
        if self.packets.is_empty() {
            return 0;
        }
        let non_cn = self.packets.values().filter(|p| !p.is_cn).count();
        non_cn * default_frame_samples
    }

    /// Returns the timestamp span in RTP ticks from the earliest to the latest buffered packet
    /// plus one nominal frame, or `0` if empty.
    #[must_use]
    pub fn timestamp_span(&self, default_frame_samples: usize) -> u64 {
        let Some((&first, _)) = self.packets.first_key_value() else {
            return 0;
        };
        let Some((&last, _)) = self.packets.last_key_value() else {
            return 0;
        };
        last.saturating_sub(first) + default_frame_samples as u64
    }
}
