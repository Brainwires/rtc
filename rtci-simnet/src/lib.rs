#![warn(rust_2018_idioms)]
#![warn(missing_docs)]
#![forbid(unsafe_code)]

//! Deterministic virtual-time network simulator for WebRTC (`rtci`).
//!
//! Provides pure-Rust impairment models (uniform & Gilbert-Elliott burst loss, L4S ECN-CE
//! Active Queue Management, RFC 4787 NAT tables, firewall policies, time-varying bandwidth
//! schedules, and RFC 7983 wire inspection) plus, under the opt-in `mock-runtime` feature,
//! a full `SimNet` / `SimHost` virtual internet implementing
//! `rtci_stream_driver::runtime::Runtime`.

pub mod aqm;
pub mod nat;

#[cfg(feature = "mock-runtime")]
pub mod net;

#[cfg(feature = "mock-runtime")]
pub use net::{SimHost, SimNet, run, run_seeded};

use std::net::SocketAddr;
use std::time::Duration;

use aqm::{AqmConfig, BurstLoss};
use nat::{FirewallRule, NatConfig};

/// The payload type of VP8 retransmissions (RFC 4588) omitted from deterministic sequence
/// comparisons in [`Wire::Rtp`].
pub const RTX_PAYLOAD_TYPE: u8 = 97;

/// How one host's uplink treats what the host sends.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkProfile {
    /// Share of datagrams lost at random (`0.0..=1.0`).
    pub loss: f64,
    /// Optional Gilbert-Elliott burst-loss model applied alongside uniform loss.
    pub burst_loss: Option<BurstLoss>,
    /// One-way fixed propagation delay.
    pub delay: Duration,
    /// Extra uniform delay `[0, jitter]` per datagram.
    pub jitter: Duration,
    /// Whether jitter may reorder datagrams.
    pub reorder: bool,
    /// Link capacity in bits per second (`None` = unlimited).
    pub rate_bps: Option<u64>,
    /// Queue depth expressed as serialization time at `rate_bps`.
    pub queue: Duration,
    /// Optional time-varying bandwidth schedule: `(elapsed_since_start, rate_bps)` sorted by
    /// elapsed duration.
    pub rate_schedule: Vec<(Duration, Option<u64>)>,
    /// Optional L4S / ECN Active Queue Management configuration.
    pub aqm: Option<AqmConfig>,
    /// Firewall policy applied to this host's traffic.
    pub firewall: FirewallRule,
    /// Optional NAT gateway sitting in front of this host.
    pub nat: Option<NatConfig>,
}

impl Default for LinkProfile {
    /// A clean broadband link: 10 ms one-way delay, 0% loss, unlimited bandwidth.
    fn default() -> Self {
        Self {
            loss: 0.0,
            burst_loss: None,
            delay: Duration::from_millis(10),
            jitter: Duration::ZERO,
            reorder: false,
            rate_bps: None,
            queue: Duration::from_millis(200),
            rate_schedule: Vec::new(),
            aqm: None,
            firewall: FirewallRule::AllowAll,
            nat: None,
        }
    }
}

impl LinkProfile {
    /// 5% random loss, 30 ms one-way delay.
    pub fn lossy() -> Self {
        Self {
            loss: 0.05,
            delay: Duration::from_millis(30),
            ..Self::default()
        }
    }

    /// 300 kbit/s rate cap, 30 ms delay, 200 ms queue.
    pub fn capped_300k() -> Self {
        Self {
            delay: Duration::from_millis(30),
            rate_bps: Some(300_000),
            queue: Duration::from_millis(200),
            ..Self::default()
        }
    }

    /// 20 ms base delay with 40 ms reordering jitter.
    pub fn jittery() -> Self {
        Self {
            delay: Duration::from_millis(20),
            jitter: Duration::from_millis(40),
            reorder: true,
            ..Self::default()
        }
    }

    /// Attaches a time-varying bandwidth schedule `(elapsed_from_start, rate_bps)`.
    #[must_use]
    pub fn with_rate_schedule(mut self, schedule: Vec<(Duration, Option<u64>)>) -> Self {
        self.rate_schedule = schedule;
        self
    }

    /// Attaches an L4S / ECN AQM configuration.
    #[must_use]
    pub fn with_aqm(mut self, aqm: AqmConfig) -> Self {
        self.aqm = Some(aqm);
        self
    }

    /// Attaches a Gilbert-Elliott burst-loss model.
    #[must_use]
    pub fn with_burst_loss(mut self, burst: BurstLoss) -> Self {
        self.burst_loss = Some(burst);
        self
    }

    /// Sets the firewall rule for this host.
    #[must_use]
    pub fn with_firewall(mut self, rule: FirewallRule) -> Self {
        self.firewall = rule;
        self
    }

    /// Attaches a NAT gateway configuration for this host.
    #[must_use]
    pub fn with_nat(mut self, nat: NatConfig) -> Self {
        self.nat = Some(nat);
        self
    }

    /// Resolves the active bitrate cap at `elapsed` since simulation start.
    pub fn effective_rate_bps(&self, elapsed: Duration) -> Option<u64> {
        let mut active = self.rate_bps;
        for &(at, rate) in &self.rate_schedule {
            if elapsed >= at {
                active = rate;
            }
        }
        active
    }
}

/// What a host's uplink did so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkStats {
    /// Datagrams the host sent.
    pub sent: u64,
    /// Total bytes sent.
    pub sent_bytes: u64,
    /// Datagrams in RFC 7983's RTP/RTCP range (`128..=191`).
    pub sent_rtp_or_rtcp: u64,
    /// STUN messages sent (`0..=3` with RFC 8489 magic cookie).
    pub sent_stun: u64,
    /// STUN messages carrying a SOFTWARE (`0x8022`) attribute.
    pub sent_stun_with_software: u64,
    /// DTLS ServerHello messages sent.
    pub sent_dtls_server_hellos: u64,
    /// DTLS HelloRetryRequest messages sent.
    pub sent_dtls_hello_retry_requests: u64,
    /// Named group of the last DTLS 1.3 ServerHello `key_share` extension.
    pub last_dtls_key_share_group: Option<u16>,
    /// Datagrams starting with a DTLS ClientHello fragment (epoch 0).
    pub sent_dtls_client_hello_datagrams: u64,
    /// Datagrams dropped by random or burst loss or custom dropper.
    pub lost: u64,
    /// Datagrams dropped by a full queue.
    pub queue_drops: u64,
    /// Datagrams blocked by a firewall rule.
    pub firewall_drops: u64,
    /// Datagrams marked ECN-CE by L4S AQM.
    pub ecn_ce_marks: u64,
    /// Datagrams sent from/to an unroutable address.
    pub unroutable: u64,
    /// Datagrams delivered to destination sockets.
    pub delivered: u64,
    /// Total bytes delivered to destination sockets.
    pub delivered_bytes: u64,
}

/// Custom predicate deciding whether to drop a datagram (`true` = drop).
pub type Dropper = Box<dyn FnMut(&Sent) -> bool + Send>;

/// One datagram observed on the simulated network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// Elapsed virtual time since the network started.
    pub at: Duration,
    /// Sending host index (in order of creation).
    pub host: usize,
    /// Source socket address.
    pub from: SocketAddr,
    /// Destination socket address.
    pub to: SocketAddr,
    /// Datagram length in bytes.
    pub len: usize,
    /// Wire-level protocol classification (RFC 7983).
    pub wire: Wire,
    /// Filter decision for this datagram.
    pub fate: SentFate,
}

/// RFC 7983 wire-level datagram classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Wire {
    /// STUN message type (`0..=3` first byte).
    Stun(u16),
    /// DTLS record first byte (`20..=63`).
    Dtls(u8),
    /// (S)RTP packet fields.
    Rtp {
        /// 7-bit payload type.
        pt: u8,
        /// Synchronization source identifier.
        ssrc: u32,
        /// Marker bit.
        marker: bool,
        /// Sequence number (`None` for RTX payload type).
        seq: Option<u16>,
    },
    /// (S)RTCP packet type and report count / format.
    Rtcp {
        /// RTCP packet type (`192..=223`).
        pt: u8,
        /// Report count / FMT bits.
        count: u8,
    },
    /// Any other first byte.
    Other(u8),
}

impl Wire {
    /// Classifies `data` by its RFC 7983 demultiplexing prefix.
    pub fn of(data: &[u8]) -> Self {
        match data.first().copied() {
            Some(0..=3) if data.len() >= 2 => Self::Stun(u16::from_be_bytes([data[0], data[1]])),
            Some(b @ 20..=63) => Self::Dtls(b),
            Some(b @ 128..=191) if data.len() >= 12 => {
                if (192..=223).contains(&data[1]) {
                    Self::Rtcp {
                        pt: data[1],
                        count: b & 0x1f,
                    }
                } else {
                    let pt = data[1] & 0x7f;
                    Self::Rtp {
                        pt,
                        ssrc: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                        marker: data[1] & 0x80 != 0,
                        seq: (pt != RTX_PAYLOAD_TYPE)
                            .then(|| u16::from_be_bytes([data[2], data[3]])),
                    }
                }
            }
            Some(b) => Self::Other(b),
            None => Self::Other(0),
        }
    }
}

/// Filter decision for a simulated datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SentFate {
    /// Allowed onto the simulated link.
    Passed,
    /// Dropped by uniform loss, burst loss, or custom dropper.
    Lost,
    /// Blocked by firewall policy.
    FirewallBlocked,
    /// Unroutable source or destination address.
    Unroutable,
    /// Originated from an address belonging to no registered host.
    Foreign,
}

#[cfg(feature = "mock-runtime")]
pub(crate) fn stun_has_software(data: &[u8]) -> Option<bool> {
    const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
    const SOFTWARE: u16 = 0x8022;
    if data.len() < 20 || data[0] > 3 || data[4..8] != MAGIC_COOKIE {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let body = data.get(20..20 + length)?;
    let mut at = 0;
    while at + 4 <= body.len() {
        let typ = u16::from_be_bytes([body[at], body[at + 1]]);
        if typ == SOFTWARE {
            return Some(true);
        }
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        at += 4 + len.div_ceil(4) * 4;
    }
    Some(false)
}

#[cfg(feature = "mock-runtime")]
pub(crate) fn dtls_client_hello(data: &[u8]) -> bool {
    const HANDSHAKE: u8 = 22;
    const CLIENT_HELLO: u8 = 1;
    data.len() >= 13 + 12
        && data[0] == HANDSHAKE
        && data[1] == 254
        && data[3..5] == [0, 0]
        && data[13] == CLIENT_HELLO
}

#[cfg(feature = "mock-runtime")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DtlsServerHello {
    pub(crate) hello_retry: bool,
    pub(crate) key_share_group: Option<u16>,
}

#[cfg(feature = "mock-runtime")]
pub(crate) fn dtls_server_hello(data: &[u8]) -> Option<DtlsServerHello> {
    const HANDSHAKE: u8 = 22;
    const SERVER_HELLO: u8 = 2;
    const KEY_SHARE: u16 = 51;
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    if data.len() < 13 + 12 || data[0] != HANDSHAKE || data[1] != 254 || data[3..5] != [0, 0] {
        return None;
    }
    let record_length = usize::from(u16::from_be_bytes([data[11], data[12]]));
    let record = data.get(13..(13 + record_length).min(data.len()))?;
    if record.len() < 12 || record[0] != SERVER_HELLO || record[6..9] != [0, 0, 0] {
        return None;
    }
    let body = &record[12..];
    let random = body.get(2..34)?;
    let hello_retry = random == HRR_RANDOM;
    let session_id_length = usize::from(*body.get(34)?);
    let mut at = 35 + session_id_length + 3;
    let extensions_end =
        at + 2 + usize::from(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]));
    at += 2;
    let mut key_share_group = None;
    while at + 4 <= extensions_end.min(body.len()) {
        let typ = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        if typ == KEY_SHARE && len >= 2 {
            key_share_group = body
                .get(at + 4..at + 6)
                .map(|group| u16::from_be_bytes([group[0], group[1]]));
        }
        at += 4 + len;
    }
    Some(DtlsServerHello {
        hello_retry,
        key_share_group,
    })
}
