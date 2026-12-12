//! SCTP association and DataChannel transport settings.

use std::time::Duration;

/// Maximum message size for SCTP data channels.
///
/// Controls the maximum size of messages that can be sent through data channels.
/// Per [RFC 8841](https://datatracker.ietf.org/doc/html/rfc8841), the default is 64KB.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SctpMaxMessageSize {
    /// Fixed maximum message size in bytes.
    Bounded(u32),

    /// No practical limit (uses MAX_MESSAGE_SIZE internally).
    Unbounded,
}

impl SctpMaxMessageSize {
    /// Default message size per RFC 8841 (64KB).
    pub const DEFAULT_MESSAGE_SIZE: u32 = 65536;

    /// Maximum message size (256KB).
    pub const MAX_MESSAGE_SIZE: u32 = 262144;

    /// Returns the message size as `usize`.
    pub fn as_usize(&self) -> usize {
        match self {
            Self::Bounded(result) => (*result).min(Self::MAX_MESSAGE_SIZE) as usize,
            Self::Unbounded => Self::MAX_MESSAGE_SIZE as usize,
        }
    }
}

impl Default for SctpMaxMessageSize {
    fn default() -> Self {
        // https://datatracker.ietf.org/doc/html/rfc8841#section-6.1-4
        // > If the SDP "max-message-size" attribute is not present, the default value is 64K.
        Self::Bounded(Self::DEFAULT_MESSAGE_SIZE)
    }
}

/// SCTP association and WebRTC DataChannel settings.
///
/// Construct via [`SettingEngineBuilder::sctp`](super::SettingEngineBuilder::sctp) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`SctpSettings::new`] and pass to
/// [`SettingEngineBuilder::with_sctp`](super::SettingEngineBuilder::with_sctp).
#[derive(Clone)]
pub struct SctpSettings {
    pub(crate) dcep_handshake_timeout: Option<Duration>,
    pub(crate) max_message_size: SctpMaxMessageSize,
    pub(crate) max_receive_buffer_size: Option<u32>,
    pub(crate) mtu: Option<u32>,
    pub(crate) path_mtu_discovery: Option<Option<u32>>,
    pub(crate) weighted_fair_queueing: Option<bool>,
    pub(crate) message_interleaving: Option<bool>,
    pub(crate) zero_checksum: Option<bool>,
    pub(crate) max_streams: Option<u16>,
    pub(crate) inbound_reassembly_limit: Option<usize>,
    pub(crate) rto: Option<sctp::RtoConfig>,
    pub(crate) max_retransmissions: Option<usize>,
    pub(crate) handshake_timers_back_off_rto: bool,
    pub(crate) zero_window_renege: bool,
    pub(crate) message_size_limit_without_interleaving: Option<bool>,
    pub(crate) data_channel_max_buffer_size: Option<u32>,
    pub(crate) data_channel_send_before_ack: bool,
}

impl Default for SctpSettings {
    fn default() -> Self {
        Self {
            dcep_handshake_timeout: None,
            max_message_size: SctpMaxMessageSize::default(),
            max_receive_buffer_size: None,
            mtu: None,
            path_mtu_discovery: None,
            weighted_fair_queueing: None,
            message_interleaving: None,
            zero_checksum: None,
            max_streams: None,
            inbound_reassembly_limit: None,
            rto: None,
            max_retransmissions: None,
            handshake_timers_back_off_rto: true,
            zero_window_renege: false,
            message_size_limit_without_interleaving: None,
            data_channel_max_buffer_size: None,
            data_channel_send_before_ack: true,
        }
    }
}

impl SctpSettings {
    /// Creates SCTP and DataChannel settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures the DCEP handshake timeout for in-band data channels.
    ///
    /// Off by default (RFC 8832 has no such timeout).
    /// A channel whose `DATA_CHANNEL_ACK` has not arrived in time gets an error and is closed.
    /// It applies only to a channel still "connecting": by default an in-band channel opens
    /// once its DATA_CHANNEL_OPEN is sent
    /// ([`Self::with_data_channel_send_before_ack`]), so the timeout acts only with that
    /// setting off.
    ///
    /// # Parameters
    ///
    /// * `timeout` - Maximum time to wait for the peer's `DATA_CHANNEL_ACK`,
    ///   or `None` to disable the timeout.
    pub fn with_dcep_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.dcep_handshake_timeout = timeout;
        self
    }

    /// Sets the maximum message size for SCTP data channels.
    ///
    /// This controls the largest message that can be sent through a data channel.
    /// Larger messages will be fragmented or rejected depending on the configuration.
    ///
    /// # Parameters
    ///
    /// * `max_message_size` - Maximum size (Bounded or Unbounded)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::{
    ///     SctpMaxMessageSize, SettingEngineBuilder,
    /// };
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Use default 64KB
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sctp(|s| s.with_max_message_size(SctpMaxMessageSize::Bounded(
    ///         SctpMaxMessageSize::DEFAULT_MESSAGE_SIZE,
    ///     )))
    ///     .build();
    ///
    /// // Or allow larger messages
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sctp(|s| s.with_max_message_size(SctpMaxMessageSize::Bounded(256 * 1024))) // 256KB
    ///     .build();
    ///
    /// // Or unbounded (uses MAX_MESSAGE_SIZE internally)
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sctp(|s| s.with_max_message_size(SctpMaxMessageSize::Unbounded))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8841 §6.1 - max-message-size](https://datatracker.ietf.org/doc/html/rfc8841#section-6.1)
    pub fn with_max_message_size(mut self, max_message_size: SctpMaxMessageSize) -> Self {
        self.max_message_size = max_message_size;
        self
    }

    /// Overrides the SCTP receive-buffer size (the a_rwnd flow-control window), in bytes.
    ///
    /// This bounds how much unacknowledged data a peer may have in flight toward this
    /// endpoint — a bandwidth-delay-product ceiling. Lowering it reduces per-connection
    /// memory (the buffer fills only under load), which matters for servers holding many
    /// connections; but a smaller window can throttle throughput on high-latency,
    /// high-bandwidth paths, where more data must be in flight to keep the pipe full.
    ///
    /// **Bounds.** RFC 9260 §3.3.2 requires an advertised initial a_rwnd of at least **1500
    /// bytes**; smaller values (including `0`) are raised to that floor here, because a
    /// sub-1500 window makes the peer reject this endpoint's INIT/INIT-ACK and the SCTP
    /// association never establishes. The window should also be **≥ the largest SCTP
    /// message this endpoint will receive** ([`Self::with_max_message_size`], default
    /// 64 KiB): a buffer smaller than one message cannot hold it for reassembly, so a
    /// full-size inbound message would stall that receive direction. `0` here is *not*
    /// "unbounded" (unlike some other knobs) — to keep the default window, leave this
    /// unset.
    ///
    /// **Default.** 5 MiB, libwebrtc's (dcSCTP `max_receiver_window_buffer_size`); the
    /// rtci-sctp crate on its own defaults to 1 MiB. A data channel carries at most one
    /// window a round trip: 5 MiB is about 840 Mbit/s over a 50 ms path, where 1 MiB held it
    /// to about 170 Mbit/s.
    pub fn with_max_receive_buffer_size(mut self, size: u32) -> Self {
        // RFC 9260 §3.3.2 (INIT) and §3.3.3 (INIT ACK) forbid advertising an initial a_rwnd
        // below 1500 bytes ("The Advertised Receiver Window Credit MUST NOT be smaller than
        // 1500. A receiver of an INIT chunk with the a_rwnd value set to a value smaller than
        // 1500 MUST discard the packet [and] SHOULD send [...] an ABORT chunk."). This crate
        // enforces it in `ChunkInit::check()` (ErrInitAdvertisedReceiver1500), so a
        // sub-1500 (or 0) value would silently break the handshake. Clamp up to that floor.
        const MIN_SCTP_RECEIVE_BUFFER_SIZE: u32 = 1500;
        if size < MIN_SCTP_RECEIVE_BUFFER_SIZE {
            log::warn!(
                "sctp receive buffer size {size} is below the RFC 9260 minimum; raising to \
                 {MIN_SCTP_RECEIVE_BUFFER_SIZE} bytes"
            );
        }

        self.max_receive_buffer_size = Some(size.max(MIN_SCTP_RECEIVE_BUFFER_SIZE));
        self
    }

    /// Overrides the SCTP MTU: the size budget, in bytes, for each outbound DATA packet
    /// (common header plus bundled DATA chunks) this endpoint emits. A SACK keeps within it
    /// too, carrying the gap blocks and duplicate TSNs that fit. Other control packets
    /// (INIT, INIT ACK, RECONFIG, FORWARD TSN, shutdown) marshal without consulting this value.
    ///
    /// Each SCTP packet becomes one DTLS record carried in one UDP datagram, so the wire
    /// size is this value plus the DTLS record overhead (13 bytes of header and what the
    /// cipher suite adds: 24 bytes with AES-GCM, 16 with ChaCha20-Poly1305), the UDP and IP
    /// headers, and 4 bytes of TURN ChannelData framing when relayed.
    ///
    /// Left unset, the budget follows the path: RFC 8831 section 5 says the initial path MTU
    /// at the IP layer "SHOULD NOT exceed 1200 bytes for IPv4 and 1280 bytes for IPv6", so an
    /// SCTP packet starts as what is left of that under the headers of the selected candidate pair and the negotiated DTLS cipher suite
    /// (1135 bytes over IPv4 and UDP with AES-GCM, 1195 over IPv6), recomputed when ICE
    /// selects another pair. Until a pair is selected it is 1191 (the TURN-relayed IPv6
    /// budget, webrtc-rs/rtc#178). Set this only for paths with a known different budget:
    /// raise it where the path genuinely carries more (fewer, larger packets cut per-packet
    /// overhead), lower it for tunnels with an even smaller MTU. A value set here is used as
    /// it is on every path, and path MTU discovery
    /// ([`with_sctp_path_mtu_discovery`](Self::with_path_mtu_discovery)), which grows the
    /// packets from the initial size otherwise, is off.
    ///
    /// The per-chunk payload budget is derived from this value by the inverse of the
    /// default derivation (minus the 12-byte common header and 16-byte DATA chunk header,
    /// rounded down to the SCTP 4-byte chunk-padding boundary), so a single maximum-size
    /// DATA chunk always marshals within this budget. Values below 32 — the smallest
    /// representable padded DATA packet — are raised to 32 with a warning.
    pub fn with_mtu(mut self, mtu: u32) -> Self {
        self.mtu = Some(mtu);
        self
    }

    /// SCTP path MTU discovery (RFC 8261 section 4, RFC 8831 section 5: SCTP over DTLS
    /// "MUST" discover the path MTU without ICMP; RFC 8899 section 6.2.3 is the method).
    /// Once the association is established it confirms the initial packet size (RFC 8831
    /// section 5's 1200 / 1280-byte IP packet under the headers of the selected pair and
    /// the DTLS record) with a probe, a HEARTBEAT and a PAD chunk (RFC 4820) of exactly the
    /// size tried, then searches for larger packets up to `max_ip_packet` bytes at the IP
    /// layer (the local interface MTU; 1500, Ethernet's, by default), comes back to the
    /// initial size when the path stops carrying the larger one, and searches again every
    /// 600 seconds and after ICE selects another pair. Probes carry no data and are lost
    /// without consequence where the path is smaller. `None` turns it off: the packet size
    /// then stays the initial one. A fixed [`with_sctp_mtu`](Self::with_mtu) turns it
    /// off too.
    pub fn with_path_mtu_discovery(mut self, max_ip_packet: Option<u32>) -> Self {
        self.path_mtu_discovery = Some(max_ip_packet);
        self
    }

    /// Whether SCTP sends from its data channels by weighted fair queueing (RFC 8260 section
    /// 3.6), each channel's share of the bytes in proportion to its priority. On by default:
    /// RFC 8831 section 6.4 says the priorities of data channels "MUST be interpreted as
    /// weighted-fair-queuing scheduling priorities per the definition of the corresponding
    /// stream scheduler supporting interleaving in \[RFC8260\]". `false` sends the messages in
    /// the order they were written, whatever their channel, and the priority of a channel is
    /// then carried to the peer and not otherwise used.
    pub fn with_weighted_fair_queueing(mut self, enabled: bool) -> Self {
        self.weighted_fair_queueing = Some(enabled);
        self
    }

    /// Whether SCTP announces user message interleaving (RFC 8260). On by default: RFC 8831
    /// sections 6.1 and 6.6 say it "SHOULD be used", so that a large message on one data
    /// channel does not hold up the others. It is used when the peer announces it too;
    /// otherwise the association sends DATA chunks, and nothing else changes. `false` does
    /// not announce it, which is what a browser that has not turned it on does.
    pub fn with_message_interleaving(mut self, enabled: bool) -> Self {
        self.message_interleaving = Some(enabled);
        self
    }

    /// Whether SCTP announces that it accepts packets with a zero checksum (RFC 9653) and
    /// sends them to a peer that announces the same. On by default: the association runs over
    /// DTLS, whose record protection detects errors better than the CRC32c (RFC 9653 section
    /// 6, "SCTP over DTLS"), and section 5.2 says an endpoint "SHOULD use zero as the checksum"
    /// then. A peer that does not announce it gets a CRC32c on every packet, and must send
    /// one. `false` does not announce it.
    pub fn with_zero_checksum(mut self, enabled: bool) -> Self {
        self.zero_checksum = Some(enabled);
        self
    }

    /// The number of SCTP streams this endpoint asks for and accepts in each direction
    /// (the OS and MIS of its INIT or INIT ACK, RFC 9260 section 3.3.2). The association has
    /// the smaller of both sides' counts, which is W3C `RTCSctpTransport.maxChannels`
    /// (webrtc-pc 6.1.1): a data channel id at or above it cannot be used. Unset, the default,
    /// is 65535, as browsers ask for; a value of 0 is raised to 1.
    pub fn with_max_streams(mut self, streams: u16) -> Self {
        self.max_streams = Some(streams.max(1));
        self
    }

    /// The most bytes of incomplete inbound messages a data channel association holds above
    /// SCTP. SCTP gives a message it cannot hold whole out in parts (RFC 9260 section 6.9),
    /// so its receive window reopens while the message is still arriving; the data channel
    /// layer joins the parts, because a data channel delivers whole messages only.
    ///
    /// What a conforming peer can have in progress is bounded by the negotiated parameters:
    /// at most one message per stream (RFC 8260 section 2.2.2, RFC 6458 section 3.1.4), each
    /// at most the `max-message-size` this side advertised (RFC 8841 section 6.1; a larger one
    /// is dropped, as before). The handler holds at most one incomplete message per stream,
    /// so what it holds never exceeds (streams with a message in progress) ×
    /// `max-message-size`. This setting is the ceiling over that product: a peer that would
    /// take the association past it loses the data channel whose part would go over (W3C
    /// `OnError` with `data-channel-failure`, the message naming this limit; RFC 8831
    /// section 6.6: "the receiver SHOULD close the corresponding data channel"). The rest of
    /// that message is read and dropped, then the channel's stream is reset; the other
    /// channels go on.
    ///
    /// Unset, the default, is 64 MiB: 1024 concurrent messages of the default 64 KiB
    /// `max-message-size`, or 256 of the largest this engine accepts (256 KiB), far more
    /// than ordinary use keeps in flight at once, and a quarter of what a peer could pin
    /// with 65535 streams of 1 KiB each. The worst case one association holds for inbound
    /// data is then its SCTP receive buffer
    /// ([`with_sctp_max_receive_buffer_size`](Self::with_max_receive_buffer_size), 5 MiB
    /// by default) plus this limit: 69 MiB with the defaults. A value below the advertised
    /// `max-message-size` is raised to it, so that a single message that size always fits.
    pub fn with_inbound_reassembly_limit(mut self, bytes: usize) -> Self {
        self.inbound_reassembly_limit = Some(bytes);
        self
    }

    /// RTO.Initial, RTO.Min and RTO.Max of the SCTP association (RFC 9260 sections 6.3.1 and
    /// 16): the retransmission timeout before a round trip is measured, and its bounds. Unset,
    /// the default, is the RFC's recommendation: 1, 1 and 60 seconds. A minimum or maximum of
    /// zero is raised to a millisecond, a maximum below the minimum to the minimum.
    ///
    /// With [`Self::with_max_retransmissions`] this bounds how long the association keeps
    /// retransmitting to a peer that does not answer before it fails (W3C webrtc-pc 6.2: the
    /// data channels then fail with `sctp-failure`). At the defaults that is minutes, longer
    /// than ICE consent (30 seconds) takes to fail the path: an application that wants SCTP
    /// itself to report an unreachable peer sooner (a path ICE still thinks alive) lowers it.
    pub fn with_rto(mut self, initial: Duration, min: Duration, max: Duration) -> Self {
        self.rto = Some(sctp::RtoConfig { initial, min, max });
        self
    }

    /// Back to RFC 9260's RTO.Initial, RTO.Min and RTO.Max (1, 1 and 60 seconds), undoing
    /// [`Self::with_rto`] (or a profile that set them).
    pub fn without_rto(mut self) -> Self {
        self.rto = None;
        self
    }

    /// Association.Max.Retrans (RFC 9260 sections 8.1 and 16): how many consecutive
    /// retransmission timeouts (an unanswered HEARTBEAT counts as one) the SCTP association
    /// takes before it declares the peer unreachable and fails. Unset, the default, is the
    /// RFC's 10. See [`Self::with_rto`]. `usize::MAX` never gives up, which leaves the
    /// failure of an unreachable peer to ICE consent (RFC 7675): what libwebrtc does
    /// (`DcSctpTransport::CreateDcSctpOptions` sets `max_retransmissions` to none,
    /// `media/sctp/dcsctp_transport.cc`), the `Chrome` behaviour profile's value.
    pub fn with_max_retransmissions(mut self, limit: usize) -> Self {
        self.max_retransmissions = Some(limit);
        self
    }

    /// Back to RFC 9260's Association.Max.Retrans of 10, undoing
    /// [`Self::with_max_retransmissions`] (or a profile that set it).
    pub fn without_max_retransmissions(mut self) -> Self {
        self.max_retransmissions = None;
        self
    }

    /// Whether an expiry of the SCTP handshake timers (T1-init, T1-cookie) backs off the
    /// association's RTO, as a retransmission timeout of DATA does. On by default: RFC 9260
    /// section 5.1, "The T1-init timer and T1-cookie timer SHOULD follow the same rules given
    /// in Section 6.3" (rule E2: "set RTO = RTO * 2"), so after a handshake that lost packets
    /// the first DATA waits the backed-off RTO until a round trip is measured.
    ///
    /// `false` is libwebrtc's (dcSCTP's `t1_init_` and `t1_cookie_` in
    /// `net/dcsctp/socket/dcsctp_socket.cc` double their own 1 s), the `Chrome` behaviour
    /// profile's value: each handshake timer starts at RTO.Initial and doubles by itself,
    /// and the RTO is left alone. See `sctp::TransportConfig::with_handshake_timers_back_off_rto`.
    pub fn with_handshake_timers_back_off_rto(mut self, enabled: bool) -> Self {
        self.handshake_timers_back_off_rto = enabled;
        self
    }

    /// Whether the SCTP association, having advertised a closed receive window (a_rwnd 0),
    /// takes a DATA chunk that fills a gap below the largest TSN it holds by dropping the
    /// largest TSN held for reordering: RFC 9260 section 6.2, "if the new incoming DATA chunk
    /// holds a TSN value less than the largest TSN received so far, then the receiver SHOULD
    /// drop the largest TSN held for reordering and accept the new incoming DATA chunk". Off
    /// by default (and in the `Rfc`, `Chrome` and `Performance` profiles); on in `StrictRfc`.
    ///
    /// The dropped chunk was reported in a Gap Ack Block, so this is a renege (RFC 9260
    /// 6.2.1): the sender has to send it again. libwebrtc's dcSCTP (the SCTP stack of
    /// Chromium, WebKit and, since Firefox 146, Firefox) never sends again a chunk a Gap Ack
    /// Block acknowledged, so a reliable channel from any of them stops
    /// for good at the dropped chunk: that is why it is off. Off, the gap filler is taken with
    /// nothing dropped, up to one message beyond the receive buffer. See
    /// `sctp::TransportConfig::with_zero_window_renege`.
    pub fn with_zero_window_renege(mut self, enabled: bool) -> Self {
        self.zero_window_renege = enabled;
        self
    }

    /// Whether a message over 16 KB is refused when the SCTP association does not interleave
    /// user messages. On by default: RFC 8831 section 6.6 says "As long as message
    /// interleaving is not supported, the sender SHOULD limit the maximum message size to
    /// 16 KB to avoid monopolization", since such a message holds up every other data channel
    /// until all of it has been sent. With the limit,
    /// [`RTCSctpTransport::max_message_size`](crate::peer_connection::transport::RTCSctpTransport::max_message_size)
    /// reports at most 16384 once the association is up without interleaving, and `send`
    /// refuses a larger message. Between two endpoints that both interleave (two of this
    /// engine, by default) the limit does not apply.
    ///
    /// `false` is what browsers do: they send messages up to the peer's `max-message-size`
    /// whether or not the association interleaves, and current browsers do not announce
    /// interleaving. An application that sends more than 16 KB at a time to a browser sets
    /// this to `false`.
    pub fn with_message_size_limit_without_interleaving(mut self, enabled: bool) -> Self {
        self.message_size_limit_without_interleaving = Some(enabled);
        self
    }

    /// Replaces the SCTP transport's `[[MaxBufferSize]]` with a fixed limit: `send()` refuses
    /// data that would take a channel's `bufferedAmount` above `limit` bytes
    /// (`ErrDataChannelBufferFull`). `None`, the default, is the W3C rule (webrtc-pc 6.1.1.2):
    /// the larger of the peer's `max-message-size` and this side's send buffer, 16 MiB (the
    /// spec leaves the send buffer's size to the implementation; 16 MiB is Chromium's).
    ///
    /// A smaller limit makes `send()` refuse sooner; an application that keeps
    /// `bufferedAmount` low by `bufferedAmountLowThreshold` needs none.
    pub fn with_data_channel_max_buffer_size(mut self, limit: Option<u32>) -> Self {
        self.data_channel_max_buffer_size = limit;
        self
    }

    /// Whether an in-band data channel this side creates is announced open (its open event,
    /// `readyState` "open", `send()` accepted) once its DATA_CHANNEL_OPEN has been sent
    /// (`true`, the default), or only when the peer's DATA_CHANNEL_ACK arrives (`false`).
    ///
    /// `true` is RFC 8832 section 6: "After the DATA_CHANNEL_OPEN message has been sent, the
    /// sender of that message MAY start sending messages containing user data without waiting
    /// for the reception of the corresponding DATA_CHANNEL_ACK message". Until the peer is
    /// heard on the channel its messages go ordered, whatever the channel's ordering ("all
    /// other messages containing user data and belonging to this data channel MUST be sent
    /// ordered"), so they arrive behind the OPEN. W3C webrtc-pc (RTCDataChannel) announces a
    /// channel open "When the RTCDataChannel object's underlying data transport is ready",
    /// "open" being "The underlying data transport is established and communication is
    /// possible", and never waits for the ACK; libwebrtc opens the channel when the OPEN is
    /// sent (`pc/sctp_data_channel.cc`, `SctpDataChannel::UpdateState`). The first message
    /// on such a channel arrives one round trip sooner than with `false`.
    ///
    /// With `false` (the `StrictRfc` profile) the channel stays "connecting" until the ACK,
    /// and `send()` refuses with [`Error::ErrDataChannelNotOpen`] meanwhile (W3C `send()`: "If
    /// channel.\[\[ReadyState\]\] is not "open", throw an InvalidStateError"). A DCEP
    /// handshake timeout ([`Self::with_dcep_handshake_timeout`]) applies to a channel only
    /// while it is connecting.
    ///
    /// [`Error::ErrDataChannelNotOpen`]: crate::Error::ErrDataChannelNotOpen
    pub fn with_data_channel_send_before_ack(mut self, enabled: bool) -> Self {
        self.data_channel_send_before_ack = enabled;
        self
    }
}
