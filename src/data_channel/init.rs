use sctp::StreamId;

/// Dictionary for configuring properties of an RTCDataChannel.
///
/// The `RTCDataChannelInit` dictionary is used to configure the properties of a data channel
/// when creating it via [`RTCPeerConnection::create_data_channel`].
///
/// ## Specifications
///
/// * [W3C RTCDataChannelInit Dictionary]
///
/// [W3C RTCDataChannelInit Dictionary]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit
/// [`RTCPeerConnection::create_data_channel`]: crate::peer_connection::RTCPeerConnection::create_data_channel
///
/// ## Examples
///
/// ```
/// use rtci::data_channel::RTCDataChannelInit;
///
/// let init = RTCDataChannelInit::new()
///     .with_ordered(false)
///     .with_max_retransmits(3);
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct RTCDataChannelInit {
    /// If set to `false`, data is allowed to be delivered out of order.
    ///
    /// The default value of `true` guarantees that data will be delivered in order.
    /// Setting this to `false` may improve latency at the cost of ordering guarantees.
    ///
    /// Corresponds to the `ordered` attribute in the [W3C specification].
    ///
    /// [W3C specification]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit-ordered
    pub ordered: bool,

    /// Limits the time (in milliseconds) during which the channel will transmit or retransmit
    /// data if not acknowledged.
    ///
    /// If set, this value may be clamped to the maximum value supported by the user agent.
    /// This option cannot be used together with `max_retransmits`.
    ///
    /// Corresponds to the `maxPacketLifeTime` attribute in the [W3C specification].
    ///
    /// [W3C specification]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit-maxpacketlifetime
    pub max_packet_life_time: Option<u16>,

    /// Limits the number of times the channel will retransmit data if not successfully delivered.
    ///
    /// If set, this value may be clamped to the maximum value supported by the user agent.
    /// This option cannot be used together with `max_packet_life_time`.
    ///
    /// Corresponds to the `maxRetransmits` attribute in the [W3C specification].
    ///
    /// [W3C specification]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit-maxretransmits
    pub max_retransmits: Option<u16>,

    /// The name of the subprotocol used for this channel.
    ///
    /// An empty string indicates no subprotocol is being used. The default is an empty string.
    ///
    /// Corresponds to the `protocol` attribute in the [W3C specification].
    ///
    /// [W3C specification]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit-protocol
    pub protocol: String,

    /// If `Some(id)`, the data channel is negotiated out-of-band with the given stream identifier.
    ///
    /// When set to `Some(id)`, the application is responsible for negotiating the channel and
    /// creating a matching data channel with the same `id` on the remote peer. The data channel
    /// will not be announced in-band.
    ///
    /// When set to `None` (the default), the user agent will announce the channel in-band and
    /// automatically create a corresponding data channel on the remote peer.
    ///
    /// Corresponds to the `negotiated` and `id` attributes in the [W3C specification].
    ///
    /// [W3C specification]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit-negotiated
    pub negotiated: Option<StreamId>,

    /// The channel's relative priority, the integer the DCEP `DATA_CHANNEL_OPEN` message
    /// carries (RFC 8832 §5.1): 128 is very-low, 256 (the default) low, 512 medium and 1024
    /// high, the values of the `CHANNEL_PRIORITY_*` constants.
    ///
    /// Corresponds to the `priority` member of the [W3C WebRTC Priority Control API].
    ///
    /// [W3C WebRTC Priority Control API]: https://www.w3.org/TR/webrtc-priority/#rtcdatachannel-processing-steps
    pub priority: u16,
}

impl Default for RTCDataChannelInit {
    /// The defaults defined by [W3C `RTCDataChannelInit`].
    ///
    /// Note `ordered`: it defaults to `true`, so `..Default::default()` yields an ordered,
    /// reliable channel — what an application asking for "a plain data channel" expects.
    /// A derived `Default` would make it `false`, and an unordered channel does more than
    /// reorder application messages: unordered chunks bypass SCTP's ordered-delivery queue,
    /// so a first message can overtake the `DATA_CHANNEL_OPEN` sent on the same stream and
    /// be dropped by the peer as data on a stream it has not accepted yet.
    ///
    /// [W3C `RTCDataChannelInit`]: https://www.w3.org/TR/webrtc/#dom-rtcdatachannelinit
    fn default() -> Self {
        Self {
            ordered: true,
            max_packet_life_time: None,
            max_retransmits: None,
            protocol: String::new(),
            negotiated: None,
            priority: ::datachannel::message::message_channel_open::CHANNEL_PRIORITY_NORMAL,
        }
    }
}

impl RTCDataChannelInit {
    /// Creates an `RTCDataChannelInit` with the W3C defaults (ordered, reliable, normal priority).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`Self::ordered`].
    pub fn with_ordered(mut self, ordered: bool) -> Self {
        self.ordered = ordered;
        self
    }

    /// Sets [`Self::max_packet_life_time`].
    pub fn with_max_packet_life_time(mut self, ms: u16) -> Self {
        self.max_packet_life_time = Some(ms);
        self
    }

    /// Sets [`Self::max_retransmits`].
    pub fn with_max_retransmits(mut self, count: u16) -> Self {
        self.max_retransmits = Some(count);
        self
    }

    /// Sets [`Self::protocol`].
    pub fn with_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = protocol.into();
        self
    }

    /// Sets [`Self::negotiated`].
    pub fn with_negotiated(mut self, id: StreamId) -> Self {
        self.negotiated = Some(id);
        self
    }

    /// Sets [`Self::priority`].
    pub fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }
}
