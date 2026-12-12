//! Congestion control, ECN/L4S, and DSCP marking settings.

/// Congestion control coupling, ECN/L4S, and DSCP QoS marking settings.
///
/// Construct via [`SettingEngineBuilder::congestion`](super::SettingEngineBuilder::congestion)
/// to overlay changes onto an active
/// [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile), or build
/// standalone with [`CongestionSettings::new`] and pass to
/// [`SettingEngineBuilder::with_congestion`](super::SettingEngineBuilder::with_congestion).
#[derive(Clone)]
pub struct CongestionSettings {
    pub(crate) ecn: bool,
    pub(crate) ecn_initiation: interceptor::EcnInitiation,
    pub(crate) ecn_marking: interceptor::EcnMarking,
    pub(crate) ecn_without_signalling: bool,
    pub(crate) dscp_marking: crate::peer_connection::priority::RTCDscpMarking,
    pub(crate) non_interactive_video: bool,
    pub(crate) data_channel_congestion_coupling: bool,
}

impl Default for CongestionSettings {
    fn default() -> Self {
        Self {
            ecn: false,
            ecn_initiation: interceptor::EcnInitiation::default(),
            ecn_marking: interceptor::EcnMarking::default(),
            ecn_without_signalling: false,
            dscp_marking: crate::peer_connection::priority::RTCDscpMarking::default(),
            non_interactive_video: false,
            data_channel_congestion_coupling: true,
        }
    }
}

impl CongestionSettings {
    /// Creates congestion and QoS settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks video as non-interactive for [`RTCPeerConnection::dscp`]: the AF3x codepoints of
    /// RFC 8837 Table 1 instead of the AF4x ones. RFC 8837 section 5: "Non-browser
    /// implementations of WebRTC MAY use the AF3x DSCP values for video that is known not to
    /// be interactive, e.g., all video in a WebRTC video playback application". The default
    /// is `false`: all WebRTC video is interactive.
    ///
    /// [`RTCPeerConnection::dscp`]: crate::peer_connection::RTCPeerConnection::dscp
    pub fn with_non_interactive_video(mut self, non_interactive: bool) -> Self {
        self.non_interactive_video = non_interactive;
        self
    }

    /// How [`RTCPeerConnection::dscp`] and the codepoint of each stream transmit
    /// ([`StreamTransmit::dscp`](shared::stream::StreamTransmit::dscp)) mark what the
    /// connection sends.
    ///
    /// [`RTCDscpMarking::Rfc8837`], the default, marks by RFC 8837 Table 1 (RFC 8835 section
    /// 4.2: implementations "SHOULD attempt to set QoS on the packets sent") and turns a media
    /// flow whose marked packets the network blocks back to Default Forwarding (RFC 8835
    /// section 4.2: "MAY turn off use of DSCP markings if it detects symptoms of unexpected
    /// behavior such as ... blocking of packets with certain DSCP markings"; see the enum).
    /// [`RTCDscpMarking::WithoutFallback`] marks and never turns back; [`RTCDscpMarking::Off`]
    /// marks nothing (Default Forwarding, DSCP 0, for every datagram), for a platform where
    /// marking is not implemented or a network known to misbehave.
    ///
    /// [`RTCPeerConnection::dscp`]: crate::peer_connection::RTCPeerConnection::dscp
    /// [`RTCDscpMarking::Rfc8837`]: crate::peer_connection::priority::RTCDscpMarking::Rfc8837
    /// [`RTCDscpMarking::WithoutFallback`]: crate::peer_connection::priority::RTCDscpMarking::WithoutFallback
    /// [`RTCDscpMarking::Off`]: crate::peer_connection::priority::RTCDscpMarking::Off
    pub fn with_dscp_marking(
        mut self,
        marking: crate::peer_connection::priority::RTCDscpMarking,
    ) -> Self {
        self.dscp_marking = marking;
        self
    }

    /// Whether the data channels share the media's congestion control estimate (the default)
    /// or send under their SCTP association's congestion control alone.
    ///
    /// RFC 8836 section 2, requirement 6a: the algorithm "should also share information and
    /// adaptation with other non-RTP flows between the same endpoints, such as a WebRTC data
    /// channel"; RFC 8835 section 4.1: streams "congestion controlled under the same congestion
    /// control regime" each get about twice the capacity of the priority level below, the
    /// first example strategy being to "configure each codec and each data channel with a
    /// target send rate that is appropriate to its share of the available bandwidth". With it,
    /// while the connection sends media and its data channels share its one transport:
    ///
    /// - the data channels' send rate, measured over the last second, takes part in the
    ///   division of the congestion controller's target among the encodings (with the weight
    ///   of the highest-priority open channel, capped at a quarter above what they sent): the
    ///   media's targets are lowered by what the data channels send, up to their share
    ///   (`RTCRtpSender::target_bitrates`);
    /// - the SCTP association sends new DATA at no more than the channels' share of the target
    ///   (their share as if they asked for all they may have;
    ///   `sctp::Association::set_max_send_rate`): its own congestion control runs as ever,
    ///   under that bound.
    ///
    /// Data channels with no media sent, or before the first estimate, are left to the
    /// association alone. `false`: the association and the media congestion control act as two
    /// independent senders on the path (libwebrtc's form, the `Chrome` profile).
    pub fn with_data_channel_congestion_coupling(mut self, coupled: bool) -> Self {
        self.data_channel_congestion_coupling = coupled;
        self
    }

    /// Explicit Congestion Notification (RFC 3168) and L4S (RFC 9331) on RTP media.
    ///
    /// Turn this on when the application's socket layer carries ECN both ways:
    ///
    /// * **Receive**: each datagram handed to `handle_read` names the codepoint it arrived with
    ///   in [`TransportContext::ecn`](shared::TransportContext::ecn) (from the `IP_RECVTOS` /
    ///   `IPV6_RECVTCLASS` control message; `None` for Not-ECT).
    /// * **Send**: each datagram `poll_write` returns names the codepoint to set in
    ///   [`TransportContext::ecn`](shared::TransportContext::ecn) (`IP_TOS` / `IPV6_TCLASS`;
    ///   `None` for Not-ECT).
    ///
    /// With it on, the RTP packets of a stream whose codec negotiated RFC 8888 congestion
    /// control feedback (`a=rtcp-fb:<pt> ack ccfb`, see `configure_congestion_control_feedback`)
    /// and whose section negotiated ECN (`a=ecn-capable-rtp`, RFC 6679 section 6.1; see
    /// [`with_ecn_without_signalling`](Self::with_ecn_without_signalling)) are sent ECT: a
    /// sender marks only where the receiver reports the CE marks back. The codepoint is ECT(0)
    /// unless the receiver asks for ECT(1) (RFC 6679 section 7.3.1; see
    /// [`with_ecn_marking`](Self::with_ecn_marking) for L4S's ECT(1)). As RFC 8888 section 7
    /// requires, the stream first initiates ECN as RFC 6679
    /// section 7.2.1 has it (one packet in ten a probe, until the feedback shows the probes
    /// arrive ECT), then marks every packet (RTX included), and stops when the feedback shows
    /// the path clears the marking or drops marked packets (section 7.4); see
    /// [`with_ecn_initiation`](Self::with_ecn_initiation) and
    /// [`EcnValidation`](interceptor::EcnValidation). STUN, DTLS, SCTP and RTCP are never
    /// marked. Inbound RTP streams count their ECT(1) and CE receptions
    /// (`packetsReceivedWithEct1`, `packetsReceivedWithCe`) and outbound ones their ECT(1)
    /// packets (`packetsSentWithEct1`); with it off those members are left out of the stats,
    /// since the engine cannot see the IP header itself. Off by default.
    pub fn with_ecn(mut self, enabled: bool) -> Self {
        self.ecn = enabled;
        self
    }

    /// How a stream with ECN on ([`with_ecn`](Self::with_ecn)) starts marking:
    /// [`EcnInitiation::RtpAndRtcp`](interceptor::EcnInitiation::RtpAndRtcp), the default,
    /// probes first (RFC 6679 section 7.2.1, the method RFC 8888 section 7 requires);
    /// [`EcnInitiation::LeapOfFaith`](interceptor::EcnInitiation::LeapOfFaith) marks every
    /// packet from the first, as browsers that send L4S do (RFC 6679 section 7.2.3). Failure
    /// detection applies to both.
    pub fn with_ecn_initiation(mut self, initiation: interceptor::EcnInitiation) -> Self {
        self.ecn_initiation = initiation;
        self
    }

    /// The ECT codepoint a stream with ECN on ([`with_ecn`](Self::with_ecn)) marks its
    /// packets with: [`EcnMarking::Rfc6679`](interceptor::EcnMarking::Rfc6679), the default,
    /// sends ECT(0) unless the receiver's `a=ecn-capable-rtp` asks for ECT(1) or a random
    /// choice with `ect=` (RFC 6679 section 7.3.1: "SHOULD use ECT(0)");
    /// [`EcnMarking::L4s`](interceptor::EcnMarking::L4s) always sends ECT(1), the L4S
    /// identifier (RFC 9331), as browsers that send L4S do. `packetsSentWithEct1` counts the
    /// ECT(1) packets only.
    pub fn with_ecn_marking(mut self, marking: interceptor::EcnMarking) -> Self {
        self.ecn_marking = marking;
        self
    }

    /// With ECN on ([`with_ecn`](Self::with_ecn)), whether a stream marks on `ack ccfb` alone.
    ///
    /// By default ECN is negotiated as RFC 8888 section 7 and RFC 6679 section 6.1.1 have it:
    /// every RTP section of an offer carries `a=ecn-capable-rtp` with the initiation methods
    /// this endpoint implements (the one [`with_ecn_initiation`](Self::with_ecn_initiation)
    /// names first), an answer carries it with one method where the offer had it, and a
    /// stream marks only when both sides' sections carry it ("If the attribute is removed in
    /// the answer, then ECN MUST NOT be used in any direction") and the peer can read the
    /// field (its `mode` is not `setonly`); the answer's method is the initiation used.
    ///
    /// `true` is what browsers that send L4S do: no `a=ecn-capable-rtp` is written, and every
    /// stream with `ack ccfb` negotiated marks, initiating as `with_ecn_initiation` says.
    pub fn with_ecn_without_signalling(mut self, without_signalling: bool) -> Self {
        self.ecn_without_signalling = without_signalling;
        self
    }
}
