//! RTP, RTCP, track lifecycle, header extension, and audio redundancy settings.

/// RTP/RTCP media pipeline, track lifecycle, header extension, and RED audio settings.
///
/// Construct via [`SettingEngineBuilder::media`](super::SettingEngineBuilder::media) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`MediaSettings::new`] and pass to
/// [`SettingEngineBuilder::with_media`](super::SettingEngineBuilder::with_media).
#[derive(Clone)]
pub struct MediaSettings {
    pub(crate) msid_removal_ends_track: bool,
    pub(crate) msid_appdata_change_renews_track: bool,
    pub(crate) source_departure_ends_track: bool,
    pub(crate) rtp_timeout_mutes_track: bool,
    pub(crate) disable_media_engine_multiple_codecs: bool,
    pub(crate) unnegotiated_header_extensions: bool,
    pub(crate) sdes_header_extensions_on_every_packet: bool,
    pub(crate) ssrc_per_clock_rate: bool,
    pub(crate) audio_redundancy: interceptor::AudioRedundancy,
    pub(crate) audio_redundancy_depth: usize,
    pub(crate) audio_redundancy_on_loss: bool,
    pub(crate) ignore_rid_pause_for_recv: bool,
    pub(crate) unnegotiated_rtcp_feedback: bool,
    pub(crate) rtcp_session_omitted: bool,
    pub(crate) strict_rtcp_validity: bool,
}

impl Default for MediaSettings {
    fn default() -> Self {
        Self {
            msid_removal_ends_track: false,
            msid_appdata_change_renews_track: false,
            source_departure_ends_track: false,
            rtp_timeout_mutes_track: false,
            disable_media_engine_multiple_codecs: false,
            unnegotiated_header_extensions: false,
            sdes_header_extensions_on_every_packet: false,
            ssrc_per_clock_rate: false,
            audio_redundancy: interceptor::AudioRedundancy::default(),
            audio_redundancy_depth: interceptor::RED_AUDIO_DEFAULT_REDUNDANCY,
            audio_redundancy_on_loss: true,
            ignore_rid_pause_for_recv: false,
            unnegotiated_rtcp_feedback: false,
            rtcp_session_omitted: false,
            strict_rtcp_validity: false,
        }
    }
}

impl MediaSettings {
    /// Creates media pipeline settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ends a remote track when a later remote description lists no `a=msid` on its media
    /// section any more, while the section still sends.
    ///
    /// RFC 8830 section 3: "When a session description is updated to no longer list any
    /// 'msid' attribute on a specific media description, the recipient can signal to its
    /// application that the corresponding MediaStreamTrack has ended." Section 3.2.5 states
    /// the procedure: "If no such attribute is found, stop the MediaStreamTrack. This will set
    /// its state to 'ended'." In this API the W3C webrtc-pc object model governs the track's state (RFC 9429 defers to it), and its
    /// "process remote tracks" keeps the track, moved to the session's default stream; it is
    /// muted when the section stops sending. That is the default (`false`). With `true` the
    /// receiver's track ends ([`RTCTrackEvent::OnClose`](crate::peer_connection::event::RTCTrackEvent::OnClose)).
    /// A direction change never ends the track (RFC 8830 section 3).
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .media(|s| s.with_msid_removal_ends_track(true))
    ///     .build();
    /// ```
    pub fn with_msid_removal_ends_track(mut self, ends: bool) -> Self {
        self.msid_removal_ends_track = ends;
        self
    }

    /// RFC 8830 section 3: "if the application ... receives an msid with a new msid-appdata
    /// value, it SHOULD \[learn\] that a new MediaStreamTrack has been added" (section 3, the
    /// recipient "MUST" learn of a new track for new appdata in the RFC's model). In this API
    /// the W3C webrtc-pc object model governs: a receiver has one track for its lifetime
    /// (webrtc-pc 5.3), with an id the engine generates, and RFC 9429 section 5.2.1 has
    /// senders leave the appdata out. That is the default (`false`): a changed appdata changes
    /// nothing the application sees. With `true`, a remote description whose section names
    /// another appdata than the one before ends the receiver's track
    /// ([`RTCTrackEvent::OnClose`](crate::peer_connection::event::RTCTrackEvent::OnClose)) and
    /// gives the receiver a new track, announced with a track event
    /// ([`RTCTrackEvent::OnRemoteTrack`](crate::peer_connection::event::RTCTrackEvent::OnRemoteTrack)).
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .media(|s| s.with_msid_appdata_change_renews_track(true))
    ///     .build();
    /// ```
    pub fn with_msid_appdata_change_renews_track(mut self, renews: bool) -> Self {
        self.msid_appdata_change_renews_track = renews;
        self
    }

    /// Ends a remote track when all of its SSRCs have left: an RTCP BYE for each, or each
    /// timed out (RFC 3550 section 6.3.5, the RTCP session's `SourceTimedOut`).
    ///
    /// RFC 8830 section 3: "a MediaStreamTrack ... has ended when all of its SSRCs have ended
    /// (BYE, timeout)". In this API W3C webrtc section 9.3 governs the track's state: the
    /// track is muted when its source leaves and unmuted when media arrives again, and it ends
    /// only when its transceiver stops (a port of zero included). That is the default
    /// (`false`). With `true` the receiver's track ends
    /// ([`RTCTrackEvent::OnClose`](crate::peer_connection::event::RTCTrackEvent::OnClose))
    /// once every SSRC it receives has left; one that is heard again before then has not.
    pub fn with_source_departure_ends_track(mut self, ends: bool) -> Self {
        self.source_departure_ends_track = ends;
        self
    }

    /// Mutes a remote track when one of its SSRCs times out (RFC 3550 section 6.3.5: nothing
    /// heard from it for five report intervals), as a BYE does. The default is `false`.
    ///
    /// W3C webrtc-pc Candidate Correction 57 (w3c/webrtc-pc PR #3082, 2025-10-23, "RTCP
    /// timeout is not a reason to mute a remote track", fixing #3077) took "or via timeout"
    /// out of section 9.3: the track is muted when an SSRC "is removed due to reception of a
    /// BYE". By default a timed-out source is forgotten (no receiver lists it) and its track
    /// stays as it is. `true` takes the form of the Recommendation of 13 March 2025 without
    /// its candidate corrections ("removed either due to reception of a BYE or via timeout").
    /// [`Self::with_source_departure_ends_track`] ends the track when all its
    /// SSRCs have left, by BYE or timeout, whatever this says.
    pub fn with_rtp_timeout_mutes_track(mut self, mutes: bool) -> Self {
        self.rtp_timeout_mutes_track = mutes;
        self
    }

    /// Disables negotiating different codecs for different media sections.
    ///
    /// By default, each media section in the SDP can negotiate different codecs,
    /// which is the spec-compliant behavior. This setting forces all media
    /// sections to use the same codecs.
    ///
    /// # Parameters
    ///
    /// * `is_disabled` - `true` to use single codec set, `false` for per-section (default)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Force same codecs for all media sections
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .media(|s| s.with_disable_media_engine_multiple_codecs(true))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Deprecation Note
    ///
    /// This setting is targeted for removal in a future release (4.2.0 or later).
    ///
    /// # What it changes
    ///
    /// By default every remote description adds the formats of each of its audio and video
    /// sections to the codecs the connection has negotiated, so a second video section that
    /// offers only H.264 is answered with H.264 even when the first one negotiated VP8
    /// (RFC 9429, Section 5.10). A format is kept once, under the first payload type that
    /// named it. With `true`, only the first section of each kind (in the first remote
    /// description that has one) decides the codecs, and later sections are answered from
    /// that set.
    pub fn with_disable_media_engine_multiple_codecs(mut self, is_disabled: bool) -> Self {
        self.disable_media_engine_multiple_codecs = is_disabled;
        self
    }

    /// Sends the header extension elements an application puts in a packet whose id is not
    /// negotiated for the sender, as the fork did before. The default is `false`.
    ///
    /// RFC 8285 section 4.1.2: "the local identifier ... MUST be one that has been negotiated"
    /// for an element that appears in a stream, so by default `RTCRtpSender::write_rtp` takes
    /// such an element out of the packet (with a trace log) and sends the rest. `true` passes
    /// them through.
    pub fn with_unnegotiated_header_extensions(mut self, pass_through: bool) -> Self {
        self.unnegotiated_header_extensions = pass_through;
        self
    }

    /// Keeps the SDES header extensions (MID, RtpStreamId, RepairedRtpStreamId) on every RTP
    /// packet a sender sends. The default is `false`. (Its RTX stream carries them on every
    /// packet either way.)
    ///
    /// RFC 7941 section 4.2.3: "The general recommendation is to only send header extensions
    /// when needed", until feedback ("The normal RTCP report blocks") shows they reached the
    /// receiver; RFC 9143 section 15: the MID goes "in some RTP packets at the start of the
    /// session and whenever the SSRC changes". By default each SSRC's packets carry the
    /// elements until the peer's SR or RR reports a sequence number at or past the first
    /// packet that carried their current values, then go without them; a new SSRC, or new
    /// values, starts over. That is when libwebrtc stops too (or later: it stops at the first
    /// report naming the SSRC), and browsers keep the SSRC they bound. `true` keeps them on
    /// every packet, libwebrtc's `always_send_mid_and_rid`: for a receiver (a middlebox) that
    /// needs them on each packet.
    pub fn with_sdes_header_extensions_on_every_packet(mut self, every: bool) -> Self {
        self.sdes_header_extensions_on_every_packet = every;
        self
    }

    /// Whether a sender's stream moves to a new SSRC when the application writes a packet
    /// with a negotiated codec of another clock rate. The default is `false`: one SSRC for
    /// every clock rate.
    ///
    /// RFC 7160 section 4.1: "An RTP Sender with RTCP turned on MUST use a different SSRC for
    /// each different clock rate. An RTCP BYE MUST be sent and a new SSRC MUST be used if the
    /// clock rate switches back to a value already seen in the RTP stream." With `true`, a
    /// packet written with such a codec (Opus at 48 kHz, then PCMU at 8 kHz, on one audio
    /// sender) goes out as a new SSRC, the encoding's SSRC from then on; the stream it left
    /// stays in the RTCP session and its sender report follows the new one's in the next
    /// compound packet; a return to a rate used before sends a BYE for the SSRC that used it
    /// and takes another new one. Comfort noise and telephone events ride the stream as they
    /// are. `false` keeps one SSRC for every clock rate (RFC 7160 section 4.2 allows it only
    /// with RTCP off).
    ///
    /// `false` is the default because libwebrtc's receivers (Chromium, WebKit) do not follow
    /// the new SSRC: the browser interop matrix's RFC-form cells saw their track stay on the
    /// signalled SSRC and stop counting packets at the switch, in both offer directions, while
    /// Firefox followed. Turn it on for receivers known to follow (another `rtci` peer
    /// connection does).
    pub fn with_ssrc_per_clock_rate(mut self, ssrc_per_clock_rate: bool) -> Self {
        self.ssrc_per_clock_rate = ssrc_per_clock_rate;
        self
    }

    /// When a local audio stream whose section negotiated RED (RFC 2198) is sent in RED, each
    /// packet carrying a copy of the one before. The default is
    /// [`AudioRedundancy::WhenPreferred`](interceptor::AudioRedundancy::WhenPreferred): only
    /// when the remote description lists RED ahead of the stream's codec. Received RED is
    /// taken apart in every case.
    ///
    /// RFC 3264 sections 5.1 and 6.1: the formats of an m= line are "listed in order of
    /// preference", and the sender "SHOULD use the format with the highest preference". The
    /// default codecs offer RED after Opus, as Chromium and WebKit do, and those browsers
    /// answer it after Opus too; libwebrtc sends RED only when it precedes the codec it
    /// protects. So by default a call with them, or with another `rtci` peer connection,
    /// carries plain Opus: RED is negotiated, not used. RFC 8854 recommends Opus's in-band FEC
    /// for Opus (section 4.1) and FEC only for the loss observed or when the application asks
    /// (section 8).
    ///
    /// [`AudioRedundancy::Always`](interceptor::AudioRedundancy::Always) is that request: RED
    /// whenever negotiated, whatever the order. It about doubles the audio bitrate (a copy of
    /// the previous packet in each). [`AudioRedundancy::Never`](interceptor::AudioRedundancy::Never)
    /// sends the codec even to a peer that prefers RED.
    ///
    /// Applies to the RED interceptor the connection installs
    /// ([`configure_audio_redundancy_with`](crate::peer_connection::configuration::interceptor_registry::configure_audio_redundancy_with));
    /// a registry that fills [`Slot::Redundancy`](interceptor::Slot::Redundancy) itself
    /// decides with its own interceptor.
    pub fn with_audio_redundancy(mut self, audio_redundancy: interceptor::AudioRedundancy) -> Self {
        self.audio_redundancy = audio_redundancy;
        self
    }

    /// How many earlier packets each RED packet of a local audio stream carries (RFC 2198):
    /// one by default ([`RED_AUDIO_DEFAULT_REDUNDANCY`](interceptor::RED_AUDIO_DEFAULT_REDUNDANCY),
    /// as Chromium sends), so a RED stream rebuilds one lost packet in a row; two rebuild two
    /// in a row, and so on (`RedAudioBuilder::with_redundancy`). RFC 8854 section 4.1: where
    /// "multi-packet protection is needed, the aforementioned redundant encoding with
    /// reduced-bitrate Opus encodings SHOULD be used": the copies are the packets as written,
    /// or the lower-bitrate encoding the application puts on each packet
    /// ([`RedundantEncoding`](interceptor::RedundantEncoding)).
    pub fn with_audio_redundancy_depth(mut self, depth: usize) -> Self {
        self.audio_redundancy_depth = depth;
        self
    }

    /// Under [`AudioRedundancy::WhenPreferred`](interceptor::AudioRedundancy::WhenPreferred),
    /// also send a local audio stream that negotiated RED in RED while the loss its receiver
    /// reports is 0.5% or more (smoothed), back to the codec under half of it (RFC 8854
    /// section 5: FEC "should only be activated if network conditions warrant it"; section 7:
    /// "Use of these formats when sending ... is RECOMMENDED";
    /// `RedAudioBuilder::with_redundancy_on_loss`), within RFC 8854 section 8's limits: not on
    /// congestion loss and only with room for it in the target. On by default and in the
    /// `StrictRfc` profile, off in `Chrome` (measured: audit row RFC8854-7-3).
    pub fn with_audio_redundancy_on_loss(mut self, on_loss: bool) -> Self {
        self.audio_redundancy_on_loss = on_loss;
        self
    }

    /// With [`super::SdpSettings::with_rid_pause_marks`], controls whether the `~` an offer puts on a
    /// stream it asks to receive is left out of the answer's `send` list.
    ///
    /// # Parameters
    ///
    /// * `ignore_rid_pause_for_recv` - `true` to leave the mark out, `false` to repeat it
    pub fn with_ignore_rid_pause_for_recv(mut self, ignore_rid_pause_for_recv: bool) -> Self {
        self.ignore_rid_pause_for_recv = ignore_rid_pause_for_recv;
        self
    }

    /// Lets [`RTCRtpReceiver::write_rtcp`](crate::rtp_transceiver::rtp_receiver::RTCRtpReceiver::write_rtcp)
    /// and [`RTCRtpSender::write_rtcp`](crate::rtp_transceiver::rtp_sender::RTCRtpSender::write_rtcp) send
    /// feedback the section did not negotiate: a departure from RFC 4585 section 4.2 ("no
    /// feedback messages other than those listed ... MUST be used") and RFC 5104 section 7.2.
    /// Off by default: such a write is refused with `ErrRTCPFeedbackNotNegotiated`.
    pub fn with_unnegotiated_rtcp_feedback(mut self, allowed: bool) -> Self {
        self.unnegotiated_rtcp_feedback = allowed;
        self
    }

    /// Builds the connection without an RTCP session: a departure from RFC 8834 section 4.1
    /// ("RTCP ... MUST be implemented and used by all WebRTC endpoints").
    ///
    /// Every peer connection sends RTCP: when the interceptor registry given to
    /// [`RTCPeerConnectionBuilder::with_interceptor_registry`](crate::peer_connection::RTCPeerConnectionBuilder::with_interceptor_registry)
    /// has nothing at [`Slot::RtcpSession`](interceptor::Slot::RtcpSession) and no
    /// `SenderReportInterceptor` / `ReceiverReportInterceptor` of its own,
    /// [`RTCPeerConnectionBuilder::build`](crate::peer_connection::RTCPeerConnectionBuilder::build)
    /// installs the session of
    /// [`configure_rtcp_reports`](crate::peer_connection::configuration::interceptor_registry::configure_rtcp_reports)
    /// (an empty registry included). With this on it does not, and a registry without an RTCP
    /// session sends only the RTCP the application writes. Off by default.
    pub fn with_rtcp_session_omitted(mut self, omitted: bool) -> Self {
        self.rtcp_session_omitted = omitted;
        self
    }

    /// Holds received RTCP to the validity checks of RFC 3550 Appendix A.2 and section 6.4.1:
    /// a datagram whose first packet is not an SR or RR (unless reduced-size RTCP, RFC 5506,
    /// was negotiated), whose first packet has its padding bit set, or with padding on a
    /// packet that is not the last, is discarded whole.
    ///
    /// Off by default: libwebrtc sends padding on a packet in the middle of a compound packet
    /// (its transport-wide congestion control feedback, padded to a multiple of four), so the
    /// default accepts any datagram whose version and lengths hold, and processes every packet
    /// in it that parses (RFC 8834 section 4.1).
    pub fn with_strict_rtcp_validity(mut self, strict: bool) -> Self {
        self.strict_rtcp_validity = strict;
        self
    }
}
