//! SDP offer/answer, JSEP, BUNDLE, and simulcast signalling settings.

use std::sync::Arc;

/// What an answer's `a=ice-options` line says of the `trickle` and `ice2` options
/// ([`SdpSettings::with_answer_ice_options`]). RFC 9429 section 5.3.1 and RFC 8840
/// section 4.1.3, RFC 8445 section 10 and RFC 8839 section 4.3.2 disagree
/// (`docs/conformance/spec-issues.md` row 28). Offers always say `trickle ice2` (RFC 9429
/// sections 5.2.1 and 5.2.2); other options of the offer are never echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AnswerIceOptions {
    /// RFC 9429 section 5.3.1: the line, "with the "trickle" option as specified in
    /// \[RFC8840\], Section 4.1.3 and the "ice2" option as specified in \[RFC8445\], Section 10,
    /// is only included if such an option was present in the offer". An offer with neither
    /// gets no `a=ice-options` line (the attribute has at least one option, RFC 8839 section
    /// 5.6); a browser's offer (`trickle`) gets `trickle`. The default: RFC 9429 governs a JSEP
    /// endpoint, and its working group made the condition on `trickle` deliberate
    /// (`rtcweb-wg/jsep#23`).
    #[default]
    AsOffered,
    /// libwebrtc's answer: `trickle` whatever the offer had
    /// (`p2p/base/transport_description_factory.cc`, `TransportDescriptionFactory::CreateAnswer`,
    /// `desc->AddOption(ICE_OPTION_TRICKLE)`). libwebrtc never writes `ice2`; this engine is
    /// RFC 8445 compliant and keeps saying so where the offer did (`ice2` as offered).
    TrickleAlways,
    /// RFC 8840 section 4.1.3 ("In any case, the Answerer MUST include the
    /// "ice-options:trickle" attribute"), RFC 8445 section 10 ("An agent compliant to this
    /// specification MUST inform the peer about the compliance using the 'ice2' option") and
    /// RFC 8839 section 4.3.2: every answer says `trickle ice2`. The `StrictRfc` profile's
    /// value (the RFC form of the `conflict` rows RFC8839-4.3.2-3, RFC8839-4.2.1.5-1 and
    /// RFC8445-10-1).
    Always,
}

/// SDP offer/answer, JSEP, BUNDLE, RID/simulcast, and `a=imageattr` signalling settings.
///
/// Construct via [`SettingEngineBuilder::sdp`](super::SettingEngineBuilder::sdp) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`SdpSettings::new`] and pass to
/// [`SettingEngineBuilder::with_sdp`](super::SettingEngineBuilder::with_sdp).
#[derive(Clone)]
pub struct SdpSettings {
    /// Fingerprints at session level (`with_media_level_fingerprints(false)`); inverted
    /// so that the default is media level.
    pub(crate) session_level_fingerprints: bool,
    pub(crate) disable_tls_id: bool,
    pub(crate) unoffered_feedback_refused: bool,
    pub(crate) stopping_transceiver_rejected_in_answer: bool,
    pub(crate) bundled_fingerprints_agree: bool,
    pub(crate) cryptex_required_on_every_bundled_section: bool,
    /// Inverted so that the default is "repeated".
    pub(crate) bundle_attributes_tagged_only: bool,
    /// Inverted so that the default is "honoured".
    pub(crate) max_bundle_ignored: bool,
    pub(crate) rtcp_mux_only_in_subsequent_offers: bool,
    pub(crate) bundle_only_sections_in_browser_form: bool,
    pub(crate) answer_offered_formats_only: bool,
    pub(crate) answer_ice_options: AnswerIceOptions,
    pub(crate) separate_fec_sessions: bool,
    /// Inverted so that the default is "implicit rollback on".
    pub(crate) explicit_rollback_only: bool,
    pub(crate) ice_options_in_media_sections: bool,
    /// Inverted so that the default states `a=ice-pacing`.
    pub(crate) default_ice_pacing_omitted: bool,
    pub(crate) own_payload_types_in_answers: bool,
    pub(crate) mid_generator: Option<Arc<dyn Fn(isize) -> String + Send + Sync>>,
    pub(crate) rid_pause_marks: bool,
    pub(crate) published_rid_id_grammar: bool,
    pub(crate) rollback_content_ignored: bool,
    pub(crate) rollback_resets_offer_created_senders: bool,
    pub(crate) rejected_rids_kept_in_offers: bool,
    pub(crate) remote_rid_renegotiation_refused: bool,
    pub(crate) strict_attribute_grammar: bool,
    pub(crate) w3c_simulcast_answer: bool,
    /// Inverted so that the default writes `a=msid` appdata.
    pub(crate) msid_appdata_omitted: bool,
    pub(crate) answer_destination_from_remote_candidates: bool,
    pub(crate) video_receive_limits: Option<crate::peer_connection::sdp::RTCVideoResolutionRange>,
    pub(crate) codec_video_receive_limits:
        Vec<(String, crate::peer_connection::sdp::RTCVideoResolutionRange)>,
    pub(crate) write_ssrc_attributes_for_simulcast: bool,
}

impl Default for SdpSettings {
    fn default() -> Self {
        Self {
            session_level_fingerprints: false,
            disable_tls_id: false,
            // RFC 9429 section 5.11: such an answer "MUST result in an error".
            unoffered_feedback_refused: true,
            stopping_transceiver_rejected_in_answer: false,
            bundled_fingerprints_agree: false,
            cryptex_required_on_every_bundled_section: false,
            bundle_attributes_tagged_only: false,
            max_bundle_ignored: false,
            rtcp_mux_only_in_subsequent_offers: false,
            bundle_only_sections_in_browser_form: false,
            answer_offered_formats_only: true,
            answer_ice_options: AnswerIceOptions::default(),
            separate_fec_sessions: false,
            explicit_rollback_only: false,
            ice_options_in_media_sections: false,
            default_ice_pacing_omitted: false,
            own_payload_types_in_answers: false,
            mid_generator: None,
            rid_pause_marks: false,
            published_rid_id_grammar: false,
            rollback_content_ignored: false,
            rollback_resets_offer_created_senders: false,
            rejected_rids_kept_in_offers: false,
            remote_rid_renegotiation_refused: false,
            strict_attribute_grammar: false,
            w3c_simulcast_answer: false,
            msid_appdata_omitted: false,
            answer_destination_from_remote_candidates: false,
            video_receive_limits: None,
            codec_video_receive_limits: Vec::new(),
            write_ssrc_attributes_for_simulcast: false,
        }
    }
}

impl SdpSettings {
    /// Creates SDP settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Controls where DTLS fingerprints are placed in SDP.
    ///
    /// By default (`true`) they are in every media section, as RFC 9429 section 5.2.1 has it:
    /// "Attributes that SDP permits to be at either the session level or the media level
    /// SHOULD generally be at the media level even if they are identical" (browsers write
    /// them there too). `false` puts one at session level, which the same section allows
    /// ("implementations MAY choose to aggregate attributes at the session level").
    ///
    /// # Parameters
    ///
    /// * `sdp_media_level_fingerprints` - `true` for media-level, `false` for session-level
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // One fingerprint at session level
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sdp(|s| s.with_media_level_fingerprints(false))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_media_level_fingerprints(mut self, sdp_media_level_fingerprints: bool) -> Self {
        self.session_level_fingerprints = !sdp_media_level_fingerprints;
        self
    }

    /// Leaves the `a=tls-id` attribute (RFC 8842 section 4) out of offers and answers.
    ///
    /// By default every offer carries the DTLS association's `tls-id` on its first m-section
    /// (the BUNDLE tag), and an answer carries one when the offer did: the value stays the same
    /// while the association is kept and changes when a new one is asked for. Peers that do not
    /// know the attribute ignore it. Set `true` only for a peer that cannot take an unknown
    /// attribute. A received `a=tls-id` is read either way.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sdp(|s| s.with_disable_tls_id(true))
    ///     .build();
    /// ```
    pub fn with_disable_tls_id(mut self, is_disabled: bool) -> Self {
        self.disable_tls_id = is_disabled;
        self
    }

    /// Refuses a remote answer whose media section has an `a=rtcp-fb` line its offer did not
    /// have. The default is `true` (the `Rfc`, `StrictRfc` and `Performance` behaviour
    /// profiles); the `Chrome` profile sets `false`.
    ///
    /// RFC 9429 section 5.11: "If the 'm=' section references RTCP feedback mechanisms that
    /// were not present in the corresponding 'm=' section in the offer, this indicates a
    /// negotiation problem and MUST result in an error" (RFC 4585 section 4.2: "The answerer
    /// MUST NOT add feedback parameters"). With `true`, `set_remote_description` returns
    /// [`Error::ErrAnswerDoesNotMatchOffer`](crate::Error::ErrAnswerDoesNotMatchOffer)
    /// for such an answer and leaves the offer pending.
    ///
    /// With `false` the answer is applied, the extra feedback is logged and never enabled,
    /// since what is negotiated is the intersection with this endpoint's own feedback for the
    /// format. That is libwebrtc's form: it raises no error for such an answer and intersects.
    /// No recorded answer of a browser or of the interop peers (Pion, aiortc, str0m,
    /// webrtc-rs 0.17) carries such a line.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// // Apply such answers as libwebrtc does.
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sdp(|s| s.with_unoffered_feedback_refused(false))
    ///     .build();
    /// ```
    pub fn with_unoffered_feedback_refused(mut self, refused: bool) -> Self {
        self.unoffered_feedback_refused = refused;
        self
    }

    /// Rejects, in an answer, the m= section of a transceiver that was stopped after the
    /// offer arrived.
    ///
    /// RFC 9429 section 5.3.1: an m= section "MUST be rejected ... if the associated
    /// RtpTransceiver has been stopped". W3C webrtc-pc 5.4 `stop()` puts such a transceiver
    /// in the "stopping" state, which "will not affect createAnswer" ("to avoid problems with
    /// RFC 8843"): the section is answered `a=inactive` and rejected by the next offer. That is
    /// the default (`false`), what browsers do. With `true` the answer rejects it (port 0)
    /// and the offerer stops its transceiver when it applies the answer; the offerer's
    /// BUNDLE-tagged section keeps the W3C form, since rejecting it would take the group's
    /// transport with it.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sdp(|s| s.with_stopping_transceiver_rejected_in_answer(true))
    ///     .build();
    /// ```
    pub fn with_stopping_transceiver_rejected_in_answer(mut self, rejected: bool) -> Self {
        self.stopping_transceiver_rejected_in_answer = rejected;
        self
    }

    /// Whether a remote description is refused when a bundled m= section carries
    /// `a=fingerprint` values other than its BUNDLE group's tagged section. The default is
    /// `false`.
    ///
    /// `a=fingerprint` is of the TRANSPORT multiplexing category (RFC 8859 section 4.5 and
    /// appendix A): "the attribute value MUST be taken from the m= line whose information is
    /// used to set up the underlying transport", the tagged section's (RFC 9143 section
    /// 7.1.3). By default the tagged section's fingerprints are the group's and the other
    /// bundled sections' are not used, whatever they say. `true` is a hardening beyond the
    /// RFC: every bundled section must agree with the tagged one (in the sha-256 values when
    /// there are any), as the sections outside a BUNDLE group, which share the transport,
    /// always must; otherwise the description is
    /// [`Error::ErrSessionDescriptionConflictingFingerprints`](crate::Error::ErrSessionDescriptionConflictingFingerprints).
    pub fn with_bundled_fingerprints_agreeing(mut self, agreeing: bool) -> Self {
        self.bundled_fingerprints_agree = agreeing;
        self
    }

    /// Whether a description has Cryptex for a BUNDLE group only when `a=cryptex` is at the
    /// session level or on every RTP-based m= section of the group. The default is `false`.
    ///
    /// RFC 9335 section 4 binds the writer: "If BUNDLE is in use ... and the 'a=cryptex'
    /// attribute is present for a media line, it MUST be present for all RTP-based 'm='
    /// sections belonging to the same bundle group", and this engine writes it so (at the
    /// session level). The same paragraph assigns the attribute to the TRANSPORT category
    /// (RFC 8859 section 4.5: "the software MUST pick the one that's associated with the 'm='
    /// line whose information is used for setting up the underlying transport"), and RFC 9143
    /// section 7.1.3 has an answerer and a later offerer write such attributes "only in the
    /// tagged 'm=' section". By default the reader therefore takes the group's Cryptex from
    /// its BUNDLE-tagged section, so a peer that follows RFC 9143 keeps Cryptex; a section
    /// outside any group decides by its own attribute.
    ///
    /// `true` reads strictly (the JSEP stack's earlier form): `a=cryptex` on some but not all
    /// RTP-based sections of a group, the tagged one alone included, does not negotiate
    /// Cryptex, and a `Require` policy refuses such a description.
    pub fn with_cryptex_required_on_every_bundled_section(mut self, required: bool) -> Self {
        self.cryptex_required_on_every_bundled_section = required;
        self
    }

    /// Whether answers and subsequent offers repeat the BUNDLE attributes (the IDENTICAL and
    /// TRANSPORT categories of RFC 8859: `a=ice-ufrag`, `a=ice-pwd`, `a=setup`, media-level
    /// `a=fingerprint`, `a=rtcp-mux`, `a=rtcp-mux-only`, `a=rtcp-rsize`, candidates) in every
    /// bundled m= section. The default is `true`.
    ///
    /// RFC 9143 section 7.1.3 (and RFC 9429 sections 5.2.2 and 5.3.1): "In a subsequent offer
    /// or in an answer ... the offerer and answerer MUST include IDENTICAL and TRANSPORT
    /// multiplexing category SDP attributes (BUNDLE attributes) only in the tagged 'm='
    /// section" and "MUST NOT include such attributes in any other bundled 'm=' section".
    /// `false` writes that form.
    ///
    /// It is not the default because no browser takes it: given an answer or a subsequent
    /// offer whose second bundled section has no `a=rtcp-mux` of its own, Chromium and WebKit
    /// refuse the description with "rtcp-mux must be enabled when BUNDLE is enabled" and
    /// Firefox with "m-section at level 1 is missing a=rtcp-mux, which is required by
    /// rtcpMuxPolicy" (browser matrix, 2026-11-22). Browsers themselves repeat the
    /// attributes.
    ///
    /// Either form is accepted from the remote side whatever this is set to: the tagged
    /// section's attributes apply to every bundled section.
    pub fn with_bundle_attributes_repeated(mut self, repeated: bool) -> Self {
        self.bundle_attributes_tagged_only = !repeated;
        self
    }

    /// Whether a remote offer that arrives while a local offer is pending rolls the local
    /// offer back and is applied, in one `set_remote_description` call. The default is `true`.
    ///
    /// W3C webrtc-pc section 4.4.2, the `setRemoteDescription` steps: a description of type
    /// "offer" that "is invalid for the current connection.\[\[SignalingState\]\] as described in
    /// \[RFC9429\]" has the local description set to `{type: "rollback"}` first, and is then
    /// set. This engine's
    /// `set_remote_description` is that operation, browsers perform it and "perfect
    /// negotiation" relies on it. RFC 9429 does not forbid it: its state machine (section
    /// 3.2) is kept, because the rollback is applied first (section 5.7) and the offer is
    /// then applied in `stable` (section 5.6).
    ///
    /// With `false` the layer above does the rollback: a remote offer in `have-local-offer`
    /// is refused, as RFC 9429 section 5.6 has it for a description whose type is not valid
    /// in the current state.
    ///
    /// An offer that is refused after the implicit rollback leaves the local offer pending,
    /// as if nothing had been called; one that is applied emits the `stable` and then the
    /// `have-remote-offer` signaling state.
    pub fn with_implicit_rollback(mut self, implicit_rollback: bool) -> Self {
        self.explicit_rollback_only = !implicit_rollback;
        self
    }

    /// Whether the bundle policy `max-bundle` is honoured as the policy RFC 9429 names
    /// `must-bundle`. The default is `true`.
    ///
    /// W3C webrtc-pc section 4.2.5 (`RTCBundlePolicy`) defines `max-bundle` ("Gather ICE
    /// candidates for only one track. If the remote endpoint is not bundle-aware, negotiate
    /// only one media track") and has no `must-bundle`; RFC 9429 section 4.1.1 introduces
    /// "an identically defined 'must-bundle' policy". So both names select the one policy:
    /// every m= section of an initial offer but the first is bundle-only.
    ///
    /// RFC 9429 section 4.1.1 also says "'max-bundle' is considered deprecated, and
    /// implementations compliant with this specification SHOULD ignore attempts by the
    /// application to select this bundle policy (although some phase-out period may be
    /// necessary to avoid application breakage)". `false` does that: a configuration with
    /// `RTCBundlePolicy::MaxBundle` then behaves as the default policy, `balanced`.
    pub fn with_max_bundle_as_must_bundle(mut self, honoured: bool) -> Self {
        self.max_bundle_ignored = !honoured;
        self
    }

    /// Whether a subsequent offer says `a=rtcp-mux-only` again in the m= sections it carries
    /// over from the last exchange, under the RTCP mux policy `require`. The default is
    /// `false`.
    ///
    /// Two specifications disagree here. RFC 9429 section 5.2.2, which governs a JSEP
    /// endpoint, says of such a section "The 'a=rtcp-mux-only' line MUST NOT be added", and
    /// that is the default. RFC 8858 section 4.5 says "if the offerer and answerer have
    /// previously negotiated usage of exclusive RTP/RTCP multiplexing ... the offerer SHOULD
    /// associate an SDP 'rtcp-mux-only' with the corresponding SDP media description"; `true`
    /// does that. In a BUNDLE group the attribute (IDENTICAL category, RFC 8858 section 6)
    /// is then in the tagged section, and in every bundled one when the bundle attributes
    /// are repeated ([`with_bundle_attributes_repeated`](Self::with_bundle_attributes_repeated)).
    /// New sections of an offer say it either way (RFC 9429 section 4.1.1).
    pub fn with_rtcp_mux_only_in_subsequent_offers(mut self, repeated: bool) -> Self {
        self.rtcp_mux_only_in_subsequent_offers = repeated;
        self
    }

    /// Whether an initial offer writes its bundle-only m= sections in the form browsers
    /// accept: each bundle-only RTP section says `a=rtcp-mux`, each bundle-only section says
    /// its BUNDLE group's ICE credentials (the tagged section's `a=ice-ufrag` and `a=ice-pwd`),
    /// and the offer, when it has a bundle-only section, carries its `a=fingerprint` lines at
    /// session level as well as in the sections with a transport. The default is `false`; the
    /// `Chrome` behaviour profile sets `true`. Later offers and answers are not affected: they
    /// have no bundle-only sections (RFC 9429 section 5.2.2).
    ///
    /// The default is the RFC form. RFC 9143 section 7.1.3: "In the initial BUNDLE offer, the
    /// offerer MUST NOT include IDENTICAL and TRANSPORT multiplexing category SDP attributes
    /// (BUNDLE attributes) in bundle-only "m=" sections", and section 9.3.1.1: "the offerer
    /// MUST include an SDP 'rtcp-mux' attribute \[RFC5761\] in each bundled "m=" section
    /// (excluding any bundle-only "m=" sections)" (`rtcp-mux` is IDENTICAL, RFC 8859). Chromium,
    /// WebKit and Firefox refuse that form (browser matrix, test-env run 45900172027):
    /// Chromium and WebKit with "Failed to set local answer sdp: rtcp-mux must be enabled when
    /// BUNDLE is enabled.", Firefox with "m-section at level 1 is missing a=rtcp-mux, which is
    /// required by rtcpMuxPolicy"; with `a=rtcp-mux` alone Chromium and WebKit answer a
    /// bundle-only data section with port zero (no fingerprint applies to it) and Firefox
    /// stops (run 45902077847). With `a=rtcp-mux` and the session-level fingerprints all three
    /// take the offer (45903674595), but Firefox then refuses the engine's answer to its own
    /// next offer, "Remote description indicates ICE restart but offer did not request ICE
    /// restart" (45905096237): it compares each section's credentials with the ones the section
    /// had in the current remote description, and a bundle-only section had none. Writing the
    /// later descriptions with the credentials in the tagged section only does not help:
    /// "Invalid description, no ice-ufrag attribute at level 1" (45908363443). So the
    /// credentials go into the bundle-only sections, against RFC 9429 section 5.2.1:
    /// "Bundle-only "m=" sections MUST NOT contain any ICE credentials". The `a=rtcp-mux` and
    /// ICE credential lines are the departure; the session-level
    /// fingerprints are RFC form (RFC 8122 section 5: "either a session-level or a media-level
    /// SDP attribute"; RFC 9429 section 5.2.1: the m= sections "MUST all have the same
    /// fingerprint value or values \[RFC8122\], or these values MUST be session-level
    /// attributes"). With the default, a browser takes no initial offer of this engine that
    /// has a bundle-only section: `max-bundle` with more than one m= section, or `balanced`
    /// with two sections of one media type.
    pub fn with_bundle_only_sections_in_browser_form(mut self, browser_form: bool) -> Self {
        self.bundle_only_sections_in_browser_form = browser_form;
        self
    }

    /// Whether an answer lists only formats the offer has. The default is `true` (0.3.0; it
    /// was `false` up to 0.2.x), in the `Rfc`, `Chrome` and `Performance` behaviour profiles;
    /// the `StrictRfc` profile sets `false`.
    ///
    /// With `true` (the default), an answer lists only the offered formats this endpoint
    /// supports, matched by the engine's codec-matching rules, in the offer's order, each repair
    /// format (RTX, RED, FEC) only with the primary format it repairs: the intersection, as
    /// libwebrtc (Chrome), Firefox and WebKit answer. RFC 9429 section 5.3.1: "the media formats
    /// in the answer MUST include at least one format that is present in the offer but MAY
    /// include formats that are locally supported but not present in the offer". The
    /// web-platform-tests assume it (`webrtc/protocol/h265-level-id.https.html` asserts that
    /// the offerer's sender has exactly one codec).
    ///
    /// With `false`, an answer to a section the transceiver has no codec preferences for lists
    /// those formats and then every other media format this endpoint has registered for the
    /// kind, the literal reading of the bullet before (RFC 9429 section 5.3.1: "Any currently
    /// available media formats that are not present in the current remote description MUST
    /// be added after all existing formats"; RFC 3264 section 6.1: the answer "MAY indicate
    /// additional media formats, not listed in the corresponding stream in the offer, that
    /// the answerer is willing to send or receive"). The added formats carry no repair format
    /// and no feedback, and this endpoint receives on them (RFC 3264 section 6.1: "The
    /// answerer MUST be prepared to receive media for recvonly or sendrecv streams using any
    /// media formats listed for those streams in the answer"). They are live: the offerer may
    /// switch to one (WebKit did), and they are among the offerer's send codecs (W3C
    /// \[\[SendCodecs\]\]). `docs/conformance.md` lists this default as a standing departure from
    /// that MUST sentence, with the reasons.
    ///
    /// An answer with codec preferences is not affected: it lists the preferences that were
    /// offered whatever this setting says (RFC 9429 section 5.3.1, "MUST exclude any codecs not
    /// present in the codec preferences").
    pub fn with_answer_offered_formats_only(mut self, offered_only: bool) -> Self {
        self.answer_offered_formats_only = offered_only;
        self
    }

    /// What an answer's `a=ice-options` line says ([`AnswerIceOptions`]). The default is
    /// [`AnswerIceOptions::AsOffered`], RFC 9429 section 5.3.1 (`Rfc` and `Performance`
    /// profiles): an answer to a browser's offer says `trickle` alone, one to an offer
    /// without the line has none. The `Chrome` profile sets
    /// [`AnswerIceOptions::TrickleAlways`], the `StrictRfc` profile
    /// [`AnswerIceOptions::Always`] (`docs/conformance/spec-issues.md` row 28).
    pub fn with_answer_ice_options(mut self, options: AnswerIceOptions) -> Self {
        self.answer_ice_options = options;
        self
    }

    /// Whether an offered FEC session of its own is accepted: an m= section that lists only
    /// `ulpfec`, grouped with a media section by `a=group:FEC-FR` (RFC 5956 section 4.1) or
    /// `a=group:FEC` (RFC 4756), outside the BUNDLE group, which is how RFC 5109 section 14.1
    /// sends FEC "as a separate stream": in an RTP session of its own, on a transport of its
    /// own, where the FEC stream has the SSRC of the media stream it protects (section 7.2).
    ///
    /// `false`, the default, refuses it as RFC 5109 section 14.3 lets an answerer do (the FEC
    /// section answered with port 0, the group left out), which is what RFC 8854 section 5.2
    /// asks of a WebRTC endpoint: "Answerers SHOULD reject any FEC-only "m=" lines, unless they
    /// specifically know how to handle such a thing in a WebRTC context". `true` accepts it:
    /// the answer keeps the section and repeats the group (RFC 5109 section 14.3: "the
    /// answerer simply accepts the FEC RTP session and the grouping in the offer by including
    /// the same grouping in the answer"), with the direction of the transceiver it protects.
    ///
    /// Offering one is the application's call,
    /// [`RTCPeerConnection::add_fec_session`](crate::peer_connection::RTCPeerConnection::add_fec_session),
    /// whatever this says (RFC 8854 section 5.2: such sections "SHOULD NOT be offered", so
    /// nothing offers one by itself). Both need the ULPFEC interceptors in the chain
    /// ([`configure_ulpfec_sessions`](crate::peer_connection::configuration::interceptor_registry::configure_ulpfec_sessions)).
    /// No browser understands such a section: this is for peers that implement RFC 5109 as
    /// written.
    pub fn with_separate_fec_sessions(mut self, accept: bool) -> Self {
        self.separate_fec_sessions = accept;
        self
    }

    /// Where `a=ice-options` (RFC 8839 section 5.6) is written: once at session level (the
    /// default, `false`), or in each m= section that carries ICE credentials (`true`), after
    /// its `a=ice-pwd`. Section 5.6 allows either ("session-level or media-level"); the options
    /// are the same (`trickle ice2`, or `ice2` for a lite agent). Chromium writes them in every
    /// section (`BuildIceOptions` from `BuildMediaDescription`, `api/webrtc_sdp.cc`), the
    /// `Chrome` behaviour profile's value. Bundled sections that leave the BUNDLE attributes to
    /// the tagged one ([`Self::with_bundle_attributes_repeated`]`(false)`) leave this one too.
    pub fn with_ice_options_in_media_sections(mut self, in_media_sections: bool) -> Self {
        self.ice_options_in_media_sections = in_media_sections;
        self
    }

    /// Whether `a=ice-pacing` is written while Ta is the default 50 ms. The default is `true`:
    /// RFC 8839 section 4.3.1 says a full agent "SHOULD include an 'ice-pacing' attribute" in
    /// its offers and answers. With `false` no line is written for the default, which RFC 8445
    /// section 14.2 lets a peer read as the default ("If an agent does not ... indicate a
    /// value, the default value is used"); a Ta other than the default
    /// ([`super::IceSettings::with_pacing`]) is written either way ("MUST indicate the proposed value").
    /// libwebrtc writes no `a=ice-pacing` (`api/webrtc_sdp.cc` has none), the `Chrome`
    /// behaviour profile's value.
    pub fn with_default_ice_pacing_stated(mut self, stated: bool) -> Self {
        self.default_ice_pacing_omitted = !stated;
        self
    }

    /// Whether an answer numbers the formats with this endpoint's own payload types (the ones
    /// the [`MediaEngine`](crate::peer_connection::configuration::media_engine::MediaEngine)
    /// registered them with) instead of the offer's. `false` by default.
    ///
    /// RFC 3264 section 6.1: "if a particular codec was referenced with a specific payload
    /// type number in the offer, that same payload type number SHOULD be used for that codec
    /// in the answer", which is the default. An answerer may number the formats otherwise
    /// (section 5.1: "the answer might indicate different payload type numbers for the same
    /// codecs, in which case, the offerer MUST send with the payload type numbers from the
    /// answer"; a gateway to a system with fixed numbers does), and that is `true`: each
    /// format of an offer this endpoint negotiates is answered under its registered payload
    /// type (the one a description of this endpoint already gave it, once it has one), RTX
    /// (`apt`) and RED (the encodings of its fmtp) following their primaries. The endpoint
    /// then receives with its own numbers and sends with the offer's (section 6.1: the
    /// answerer "MUST use the payload type numbers from the offer, even if they differ from
    /// those in the answer").
    ///
    /// Either way each direction of a media section follows the description that governs it:
    /// what is sent carries the remote description's payload types and what is received is
    /// read with the local description's (RFC 9429 sections 5.9 to 5.11).
    pub fn with_own_payload_types_in_answers(mut self, own: bool) -> Self {
        self.own_payload_types_in_answers = own;
        self
    }

    /// Sets a custom MID (media stream ID) generator function.
    ///
    /// By default, MIDs are generated automatically. This allows you to provide
    /// a custom generation scheme, useful for reducing complexity when handling
    /// SDP offer/answer collisions.
    ///
    /// # Parameters
    ///
    /// * `f` - Function that takes the highest seen numeric MID and returns a new MID string
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Generate MIDs with a custom prefix
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .sdp(|s| s.with_mid_generator(|max_mid| format!("custom_{}", max_mid + 1)))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note
    ///
    /// - MIDs should be generated without leaking user information (e.g., randomly)
    /// - MIDs should be 3 bytes or less for efficient RTP header extension encoding
    /// - The `isize` argument is the greatest seen _numeric_ MID (doesn't include non-numeric MIDs)
    ///
    /// # See Also
    ///
    /// - [RFC 8843 - MID](https://datatracker.ietf.org/doc/html/rfc8843)
    ///
    /// `create_offer` calls it for each transceiver that has no mid yet, then moves the
    /// argument on (to the generated mid when it is a greater number, else by one), so two
    /// new transceivers of one offer get different arguments.
    pub fn with_mid_generator(
        mut self,
        f: impl Fn(isize) -> String + Send + Sync + 'static,
    ) -> Self {
        self.mid_generator = Some(Arc::new(f));
        self
    }

    /// Writes the pause mark `~` of `a=simulcast` (RFC 8853 section 5.2) although RTP stream
    /// pause and resume (RFC 7728) is not negotiated: for an inactive encoding of a sender,
    /// and for a stream the offer being answered marks. The default is `false`.
    ///
    /// RFC 8853 section 5.2: "The use of [the pause mark] MUST be accompanied by support
    /// for RTP stream pause/resume \[RFC7728\] ... signaled under the same 'm=' line", and
    /// section 5.3.2: an answerer "MUST NOT" mark a stream paused when the offer shows no
    /// such support. The engine does not implement RFC 7728 and never signals it, so by
    /// default it writes no `~`: an inactive encoding is listed and not sent, and an offered
    /// `~` is answered without the mark. `true` writes the mark all the same, as libwebrtc
    /// does for inactive layers.
    pub fn with_rid_pause_marks(mut self, rid_pause_marks: bool) -> Self {
        self.rid_pause_marks = rid_pause_marks;
        self
    }

    /// Reads the rid-ids of received `a=rid` and `a=simulcast` lines with the grammar of RFC
    /// 8851 section 10 as published, `rid-id = 1*(alpha-numeric / "-" / "_")` of any length,
    /// instead of the corrected one. The default is `false`.
    ///
    /// Erratum 7132 (Verified 2022-10-13) corrects the grammar to `rid-id =
    /// 1*255(alpha-numeric)`, "consistent with the rules for the RtpStreamId/RepairedRtpStreamId
    /// SDES from RFC 8852 section 3", the identifier a rid is sent as. By default a received
    /// `a=rid` line whose rid-id has `-` or `_` or more than 255 characters is discarded (RFC
    /// 8851 section 6.2.2 step 1: "In the case of a syntax error, the 'a=rid' line is
    /// discarded"), and a description whose `a=simulcast` line names one is refused (RFC 9429
    /// section 5.8). `true` takes them, for a peer that still writes the published form. Rids
    /// this endpoint writes are always in the corrected form (W3C webrtc-pc addTransceiver).
    pub fn with_published_rid_id_grammar(mut self, published: bool) -> Self {
        self.published_rid_id_grammar = published;
        self
    }

    /// Ignores the SDP of a `rollback` description instead of refusing one that has any. The
    /// default is `false`.
    ///
    /// RFC 9429 section 4.1.10: a rollback's "contents MUST be empty", so by default
    /// `set_local_description` / `set_remote_description` refuse a rollback whose SDP is not
    /// empty (whitespace aside) and change nothing. W3C webrtc-pc `RTCSessionDescriptionInit`
    /// says the `sdp` member "is unused" for a rollback: `true` takes that form and rolls back
    /// whatever the SDP holds.
    pub fn with_rollback_content_ignored(mut self, ignored: bool) -> Self {
        self.rollback_content_ignored = ignored;
        self
    }

    /// Returns, on a rollback of a remote offer to receive simulcast, the sender of a
    /// transceiver that offer created, kept because a track was added to it since
    /// (`add_track`), to one encoding without a rid: the track's. The default is `false`.
    ///
    /// W3C webrtc-pc: the sender of a transceiver a remote offer creates starts with
    /// `[[LastStableRidlessSendEncodings]]` "initialized to null" ("create an RTCRtpSender");
    /// the slot is set only when an offer is applied in stable, before that transceiver
    /// exists, and a rollback restores it only "If \[\[LastStableRidlessSendEncodings\]\] is not
    /// null". So by default the sender keeps the encodings the offer proposed. WPT
    /// `webrtc/simulcast/negotiation-encodings.https.html`, "sRD(simulcast offer), addTrack,
    /// then rollback brings us back to having a single encoding" (written for
    /// w3c/webrtc-pc#2764) expects one rid-less encoding: `true` takes that form, which
    /// Firefox 161 has and Chrome 158 and Safari 27.2 do not (wpt.fyi).
    pub fn with_rollback_resets_offer_created_senders(mut self, resets: bool) -> Self {
        self.rollback_resets_offer_created_senders = resets;
        self
    }

    /// Keeps offering, in later offers, the simulcast streams a remote answer rejected (left
    /// out of its `a=simulcast`), as RFC 9429 section 5.2.2 writes subsequent offers. The
    /// default is `false`.
    ///
    /// W3C webrtc-pc "set the RTCSessionDescription": "If description is missing any of the
    /// previously negotiated layers, then remove the dictionaries that correspond to the
    /// missing layers from transceiver.\[\[Sender\]\].\[\[SendEncodings\]\]", and its
    /// `createOffer` adds "an a=rid send line" "for each encoding given in
    /// \[\[SendEncodings\]\]": by default the sender drops the encodings of the rejected
    /// streams, and the next offer has neither their `a=rid` lines nor their place in
    /// `a=simulcast` (the W3C "simulcast envelope ... may be narrowed ... but cannot be
    /// reexpanded"). RFC 9429 section 5.2.2: "For RtpTransceivers that are still present, the
    /// "a=rid" lines MUST stay the same" and "any "a=simulcast" line MUST stay the same".
    ///
    /// With `true`, after a remote answer the sender still sends only the streams the answer
    /// kept (RFC 8853 section 5.3.3: the offerer "MUST NOT send any RTP packets corresponding
    /// to the removed rid-ids"), and `get_parameters` lists only those, but it keeps the
    /// rejected encodings: each later offer writes their `a=rid` lines as first offered and
    /// lists them in `a=simulcast` in their first place. A rejected stream counts as paused
    /// (RFC 8853 section 5.3.4: the `send` pause marks "SHALL reflect the offerer's opinion of
    /// the current pause state"), so it is written `~rid` only where the engine writes pause
    /// marks at all ([`Self::with_rid_pause_marks`], or RFC 7728 pause negotiated); otherwise
    /// the line is the first offer's. A later answer that accepts such a stream again brings
    /// its encoding back, and it is sent (RFC 8853 section 5.3.4: offers "inside an existing
    /// session follow the same rules as for initial SDP offer"; section 5.3.3: the offerer
    /// "MAY send any of the kept "receive"-direction rid-id alternatives"). Streams a local
    /// answer leaves out are not kept: section 5.2.2 is about the offers that follow this
    /// endpoint's own.
    pub fn with_rejected_rids_kept_in_offers(mut self, kept: bool) -> Self {
        self.rejected_rids_kept_in_offers = kept;
        self
    }

    /// Refuses, with `InvalidAccessError`, a remote offer that asks a sender with a simulcast
    /// envelope for a stream (an `a=simulcast` `recv` rid) outside its encodings. The default
    /// is `false`.
    ///
    /// W3C webrtc-pc Candidate Correction 37 (w3c/webrtc-pc PR #2794, 2022-12-08: "Don't fail
    /// sRD(offer) over rid mismatch, just answer with unicast") removed the step of "set a
    /// session description" that failed such an offer ("This specification does not allow
    /// remotely initiated RID renegotiation"). By default the offer is applied: the sender's
    /// encodings stay, the answer leaves out "any RID not found in the corresponding
    /// transceiver's \[\[Sender\]\].\[\[SendEncodings\]\]", and applying the answer removes the
    /// encodings it does not list (all but the first when it lists none). `true` takes the form
    /// of the Recommendation of 13 March 2025 without its candidate corrections, which refused
    /// the offer ("If the description attempted to renegotiate RIDs ... reject p with a newly
    /// created InvalidAccessError"). Browsers do not refuse it (w3c/webrtc-pc#2762). A remote
    /// answer is never refused for its rids: RFC 8851 section 6.4 ignores a rid the offer
    /// lacks.
    pub fn with_remote_rid_renegotiation_refused(mut self, refused: bool) -> Self {
        self.remote_rid_renegotiation_refused = refused;
        self
    }

    /// Checks each attribute value of a remote description against its grammar exactly,
    /// trailing whitespace included. The default is `false`.
    ///
    /// RFC 9429 section 5.8: a line that is not well formed rejects the description, even
    /// when its value is then ignored; every attribute is checked against its grammar either
    /// way. By default white space at the end of a value is not held against it: webrtc-rs
    /// 0.17.x writes a feedback without parameters as `a=rtcp-fb:96 goog-remb ` (a trailing
    /// space, which RFC 4585 section 4.2's `rtcp-fb-param` does not allow: a space must be
    /// followed by a token), and the strict reading refuses it
    /// (`tests/media_rejection_interop.rs::test_video_only_webrtc_offerer_rtc_answerer`:
    /// "a=rtcp-fb: `96 goog-remb `"), so an engine that reads them strictly cannot answer
    /// its offers. webrtc-rs fixed it on its default branch (`rtci` commit 718d405), as Pion
    /// did in v4.1.5 (pion/webrtc#3207, PR #3218); 0.17.x still writes it. `true` is the
    /// strict RFC form.
    pub fn with_strict_attribute_grammar(mut self, strict: bool) -> Self {
        self.strict_attribute_grammar = strict;
        self
    }

    /// Answers simulcast as W3C webrtc-pc `createAnswer` (section 4.4.2) does, instead of
    /// RFC 8853 / RFC 8851. The default is `false`.
    ///
    /// - A remote `a=simulcast` line that names a rid-id more than once is taken with each
    ///   rid-id at its first occurrence (W3C: "identically named rids are reduced to the
    ///   first"); by default it refuses the description (RFC 8853 section 5.2: "a single rid-id
    ///   MUST NOT occur more than once per 'a=simulcast' line"; RFC 9429 section 5.8).
    /// - The `a=rid` lines of an answer carry no restrictions (W3C sets none); by default they
    ///   keep the offered ones (RFC 8851 section 6.3).
    pub fn with_w3c_simulcast_answer(mut self, w3c: bool) -> Self {
        self.w3c_simulcast_answer = w3c;
        self
    }

    /// Whether each `a=msid` line carries the sender's track id as its `appdata`
    /// (`a=msid:<stream id> <track id>`, RFC 8830 section 2), as browsers write it. The
    /// default is `true`: webrtc-rs 0.17 (and Pion, whose track id it is) drops a simulcast
    /// (rid) section whose `a=msid` has no appdata, as that section has no `a=ssrc` lines to
    /// name the track (`simulcast_rtc_to_webrtc_interop`), so the interoperable form is the
    /// default. `false` is RFC 9429 section 5.2.1 ("an "a=msid" line ... but omitting the
    /// "appdata" field"). Either way a remote line's appdata is read when there is one, and
    /// the recipient names the track itself when there is none (RFC 8830 section 3). The
    /// source-level `a=ssrc:<ssrc> msid:` lines carry the track id in both forms.
    pub fn with_msid_appdata(mut self, appdata: bool) -> Self {
        self.msid_appdata_omitted = !appdata;
        self
    }

    /// An answer to an offer with `a=remote-candidates` takes the local candidate it names as
    /// its `m=` / `c=` destination (RFC 8839 section 4.4.2: the answerer "MUST set the default
    /// destination for media to the candidates in the "remote-candidates" attribute from the
    /// offer"), the form for a peer that is an ICE agent of RFC 8839 rather than a JSEP
    /// endpoint. The default is `false`: the values are parsed and ignored, as RFC 9429
    /// section 5.8 requires of a JSEP endpoint ("Any "a=remote-candidates" attributes MUST be
    /// parsed as specified in \[RFC8839\], Section 5.2, but their values are ignored"), and the
    /// answer names the pair this side's ICE agent selected; libwebrtc does not parse the
    /// attribute and Firefox does not use it. Either way the answer of a full agent lists
    /// every candidate, the named one included.
    ///
    /// Two lite agents are outside this setting: the controlled one never runs checks and
    /// learns the controlling agent's choice from the values alone (RFC 8445 section 8.2, RFC
    /// 8839 section 4.4.2.2), so it always takes the pair they name and answers with that
    /// candidate.
    pub fn with_answer_destination_from_remote_candidates(mut self, named: bool) -> Self {
        self.answer_destination_from_remote_candidates = named;
        self
    }

    /// The video frame sizes this endpoint can receive, with every video codec (its decoder's
    /// limits, or a policy): descriptions state them in `a=imageattr:* recv [x=...,y=...,q=1.0]`
    /// lines of their receiving video sections (RFC 9429 section 3.6.1, RFC 6236). A range
    /// that permits no size leaves the attribute out and makes those sections not receive
    /// (`sendonly` / `inactive`). The default is none: no `a=imageattr`.
    pub fn with_video_receive_limits(
        mut self,
        limits: crate::peer_connection::sdp::RTCVideoResolutionRange,
    ) -> Self {
        self.video_receive_limits = Some(limits);
        self
    }

    /// The video frame sizes this endpoint can receive with one codec (`mime_type`, such as
    /// `video/VP9`), instead of those of [`Self::with_video_receive_limits`]: codecs with
    /// different limits get one `a=imageattr` line per payload type (RFC 9429 section 3.6.1).
    pub fn with_codec_video_receive_limits(
        mut self,
        mime_type: &str,
        limits: crate::peer_connection::sdp::RTCVideoResolutionRange,
    ) -> Self {
        self.codec_video_receive_limits
            .retain(|(codec, _)| !codec.eq_ignore_ascii_case(mime_type));
        self.codec_video_receive_limits
            .push((mime_type.to_owned(), limits));
        self
    }

    /// Controls whether to ignore SSRC attribute in SDP's sendonly or sendrecv for simulcast
    ///
    /// # Parameters
    ///
    /// * `write_ssrc_attributes_for_simulcast` - `true` to write, `false` to ignore
    pub fn with_write_ssrc_attributes_for_simulcast(
        mut self,
        write_ssrc_attributes_for_simulcast: bool,
    ) -> Self {
        self.write_ssrc_attributes_for_simulcast = write_ssrc_attributes_for_simulcast;
        self
    }
}
