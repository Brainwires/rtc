//! SRTP and SRTCP cipher profile, replay window, and key lifetime settings.

use dtls::extension::extension_use_srtp::SrtpProtectionProfile;

/// SRTP / SRTCP protection profile, replay window, key lifetime, and rekeying settings.
///
/// Construct via [`SettingEngineBuilder::srtp`](super::SettingEngineBuilder::srtp) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`SrtpSettings::new`] and pass to
/// [`SettingEngineBuilder::with_srtp`](super::SettingEngineBuilder::with_srtp).
#[derive(Clone, Default)]
pub struct SrtpSettings {
    pub(crate) protection_profiles: Vec<SrtpProtectionProfile>,
    pub(crate) replay_protection_window: usize,
    pub(crate) srtcp_replay_protection_window: usize,
    pub(crate) key_lifetime: Option<srtp::keying::KeyLifetime>,
    /// `true` when automatic rekeying is turned off.
    pub(crate) automatic_rekeying_off: bool,
    /// `true` when both sides ask at the lifetime warning instead of DTLS client first.
    pub(crate) rekeying_both_at_warning: bool,
    /// `true` when the DTLS server follows the client's `use_srtp` profile order.
    pub(crate) dtls_srtp_client_preference: bool,
}

impl SrtpSettings {
    /// Creates SRTP settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the default SRTP protection profiles.
    ///
    /// SRTP profiles define the encryption algorithms used for media streams.
    /// Only override this if you need specific security requirements or
    /// compatibility with non-standard implementations.
    ///
    /// # Parameters
    ///
    /// * `profiles` - List of SRTP protection profiles to use
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use dtls::extension::extension_use_srtp::SrtpProtectionProfile;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Use specific SRTP profile
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .srtp(|s| s.with_protection_profiles(vec![
    ///         SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
    ///     ]))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_protection_profiles(mut self, profiles: Vec<SrtpProtectionProfile>) -> Self {
        self.protection_profiles = profiles;
        self
    }

    /// Locks SRTP protection profiles to `SRTP_AEAD_AES_256_GCM` only, as required by NSA CNSA 2.0.
    pub fn with_cnsa_2_0(mut self) -> Self {
        self.protection_profiles = vec![SrtpProtectionProfile::Srtp_Aead_Aes_256_Gcm];
        self
    }

    /// Sets the SRTP replay protection window size.
    ///
    /// SRTP replay protection prevents replay attacks on encrypted media packets.
    /// Adjust the window size based on expected packet reordering in your network.
    ///
    /// The default is 1024 packets. A NACK retransmission sent without RTX reuses the lost
    /// packet's sequence number and arrives after every packet sent since, so a window smaller
    /// than the packets sent during a few NACK rounds refuses late repairs as too old.
    ///
    /// # Parameters
    ///
    /// * `n` - Window size in packets (0 = disabled, not recommended)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // A wider window for a high packet rate
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .srtp(|s| s.with_replay_protection_window(4096))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 3711 §3.3.2 - Replay Protection](https://datatracker.ietf.org/doc/html/rfc3711#section-3.3.2)
    pub fn with_replay_protection_window(mut self, n: usize) -> Self {
        self.replay_protection_window = n;
        self
    }

    /// Sets the SRTCP replay protection window size.
    ///
    /// SRTCP replay protection applies to RTCP control packets. Usually
    /// a smaller window is sufficient since RTCP packets are less frequent.
    ///
    /// # Parameters
    ///
    /// * `n` - Window size in packets (0 = disabled, not recommended)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Smaller window sufficient for RTCP
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .srtp(|s| s.with_srtcp_replay_protection_window(64))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_srtcp_replay_protection_window(mut self, n: usize) -> Self {
        self.srtcp_replay_protection_window = n;
        self
    }

    /// Sets how many packets a DTLS-SRTP master key may protect. `None`, the default, is the
    /// profile's: 2^31 for the RFC 5764 profiles (section 4.1.2), 2^48 SRTP and 2^31 SRTCP
    /// packets for the AEAD ones (RFC 7714). When a key has a sixteenth of its lifetime left
    /// the connection raises `OnSrtpKeyLifetimeExpiring` and, unless
    /// [`Self::with_automatic_rekeying`] turned it off, asks for a new DTLS association
    /// (RFC 5764 section 4.4); at the limit nothing more is protected with the key and the
    /// DTLS transport fails (`dtls-failure`, RFC 3711 section 9.2: re-key, or end the session).
    ///
    /// The re-keying has to complete before the key runs out: an offer and its answer through
    /// the application's signalling, ICE checks on new candidates and a DTLS handshake, which
    /// takes seconds on a relayed path or with loss. Its margin is the larger of two: the last
    /// sixteenth of the lifetime, and the packets the key protects, at the rate it has been
    /// used since its first packet, in the time a re-keying needs as measured on the
    /// handshake that gave the key (twice its duration: the handshake and the ICE checks
    /// before it, which take no more round trips; and one DTLS retransmission timer for a
    /// lost flight). On a slow path the second is the larger and
    /// the re-keying starts earlier than the sixteenth (the lifetime event still comes at
    /// the sixteenth). The signalling's own delay is not measured: a lifetime so short that
    /// neither margin covers it ends the session instead (a 9600-packet lifetime at 188
    /// packets a second leaves 3.2 s at the sixteenth); the connection logs a warning when
    /// the time it has left is under 2 seconds. Lifetimes shorter than the profile's are for
    /// tests and constrained deployments; size them as `16 x packet rate x re-keying time`
    /// at least.
    ///
    /// A lifetime of zero, or above the RFC 3711 limits, makes building the peer connection
    /// fail.
    pub fn with_key_lifetime(mut self, lifetime: Option<srtp::keying::KeyLifetime>) -> Self {
        self.key_lifetime = lifetime;
        self
    }

    /// Whose order the engine follows as the DTLS server when the client's `use_srtp` offers
    /// several SRTP protection profiles it supports. RFC 5764 section 4.1.1 leaves the choice
    /// to the server ("a single SRTPProtectionProfile value that the server has chosen", one
    /// the client offered). The default is `true`: the first of this engine's own profiles
    /// ([`with_srtp_protection_profiles`](Self::with_protection_profiles), AES-GCM first
    /// by default) that the client offered, as BoringSSL does and so Chrome as the server
    /// (`ssl/extensions.cc::ext_srtp_parse_clienthello`). A browser client lists
    /// AES_CM_128_HMAC_SHA1_80 first and AES-GCM after it (libwebrtc
    /// `CryptoOptions::GetSupportedDtlsSrtpCryptoSuites`), so with this the association runs
    /// AEAD_AES_256_GCM, whose per-packet protection costs about a third of AES-CM with
    /// HMAC-SHA1 (docs/performance.md, row `srtp-server-preference`). `false` follows the
    /// client's order, the rule of rtci 0.5 and earlier. As the DTLS client the server's
    /// choice is taken whatever this says.
    pub fn with_dtls_srtp_server_preference(mut self, server_preference: bool) -> Self {
        self.dtls_srtp_client_preference = !server_preference;
        self
    }

    /// Whether the connection re-keys SRTP by itself before a master key's lifetime ends. The
    /// default is `true`.
    ///
    /// RFC 5764 section 4.4: "Once the key lifetime has been reached, a new DTLS session SHOULD
    /// be established" (with section 4.1.2: the keys come from the association). When a key has
    /// a sixteenth of its lifetime left (`OnSrtpKeyLifetimeExpiring`, either direction), the
    /// connection does what [`RTCPeerConnection::renew_dtls_association`] does: the
    /// negotiation-needed flag is raised, and the next offer carries a new `a=tls-id` and new
    /// ICE credentials (RFC 9429 section 5.8.3: a new association is part of an ICE restart).
    /// Media goes on under the old keys until the new handshake hands over the new ones; the
    /// SCTP association and its data channels go on over the new association (RFC 8841
    /// section 10.5). The application only has to answer `negotiationneeded` as usual.
    ///
    /// `false` leaves it to the application: it gets the event only, and at the limit the
    /// DTLS transport fails. A browser peer ignores a new `tls-id` and keeps its association,
    /// so with one the renewal does not re-key and the transport fails at the limit either way;
    /// the default lifetimes (2^31 packets and more) are not reached by a call.
    ///
    /// [`RTCPeerConnection::renew_dtls_association`]: crate::peer_connection::RTCPeerConnection::renew_dtls_association
    pub fn with_automatic_rekeying(mut self, enabled: bool) -> Self {
        self.automatic_rekeying_off = !enabled;
        self
    }

    /// Which side starts the automatic SRTP re-keying ([`Self::with_automatic_rekeying`])
    /// when both could. The default is `true`: the DTLS client of the current association asks
    /// for the new association at the re-keying margin (a sixteenth of a key's lifetime left,
    /// or, when that is the larger, what a re-keying needs in time at the key's packet rate:
    /// [`Self::with_key_lifetime`]); the DTLS server waits a little first, for the
    /// client's offer: at most 500 ms, and at most an eighth of the time the keys have left at
    /// the rate they are used. If no new association has come by then (or a thirty-second of
    /// the lifetime is left, if that comes first), it asks itself. The client measures its
    /// handshake from its first flight, the server from the first datagram it reads, so with
    /// the same lifetime and rate the client's margin is never the smaller: it still asks
    /// first.
    ///
    /// Two peers with the same key lifetime reach the warning at about the same packet count:
    /// if both asked at once, their re-keying offers would cross (glare), which RFC 9429
    /// section 4.1.10 has resolved by a rollback (this engine does it), at the cost of an offer
    /// made for nothing. With the short wait the client's offer usually reaches the server
    /// first and the server answers it. Lifetimes are local: the server cannot know that the
    /// client re-keys at all (a browser does not, nor an engine with re-keying off or a longer
    /// lifetime), so the wait is bounded in time and never takes more than an eighth of the
    /// margin from a re-keying that has to cross a slow path. Without packets to measure the
    /// rate by, the server does not wait.
    ///
    /// `false`: both sides ask at the warning.
    pub fn with_rekeying_dtls_client_first(mut self, client_first: bool) -> Self {
        self.rekeying_both_at_warning = !client_first;
        self
    }
}
