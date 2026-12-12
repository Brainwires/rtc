//! Advanced configuration engine for WebRTC peer connections.
//!
//! The [`SettingEngine`] provides low-level control over WebRTC transport behavior,
//! timeouts, security settings, and network configuration. Unlike the standard
//! [`RTCConfiguration`](crate::peer_connection::configuration::RTCConfiguration) which focuses
//! on standards-compliant WebRTC settings, the [`SettingEngine`] allows for advanced
//! customization and optimization for specific deployment scenarios.
//!
//! Settings are organized into nine cohesive sub-configuration structs:
//!
//! - [`IceSettings`] — ICE timeouts, candidate gathering, pacing, TCP streams, STUN resends
//! - [`MdnsSettings`] — Multicast DNS (`.local`) obfuscation and resolution
//! - [`TurnSettings`] — TURN allocation refresh, relay gathering, and TURN-over-TLS
//! - [`DtlsSettings`] — DTLS cipher suites, certificate verification, replay protection, PQ
//! - [`SrtpSettings`] — SRTP/SRTCP profiles, replay windows, key lifetime, rekeying
//! - [`SctpSettings`] — SCTP association parameters, RTO, PMTU, and DataChannel options
//! - [`SdpSettings`] — SDP offer/answer, JSEP, BUNDLE, RID/simulcast, `a=imageattr`
//! - [`MediaSettings`] — RTP/RTCP pipeline, track lifecycle, header extensions, RED audio
//! - [`CongestionSettings`] — ECN/L4S, DSCP marking, and data-channel congestion coupling
//!
//! # Examples
//!
//! ## Configuring ICE timeouts for unstable networks
//!
//! ```
//! use rtci::peer_connection::configuration::setting_engine::SettingEngine;
//! use std::time::Duration;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let setting_engine = SettingEngine::builder()
//!     .ice(|ice| {
//!         ice.with_timeouts(
//!             Some(Duration::from_secs(10)),  // disconnected_timeout (default: 5s)
//!             Some(Duration::from_secs(30)),  // failed_timeout (default: 25s)
//!             Some(Duration::from_secs(3)),   // keep_alive_interval (default: 2s)
//!         )
//!     })
//!     .build();
//! # let _ = setting_engine;
//! # Ok(())
//! # }
//! ```
//!
//! ## Setting up 1:1 NAT for cloud deployments
//!
//! ```
//! use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//! use rtci::peer_connection::transport::RTCIceCandidateType;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let setting_engine = SettingEngineBuilder::new()
//!     .ice(|ice| {
//!         ice.with_nat_1to1_ips(
//!             vec!["54.123.45.67".to_string()],
//!             RTCIceCandidateType::Host,
//!         )
//!     })
//!     .build();
//! # let _ = setting_engine;
//! # Ok(())
//! # }
//! ```
//!
//! ## Configuring replay protection for security-critical applications
//!
//! ```
//! use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let setting_engine = SettingEngineBuilder::new()
//!     .dtls(|dtls| dtls.with_replay_protection_window(128))
//!     .srtp(|srtp| {
//!         srtp.with_replay_protection_window(256)
//!             .with_srtcp_replay_protection_window(128)
//!     })
//!     .build();
//! # let _ = setting_engine;
//! # Ok(())
//! # }
//! ```
//!
//! ## Restricting network types for controlled environments
//!
//! ```
//! use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
//! use ice::network_type::NetworkType;
//!
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let setting_engine = SettingEngineBuilder::new()
//!     .ice(|ice| ice.with_network_types(vec![NetworkType::Udp4]))
//!     .build();
//! # let _ = setting_engine;
//! # Ok(())
//! # }
//! ```
//!
//! # See Also
//!
//! - [`RTCConfiguration`](crate::peer_connection::configuration::RTCConfiguration) - Standard WebRTC configuration
//! - [`MediaEngine`](crate::peer_connection::configuration::media_engine::MediaEngine) - Codec registration
//! - [RFC 8445 - ICE](https://datatracker.ietf.org/doc/html/rfc8445)
//! - [RFC 8446 - TLS 1.3 (DTLS basis)](https://datatracker.ietf.org/doc/html/rfc8446)

mod congestion;
mod dtls;
mod ice;
mod mdns;
mod media;
mod sctp;
mod sdp;
mod srtp;
mod turn;

#[cfg(test)]
mod setting_engine_test;

pub use congestion::CongestionSettings;
pub use dtls::{Cnsa20Policy, DtlsFlightInterval, DtlsSettings};
pub use ice::IceSettings;
pub use mdns::MdnsSettings;
pub use media::MediaSettings;
pub use sctp::{SctpMaxMessageSize, SctpSettings};
pub use sdp::{AnswerIceOptions, SdpSettings};
pub use srtp::SrtpSettings;
pub use turn::TurnSettings;

use std::sync::Arc;
use std::time::Duration;

use crypto::RTCCryptoProvider;

use crate::peer_connection::configuration::behaviour_profile::BehaviourProfile;

/// Internal bundle of DTLS / SRTP / SRTCP replay-protection window sizes passed to
/// `DtlsTransport`.
#[derive(Default, Copy, Clone)]
pub(crate) struct ReplayProtection {
    pub(crate) dtls: usize,
    pub(crate) srtp: usize,
    pub(crate) srtcp: usize,
}

/// Equal to UDP MTU
pub(crate) const RECEIVE_MTU: usize = 1460;

/// Advanced configuration engine for fine-tuning WebRTC behavior.
///
/// `SettingEngine` provides granular control over transport-level settings that
/// are not exposed through the standard WebRTC API. Use [`SettingEngine::builder`]
/// or [`SettingEngineBuilder::new`] to construct one.
#[derive(Clone)]
pub struct SettingEngine {
    /// The profile the settings were last set to ([`SettingEngineBuilder::with_behaviour_profile`]);
    /// settings changed after it keep their own values.
    pub(crate) behaviour_profile: BehaviourProfile,
    pub(crate) crypto_provider: Option<Arc<dyn RTCCryptoProvider>>,
    /// The wall clock paired with the engine's clock ([`SettingEngineBuilder::with_wall_clock`]);
    /// `None`: read once when the peer connection is built.
    pub(crate) wall_clock: Option<shared::time::SystemInstant>,
    /// W3C webrtc-pc 4.4.1.1 `[[DocumentOrigin]]` ([`SettingEngineBuilder::with_document_origin`]).
    pub(crate) document_origin: Option<String>,
    pub(crate) ice: IceSettings,
    pub(crate) mdns: MdnsSettings,
    pub(crate) turn: TurnSettings,
    pub(crate) dtls: DtlsSettings,
    pub(crate) srtp: SrtpSettings,
    pub(crate) sctp: SctpSettings,
    pub(crate) sdp: SdpSettings,
    pub(crate) media: MediaSettings,
    pub(crate) congestion: CongestionSettings,
}

impl SettingEngine {
    /// Starts a [`SettingEngineBuilder`] with every setting at [`BehaviourProfile::default()`].
    pub fn builder() -> SettingEngineBuilder {
        SettingEngineBuilder::new()
    }

    /// The engine's own defaults, [`BehaviourProfile::Rfc`], whatever the build's default profile.
    pub(crate) fn rfc_base() -> Self {
        Self {
            behaviour_profile: BehaviourProfile::Rfc,
            crypto_provider: None,
            wall_clock: None,
            document_origin: None,
            ice: IceSettings::default(),
            mdns: MdnsSettings::default(),
            turn: TurnSettings::default(),
            dtls: DtlsSettings::default(),
            srtp: SrtpSettings::default(),
            sctp: SctpSettings::default(),
            sdp: SdpSettings::default(),
            media: MediaSettings::default(),
            congestion: CongestionSettings::default(),
        }
    }

    /// The behaviour profile the settings were last set to: the build's default profile
    /// ([`BehaviourProfile::compiled_default`]) unless
    /// [`SettingEngineBuilder::with_behaviour_profile`] named another. Settings changed after it
    /// keep their own values.
    pub fn behaviour_profile(&self) -> BehaviourProfile {
        self.behaviour_profile
    }

    /// The crypto provider configured on this engine, if any.
    ///
    /// `None` means no provider has been set, so building a peer connection will resolve the
    /// feature-selected built-in.
    pub fn crypto_provider(&self) -> Option<&Arc<dyn RTCCryptoProvider>> {
        self.crypto_provider.as_ref()
    }

    /// Set crypto provider on this engine.
    #[doc(hidden)]
    pub fn set_crypto_provider(&mut self, crypto_provider: Arc<dyn RTCCryptoProvider>) {
        self.crypto_provider = Some(crypto_provider);
    }

    /// The active NSA CNSA 2.0 compliance policy, if configured via
    /// [`SettingEngineBuilder::with_cnsa_2_0`] or [`DtlsSettings::with_cnsa_2_0`].
    pub fn cnsa_2_0(&self) -> Option<Cnsa20Policy> {
        self.dtls.cnsa_2_0
    }

    /// Returns the ICE transport and candidate-gathering settings.
    pub fn ice(&self) -> &IceSettings {
        &self.ice
    }

    /// Returns the multicast DNS (mDNS) settings.
    pub fn mdns(&self) -> &MdnsSettings {
        &self.mdns
    }

    /// Returns the TURN relay settings.
    pub fn turn(&self) -> &TurnSettings {
        &self.turn
    }

    /// Returns the DTLS settings.
    pub fn dtls(&self) -> &DtlsSettings {
        &self.dtls
    }

    /// Returns the SRTP/SRTCP settings.
    pub fn srtp(&self) -> &SrtpSettings {
        &self.srtp
    }

    /// Returns the SCTP and DataChannel settings.
    pub fn sctp(&self) -> &SctpSettings {
        &self.sctp
    }

    /// Returns the SDP offer/answer and JSEP settings.
    pub fn sdp(&self) -> &SdpSettings {
        &self.sdp
    }

    /// Returns the RTP/RTCP media pipeline settings.
    pub fn media(&self) -> &MediaSettings {
        &self.media
    }

    /// Returns the congestion control, ECN, and DSCP settings.
    pub fn congestion(&self) -> &CongestionSettings {
        &self.congestion
    }

    /// Returns the configured maximum interval between TURN allocation Refresh requests.
    ///
    /// `None` preserves the TURN client's default cadence of half the lifetime advertised by
    /// the server.
    pub fn turn_allocation_refresh_interval_cap(&self) -> Option<Duration> {
        self.turn.allocation_refresh_interval_cap
    }

    /// The `rid-id` grammar received lines are read with
    /// ([`SdpSettings::with_published_rid_id_grammar`]).
    pub(crate) fn rid_id_grammar(&self) -> ::sdp::attribute::RidIdGrammar {
        if self.sdp.published_rid_id_grammar {
            ::sdp::attribute::RidIdGrammar::Published
        } else {
            ::sdp::attribute::RidIdGrammar::Corrected
        }
    }

    /// Internal replay-protection window bundle for `DtlsTransport`.
    pub(crate) fn replay_protection(&self) -> ReplayProtection {
        ReplayProtection {
            dtls: self.dtls.replay_protection_window,
            srtp: self.srtp.replay_protection_window,
            srtcp: self.srtp.srtcp_replay_protection_window,
        }
    }

    /// How long after the release of one of its TURN allocations over UDP the engine waits
    /// before it allocates again from the same local address to the same server
    /// ([`TurnSettings::with_reallocation_delay`]; zero by default).
    pub fn turn_reallocation_delay(&self) -> Duration {
        self.turn.reallocation_delay
    }

    /// Combined stream-transport settings derived from [`IceSettings`] and [`TurnSettings`].
    pub(crate) fn stream_settings(&self) -> crate::peer_connection::streams::StreamSettings {
        crate::peer_connection::streams::StreamSettings {
            tcp_candidates: self.ice.tcp_candidates,
            simultaneous_open: self.ice.tcp_simultaneous_open,
            close_unused_connections: self.ice.tcp_close_unused_connections,
            limits: self.ice.stream_limits,
            turn: self.turn.over_streams,
            turn_tcp_relay: self.turn.tcp_relay,
            reflexive: self.ice.server_reflexive_gathering,
            relay: self.turn.relay_gathering,
        }
    }

    /// The SOFTWARE of the ICE agent's STUN messages, in the form of
    /// [`::ice::agent::agent_config::AgentConfig::software`] (`None`: its default, empty: none);
    /// see [`IceSettings::with_software`].
    pub(crate) fn ice_agent_software(&self) -> Option<String> {
        self.ice
            .software
            .as_ref()
            .map(|software| software.clone().unwrap_or_default())
    }

    /// The SOFTWARE of the server-reflexive Binding requests the engine's gatherer sends (RFC
    /// 8489 section 14.14: a request SHOULD carry it), resolved: the ICE agent's default
    /// ([`::ice::agent::DEFAULT_SOFTWARE`]) unless [`IceSettings::with_software`]
    /// says otherwise, and `None` (no attribute) for `with_software(None)` or an empty text.
    pub(crate) fn srflx_software(&self) -> Option<String> {
        match &self.ice.software {
            None => Some(::ice::agent::DEFAULT_SOFTWARE.to_owned()),
            Some(Some(software)) if !software.is_empty() => Some(software.clone()),
            Some(_) => None,
        }
    }

    /// The SOFTWARE of the requests of the TURN clients the engine runs, in the form of
    /// [`::turn::client::ClientConfig::software`] (empty: none); see
    /// [`IceSettings::with_software`].
    pub(crate) fn turn_software(&self) -> String {
        match &self.ice.software {
            None => ::turn::client::DEFAULT_SOFTWARE.to_owned(),
            Some(software) => software.clone().unwrap_or_default(),
        }
    }

    /// Whether an ICE restart discards the local candidates gathered by the previous generation.
    pub fn discard_local_candidates_during_ice_restart(&self) -> bool {
        self.ice.discard_local_candidates_during_ice_restart
    }

    /// The ICE credentials configured on this engine.
    ///
    /// Both empty (the default) means every peer connection generates fresh random
    /// credentials when its ICE agent is created.
    pub fn ice_credentials(&self) -> (&str, &str) {
        self.ice.credentials()
    }

    /// Set ICE credentials on this engine.
    #[doc(hidden)]
    pub fn set_ice_credentials(&mut self, username_fragment: String, password: String) {
        self.ice.username_fragment = username_fragment;
        self.ice.password = password;
    }
}

/// Every setting at the default of [`BehaviourProfile::default()`]: the RFC defaults, or
/// Chrome's with the `chrome-defaults` cargo feature (see [`BehaviourProfile`]).
impl Default for SettingEngine {
    fn default() -> Self {
        SettingEngineBuilder(Self::rfc_base())
            .with_behaviour_profile(BehaviourProfile::default())
            .build()
    }
}

/// Fluent builder for [`SettingEngine`].
///
/// Mirrors [`RTCConfigurationBuilder`](crate::peer_connection::configuration::RTCConfigurationBuilder),
/// so a peer connection is configured in one style throughout. Protocol-specific settings are
/// grouped into nine sub-configurations, each configurable either via a closure (preserving any
/// [`BehaviourProfile`] overlay already applied) or wholesale via `with_<group>`.
///
/// [`build`](Self::build) is infallible: every setting is either always valid or normalised on
/// the way in, so there is no failure mode to report.
#[derive(Default)]
pub struct SettingEngineBuilder(SettingEngine);

impl SettingEngineBuilder {
    /// A builder with every setting at its default: that of [`BehaviourProfile::default()`],
    /// the RFC defaults unless the `chrome-defaults` cargo feature is on in the build.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets every setting a [`BehaviourProfile`] governs to the profile's value, as the table
    /// `docs/behaviour-profiles.md` lists them; settings the profile does not govern keep
    /// theirs. A setting changed after this call keeps the value it is given.
    ///
    /// The same profile goes to [`MediaEngine::for_profile`](crate::peer_connection::configuration::media_engine::MediaEngine::for_profile),
    /// from which
    /// [`register_default_interceptors`](crate::peer_connection::configuration::interceptor_registry::register_default_interceptors)
    /// takes it, so that the whole peer connection follows one profile.
    ///
    /// ```
    /// use rtci::peer_connection::configuration::BehaviourProfile;
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .with_behaviour_profile(BehaviourProfile::Chrome)
    ///     .build();
    /// assert_eq!(setting_engine.behaviour_profile(), BehaviourProfile::Chrome);
    /// ```
    pub fn with_behaviour_profile(self, profile: BehaviourProfile) -> Self {
        let mut builder =
            crate::peer_connection::configuration::behaviour_profile::apply_to_setting_engine(
                self, profile,
            );
        builder.0.behaviour_profile = profile;
        builder
    }

    /// Selects the cryptographic provider used by peer connections built with this setting engine.
    ///
    /// The provider is resolved once at peer-connection construction and shared with ICE, DTLS,
    /// SRTP, certificate, and fingerprint operations. Different peer connections may select
    /// different providers in the same process.
    pub fn with_crypto_provider(mut self, provider: Arc<dyn RTCCryptoProvider>) -> Self {
        self.0.crypto_provider = Some(provider);
        self
    }

    /// The wall-clock time the peer connection pairs with the instant it is built at, for the
    /// wall-clock values it writes itself: the `o=` session version of its descriptions (RFC
    /// 8866 section 5.2: "it is RECOMMENDED that a timestamp be used", seconds since 1900),
    /// the timestamps of its receivers' synchronization and contributing sources, and the NTP
    /// times of the RTCP session the peer connection installs when its interceptor registry
    /// has none.
    ///
    /// Without it the system clock is read: once when the peer connection is built (for the
    /// session version), at the first packet received (for the source timestamps), and the
    /// RTCP session takes the process-wide anchor
    /// ([`SystemInstant::shared`](shared::time::SystemInstant::shared)). Give one
    /// for a run under virtual time that is the same every time; with a seeded crypto provider
    /// ([`with_crypto_provider`](Self::with_crypto_provider), whose `random()` gives the
    /// `o=` session id) the `o=` line is then the same in every run.
    pub fn with_wall_clock(mut self, wall_clock: shared::time::SystemInstant) -> Self {
        self.0.wall_clock = Some(wall_clock);
        self
    }

    /// W3C webrtc-pc 4.4.1.1 `[[DocumentOrigin]]`: the origin of the document the peer
    /// connection belongs to, for an embedder that has one (a script runtime). The constructor
    /// then refuses, with `InvalidAccessError`, a certificate whose `[[Origin]]`
    /// ([`RTCCertificate::origin`](crate::peer_connection::certificate::RTCCertificate::origin))
    /// is another origin: "If certificate.\[\[Origin\]\] is not same origin with
    /// connection.\[\[DocumentOrigin\]\], throw an InvalidAccessError". Origins are compared as
    /// the strings given (their serializations). `None` (the default): the connection has no
    /// origin and takes any certificate.
    pub fn with_document_origin(mut self, origin: impl Into<String>) -> Self {
        self.0.document_origin = Some(origin.into());
        self
    }

    /// Configures ICE settings by transforming the current [`IceSettings`] (preserving any
    /// [`BehaviourProfile`] overlay already applied).
    pub fn ice(mut self, f: impl FnOnce(IceSettings) -> IceSettings) -> Self {
        self.0.ice = f(self.0.ice);
        self
    }

    /// Replaces the entire ICE configuration with `ice`.
    pub fn with_ice(mut self, ice: IceSettings) -> Self {
        self.0.ice = ice;
        self
    }

    /// Configures mDNS settings by transforming the current [`MdnsSettings`] (preserving any
    /// [`BehaviourProfile`] overlay already applied).
    pub fn mdns(mut self, f: impl FnOnce(MdnsSettings) -> MdnsSettings) -> Self {
        self.0.mdns = f(self.0.mdns);
        self
    }

    /// Replaces the entire mDNS configuration with `mdns`.
    pub fn with_mdns(mut self, mdns: MdnsSettings) -> Self {
        self.0.mdns = mdns;
        self
    }

    /// Configures TURN settings by transforming the current [`TurnSettings`] (preserving any
    /// [`BehaviourProfile`] overlay already applied).
    pub fn turn(mut self, f: impl FnOnce(TurnSettings) -> TurnSettings) -> Self {
        self.0.turn = f(self.0.turn);
        self
    }

    /// Replaces the entire TURN configuration with `turn`.
    pub fn with_turn(mut self, turn: TurnSettings) -> Self {
        self.0.turn = turn;
        self
    }

    /// Configures DTLS settings by transforming the current [`DtlsSettings`] (preserving any
    /// [`BehaviourProfile`] overlay already applied).
    pub fn dtls(mut self, f: impl FnOnce(DtlsSettings) -> DtlsSettings) -> Self {
        self.0.dtls = f(self.0.dtls);
        self
    }

    /// Replaces the entire DTLS configuration with `dtls`.
    pub fn with_dtls(mut self, dtls: DtlsSettings) -> Self {
        self.0.dtls = dtls;
        self
    }

    /// Configures SRTP/SRTCP settings by transforming the current [`SrtpSettings`] (preserving
    /// any [`BehaviourProfile`] overlay already applied).
    pub fn srtp(mut self, f: impl FnOnce(SrtpSettings) -> SrtpSettings) -> Self {
        self.0.srtp = f(self.0.srtp);
        self
    }

    /// Replaces the entire SRTP/SRTCP configuration with `srtp`.
    pub fn with_srtp(mut self, srtp: SrtpSettings) -> Self {
        self.0.srtp = srtp;
        self
    }

    /// Configures SCTP and DataChannel settings by transforming the current [`SctpSettings`]
    /// (preserving any [`BehaviourProfile`] overlay already applied).
    pub fn sctp(mut self, f: impl FnOnce(SctpSettings) -> SctpSettings) -> Self {
        self.0.sctp = f(self.0.sctp);
        self
    }

    /// Replaces the entire SCTP and DataChannel configuration with `sctp`.
    pub fn with_sctp(mut self, sctp: SctpSettings) -> Self {
        self.0.sctp = sctp;
        self
    }

    /// Configures SDP offer/answer and JSEP settings by transforming the current [`SdpSettings`]
    /// (preserving any [`BehaviourProfile`] overlay already applied).
    pub fn sdp(mut self, f: impl FnOnce(SdpSettings) -> SdpSettings) -> Self {
        self.0.sdp = f(self.0.sdp);
        self
    }

    /// Replaces the entire SDP configuration with `sdp`.
    pub fn with_sdp(mut self, sdp: SdpSettings) -> Self {
        self.0.sdp = sdp;
        self
    }

    /// Configures RTP/RTCP media pipeline settings by transforming the current [`MediaSettings`]
    /// (preserving any [`BehaviourProfile`] overlay already applied).
    pub fn media(mut self, f: impl FnOnce(MediaSettings) -> MediaSettings) -> Self {
        self.0.media = f(self.0.media);
        self
    }

    /// Replaces the entire media pipeline configuration with `media`.
    pub fn with_media(mut self, media: MediaSettings) -> Self {
        self.0.media = media;
        self
    }

    /// Configures congestion control, ECN, and DSCP settings by transforming the current
    /// [`CongestionSettings`] (preserving any [`BehaviourProfile`] overlay already applied).
    pub fn congestion(mut self, f: impl FnOnce(CongestionSettings) -> CongestionSettings) -> Self {
        self.0.congestion = f(self.0.congestion);
        self
    }

    /// Replaces the entire congestion control and QoS configuration with `congestion`.
    pub fn with_congestion(mut self, congestion: CongestionSettings) -> Self {
        self.0.congestion = congestion;
        self
    }

    /// Locks the peer connection's DTLS, SRTP, SDP certificate fingerprints, auto-generated
    /// certificates, and TURN-over-TLS/DTLS to the NSA CNSA 2.0 compliance profile
    /// ([`Cnsa20Policy`]).
    ///
    /// Orthogonal to [`BehaviourProfile`]: may be applied on top of any profile and enforces
    /// strict downgrade refusal against DTLS 1.2, non-`SecP384r1MLKEM1024` key exchange,
    /// AES-128 DTLS/SRTP suites, `sha-256`/`sha-1` SDP fingerprints, and non-approved peer
    /// authentication keys. Requires `crypto-aws-lc-rs` (or `crypto-aws-lc-fips`).
    pub fn with_cnsa_2_0(mut self, policy: Cnsa20Policy) -> Self {
        self.0.dtls = self.0.dtls.with_cnsa_2_0(policy);
        self.0.srtp = self.0.srtp.with_cnsa_2_0();
        self
    }

    /// Finalises the settings.
    pub fn build(self) -> SettingEngine {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::ice::mdns::MulticastDnsMode;

    // Regression guard for the Safari mDNS interop fix. Safari (and Chrome)
    // emit only mDNS "<uuid>.local" host candidates by default; a default
    // SettingEngine must accept and resolve them (QueryOnly), not silently
    // discard them (Disabled).
    #[test]
    fn test_default_multicast_dns_mode_is_query_only() {
        assert_eq!(MdnsSettings::default().mode(), MulticastDnsMode::QueryOnly);
        assert_eq!(
            SettingEngine::default().mdns().mode(),
            MulticastDnsMode::QueryOnly
        );
    }

    #[test]
    fn test_turn_reallocation_delay() {
        assert_eq!(
            SettingEngine::default().turn_reallocation_delay(),
            Duration::ZERO
        );
        let delay = Duration::from_secs(2);
        let setting_engine = SettingEngineBuilder::new()
            .turn(|t| t.with_reallocation_delay(delay))
            .build();
        assert_eq!(setting_engine.turn_reallocation_delay(), delay);
    }

    #[test]
    fn test_turn_allocation_refresh_interval_cap() {
        assert_eq!(
            SettingEngine::default().turn_allocation_refresh_interval_cap(),
            None
        );

        let cap = Duration::from_secs(30);
        let setting_engine = SettingEngineBuilder::new()
            .turn(|t| t.with_allocation_refresh_interval_cap(cap))
            .build();

        assert_eq!(
            setting_engine.turn_allocation_refresh_interval_cap(),
            Some(cap)
        );
    }

    #[test]
    fn test_ice_credentials_roundtrip() {
        let setting_engine = SettingEngine::default();
        assert_eq!(setting_engine.ice_credentials(), ("", ""));

        let setting_engine = SettingEngineBuilder::new()
            .ice(|ice| ice.with_credentials("ufrag".to_owned(), "password".to_owned()))
            .build();
        assert_eq!(setting_engine.ice_credentials(), ("ufrag", "password"));

        let mut setting_engine = SettingEngine::default();
        setting_engine.set_ice_credentials("other_ufrag".to_owned(), "other_password".to_owned());
        assert_eq!(
            setting_engine.ice_credentials(),
            ("other_ufrag", "other_password")
        );
    }

    #[test]
    fn test_standalone_subconfig_and_builder_entry_point() {
        let ice = IceSettings::new().with_lite(true);
        let turn = TurnSettings::new().with_reallocation_delay(Duration::from_secs(3));
        let engine = SettingEngine::builder()
            .with_ice(ice)
            .with_turn(turn)
            .build();
        assert!(engine.ice().lite);
        assert_eq!(engine.turn().reallocation_delay(), Duration::from_secs(3));
    }
}
