//! ICE transport, candidate gathering, timeout, and TCP stream settings.

use std::sync::Arc;
use std::time::Duration;

use ice::agent::remote_policy::{IceAddressPolicy, RemoteAddressFilter};
use ice::network_type::NetworkType;
use ice::{ConsentResponseWait, FailedNomination, NominationAcceptance, UnauthenticatedRequests};

use crate::peer_connection::srflx::ReflexiveGathering;
use crate::peer_connection::transport::ice::candidate_type::RTCIceCandidateType;

/// ICE connection, candidate gathering, timeout, pacing, and TCP stream settings.
///
/// Construct via [`SettingEngineBuilder::ice`](super::SettingEngineBuilder::ice) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`IceSettings::new`] and pass to
/// [`SettingEngineBuilder::with_ice`](super::SettingEngineBuilder::with_ice).
#[derive(Clone)]
pub struct IceSettings {
    // Timeouts & acceptance waits
    pub(crate) disconnected_timeout: Option<Duration>,
    pub(crate) failed_timeout: Option<Duration>,
    pub(crate) keepalive_interval: Option<Duration>,
    pub(crate) check_interval: Option<Duration>,
    pub(crate) max_binding_requests: Option<u16>,
    pub(crate) host_acceptance_min_wait: Option<Duration>,
    pub(crate) srflx_acceptance_min_wait: Option<Duration>,
    pub(crate) prflx_acceptance_min_wait: Option<Duration>,
    pub(crate) relay_acceptance_min_wait: Option<Duration>,

    // Candidate gathering, filtering & credentials
    pub(crate) lite: bool,
    pub(crate) candidate_pair_proposals: bool,
    pub(crate) network_types: Vec<NetworkType>,
    pub(crate) nat_1to1_ips: Vec<String>,
    pub(crate) nat_1to1_ip_candidate_type: RTCIceCandidateType,
    pub(crate) username_fragment: String,
    pub(crate) password: String,
    pub(crate) discard_local_candidates_during_ice_restart: bool,
    pub(crate) allow_loopback_remote_candidates: bool,
    pub(crate) allow_link_local_remote_candidates: bool,
    pub(crate) remote_address_filter: Option<RemoteAddressFilter>,
    pub(crate) address_policy: IceAddressPolicy,
    pub(crate) gathering_before_local_description: bool,
    pub(crate) unique_transport_credentials: bool,
    pub(crate) nominated_candidates_only: bool,

    // ICE agent behaviour
    pub(crate) tie_breaker: Option<u64>,
    pub(crate) new_tie_breaker_on_restart: bool,
    pub(crate) nomination_acceptance: NominationAcceptance,
    pub(crate) failed_nomination: FailedNomination,
    pub(crate) failed_without_end_of_candidates: bool,
    pub(crate) lite_keeps_unselected_candidates: bool,
    pub(crate) pacing: Option<Duration>,
    pub(crate) pacing_group: Option<Arc<ice::PacingGroup>>,
    pub(crate) nominate_on_consent_checks: bool,
    pub(crate) consent_response_wait: ConsentResponseWait,
    pub(crate) unauthenticated_requests: UnauthenticatedRequests,
    pub(crate) data_from_selected_pair_only: bool,
    pub(crate) send_data_before_nomination: bool,
    pub(crate) pair_before_conveyed: bool,
    pub(crate) software: Option<Option<String>>,
    pub(crate) stun_server_error_resends: u32,

    // Engine-managed ICE-TCP & srflx gathering
    pub(crate) tcp_candidates: bool,
    pub(crate) tcp_simultaneous_open: bool,
    pub(crate) tcp_close_unused_connections: bool,
    pub(crate) stream_limits: shared::stream::StreamConfig,
    pub(crate) server_reflexive_gathering: ReflexiveGathering,
}

impl Default for IceSettings {
    fn default() -> Self {
        Self {
            disconnected_timeout: None,
            failed_timeout: None,
            keepalive_interval: None,
            check_interval: None,
            max_binding_requests: None,
            host_acceptance_min_wait: None,
            srflx_acceptance_min_wait: None,
            prflx_acceptance_min_wait: None,
            relay_acceptance_min_wait: None,
            lite: false,
            candidate_pair_proposals: false,
            network_types: Vec::new(),
            nat_1to1_ips: Vec::new(),
            nat_1to1_ip_candidate_type: RTCIceCandidateType::default(),
            username_fragment: String::new(),
            password: String::new(),
            discard_local_candidates_during_ice_restart: false,
            allow_loopback_remote_candidates: false,
            allow_link_local_remote_candidates: false,
            remote_address_filter: None,
            address_policy: IceAddressPolicy::default(),
            gathering_before_local_description: false,
            unique_transport_credentials: false,
            nominated_candidates_only: false,
            tie_breaker: None,
            new_tie_breaker_on_restart: false,
            nomination_acceptance: NominationAcceptance::default(),
            failed_nomination: FailedNomination::default(),
            failed_without_end_of_candidates: false,
            lite_keeps_unselected_candidates: false,
            pacing: None,
            pacing_group: None,
            nominate_on_consent_checks: false,
            consent_response_wait: ConsentResponseWait::default(),
            unauthenticated_requests: UnauthenticatedRequests::default(),
            data_from_selected_pair_only: false,
            // RFC 8445 Section 12.1's MAY, taken: data before nomination.
            send_data_before_nomination: true,
            pair_before_conveyed: false,
            software: None,
            stun_server_error_resends: stun::timer::DEFAULT_SERVER_ERROR_RESENDS,
            tcp_candidates: true,
            tcp_simultaneous_open: true,
            tcp_close_unused_connections: true,
            stream_limits: shared::stream::StreamConfig::default(),
            server_reflexive_gathering: ReflexiveGathering::Engine,
        }
    }
}

impl IceSettings {
    /// Creates ICE settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an ICE restart discards the local candidates gathered by the previous generation.
    pub fn discard_local_candidates_during_ice_restart(&self) -> bool {
        self.discard_local_candidates_during_ice_restart
    }

    /// The static ICE credentials `(username_fragment, password)` configured on this engine.
    pub fn credentials(&self) -> (&str, &str) {
        (self.username_fragment.as_str(), self.password.as_str())
    }

    /// How many times a request to a STUN or TURN server that is answered with a server error
    /// (500 to 599) is sent again before the error counts (RFC 8489 section 6.3.4: the client
    /// "MAY resend the request; clients that do so MUST limit the number of times they do
    /// this. Unless a specific error code specifies a different value, the number of
    /// retransmissions SHOULD be limited to 4"). The default is 4; `0` takes the first
    /// server error as the answer.
    ///
    /// It governs the engine's server-reflexive gathering (each Binding request) and its TURN
    /// clients (Allocate, Refresh, CreatePermission, ChannelBind, Connect: see
    /// `rtci_turn::client::Client::set_server_error_resends`; a 508 (Insufficient Capacity)
    /// is never resent, RFC 8656 section 7.4). A resend is a new transaction under a new
    /// transaction id and waits after the error as long as the retransmission of the same
    /// number would: RTO, 2 RTO, 4 RTO, 8 RTO (7.5 s in all at the default 500 ms). The
    /// application sees the error (an `icecandidateerror` with the server's code, the
    /// TURN link moving to its next server address) only once the resends are used up.
    /// Connectivity checks are not resent this way: an error response to one fails its pair
    /// (RFC 8445 section 7.2.5.2.4).
    pub fn with_stun_server_error_resends(mut self, resends: u32) -> Self {
        self.stun_server_error_resends = resends;
        self
    }

    /// Whether the engine sends its STUN requests to the configuration's STUN servers before
    /// the first local description, as soon as the application adds a host candidate. Off by
    /// default.
    ///
    /// RFC 9429 section 4.1.1: pre-gathering "MUST only occur upon application request, and
    /// therefore the default candidate pool size MUST be zero"; section 3.5.4 has gathering
    /// begin with `set_local_description` otherwise. So by default, with an ICE candidate pool
    /// size of zero, a host candidate added before the first local description gets its
    /// server-reflexive probes from `set_local_description` on, and no TURN allocation either
    /// (the pool, `RTCConfigurationBuilder::with_ice_candidate_pool_size`, is the request that
    /// starts both earlier). On, the probes start when the host candidate is added, as before
    /// rtci 0.5 (TURN still waits); the candidates found are held until the description all
    /// the same (W3C webrtc-pc 5.6, `[[EarlyCandidates]]`). libwebrtc gathers nothing before
    /// `SetLocalDescription` without a pool either (`pc/sdp_offer_answer.cc`: gathering starts
    /// from `SdpOfferAnswerHandler::DoSetLocalDescription`, which calls `MaybeStartGathering`).
    pub fn with_gathering_before_local_description(mut self, on: bool) -> Self {
        self.gathering_before_local_description = on;
        self
    }

    /// Configures ICE timeout behavior for connection health monitoring.
    ///
    /// These timeouts control when ICE transitions between connection states
    /// and when keepalive packets are sent. Adjust these for different network
    /// conditions:
    /// - Increase for unstable networks (mobile, satellite)
    /// - Decrease for low-latency applications
    ///
    /// # Parameters
    ///
    /// * `disconnected_timeout` - Duration without activity before considered disconnected (default: 5s)
    /// * `failed_timeout` - Duration after disconnected before considered failed (default: 25s)
    /// * `keep_alive_interval` - How often to send keepalives when idle (default: 2s)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use std::time::Duration;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Conservative settings for mobile networks
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_timeouts(
    ///         Some(Duration::from_secs(10)),  // Longer before disconnected
    ///         Some(Duration::from_secs(40)),  // Longer before failed
    ///         Some(Duration::from_secs(5)),   // Less frequent keepalives
    ///     ))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8445 §16 - Timers](https://datatracker.ietf.org/doc/html/rfc8445#section-16)
    pub fn with_timeouts(
        mut self,
        disconnected_timeout: Option<Duration>,
        failed_timeout: Option<Duration>,
        keep_alive_interval: Option<Duration>,
    ) -> Self {
        self.disconnected_timeout = disconnected_timeout;
        self.failed_timeout = failed_timeout;
        self.keepalive_interval = keep_alive_interval;
        self
    }

    /// Configures ICE connection attempt behavior, including number of connection attempts
    /// per candidate, and the amount of time between connection attempts.
    ///
    /// The default settings configure ICE to attempt to connect a candidate for up to 1.4 seconds.
    ///
    /// # Parameters
    ///
    /// * `check_interval` - The delay between each connection attempt (default: 200 ms)
    /// * `max_binding_requests` - Maximum number of connection attempts per candidate (default: 7)
    pub fn with_connection_attempts(
        mut self,
        check_interval: Option<Duration>,
        max_binding_requests: Option<u16>,
    ) -> Self {
        self.check_interval = check_interval;
        self.max_binding_requests = max_binding_requests;
        self
    }

    /// Sets minimum wait time before accepting host candidates.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration, or `None` for immediate acceptance
    pub fn with_host_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.host_acceptance_min_wait = t;
        self
    }

    /// Sets minimum wait time before accepting server reflexive candidates.
    ///
    /// Server reflexive candidates are discovered through STUN servers.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration, or `None` for immediate acceptance
    pub fn with_srflx_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.srflx_acceptance_min_wait = t;
        self
    }

    /// Sets minimum wait time before accepting peer reflexive candidates.
    ///
    /// Peer reflexive candidates are discovered during connectivity checks.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration, or `None` for immediate acceptance
    pub fn with_prflx_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.prflx_acceptance_min_wait = t;
        self
    }

    /// Sets minimum wait time before accepting relay candidates.
    ///
    /// Relay candidates are provided by TURN servers.
    ///
    /// # Parameters
    ///
    /// * `t` - Minimum wait duration, or `None` for immediate acceptance
    pub fn with_relay_acceptance_min_wait(mut self, t: Option<Duration>) -> Self {
        self.relay_acceptance_min_wait = t;
        self
    }

    /// webrtc-extensions 7 `icecandidatepairnominate`, cancelable: with `true`, the
    /// controlling agent proposes the pair it picked to nominate
    /// (`RTCPeerConnectionEvent::OnIceCandidatePairNominate`) and nominates it only when the
    /// application accepts (`RTCPeerConnection::resolve_candidate_pair_nomination`); a
    /// declined pair is not nominated and checks go on. Off by default (an event nobody
    /// cancels).
    pub fn with_candidate_pair_proposals(mut self, proposals: bool) -> Self {
        self.candidate_pair_proposals = proposals;
        self
    }

    /// Configures ICE Lite mode.
    ///
    /// In ICE Lite mode, the agent only responds to connectivity checks
    /// but does not initiate them. This is typically used by servers that
    /// have public IP addresses and don't need full ICE functionality.
    ///
    /// # Parameters
    ///
    /// * `lite` - `true` to enable ICE Lite, `false` for full ICE
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Enable ICE Lite for a publicly accessible server
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_lite(true))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8445 §2.7 - Lite Implementation](https://datatracker.ietf.org/doc/html/rfc8445#section-2.7)
    pub fn with_lite(mut self, lite: bool) -> Self {
        self.lite = lite;
        self
    }

    /// Restricts candidate gathering to specific network types.
    ///
    /// This reduces the number of candidates gathered, which can speed up
    /// connection establishment and reduce SDP size. Useful when you know
    /// certain network types won't work in your deployment.
    ///
    /// # Parameters
    ///
    /// * `candidate_types` - List of allowed network types (e.g., UDP4, UDP6, TCP4)
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use ice::network_type::NetworkType;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Only use IPv4 UDP (most common case)
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_network_types(vec![NetworkType::Udp4]))
    ///     .build();
    ///
    /// // Or allow both IPv4 and IPv6 UDP
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_network_types(vec![NetworkType::Udp4, NetworkType::Udp6]))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_network_types(mut self, candidate_types: Vec<NetworkType>) -> Self {
        self.network_types = candidate_types;
        self
    }

    /// Configures 1:1 NAT IP mapping for cloud deployments.
    ///
    /// This is essential for WebRTC servers running on cloud instances (e.g., AWS EC2)
    /// that have a private IP address but are accessible via a public IP through 1:1 NAT.
    ///
    /// # Parameters
    ///
    /// * `ips` - List of external/public IP addresses
    /// * `candidate_type` - How to advertise the public IPs:
    ///   - `RTCIceCandidateType::Host`: Replace private IP with public IP (mDNS disabled)
    ///   - `RTCIceCandidateType::Srflx`: Add public IP as server reflexive candidate
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use rtci::peer_connection::transport::RTCIceCandidateType;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // AWS EC2: Private IP 10.0.1.5, Elastic IP 54.123.45.67
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_nat_1to1_ips(
    ///         vec!["54.123.45.67".to_string()],
    ///         RTCIceCandidateType::Host,
    ///     ))
    ///     .build();
    ///
    /// // Or use Srflx to keep private IP available
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_nat_1to1_ips(
    ///         vec!["54.123.45.67".to_string()],
    ///         RTCIceCandidateType::Srflx,
    ///     ))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note
    ///
    /// - With `Host` type, the private IP is not advertised to the peer
    /// - With `Srflx` type, both private and public IPs are available
    /// - Cannot use STUN servers when using `Srflx` type
    /// - Cannot use with mDNS when using `Host` type
    ///
    /// # How it applies
    ///
    /// The sans-I/O engine gathers no candidates: the mapping is applied to the host
    /// candidates the application adds with `add_local_candidate`. With `Host` a mapped host
    /// candidate is announced on the public address (it stays bound to the local one); with
    /// `Srflx` a server-reflexive candidate on the public address is announced beside it. Each
    /// entry is `"<public ip>"` or `"<public ip>/<local ip>"`. An invalid list, `Host` with
    /// mDNS `QueryAndGather`, or a type the candidate policy excludes fails peer connection
    /// creation.
    pub fn with_nat_1to1_ips(
        mut self,
        ips: Vec<String>,
        candidate_type: RTCIceCandidateType,
    ) -> Self {
        self.nat_1to1_ips = ips;
        self.nat_1to1_ip_candidate_type = candidate_type;
        self
    }

    /// Sets static ICE credentials for reproducible sessions.
    ///
    /// By default, ICE generates random credentials (ufrag/password) for each
    /// session. Setting static credentials allows for signalless WebRTC or
    /// reproducible testing environments.
    ///
    /// # Parameters
    ///
    /// * `username_fragment` - ICE username fragment (ufrag)
    /// * `password` - ICE password
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Set static credentials for reproducible testing
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_credentials(
    ///         "test_ufrag".to_string(),
    ///         "test_password".to_string(),
    ///     ))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Security Note
    ///
    /// Only use static credentials in controlled environments. Random credentials
    /// provide better security for production deployments.
    pub fn with_credentials(mut self, username_fragment: String, password: String) -> Self {
        self.username_fragment = username_fragment;
        self.password = password;
        self
    }

    /// Discards previously gathered local candidates when an ICE restart is applied.
    ///
    /// By default the restarted generation keeps its local candidates, which avoids re-gathering
    /// addresses that are usually still valid. [RFC 8445 §9] describes a restart as flushing all
    /// state except the roles and gathering anew, so keeping them is an optimisation rather than
    /// the specified behaviour — it is sound only while the underlying sockets outlive the
    /// restart.
    ///
    /// Set this when they do not. If the transport rebinds its sockets as part of recovery — for
    /// example an application that replaces its UDP sockets after the platform invalidated them —
    /// the retained candidates name addresses nothing is bound to any more. Connectivity checks
    /// are then written for a local address with no socket behind it and silently go nowhere, so
    /// the restarted generation exchanges credentials successfully and never leaves `Checking`.
    ///
    /// Only the previous generation's candidates are discarded. Those added while the restart
    /// is staged (an answerer's between `set_remote_description` of the restart offer and
    /// `set_local_description` of its answer, an offerer's between `create_offer` and its
    /// `set_local_description`) are the new generation's: the restart keeps them and the
    /// answer lists them (see [`RTCPeerConnection::add_local_candidate`](crate::peer_connection::RTCPeerConnection::add_local_candidate)).
    ///
    /// # Parameters
    ///
    /// * `discard` - `true` to drop local candidates on restart, `false` (default) to keep them
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// // Pairs with a transport that rebinds its sockets during ICE restart.
    /// let setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_discard_local_candidates_during_ice_restart(true))
    ///     .build();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # See Also
    ///
    /// - [RFC 8445 §9 - ICE Restarts](https://datatracker.ietf.org/doc/html/rfc8445#section-9)
    ///
    /// [RFC 8445 §9]: https://datatracker.ietf.org/doc/html/rfc8445#section-9
    pub fn with_discard_local_candidates_during_ice_restart(mut self, discard: bool) -> Self {
        self.discard_local_candidates_during_ice_restart = discard;
        self
    }

    /// Allows connectivity checks to loopback and / or link-local remote addresses.
    ///
    /// Remote candidates are chosen by the peer. By default a loopback remote candidate
    /// (`127.0.0.0/8`, `::1`) is paired only with a loopback local candidate, and a link-local
    /// one (`169.254.0.0/16`, `fe80::/10`, which includes cloud metadata services) only with a
    /// link-local local candidate, so a remote peer cannot make this host send checks to its
    /// own services or its link's metadata address. Candidates that are never a unicast
    /// destination (unspecified, multicast, broadcast, port 0) are dropped regardless
    /// ([RFC 8445 §5.1.1.1]).
    ///
    /// [RFC 8445 §5.1.1.1]: https://datatracker.ietf.org/doc/html/rfc8445#section-5.1.1.1
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// // Pair loopback remote candidates with any local candidate; keep link-local ones scoped.
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_remote_candidate_scopes(true, false))
    ///     .build();
    /// ```
    pub fn with_remote_candidate_scopes(mut self, loopback: bool, link_local: bool) -> Self {
        self.allow_loopback_remote_candidates = loopback;
        self.allow_link_local_remote_candidates = link_local;
        self
    }

    /// Fixes the ICE tiebreaker (RFC 8445 section 5.2), which is random otherwise. It decides
    /// who keeps the controlling role when both agents claim it (section 7.3.1.1): the larger
    /// one. For reproducible sessions and tests.
    pub fn with_tie_breaker(mut self, tie_breaker: u64) -> Self {
        self.tie_breaker = Some(tie_breaker);
        self
    }

    /// Draws a new ICE tiebreaker at every ICE restart (RFC 8445 section 16.1: "The agent MAY
    /// change the number when an ICE restart occurs"). Off by default: the tiebreaker stays
    /// for the peer connection's life, as in libwebrtc. A restart that is rolled back
    /// (RFC 9429 section 5.7) gives back the tiebreaker it replaced.
    pub fn with_new_tie_breaker_on_restart(mut self, new_tie_breaker: bool) -> Self {
        self.new_tie_breaker_on_restart = new_tie_breaker;
        self
    }

    /// Which pair a controlled ICE agent uses when the controlling agent nominates more than
    /// one.
    ///
    /// The default, [`NominationAcceptance::HighestPriority`], is RFC 8445 section 8.1.1: the
    /// nominated pair with the highest priority (a nominated pair of lower priority takes over
    /// when consent is lost on the selected one). [`NominationAcceptance::Latest`] is
    /// libwebrtc's rule: the latest nomination wins (with its `NOMINATION` attribute, the
    /// highest value), whatever the pair's priority; the session then follows a browser that
    /// moves to another pair and stops answering on the one it left.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use rtci::ice::NominationAcceptance;
    ///
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_nomination_acceptance(NominationAcceptance::Latest))
    ///     .build();
    /// ```
    pub fn with_nomination_acceptance(mut self, acceptance: NominationAcceptance) -> Self {
        self.nomination_acceptance = acceptance;
        self
    }

    /// What the controlling ICE agent does when its nomination fails (RFC 8445 section
    /// 7.2.5.2: the transaction times out after `Rc` requests, 39.5 s at an RTO of 500 ms, or
    /// is answered with an error or from another address).
    ///
    /// The default, [`FailedNomination::FailChecklist`], is RFC 8445 section 7.2.5.3.4: the
    /// pair and the checklist fail, and with them the ICE transport. Under heavy loss a whole
    /// transaction's requests or responses can be lost while the peer has accepted the
    /// nomination; the peer then stays connected until its consent expires.
    /// [`FailedNomination::Retry`] keeps the pair (it has received a success response) and
    /// nominates it again while the peer is heard from on it, for up to the consent expiry of
    /// 30 seconds of silence; then the next valid pair is nominated.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use rtci::ice::FailedNomination;
    ///
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_failed_nomination(FailedNomination::Retry))
    ///     .build();
    /// ```
    pub fn with_failed_nomination(mut self, failed_nomination: FailedNomination) -> Self {
        self.failed_nomination = failed_nomination;
        self
    }

    /// Whether an ICE transport whose checks have failed, or whose consent has expired, is
    /// "failed" without the indications W3C webrtc-pc 5.6.4 makes "failed" wait for, once the
    /// PAC timer (RFC 8863) has expired. `false` by default.
    ///
    /// The default is W3C webrtc-pc 5.6.4: "failed" is a transport that "has finished
    /// gathering, received an indication that there are no more remote candidates, finished
    /// checking all candidate pairs, and all pairs have either failed connectivity checks or
    /// lost consent"; the indication is an end-of-candidates candidate
    /// (`add_remote_candidate` with an empty `candidate`), `a=end-of-candidates` in the remote
    /// description, or a remote description without `a=ice-options:trickle`, and gathering
    /// is finished when the application has added its end-of-candidates local candidate.
    /// Without them the transport is "disconnected" ("it is still gathering and/or waiting
    /// for additional remote candidates") and becomes "failed" as soon as they are in, or
    /// "checking" when a new candidate comes; `restart_ice` starts it over. An application
    /// that never relays the peer's end-of-candidates sees "disconnected", never "failed".
    ///
    /// `true` is libwebrtc's behaviour (the `Chrome` behaviour profile, row
    /// `ice.failed-without-end-of-candidates`) and the end-of-candidates fallback RFC 8863
    /// section 5 allows ("ICE agents MAY use the PAC timer to also serve as an
    /// end-of-candidates fallback"): once the PAC timer has expired (39.5 s after the checks
    /// began, with the defaults) the transport fails by the checking timeout
    /// (`with_ice_timeouts`), a failed nomination or consent expiry without them.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_failed_without_end_of_candidates(true))
    ///     .build();
    /// ```
    pub fn with_failed_without_end_of_candidates(mut self, enabled: bool) -> Self {
        self.failed_without_end_of_candidates = enabled;
        self
    }

    /// A lite agent ([`with_lite`](Self::with_lite)) keeps answering on its local candidates
    /// that did not become the selected pair's (`true`).
    ///
    /// Off by default: three seconds after its selection (ICE Completed for a lite agent, RFC
    /// 8445 section 8.2) a lite agent frees them, as section 8.3.2 allows ("A lite
    /// implementation can free candidates that did not become selected candidates as soon as
    /// ICE processing has reached the Completed state"): their pairs go, checks and data that
    /// reach them are dropped unanswered, and no later description lists them; an ICE restart
    /// takes them back. The three seconds are section 8.3.1's, for a peer whose selection may
    /// still move. A full agent is not affected.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_lite(true))
    ///     .ice(|s| s.with_lite_keeps_unselected_candidates(true))
    ///     .build();
    /// ```
    pub fn with_lite_keeps_unselected_candidates(mut self, keep: bool) -> Self {
        self.lite_keeps_unselected_candidates = keep;
        self
    }

    /// Ta, the pacing of connectivity checks (RFC 8445 section 14.2), `None` for the default
    /// of 50 ms (never under 5 ms). A value other than the default is proposed to the peer as
    /// `a=ice-pacing` (RFC 8839 section 5.5) in every description, and both agents use the
    /// higher of the two proposals.
    pub fn with_pacing(mut self, ta: Option<Duration>) -> Self {
        self.pacing = ta;
        self
    }

    /// A pacing budget this peer connection's ICE agent shares with others' (RFC 8445 section
    /// 14.2: "all agents together send no more than one transaction per 5 ms"). An application
    /// that runs several peer connections gives each the same [`ice::PacingGroup`]; without one
    /// (the default) each agent paces by its own Ta only.
    pub fn with_pacing_group(mut self, group: Option<std::sync::Arc<ice::PacingGroup>>) -> Self {
        self.pacing_group = group;
        self
    }

    /// Makes the controlling ICE agent's consent checks carry USE-CANDIDATE, as libwebrtc's
    /// do. Off by default: RFC 8445 section 7.1.2 has the attribute sent "in order to nominate
    /// a candidate pair", once (section 8.1.1), and a consent check is a plain Binding request
    /// (RFC 7675 section 5.1). Without it the agent repeats its nomination only when the peer
    /// shows it lost it (a role conflict after the nomination).
    pub fn with_nomination_on_consent_checks(mut self, enabled: bool) -> Self {
        self.nominate_on_consent_checks = enabled;
        self
    }

    /// How long an ICE consent request (RFC 7675) waits for its response, that is, how long a
    /// matching, authenticated Binding success response still renews consent.
    ///
    /// The default, [`ConsentResponseWait::Rto`], is RFC 7675 section 5.1: "a time based on
    /// the estimated round-trip time (RTT) [...] with an allowance for variation in network
    /// delay", here `Rm` (16) times the candidate pair's RTO (RFC 8489 section 6.2.1, RFC
    /// 6298), which is 8 seconds at least and grows with the round-trip time the responses
    /// show, and never longer than the consent expiry (30 seconds). A path whose round trip
    /// rises, even from milliseconds to seconds at once, keeps its consent: a response that
    /// takes long is still taken, and makes the next requests wait longer.
    ///
    /// [`ConsentResponseWait::Fixed`] is a fixed wait; libwebrtc's is 60 seconds
    /// (`kConnectionResponseTimeout`), which takes a response whatever the round trip was.
    ///
    /// Either way consent expires 30 seconds after the last response that renewed it.
    ///
    /// ```
    /// use std::time::Duration;
    /// use rtci::ice::ConsentResponseWait;
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_consent_response_wait(ConsentResponseWait::Fixed(Duration::from_secs(60))))
    ///     .build();
    /// ```
    pub fn with_consent_response_wait(mut self, wait: ConsentResponseWait) -> Self {
        self.consent_response_wait = wait;
        self
    }

    /// What a STUN Binding request that fails the ICE short-term credential check gets.
    ///
    /// The default, [`UnauthenticatedRequests::Reject`], is RFC 8489 section 9.1.3: 400 (Bad
    /// Request) without MESSAGE-INTEGRITY or USERNAME, 401 (Unauthenticated) for an unknown
    /// username or a MESSAGE-INTEGRITY that does not match. The responses are rate limited,
    /// never longer than the request, and unsigned. [`UnauthenticatedRequests::Drop`] answers
    /// nothing (what this crate did before).
    pub fn with_unauthenticated_requests(mut self, requests: UnauthenticatedRequests) -> Self {
        self.unauthenticated_requests = requests;
        self
    }

    /// Accepts data (DTLS, SRTP) only from the selected candidate pair's remote address.
    ///
    /// Off by default: RFC 8445 section 12.2 has an agent "prepared to receive data on any of
    /// the candidates provided in the most recent candidate exchange", and data is accepted
    /// from the remote candidate of any valid pair (one a connectivity check of this agent
    /// succeeded on). A peer that sends before it nominates, or from a pair it moved to, is
    /// then heard. Turning this on restores the fork's hardening: everything from another
    /// address is dropped before DTLS sees it.
    pub fn with_data_from_selected_pair_only(mut self, enabled: bool) -> Self {
        self.data_from_selected_pair_only = enabled;
        self
    }

    /// Lets data be sent on the best valid candidate pair before a pair is selected (RFC 8445
    /// section 12.1: "An ICE agent MAY send data on any valid pair before selected pairs have
    /// been produced"). On by default (off in the `StrictRfc` profile).
    ///
    /// The pair data goes on before the nomination is the transport's selected candidate pair
    /// (W3C webrtc-pc: `getSelectedCandidatePair` is "the selected candidate pair on which
    /// packets are sent", `connected` means it "has found a usable connection"): it is
    /// announced with `OnSelectedCandidatePairChange`, the ICE transport is `connected`, and
    /// the DTLS client starts its handshake on it, so the connection does not wait for the
    /// nomination's round trip. The nomination (RFC 8445 section 8.1.1) then confirms the pair
    /// (no second event) or moves to the pair it selects. libwebrtc does the same: its selected
    /// connection is the best writable one, nominated or not
    /// (`p2p/base/basic_ice_controller.cc` `ShouldSwitchConnection` / `ReadyToSend`), and its
    /// transport state is `connected` once that connection is writable
    /// (`p2p/base/p2p_transport_channel.cc` `ComputeIceTransportState`). `false` restores the
    /// earlier form: nothing is sent and nothing announced before the nomination.
    ///
    /// Only a pair whose local candidate is not relayed carries data before the selection; a
    /// relayed pair carries data once it is selected and its TURN channel is bound (RFC 8445
    /// section 7.2.1 defers the channel until ICE completes, and a 1200-byte DTLS record as a
    /// Send indication would exceed RFC 8656 section 3.7's 1280-byte path MTU). libwebrtc also
    /// sends on a relayed connection before the nomination, as Send indications until its
    /// channel is bound (`p2p/base/turn_port.cc` `TurnEntry::Send`).
    pub fn with_data_before_nomination(mut self, enabled: bool) -> Self {
        self.send_data_before_nomination = enabled;
        self
    }

    /// Pairs a local candidate as soon as it is added, before the application has it to
    /// trickle. Off by default: RFC 8838 section 10 ("A Trickle ICE agent MUST NOT pair a local
    /// candidate until it has been trickled to the remote party"), so a local candidate is
    /// paired once the application has taken its `OnIceCandidateEvent` from
    /// [`poll_event`](crate::sansio::Protocol::poll_event), or once a local description is
    /// set (it lists the candidates gathered so far), whichever comes first. Turning this on
    /// restores the earlier behaviour: checks may leave on a candidate the peer has not
    /// heard of yet, which it then learns as peer-reflexive.
    pub fn with_pairing_before_candidates_are_conveyed(mut self, enabled: bool) -> Self {
        self.pair_before_conveyed = enabled;
        self
    }

    /// The SOFTWARE attribute (RFC 8489 section 14.14) of the STUN messages the peer
    /// connection sends: the ICE agent's connectivity checks (consent checks and nominations
    /// included) and its success responses to the peer's, the server-reflexive Binding
    /// requests the engine's gatherer sends to the configuration's `stun:` / `stuns:` servers,
    /// and the requests of the TURN clients the engine runs for its `turn:` / `turns:`
    /// servers, over UDP, TCP, TLS and DTLS (Allocate, Refresh, CreatePermission, ChannelBind,
    /// ConnectionBind).
    ///
    /// Without this call the ICE agent sends `rtci-ice` and its version
    /// ([`ice::agent::DEFAULT_SOFTWARE`]) and the TURN clients `rtci-turn` and its version
    /// ([`turn::client::DEFAULT_SOFTWARE`]): RFC 8489 sections 6.1 and 6.3.1.1, requests and
    /// responses "SHOULD" carry one. `Some(text)` sends `text` in all of them. `None` (or an
    /// empty text) sends no SOFTWARE attribute at all, for an application that must not put
    /// an implementation fingerprint on the wire (section 16.1.2: "Implementers SHOULD
    /// make usage of the SOFTWARE attribute a configurable option"). The gatherer's Binding
    /// requests carry the ICE agent's text. The agent's error responses, the consent checks it keeps up on the previous generation's path during a
    /// restart, keepalive indications and TURN Send indications carry none in any case.
    ///
    /// `text` is fewer than 128 characters and at most 509 bytes (section 14.14); building the
    /// peer connection with a longer one fails with `ErrAttributeSizeOverflow`.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    ///
    /// // No SOFTWARE attribute in any STUN message of the peer connection.
    /// let _setting_engine = SettingEngineBuilder::new().ice(|s| s.with_software(None)).build();
    /// ```
    pub fn with_software(mut self, software: Option<String>) -> Self {
        self.software = Some(software);
        self
    }

    /// [`Self::with_software`] with "never called" expressible: `None` restores each
    /// stack's own SOFTWARE text, `Some(software)` is `with_ice_software(software)`. For the
    /// behaviour profiles, whose `Rfc` value is the uncalled state.
    pub(crate) fn software_choice(mut self, software: Option<Option<String>>) -> Self {
        self.software = software;
        self
    }

    /// Sets a filter asked about every remote candidate's address (an mDNS candidate's once it
    /// resolves) before the ICE agent holds it; `false` drops the candidate, so no check is ever
    /// sent there. Use it to apply the host's own network policy to peer-chosen destinations.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use std::sync::Arc;
    ///
    /// // Drop every remote candidate on a loopback address.
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_remote_address_filter(Arc::new(|addr: std::net::SocketAddr| {
    ///         !addr.ip().is_loopback()
    ///     })))
    ///     .build();
    /// ```
    pub fn with_remote_address_filter(mut self, filter: RemoteAddressFilter) -> Self {
        self.remote_address_filter = Some(filter);
        self
    }

    /// Sets the embedder's address policy for ICE, one predicate over a socket address, the
    /// direction it would be used in and the purpose ([`ice::AddressPurpose`]), asked at every
    /// point where an address enters the ICE agent or the peer connection:
    ///
    /// - the source of every datagram, of ICE-TCP stream data and of an ICE-TCP connection
    ///   (inbound): what comes from a refused source is dropped before the ICE agent, DTLS or
    ///   the media see it (no STUN response, no peer-reflexive candidate, no consent, no pair,
    ///   no DTLS record or packet taken); a connection the driver accepted from it is refused;
    /// - remote candidates, signalled or resolved from mDNS (outbound): one on a refused
    ///   address is never held or paired; `add_remote_candidate` treats it as W3C webrtc-pc
    ///   4.4.2 "administratively prohibited" (it succeeds, nothing is sent there);
    /// - peer-reflexive sources (inbound): a refused one is not learned and not answered;
    /// - STUN and TURN server addresses after resolution (outbound): a refused one is skipped,
    ///   as if it had failed, and is sent nothing.
    ///
    /// The default allows everything and changes nothing. It composes with
    /// [`Self::with_remote_address_filter`] (outbound remote candidates only, kept as it was)
    /// and with the "relay" ICE transport policy: under "relay" plus a policy that refuses
    /// private or host addresses, no datagram leaves from or goes to such an address.
    ///
    /// # Examples
    ///
    /// ```
    /// use rtci::ice::{AddressPurpose, IceAddressPolicy};
    /// use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    /// use std::net::IpAddr;
    ///
    /// // Nothing to or from private, loopback or link-local addresses; servers anywhere.
    /// let policy = IceAddressPolicy::new(|addr, _direction, purpose| {
    ///     let private = match addr.ip() {
    ///         IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
    ///         IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    ///     };
    ///     purpose == AddressPurpose::StunTurnServer || !private
    /// });
    /// let _setting_engine = SettingEngineBuilder::new()
    ///     .ice(|s| s.with_address_policy(policy))
    ///     .build();
    /// ```
    pub fn with_address_policy(mut self, policy: IceAddressPolicy) -> Self {
        self.address_policy = policy;
        self
    }

    /// Whether each transport of the connection has ICE credentials of its own (RFC 9429
    /// section 5.2.1: "Each "m=" section, provided it is not marked as bundle-only, MUST
    /// contain a unique set of ICE credentials"). The default is `false`: the transports an
    /// offer or answer adds beside the first one (the first section of each media type in a
    /// `balanced` initial offer, every section under `max-compat`, every section answered
    /// outside a BUNDLE group) take the first transport's `ice-ufrag` and `ice-pwd`, and an ICE
    /// restart gives them all one new pair. Each transport keeps its own candidates, DTLS
    /// association and SRTP keys.
    ///
    /// The default is what Pion and webrtc-rs 0.17 can take, and RFC 8839 section 5.4 allows
    /// it ("If two data streams have identical "ice-ufrag"s, they MUST have identical
    /// "ice-pwd"s"): they refuse a description whose sections carry different credentials
    /// (`ErrSessionDescriptionConflictingIceUfrag`), bundled or not, so with `true` an initial
    /// `balanced` offer with audio and video, or media and a data channel, is refused by them.
    ///
    /// Chromium takes the RFC 9429 form, `true` (the `Chrome` behaviour profile's value):
    /// libwebrtc makes a transport description with credentials of its own for each m= section
    /// of an offer and of an answer (`TransportDescriptionFactory::CreateOffer` /
    /// `CreateAnswer`, `p2p/base/transport_description_factory.cc`) and makes the sections of a
    /// BUNDLE group share the first one's (`UpdateTransportInfoForBundle`,
    /// `pc/media_session.cc`). Its offers bundle every section whatever the bundle policy
    /// (`max-compat` included: `bundle_enabled` follows `use_rtp_mux`, `pc/sdp_offer_answer.cc`),
    /// so they show one pair; its answer to an offer without BUNDLE gives each section its own
    /// (fixture `chromium--balanced-rust-s-offer-has-a-transport-per-media-type-answered-without-bundle--1-answer.sdp`).
    ///
    /// With shared credentials the transports are told apart by their local addresses only:
    /// several transports on one local socket need `true`, since the ICE username of a STUN
    /// request is then the same for each.
    pub fn with_unique_transport_credentials(mut self, unique: bool) -> Self {
        self.unique_transport_credentials = unique;
        self
    }

    /// Once ICE has selected a pair, later offers list the pair's local candidate alone (RFC
    /// 8839 section 4.4.1.2.2: "The offerer MUST NOT include any other SDP "candidate"
    /// attributes in the subsequent offer"). The default is `false`: every candidate of the
    /// most recent gathering, as RFC 9429 section 5.2.2 requires of a JSEP endpoint ("for
    /// each candidate that has been gathered during the most recent gathering phase ..., an
    /// "a=candidate" line MUST be added") and browsers do.
    pub fn with_nominated_candidates_only(mut self, only: bool) -> Self {
        self.nominated_candidates_only = only;
        self
    }

    /// Whether the engine gathers TCP host candidates itself (RFC 6544 section 4.1 says it
    /// should be configurable; browsers gather them by default). On by default: for the
    /// address of each UDP host candidate the application adds, the engine asks its driver
    /// for listeners (`RTCPeerConnection::poll_stream_command`) and adds a passive and a
    /// simultaneous-open candidate on them and an active one (port 9), whose connections it
    /// opens itself. A driver that never serves the stream interface gets no TCP candidate.
    /// `false`: no TCP candidate but those the application adds.
    pub fn with_tcp_candidate_gathering(mut self, gather: bool) -> Self {
        self.tcp_candidates = gather;
        self
    }

    /// Whether the gathered TCP candidates include a simultaneous-open one (RFC 6544 section
    /// 5.1: one passive and one S-O host candidate per interface). On by default; its
    /// listener and its connections bind with `reuse_address`. Browsers neither gather nor
    /// pair them (they connect to one as to a passive candidate, which works).
    pub fn with_tcp_simultaneous_open(mut self, simultaneous_open: bool) -> Self {
        self.tcp_simultaneous_open = simultaneous_open;
        self
    }

    /// Whether the engine closes its ICE-TCP connections that carry no selected pair once ICE
    /// has completed (RFC 6544 section 8, SHOULD). On by default.
    pub fn with_tcp_close_unused_connections(mut self, close: bool) -> Self {
        self.tcp_close_unused_connections = close;
        self
    }

    /// The limits of the engine's stream transports: the bytes of a connection the driver may
    /// hold unwritten, the bytes queued beyond which a packet is dropped whole, and the number
    /// of connections. See [`StreamConfig`](shared::stream::StreamConfig).
    pub fn with_stream_limits(mut self, limits: shared::stream::StreamConfig) -> Self {
        self.stream_limits = limits;
        self
    }

    /// Who gathers server-reflexive candidates (RFC 8445 section 5.1.1.2). By default
    /// ([`ReflexiveGathering::Engine`](crate::peer_connection::srflx::ReflexiveGathering)) the
    /// engine sends a Binding request to each `stun:` / `stuns:` server of the configuration:
    /// over UDP from each UDP host candidate the application adds (through `poll_write` /
    /// `handle_read`), and over TCP / TLS from its ICE-TCP listeners for a driver that serves
    /// the stream interface; a base for which the application adds a server-reflexive
    /// candidate itself is left to it. `Application` keeps the engine out of it.
    pub fn with_server_reflexive_gathering(
        mut self,
        who: crate::peer_connection::srflx::ReflexiveGathering,
    ) -> Self {
        self.server_reflexive_gathering = who;
        self
    }
}
