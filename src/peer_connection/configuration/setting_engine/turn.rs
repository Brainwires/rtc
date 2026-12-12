//! TURN allocation, relay gathering, and TURN-over-TLS settings.

use std::time::Duration;

use crate::peer_connection::turn_streams::RelayGathering;
use crate::peer_connection::turn_tls::TurnTlsConfig;

/// TURN relay client, allocation lifecycle, and TURN-over-TLS settings.
///
/// Construct via [`SettingEngineBuilder::turn`](super::SettingEngineBuilder::turn) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`TurnSettings::new`] and pass to
/// [`SettingEngineBuilder::with_turn`](super::SettingEngineBuilder::with_turn).
#[derive(Clone)]
pub struct TurnSettings {
    pub(crate) allocation_refresh_interval_cap: Option<Duration>,
    pub(crate) username_identifies_user: bool,
    pub(crate) unauthenticated_allocations: bool,
    pub(crate) reallocation_delay: Duration,
    pub(crate) over_streams: bool,
    pub(crate) tcp_relay: bool,
    pub(crate) relay_gathering: RelayGathering,
    pub(crate) tls: TurnTlsConfig,
}

impl Default for TurnSettings {
    fn default() -> Self {
        Self {
            allocation_refresh_interval_cap: None,
            username_identifies_user: false,
            unauthenticated_allocations: false,
            reallocation_delay: Duration::ZERO,
            over_streams: true,
            tcp_relay: true,
            relay_gathering: RelayGathering::Engine,
            tls: TurnTlsConfig::default(),
        }
    }
}

impl TurnSettings {
    /// Creates TURN settings at the RFC defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the configured maximum interval between TURN allocation Refresh requests.
    pub fn allocation_refresh_interval_cap(&self) -> Option<Duration> {
        self.allocation_refresh_interval_cap
    }

    /// How long after the release of a UDP TURN allocation the engine waits before reallocating.
    pub fn reallocation_delay(&self) -> Duration {
        self.reallocation_delay
    }

    /// Caps the interval between TURN allocation Refresh requests.
    ///
    /// By default, TURN allocations are refreshed at half the lifetime advertised by the server.
    /// A shorter cap can keep an otherwise idle client-to-server NAT mapping active. Values below
    /// one second are rounded up by the TURN client.
    pub fn with_allocation_refresh_interval_cap(mut self, cap: Duration) -> Self {
        self.allocation_refresh_interval_cap = Some(cap);
        self
    }

    /// Says that the user names of the configuration's TURN servers reveal who the user is
    /// (RFC 8656 section 21.1.6: "If the username reveals the identity of the user, the client
    /// MUST use the USERHASH attribute instead of the USERNAME attribute or use (D)TLS"). The
    /// engine then sends such a name to a `turn:` server over UDP or TCP only as USERHASH; a
    /// server whose challenge does not offer USERHASH gets no request with the credential,
    /// and its link fails with a gathering error. `turns:` (TLS, DTLS) is unaffected. Off by
    /// default: whether a name identifies the user is the application's to know (WebRTC
    /// deployments usually hand out short-lived names, RFC 8489 section 9.2's REST form).
    pub fn with_username_identifies_user(mut self, identifies: bool) -> Self {
        self.username_identifies_user = identifies;
        self
    }

    /// Whether the engine's TURN clients take an allocation from a success response that
    /// carries no integrity attribute (off by default). The engine always has a credential for
    /// a TURN server (`RTCIceServer::username`, `credential`), and its first Allocate goes
    /// without it (RFC 8489 section 9.2.3.1), so a server that asks for no credential
    /// (RFC 8656 section 7.2 step 1, the access-network servers of RFC 8155 section 9) answers
    /// it with an unsigned success.
    ///
    /// Off, that success is discarded as one that fails its integrity check (RFC 8489 section
    /// 9.2.5): over UDP the Allocate is retransmitted and, answered by nothing else, fails
    /// after its last retransmission; over TCP or TLS it fails at once. The server gives no
    /// relayed candidate. RFC 8656 section 21.1.5 relies on the integrity of responses to stop
    /// an attacker handing the client "a faked relayed address". On, the allocation is taken
    /// and its requests go without the credential until the server asks for it with a 401
    /// (`rtci_turn::client::Client::set_unauthenticated_allocations`).
    pub fn with_unauthenticated_allocations(mut self, accept: bool) -> Self {
        self.unauthenticated_allocations = accept;
        self
    }

    /// Waits `delay` after the release of one of the engine's TURN allocations over UDP has
    /// ended before allocating again on the same 5-tuple (the same local address to the same
    /// server address), e.g. a restart with new TURN credentials and one UDP socket.
    ///
    /// The engine always waits for the server's answer to the release (its Refresh of
    /// LIFETIME 0) before it allocates on that 5-tuple again: until then the allocation is
    /// the 5-tuple's and an Allocate is refused with 437 (RFC 8656 section 7.2), after which
    /// the client leaves the server alone for two minutes (section 7.4). RFC 8656 section 8.2
    /// has the server delete the allocation at once, so zero (the default) is the RFC's
    /// behaviour. Some servers keep the 5-tuple a little longer after answering: coturn turns
    /// a requested lifetime of zero into a one-second timer (`refresh_relay_connection`) and
    /// answers 437 until it fires; two seconds is enough there. It does not cover a new peer
    /// connection on the socket of one that was closed: the new one does not know of the
    /// old one's release (see the README, "re-allocating on the same socket after a release").
    pub fn with_reallocation_delay(mut self, delay: Duration) -> Self {
        self.reallocation_delay = delay;
        self
    }

    /// Whether the engine runs the configuration's `turns:` and `turn:...?transport=tcp`
    /// servers itself, over its stream interface (RFC 8656 section 3.1): it resolves the
    /// name, connects (Happy Eyeballs, RFC 8305), runs TLS, allocates, announces the relayed
    /// candidate with its `relayProtocol` and relays. On by default; a driver that does not
    /// serve the stream interface sees nothing of it. `turn:` over UDP is
    /// [`with_relay_gathering`](Self::with_relay_gathering).
    pub fn with_over_streams(mut self, run: bool) -> Self {
        self.over_streams = run;
        self
    }

    /// Whether the engine also asks each of its `turn:...?transport=tcp` and `turns:` servers
    /// for a TCP allocation (RFC 6062, on a control connection of its own) and announces its
    /// relayed address as a passive TCP candidate and, on port 9, an active one (RFC 6544
    /// section 5.5): a peer that only reaches the relay over TCP connects through it. On by
    /// default.
    pub fn with_tcp_relay(mut self, relay: bool) -> Self {
        self.tcp_relay = relay;
        self
    }

    /// Who gathers relayed candidates from the configuration's `turn:` servers over UDP (RFC
    /// 8656; RFC 8445 section 5.1.1.2). By default
    /// ([`RelayGathering::Engine`](crate::peer_connection::turn_streams::RelayGathering)) the
    /// engine allocates on each such server for each transport, from the transport's first UDP
    /// host candidate of the server's family, on the application's socket: the Allocate and
    /// everything after it leave through `poll_write`, the server's answers, Data indications
    /// and ChannelData are taken out of `handle_read` before ICE sees them (only those of the
    /// engine's own transactions and allocations: another TURN client on the socket is not
    /// disturbed). The server's addresses race as RFC 8656 section 3.9 asks for UDP. A server
    /// for which the application adds a relayed candidate itself (its `url`, or any relayed
    /// candidate over UDP without one) is left to it: the engine stops what it has not
    /// announced yet. An application that runs its own TURN client from a socket other than
    /// the one whose host candidate it gives the engine, and adds its relayed candidate late,
    /// would see both: it sets `Application`, and the engine sends nothing to those servers.
    pub fn with_relay_gathering(
        mut self,
        who: crate::peer_connection::turn_streams::RelayGathering,
    ) -> Self {
        self.relay_gathering = who;
        self
    }

    /// How the engine's TURN-over-TLS connections verify their server: roots, a verifier,
    /// or (feature `turn-tls-webpki-roots`) the Mozilla roots. Without one no `turns:`
    /// server is used.
    pub fn with_tls(mut self, tls: crate::peer_connection::turn_tls::TurnTlsConfig) -> Self {
        self.tls = tls;
        self
    }
}
