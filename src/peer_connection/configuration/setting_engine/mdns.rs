//! Multicast DNS (mDNS) candidate obfuscation and resolution settings.

use std::net::IpAddr;
use std::time::Duration;

use ice::mdns::MulticastDnsMode;

/// Multicast DNS (mDNS) settings for `.local` ICE host candidates.
///
/// Construct via [`SettingEngineBuilder::mdns`](super::SettingEngineBuilder::mdns) to overlay
/// changes onto an active [`BehaviourProfile`](crate::peer_connection::configuration::BehaviourProfile),
/// or build standalone with [`MdnsSettings::new`] and pass to
/// [`SettingEngineBuilder::with_mdns`](super::SettingEngineBuilder::with_mdns).
#[derive(Clone)]
pub struct MdnsSettings {
    pub(crate) timeout: Option<Duration>,
    pub(crate) mode: MulticastDnsMode,
    pub(crate) local_name: String,
    pub(crate) local_ip: Option<IpAddr>,
    pub(crate) first_query_delay: Option<bool>,
    pub(crate) multi_question_delay: Option<bool>,
    pub(crate) destination_reported: bool,
    pub(crate) unicast_response: bool,
    pub(crate) rate_limit: Option<ice::mdns::MdnsRateLimit>,
    pub(crate) fail_closed: bool,
    pub(crate) expose_known_public_addresses: bool,
    pub(crate) expose_temporary_ipv6_addresses: bool,
}

impl Default for MdnsSettings {
    fn default() -> Self {
        Self {
            timeout: Some(Duration::from_secs(10)),
            // Safari and Chrome emit only mDNS ("<uuid>.local") host candidates
            // by default (to avoid leaking private IPs). With Disabled those are
            // silently dropped, leaving no usable remote candidates from such an
            // offer; QueryOnly resolves them via mDNS without publishing our own
            // host IPs as mDNS names. This matches the MulticastDnsMode enum's
            // own #[default].
            mode: MulticastDnsMode::QueryOnly,
            local_name: String::new(),
            local_ip: None,
            first_query_delay: None,
            multi_question_delay: None,
            destination_reported: false,
            unicast_response: false,
            rate_limit: None,
            fail_closed: false,
            expose_known_public_addresses: false,
            expose_temporary_ipv6_addresses: false,
        }
    }
}

impl MdnsSettings {
    /// Creates mDNS settings at the RFC defaults (`QueryOnly`, 10 s timeout).
    pub fn new() -> Self {
        Self::default()
    }

    /// Configured mDNS query timeout (`None` disables the timeout; default 10 s).
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Configured mDNS mode (default [`MulticastDnsMode::QueryOnly`]).
    pub fn mode(&self) -> MulticastDnsMode {
        self.mode
    }

    /// Configured local `.local` host name (empty means generated randomly).
    pub fn local_name(&self) -> &str {
        self.local_name.as_str()
    }

    /// Configured local IP address for mDNS.
    pub fn local_ip(&self) -> Option<IpAddr> {
        self.local_ip
    }

    /// Whether first-query delay is enabled (`None` means on).
    pub fn first_query_delay(&self) -> Option<bool> {
        self.first_query_delay
    }

    /// Whether multi-question delay is enabled (`None` means on).
    pub fn multi_question_delay(&self) -> Option<bool> {
        self.multi_question_delay
    }

    /// Whether mDNS query destination addresses are reported.
    pub fn destination_reported(&self) -> bool {
        self.destination_reported
    }

    /// Whether mDNS queries request unicast responses (QU bit).
    pub fn unicast_response(&self) -> bool {
        self.unicast_response
    }

    /// Configured mDNS rate limit, if overridden.
    pub fn rate_limit(&self) -> Option<&ice::mdns::MdnsRateLimit> {
        self.rate_limit.as_ref()
    }

    /// Whether mDNS publication failure fails closed (suppressing raw host IP fallback).
    pub fn fail_closed(&self) -> bool {
        self.fail_closed
    }

    /// Whether known public addresses are exposed alongside mDNS names.
    pub fn expose_known_public_addresses(&self) -> bool {
        self.expose_known_public_addresses
    }

    /// Whether temporary IPv6 addresses are exposed alongside mDNS names.
    pub fn expose_temporary_ipv6_addresses(&self) -> bool {
        self.expose_temporary_ipv6_addresses
    }

    /// Sets the timeout for multicast DNS resolution.
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// set_ice_multicast_dns_mode controls if ice queries and generates mDNS ICE Candidates
    ///
    /// The default is [`MulticastDnsMode::QueryOnly`]: a remote host candidate with a
    /// `<uuid>.local` name (as browsers send) is resolved with an mDNS query, and the
    /// connection's own host candidates go out with their addresses
    /// (draft-ietf-mmusic-mdns-ice-candidates section 3.2.1, step 3: "Otherwise, resolve the
    /// candidate using mDNS"). The query datagrams leave through `poll_write` to
    /// 224.0.0.251:5353; a name that gets no answer is ignored when the query ends (step 5),
    /// logged at debug. To turn resolution off, so that no query is made and remote `.local`
    /// candidates are ignored at once, pass [`MulticastDnsMode::Disabled`]; the peer's checks
    /// from behind such a name can still connect as a peer-reflexive candidate (section 5.3).
    pub fn with_mode(mut self, multicast_dns_mode: MulticastDnsMode) -> Self {
        self.mode = multicast_dns_mode;
        self
    }

    /// set_ice_multicast_dns_host_name sets a static HostName to be used by ice instead of generating one on startup
    /// This should only be used for a single PeerConnection. Having multiple PeerConnections with the same HostName will cause
    /// undefined behavior
    pub fn with_local_name(mut self, local_name: String) -> Self {
        self.local_name = local_name;
        self
    }

    /// Sets the local IP address to use for multicast DNS.
    pub fn with_local_ip(mut self, local_ip: Option<IpAddr>) -> Self {
        self.local_ip = local_ip;
        self
    }

    /// Whether the first mDNS query for a remote `.local` candidate waits a random 20 to 120
    /// ms (RFC 6762 section 5.2). On by default; `false` sends it at once.
    pub fn with_first_query_delay(mut self, delay: bool) -> Self {
        self.first_query_delay = Some(delay);
        self
    }

    /// Whether the mDNS answers to a query of more than one question (an A and an AAAA
    /// question for a published name, as browsers ask) wait a random 20 to 120 ms (RFC 6762
    /// section 6.3). On by default; `false` answers a query about the engine's own names only
    /// at once.
    pub fn with_multi_question_delay(mut self, delay: bool) -> Self {
        self.multi_question_delay = Some(delay);
        self
    }

    /// Declares that the application hands every datagram of its mDNS socket to `handle_read`
    /// with the datagram's destination address in `local_addr` (`IP_PKTINFO` /
    /// `IPV6_PKTINFO`): the mDNS group's (`224.0.0.251:5353`, `[ff02::fb]:5353`) for one that
    /// arrived by multicast, the host's own for one sent to it by unicast. A unicast arrival
    /// is then held to RFC 6762's rules for it (a query is answered by unicast and only to an
    /// on-link sender, section 5.5; a response is taken only when a recent question asked for
    /// a unicast response, section 6). Off by default.
    pub fn with_destination_reported(mut self, reported: bool) -> Self {
        self.destination_reported = reported;
        self
    }

    /// Makes the first mDNS query for a name ask for a unicast response (the QU bit, RFC 6762
    /// section 5.4; draft-ietf-mmusic-mdns-ice-candidates section 3.2.1). Off by default: a
    /// unicast response reaches only one of the sockets bound to port 5353 on a host (RFC 6762
    /// section 15.1). Use it with
    /// [`with_multicast_dns_destination_reported`](Self::with_destination_reported)
    /// when the application's socket is the only one.
    pub fn with_unicast_response(mut self, unicast: bool) -> Self {
        self.unicast_response = unicast;
        self
    }

    /// Shares one limit on mDNS messages between peer connections
    /// (draft-ietf-mmusic-mdns-ice-candidates section 7.1: the limit is the implementation's).
    /// Give every peer connection of the process a clone of one `MdnsRateLimit`. Without it
    /// each peer connection has a limit of its own.
    pub fn with_rate_limit(mut self, limit: ice::mdns::MdnsRateLimit) -> Self {
        self.rate_limit = Some(limit);
        self
    }

    /// With mDNS `QueryAndGather`: what a host candidate becomes when the name of its address
    /// cannot be registered, because the application can send no mDNS for the address's
    /// family (`RTCPeerConnection::set_multicast_dns_publishing`) or the agent holds the most
    /// names it can (64).
    ///
    /// Off, the default, is draft-ietf-mmusic-mdns-ice-candidates section 3.1.1: "the ICE
    /// agent SHOULD still provide mDNS candidates in step 6 even if the local network does not
    /// support mDNS or mDNS registration fails in step 4". The candidate goes out under a
    /// `<uuid>.local` name that is never published: its address is not written, and a page
    /// cannot tell from the candidates whether mDNS works on the host.
    ///
    /// On, the connection fails closed: no host candidate for that address at all (UDP or
    /// TCP), so nothing the peer cannot resolve is offered; the server-reflexive and relayed
    /// candidates of the address are still gathered. The literal address is written in
    /// neither case.
    pub fn with_fail_closed(mut self, fail_closed: bool) -> Self {
        self.fail_closed = fail_closed;
        self
    }

    /// With mDNS `QueryAndGather`: leave unwrapped a host address that the gathering before
    /// the current ICE generation showed to be public. Off by default, in every behaviour
    /// profile; in the other mDNS modes it changes nothing.
    ///
    /// draft-ietf-mmusic-mdns-ice-candidates section 3.1.2.2: "If the STUN response returns
    /// the same value as the local IP address, this indicates the address is in fact public
    /// [...] once an address has been identified as public, the ICE agent MAY cache this
    /// information and skip mDNS protection for that address in future ICE gathering phases.
    /// Note that if the set of STUN servers changes, any cached information SHOULD be
    /// discarded". The address is shown public when a server-reflexive candidate (the
    /// engine's or the application's) has its base's address, that base is a host candidate
    /// of the transport (an interface address: a STUN server cannot name another), and the
    /// address is a global unicast one (`ice::mdns::is_global_unicast`: never a private,
    /// loopback, link-local, unique-local or CGNAT address, whatever the server said). The
    /// gathering that shows it is not changed (its `.local` candidate went out first, the
    /// server-reflexive candidate follows with raddr `0.0.0.0` / `::` rport 9); from the next
    /// ICE restart, host candidates on the address carry it, as long as each restart's
    /// gathering shows it again. Per transport, never shared between connections; a change of
    /// the ICE servers (`set_configuration`) forgets it.
    ///
    /// What it exposes, and to whom: an address the remote peer and the application (a web
    /// page, in a browser) already received as the server-reflexive candidate; the later host
    /// candidates add that it is the host's own interface address. Chrome's own form (it
    /// writes host addresses for a page with media permission) is a browser consent policy,
    /// not the engine's: the `Chrome` behaviour profile leaves this off.
    pub fn with_expose_known_public_addresses(mut self, expose: bool) -> Self {
        self.expose_known_public_addresses = expose;
        self
    }

    /// With mDNS `QueryAndGather`: leave unwrapped the host addresses the application marked
    /// as RFC 4941 temporary IPv6 addresses (`RTCPeerConnection::set_temporary_ipv6_addresses`;
    /// `rtci-stream-driver`'s `PeerDriver` marks them from the operating system's interface
    /// list where it reports the flag). Off by default, in every behaviour profile; in the
    /// other mDNS modes it changes nothing.
    ///
    /// Through `PeerDriver` it has an effect on Linux / Android (`IFA_F_TEMPORARY`, shown on
    /// a runner) and macOS / iOS (`IN6_IFF_TEMPORARY`; the kernel request is shown to work, a
    /// temporary address was not observed on a runner). **On Windows it has no effect**: no
    /// address flag there has been shown to tell a temporary address from the stable one, so
    /// the driver marks nothing and every address stays hidden.
    ///
    /// draft-ietf-mmusic-mdns-ice-candidates section 3.1.2.3: "the \[RFC4941\] IPv6 addresses
    /// recommended for WebRTC have inherent privacy protections, namely a short lifetime and
    /// the lack of any stateful information. Accordingly, implementations MAY choose to not
    /// conceal \[RFC4941\] addresses with mDNS names as a tradeoff for improved peer-to-peer
    /// connectivity." The engine cannot tell a temporary address by its bits: an address not
    /// marked stays hidden, and a marked one is unwrapped only if it is a global unicast
    /// address (`ice::mdns::is_global_unicast`).
    ///
    /// What it exposes, and to whom: the temporary address, to the remote peer and the
    /// application (a web page, in a browser), for the address's lifetime; not the stable
    /// IPv6 address, nor any IPv4 one. The `Chrome` behaviour profile leaves this off (a
    /// browser's choice of what to write is its consent policy, not the engine's).
    pub fn with_expose_temporary_ipv6_addresses(mut self, expose: bool) -> Self {
        self.expose_temporary_ipv6_addresses = expose;
        self
    }
}
