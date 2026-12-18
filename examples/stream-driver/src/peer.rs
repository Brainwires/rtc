//! A whole peer connection driven over sockets the driver owns (feature `peer`, on by
//! default): its UDP sockets for the ICE host candidates, and the TCP sockets of the engine's
//! stream interface through a [`StreamDriver`].
//!
//! [`PeerDriver`] gathers for the application and keeps the gathering right across what makes
//! a transport lose its candidates. The engine has no sockets, so it tells the application
//! with `RTCPeerConnectionEvent::OnLocalCandidatesNeeded` when a transport needs a new set of
//! local candidates: a new DTLS association over UDP runs on a new 3-tuple (RFC 8842 section
//! 5.1), so after an ICE restart for a new association (automatic SRTP re-keying included) or
//! on the transport that replaced one an answer closed, the transport's previous UDP addresses
//! are refused. The driver reacts by itself: it binds new UDP ports (inside
//! [`PeerDriverConfig::udp_port_range`], skipping ports the host refuses), adds their host
//! candidates for the event's section, ends the generation, and closes the previous sockets
//! only once a candidate pair on a new one is selected for that transport (and then after
//! [`PeerDriverConfig::retired_socket_linger`], for what the peer still sends there before its
//! own selection switches), or the transport is closed: until then the previous path keeps
//! carrying the transport's packets. The engine's
//! ICE-TCP listener is kept (RFC 8842 asks a new 3-tuple of unordered transports only), and
//! its server-reflexive and TURN gathering follow the new host candidates by themselves.
//!
//! # Addresses
//!
//! The UDP sockets are bound on [`PeerDriverConfig::addresses`], or, with
//! [`PeerDriverConfig::address_selection`], on the addresses selected from the runtime's
//! interface list ([`crate::runtime::Runtime::interfaces`], [`crate::sockets::select_addresses`])
//! at every gathering: an ICE restart, even one that keeps the DTLS association, gathers on the
//! addresses the host has then, retiring the sockets of addresses it no longer has.
//!
//! # STUN and TURN
//!
//! The engine gathers server-reflexive and relayed (TURN over UDP) candidates itself, sending
//! from the bases of the driver's host candidates; the driver sends what it writes from the
//! socket of that base and hands back what arrives. A socket the engine's TURN client still
//! uses (`RTCPeerConnection::turn_local_addresses_in_use`: an allocation, an Allocate, a
//! release under way) is kept open after ICE is done with it, and
//! [`PeerDriver::shutdown`] waits for the releases (RFC 8656 section 8.1).
//!
//! With `DtlsSettings::with_new_association_on_previous_addresses(true)` the
//! engine keeps the candidates and fires no event: the driver keeps its sockets and gives their
//! candidates to each new ICE generation again.
//!
//! # mDNS
//!
//! A connection with mDNS on (`MdnsSettings::with_mode`) publishes its
//! host addresses behind `.local` names and resolves the peer's: its ICE agents write their
//! mDNS datagrams from local port 5353. At the first one the driver binds the host's mDNS
//! sockets, port 5353 joined to 224.0.0.251 and, where the host has IPv6, to ff02::fb (shared
//! with other mDNS responders of the host through address reuse), on the interface of every
//! address of [`PeerDriverConfig::addresses`]; it sends the connection's queries, probes and
//! answers there and hands what arrives back to the connection. A connection without mDNS
//! writes none, and the driver binds nothing.
//!
//! RFC 6762 section 14: a host on several links takes part in mDNS on each, and an answer
//! carries only addresses valid on the interface it leaves by. The engine names, for each
//! message, the address it is about (its record's); the driver sends it by that address's
//! interface (`Transmit::source`: `IP_MULTICAST_IF` / `IPV6_MULTICAST_IF`), an IPv6 record's
//! on the IPv6 group (and on the IPv4 group of the same interface where the driver has an IPv4
//! address there), and a query once on each interface.
//!
//! On Windows, a process that joins the IPv4 mDNS group on the loopback interface (a driver
//! given 127.0.0.1) and sends to the group there leaves a stale route for the group behind
//! it: the system's destination cache holds 224.0.0.251 with source 127.0.0.1 on the
//! "Loopback Pseudo-Interface" after the process has exited (`netsh interface ipv4 show
//! destinationcache address=224.0.0.251`), and from then on any process that asks which
//! address reaches the group (a UDP socket connected to it) gets 127.0.0.1. Measured on
//! Windows 11 and on GitHub's Windows image; the joins table entry for the group on the
//! loopback interface that the join also leaves (`show joins`, references 0) is not what moves
//! the answer. A later join, send and leave on the network interface does not clear the
//! entry; deleting it does, at once: `netsh interface ipv4 delete destinationcache
//! interface=<the loopback interface's index> address=224.0.0.251`, from an administrator
//! prompt (measured on Windows 11 and on GitHub's Windows image). The same may hold for IPv6's
//! ff02::fb; that was not measured. So on Windows the driver, by default, takes no part in
//! IPv4 mDNS on loopback: it does not join 224.0.0.251 on the loopback interface and sends
//! nothing to the group from a loopback address (the messages about a loopback address's name
//! are dropped, counted in [`PeerDriver::unsent_datagrams`]); a driver whose only IPv4
//! addresses are loopback binds no IPv4 mDNS socket and tells the connection that its IPv4
//! names cannot be published ([`PeerDriver::mdns_available`] is `false`). Loopback candidates
//! are for local use only (RFC 8445 section 5.1.1.1: "Addresses from a loopback interface MUST
//! NOT be included in the candidate addresses"), and RFC 6762 asks no mDNS on loopback.
//! [`PeerDriverConfig::mdns_on_loopback_on_windows`] turns it back on, as on other systems;
//! the driver then logs a warning when it makes such a join, and an application or test host
//! that does so cleans the entry as above when it is done. The driver changes no host routing
//! state itself.
//!
//! Where mDNS cannot be sent (a socket that cannot be bound, or a system that refuses every
//! send to the group: no multicast route, or a Mac application without the Local Network
//! permission) the driver tells the application with
//! [`PeerDriverEvent::MdnsUnavailable`] ([`PeerDriver::poll_driver_event`]), with the system's
//! error, counts it ([`PeerDriver::mdns_send_failures`], [`PeerDriver::mdns_bind_failures`]),
//! and tells the connection that the family's names cannot be published. It tries again at the
//! next gathering and, while mDNS datagrams wait, after a back-off; the first send that works
//! is reported as [`PeerDriverEvent::MdnsAvailable`]. The connection itself goes on over its
//! other candidates, or fails as ICE does.
//!
//! With `QueryAndGather` the driver binds the mDNS sockets before it adds the first host
//! candidates and tells the connection for which address families it has one
//! (`RTCPeerConnection::set_multicast_dns_publishing`): a host address of a family without one
//! cannot have its name published (draft-ietf-mmusic-mdns-ice-candidates section 3.1.1 step
//! 4), and its candidates go out under a `.local` name that is not published, or not at all
//! when the connection fails closed (`MdnsSettings::with_fail_closed`).
//! [`PeerDriverConfig::mdns_sockets`] `false` binds none.
//!
//! Every mDNS datagram takes one message from a budget shared by every driver of the process
//! ([`process_mdns_rate_limit`], unless [`PeerDriverConfig::mdns_rate_limit`] names another):
//! draft-ietf-mmusic-mdns-ice-candidates section 7.1 requires "an implementation-wide rate
//! limit" over the mDNS queries and responses of all connections. A datagram the budget refuses
//! waits in the driver and leaves, in order, when the budget has room.
//!
//! # The loop
//!
//! ```text
//! let mut driver = PeerDriver::new(pc, PeerDriverConfig::on(vec![ip]));
//! // offer / answer through the application's signalling, on driver.pc_mut();
//! // after the first local description, the driver gathers by itself;
//! loop {
//!     driver.step(Duration::from_millis(20)).await?;
//!     while let Some(event) = driver.poll_event() {
//!         // signal OnIceCandidateEvent candidates to the peer (the end-of-candidates one
//!         // too: without it the peer's transport is "disconnected", never "failed", when
//!         // the path is lost), answer negotiation-needed, ...
//!     }
//!     while let Some(read) = driver.pc_mut().poll_read() { /* media, data channels */ }
//! }
//! ```

use crate::mdns_io::{MDNS_MAX_DATAGRAM, MdnsEgress, mdns_v4, mdns_v6};
pub use crate::mdns_io::{
    MDNS_MULTICAST_IPV6, process_mdns_rate_limit, set_process_mdns_rate_limit,
};
use crate::runtime::{self, AsyncUdpSocket, JoinHandle, Runtime, Transmit};
use crate::sockets::{self, AddressSelection, PortRange};
use crate::{DriverConfig, DriverInput, StreamDriver};
use bytes::BytesMut;
use futures_core::Stream;
use rtci::ice::mdns::{MulticastDnsMode, MulticastDnsPublishing};
use rtci::mdns::{MDNS_MULTICAST_IPV4, MDNS_PORT, MdnsRateLimit};
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::event::{
    RTCLocalCandidatesNeededEvent, RTCLocalCandidatesNeededReason, RTCPeerConnectionEvent,
    RTCTransportEventKind,
};
use rtci::peer_connection::state::{RTCIceGatheringState, RTCSignalingState};
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit, RTCIceProtocol,
    RTCIceTransportState, RTCTransportId,
};
use rtci::sansio::Protocol;
use rtci::shared::{EcnCodepoint, TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::{Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// A datagram a socket of the driver received: its local address, the sender, the bytes, and
/// when the reader took it off the socket (the runtime's clock; RFC 8888 section 3: "the
/// arrival time at the receiver needs to be recorded at the earliest available opportunity").
#[cfg_attr(test, derive(Clone))]
struct Received {
    /// The local address it arrived at (the group's, for mDNS, where the socket reports it).
    local: SocketAddr,
    /// The sender.
    peer: SocketAddr,
    /// The datagram (copied once off the reader's buffer, then handed to the engine as is).
    data: BytesMut,
    /// When the reader took it off the socket.
    at: Instant,
    /// The ECN codepoint of its IP header, where the socket reports it.
    ecn: Option<u8>,
}

/// What a [`PeerDriver`] binds.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PeerDriverConfig {
    /// The local addresses that get a host candidate: one UDP socket per address for each
    /// transport.
    pub addresses: Vec<IpAddr>,
    /// The UDP sockets take a port of this range (any free port without one). A port the
    /// host refuses to applications is skipped like a port in use
    /// ([`sockets::bind_udp_in_range`]).
    pub udp_port_range: Option<PortRange>,
    /// The engine's TCP sockets (ICE-TCP, TURN over TCP and TLS), with their port range.
    pub streams: DriverConfig,
    /// How long a previous socket stays open after its transport selected a pair on a new one:
    /// the peer may still send to the previous address until its own selection switches
    /// (each side selects on its own), and those packets must not be lost. 5 seconds by
    /// default.
    pub retired_socket_linger: Duration,
    /// The budget the connection's mDNS datagrams take from
    /// (draft-ietf-mmusic-mdns-ice-candidates section 7.1). `None`, the default: the one of
    /// the process, [`process_mdns_rate_limit`], shared by every driver that has none named
    /// (on a runtime with a virtual clock, [`Runtime::virtual_clock`], one of the driver's own).
    /// A limit given here is shared by the drivers given clones of it.
    pub mdns_rate_limit: Option<MdnsRateLimit>,
    /// Whether the driver binds the host's mDNS sockets (`true` by default). `false`: it
    /// binds none, its connection's mDNS datagrams are unsent, and the connection is told it
    /// can publish no name (`RTCPeerConnection::set_multicast_dns_publishing`), as when the
    /// host refuses the sockets.
    pub mdns_sockets: bool,
    /// On Windows, whether the driver takes part in IPv4 mDNS on loopback addresses of
    /// [`addresses`](Self::addresses): joins 224.0.0.251 on the loopback interface and sends the
    /// messages about a loopback address's name there. `false` by default: on Windows mDNS sent
    /// on loopback leaves the group's destination-cache route on loopback for every process of
    /// the host after this one has exited (see the [module documentation](self)), so loopback
    /// addresses get no mDNS and their `.local` names are not published. `true` does what other
    /// systems always do, with one warning per process. Ignored on other systems.
    pub mdns_on_loopback_on_windows: bool,
    /// Choose [`addresses`](Self::addresses) from the host's interfaces
    /// ([`crate::runtime::Runtime::interfaces`]) instead, again at every gathering: the first
    /// local description's, each ICE restart's, each new set of candidates a transport needs.
    /// An ICE restart then gathers on the addresses the host has at that moment (a laptop that
    /// moved to another network). A selection that finds no address, or an interface list that
    /// cannot be read, keeps the previous addresses. `None` (the default of [`Self::on`]): the
    /// addresses given.
    pub address_selection: Option<AddressSelection>,
    /// With an [`address_selection`](Self::address_selection): how often the driver reads the
    /// host's interfaces between gatherings (RFC 8445 section 5.1.1.4: "ICE agents SHOULD
    /// monitor the interfaces", RFC8445-5.1.1.4-3). When the selected addresses change it
    /// closes the sockets of the addresses that went, restarts ICE
    /// (`RTCPeerConnection::restart_ice`: negotiation is needed, and the new generation
    /// gathers on the addresses the host has then) and tells the connection the network
    /// changed (`RTCPeerConnection::network_changed`: mDNS starts over, RFC 6762 sections 8,
    /// 10.2, and its first questions ask for a unicast response, section 5.4), and reports
    /// [`PeerDriverEvent::AddressesChanged`]. A wake from sleep seen meanwhile (the wall clock
    /// moved further than the monotonic one, which stops in suspend on Linux and macOS) is
    /// told to the connection too ([`PeerDriverEvent::NetworkChanged`]). `None` (the default of
    /// [`Self::on`]): no monitoring; [`Self::on_interfaces`]: every 2 seconds.
    /// [`PeerDriver::network_changed`] is the same check on the application's word (an
    /// operating system notification).
    pub interface_check_interval: Option<Duration>,
}

impl PeerDriverConfig {
    /// With [`addresses`](Self::addresses).
    #[must_use]
    pub fn with_addresses(mut self, addresses: Vec<IpAddr>) -> Self {
        self.addresses = addresses;
        self
    }
    /// With a [`udp_port_range`](Self::udp_port_range).
    #[must_use]
    pub fn with_udp_port_range(mut self, udp_port_range: PortRange) -> Self {
        self.udp_port_range = Some(udp_port_range);
        self
    }
    /// With the TCP side's settings ([`streams`](Self::streams)).
    #[must_use]
    pub fn with_streams(mut self, streams: DriverConfig) -> Self {
        self.streams = streams;
        self
    }
    /// With a [`retired_socket_linger`](Self::retired_socket_linger).
    #[must_use]
    pub fn with_retired_socket_linger(mut self, retired_socket_linger: Duration) -> Self {
        self.retired_socket_linger = retired_socket_linger;
        self
    }
    /// With a budget of its own ([`mdns_rate_limit`](Self::mdns_rate_limit)).
    #[must_use]
    pub fn with_mdns_rate_limit(mut self, mdns_rate_limit: MdnsRateLimit) -> Self {
        self.mdns_rate_limit = Some(mdns_rate_limit);
        self
    }
    /// Whether the mDNS sockets are bound ([`mdns_sockets`](Self::mdns_sockets)).
    #[must_use]
    pub fn with_mdns_sockets(mut self, mdns_sockets: bool) -> Self {
        self.mdns_sockets = mdns_sockets;
        self
    }
    /// See [`mdns_on_loopback_on_windows`](Self::mdns_on_loopback_on_windows).
    #[must_use]
    pub fn with_mdns_on_loopback_on_windows(mut self, mdns_on_loopback_on_windows: bool) -> Self {
        self.mdns_on_loopback_on_windows = mdns_on_loopback_on_windows;
        self
    }
    /// With an [`address_selection`](Self::address_selection).
    #[must_use]
    pub fn with_address_selection(mut self, address_selection: AddressSelection) -> Self {
        self.address_selection = Some(address_selection);
        self
    }
    /// Host candidates on `addresses`, any free port. With a loopback address and mDNS on
    /// Windows, see the module documentation: mDNS sent on loopback leaves a stale
    /// destination-cache route for the group after the process, so by default the driver sends
    /// none there ([`mdns_on_loopback_on_windows`](Self::mdns_on_loopback_on_windows)).
    pub fn on(addresses: Vec<IpAddr>) -> Self {
        Self {
            addresses,
            udp_port_range: None,
            streams: DriverConfig::default(),
            retired_socket_linger: Duration::from_secs(5),
            mdns_rate_limit: None,
            mdns_sockets: true,
            mdns_on_loopback_on_windows: false,
            address_selection: None,
            interface_check_interval: None,
        }
    }

    /// Host candidates on the addresses `selection` chooses from the host's interfaces, read
    /// again at every gathering ([`address_selection`](Self::address_selection)), any free
    /// port.
    pub fn on_interfaces(selection: AddressSelection) -> Self {
        Self {
            address_selection: Some(selection),
            interface_check_interval: Some(Duration::from_secs(2)),
            ..Self::on(Vec::new())
        }
    }

    /// With an [`interface_check_interval`](Self::interface_check_interval) (`None`: no
    /// monitoring).
    #[must_use]
    pub fn with_interface_check_interval(mut self, interval: Option<Duration>) -> Self {
        self.interface_check_interval = interval;
        self
    }

    /// Whether this configuration keeps IPv4 mDNS off loopback addresses on this system: on
    /// Windows unless [`mdns_on_loopback_on_windows`](Self::mdns_on_loopback_on_windows).
    fn skips_loopback_mdns_v4(&self) -> bool {
        cfg!(windows) && !self.mdns_on_loopback_on_windows
    }

    /// The budget this configuration's mDNS takes from: the one named, or the process's.
    pub fn mdns_rate_limit(&self) -> MdnsRateLimit {
        self.mdns_rate_limit
            .clone()
            .unwrap_or_else(process_mdns_rate_limit)
    }
}

/// Why the driver's mDNS of one address family stopped: what [`PeerDriverEvent::MdnsUnavailable`]
/// tells the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsFailure {
    /// The family: IPv6 (`true`) or IPv4.
    pub ipv6: bool,
    /// What failed.
    pub stage: MdnsStage,
    /// The operating system's error.
    pub kind: io::ErrorKind,
    /// Its code, where it has one (`EHOSTUNREACH`, `WSAENETUNREACH`, ...).
    pub os_error: Option<i32>,
    /// Its text.
    pub message: String,
}

impl MdnsFailure {
    fn new(ipv6: bool, stage: MdnsStage, error: &io::Error) -> Self {
        Self {
            ipv6,
            stage,
            kind: error.kind(),
            os_error: error.raw_os_error(),
            message: error.to_string(),
        }
    }
}

/// What failed in a [`MdnsFailure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MdnsStage {
    /// The mDNS socket could not be bound or joined to the group.
    Bind,
    /// The socket is bound but the system refuses to send to the group (no multicast route;
    /// on a Mac, an application without the Local Network permission).
    Send,
}

/// Something the driver itself reports to the application ([`PeerDriver::poll_driver_event`]),
/// beside the connection's own events.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerDriverEvent {
    /// The driver cannot send mDNS for a family: the socket could not be bound, or the system
    /// refused its sends. Told once until it works again. Its names are no longer published
    /// (`RTCPeerConnection::set_multicast_dns_publishing`) for the candidates gathered next,
    /// and the peer's `.local` names of that family will not resolve: the connection goes on
    /// over its other candidates, or fails as ICE does. The driver tries again at the next
    /// gathering and, while datagrams wait, after a back-off (1 s, doubling to 60 s).
    MdnsUnavailable(MdnsFailure),
    /// mDNS of the family works again (a datagram was sent after a failure).
    MdnsAvailable {
        /// The family: IPv6 (`true`) or IPv4.
        ipv6: bool,
    },
    /// The host's selected addresses changed ([`PeerDriverConfig::interface_check_interval`]):
    /// the sockets of `removed` are closed, ICE is restarted (answer the negotiation-needed
    /// event with an offer), and the connection was told the network changed.
    AddressesChanged {
        /// Addresses the host has now that it had not.
        added: Vec<IpAddr>,
        /// Addresses the host no longer has.
        removed: Vec<IpAddr>,
    },
    /// The host woke from sleep, or the application said the network changed
    /// ([`PeerDriver::network_changed`]), with the same addresses: the connection was told
    /// (`RTCPeerConnection::network_changed`: mDNS starts over, its first questions asking for
    /// a unicast response, RFC 6762 section 5.4).
    NetworkChanged,
}

/// The first wait before the driver tries an mDNS socket again after a failure.
const MDNS_RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest wait between two tries.
const MDNS_RETRY_MAX: Duration = Duration::from_secs(60);
/// How many sends in a row may fail before the family is declared unavailable (an error that
/// says there is no route, or no permission, does it at once).
const MDNS_FAILURES_BEFORE_UNAVAILABLE: u32 = 3;
/// How many received mDNS datagrams wait for the driver at most; past it the oldest is
/// dropped ([`PeerDriver::mdns_datagrams_dropped`]): any host on the link can send mDNS, and a
/// driver that is not stepped must not grow with it.
const MAX_QUEUED_MDNS_RECEIVED: usize = 256;

/// One family's mDNS socket, and what the driver knows of it.
struct MdnsFamily {
    socket: Option<(Arc<dyn AsyncUdpSocket>, Box<dyn JoinHandle>)>,
    /// One configured address per interface: what a message that names no address of its
    /// own (a query) leaves from, once on each interface (RFC 6762 section 14).
    links: Vec<IpAddr>,
    /// Sends that failed in a row.
    failures: u32,
    /// Reported unavailable ([`PeerDriverEvent::MdnsUnavailable`]) and not yet working again.
    unavailable: bool,
    /// Not tried again before.
    retry_at: Option<Instant>,
    backoff: Duration,
    /// Never bound: every configured address of the family is a loopback one the driver keeps
    /// mDNS off ([`PeerDriverConfig::mdns_on_loopback_on_windows`]).
    off: bool,
    /// Sends the socket was not ready for yet (`Pending`: its reactor has not reported it
    /// writable, as before the first send after the bind), in order, at most
    /// [`MAX_WAITING_SENDS`]; they leave when it is ([`PeerDriver::step`]).
    waiting: VecDeque<MdnsWaiting>,
}

/// One route of an mDNS datagram ([`MdnsSockets::routes`]) waiting for its family's socket.
struct MdnsWaiting {
    /// The datagram's ([`PeerDriver::mdns_waiting`]): it is booked sent or unsent once
    /// every route of it has been offered.
    id: u64,
    destination: SocketAddr,
    source: Option<IpAddr>,
    message: BytesMut,
}

impl MdnsWaiting {
    fn poll_send(
        &self,
        socket: &dyn AsyncUdpSocket,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        socket.poll_send(
            cx,
            &Transmit {
                destination: self.destination,
                contents: &self.message,
                traffic_class: 0,
                segment_size: None,
                source: self.source,
            },
        )
    }
}

impl MdnsFamily {
    fn new(links: Vec<IpAddr>) -> Self {
        Self {
            off: false,
            socket: None,
            links,
            failures: 0,
            unavailable: false,
            retry_at: None,
            backoff: MDNS_RETRY_FIRST,
            waiting: VecDeque::new(),
        }
    }

    /// Closes the socket; what waited for it is returned (the datagrams' ids), unsent.
    fn close(&mut self) -> Vec<u64> {
        if let Some((_, reader)) = self.socket.take() {
            reader.abort();
        }
        self.waiting.drain(..).map(|w| w.id).collect()
    }

    /// Offers the first waiting route to the socket: it and the send's result once the
    /// socket took or refused it, `Pending` (the route kept first) while it is not ready.
    fn poll_waiting(&mut self, cx: &mut Context<'_>) -> Poll<(MdnsWaiting, io::Result<usize>)> {
        let Some((socket, _)) = &self.socket else {
            return Poll::Pending;
        };
        let Some(next) = self.waiting.front() else {
            return Poll::Pending;
        };
        match next.poll_send(socket.as_ref(), cx) {
            Poll::Ready(result) => {
                let next = self.waiting.pop_front().expect("the front");
                Poll::Ready((next, result))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for MdnsFamily {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// The host's mDNS sockets of a driver, bound at the connection's first mDNS datagram.
struct MdnsSockets {
    v4: MdnsFamily,
    v6: MdnsFamily,
    /// For an IPv6 address, the configured IPv4 address of the same interface: an IPv6
    /// record's messages also leave on the IPv4 group of its own interface.
    companions: Vec<(IpAddr, IpAddr)>,
    /// IPv4 mDNS is kept off loopback addresses: a message about one is sent nowhere
    /// ([`PeerDriverConfig::mdns_on_loopback_on_windows`]).
    skips_loopback_v4: bool,
}

impl MdnsSockets {
    /// Where one mDNS datagram of the engine goes: (destination, address it leaves from).
    /// The engine names the address of the record a message is about (its own interface's,
    /// RFC 6762 section 14), or the unspecified address for a query; it addresses every
    /// multicast message to the IPv4 group. An IPv4 record's message leaves from its address
    /// on the IPv4 group; an IPv6 record's from its address on the IPv6 group, and from the
    /// IPv4 address of its interface on the IPv4 group where the driver has one (resolvers
    /// that listen on one family); a query once from each interface, on each family's group.
    /// A multicast message about an IPv4 loopback address goes nowhere when
    /// [`skips_loopback_v4`](Self::skips_loopback_v4).
    fn routes(&self, from: IpAddr, to: SocketAddr) -> Vec<(SocketAddr, Option<IpAddr>)> {
        let group_v4 = SocketAddr::new(MDNS_MULTICAST_IPV4.into(), MDNS_PORT);
        let group_v6 = SocketAddr::new(MDNS_MULTICAST_IPV6.into(), MDNS_PORT);
        if !to.ip().is_multicast() {
            // A unicast reply to an asker (RFC 6762 sections 5.5, 6.7).
            let source = (!from.is_unspecified() && from.is_ipv4() == to.is_ipv4()).then_some(from);
            return vec![(to, source)];
        }
        if self.skips_loopback_v4 && from.is_loopback() && from.is_ipv4() {
            // Not on the group from loopback (Windows: the destination-cache route it leaves).
            return vec![];
        }
        if from.is_unspecified() {
            let routes: Vec<_> = (self.v4.links.iter().map(|ip| (group_v4, Some(*ip))))
                .chain(self.v6.links.iter().map(|ip| (group_v6, Some(*ip))))
                .collect();
            if routes.is_empty() {
                return vec![(to, None)];
            }
            return routes;
        }
        match from {
            IpAddr::V4(_) => vec![(group_v4, Some(from))],
            IpAddr::V6(_) => std::iter::once((group_v6, Some(from)))
                .chain(
                    self.companions
                        .iter()
                        .filter(|(v6, _)| *v6 == from)
                        .map(|(_, v4)| (group_v4, Some(*v4))),
                )
                .collect(),
        }
    }
}

/// `addresses` with one per interface (the first of each), of one family. An address on no
/// interface the host lists (a mock network's) counts as an interface of its own.
fn one_per_interface(addresses: &[IpAddr], ipv4: bool) -> Vec<IpAddr> {
    let mut seen = HashSet::new();
    addresses
        .iter()
        .copied()
        .filter(|ip| ip.is_ipv4() == ipv4 && !ip.is_unspecified())
        .filter(|ip| seen.insert(runtime::interface_name(*ip).unwrap_or_else(|| ip.to_string())))
        .collect()
}

/// The addresses whose interfaces get mDNS: `addresses` without the IPv4 loopback ones when
/// `skips_loopback_v4` ([`PeerDriverConfig::mdns_on_loopback_on_windows`]).
fn mdns_addresses(addresses: &[IpAddr], skips_loopback_v4: bool) -> Vec<IpAddr> {
    addresses
        .iter()
        .copied()
        .filter(|ip| !(skips_loopback_v4 && ip.is_ipv4() && ip.is_loopback()))
        .collect()
}

/// Says once per process that IPv4 mDNS is kept off loopback on Windows.
fn note_loopback_mdns_skipped() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        log::info!(
            "no IPv4 mDNS on loopback on Windows: it would leave the group's destination-cache \
             route on loopback for the whole host (PeerDriverConfig::mdns_on_loopback_on_windows)"
        );
    });
}

/// One UDP socket of the connection, with the reader that hands its datagrams to the driver.
struct HostSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    local: SocketAddr,
    /// The section its candidate was added for.
    mid: String,
    /// Set when the engine refused its address for `transport` (`OnLocalCandidatesNeeded`):
    /// it is closed once that transport has selected a pair on another socket, or closed.
    retired_for: Option<RTCTransportId>,
    /// Once its transport selected a pair on another socket: when it is closed.
    close_at: Option<Instant>,
    /// The transport whose selected candidate pair has its candidate as the local one (the
    /// last `SelectedCandidatePairChange`): through an ICE restart the transport keeps sending
    /// on that pair until the restart selects one (RFC 8445 section 9: "during the restart,
    /// data can continue to be sent using existing data sessions"), so the socket stays
    /// open until then ([`PeerDriver::match_sockets_to_candidates`]).
    selected_by: Option<RTCTransportId>,
    /// Counted in [`PeerDriver::unmarked_sockets`] (the platform refused to mark it: its
    /// datagrams leave unmarked).
    counted_unmarked: bool,
    /// The Don't Fragment state set on it: `None` while it has the system's default (no
    /// datagram asked for DF yet), or once the platform refused the option.
    dont_fragment: Option<bool>,
    /// The platform refused to set Don't Fragment: its datagrams keep the system's default.
    dont_fragment_refused: bool,
    /// Datagrams the socket was not ready for yet (its send returned `Pending`: a socket the
    /// runtime's reactor has not reported writable, the first send after the bind among
    /// them), in order; [`PeerDriver::step`] waits for the socket and sends them. At most
    /// [`MAX_WAITING_SENDS`]: beyond that a datagram is lost, as from a full send buffer.
    waiting: VecDeque<WaitingSend>,
    reader: Box<dyn JoinHandle>,
}

/// The most datagrams a socket holds while it is not ready to send ([`HostSocket::waiting`]).
const MAX_WAITING_SENDS: usize = 64;

/// The places [`PeerDriver::poll_event`]'s queue keeps once drained: what one event's growth
/// makes. A queue that a burst grew beyond it is let go.
const EVENTS_KEPT: usize = 4;

/// A datagram of the engine waiting for its socket, with the marking it is to go with.
struct WaitingSend {
    datagram: TaggedBytesMut,
    traffic_class: u8,
    dont_fragment: bool,
}

impl HostSocket {
    /// Whether it serves its transport's current generation: not retired, and not closing
    /// (a rolled-back generation's socket kept open only for the engine's TURN release).
    fn serves(&self) -> bool {
        self.retired_for.is_none() && self.close_at.is_none()
    }

    /// Offers `waiting` to the socket: the engine's Don't Fragment for this datagram (RFC 8261
    /// section 5; RFC 9260 section 6.9: a fragment made before a path MTU reduction is sent
    /// fragmentable) is set on the socket first when it differs from the socket's state (a
    /// socket keeps the system's default until a datagram first asks for DF). `Pending`: the
    /// socket is not ready yet, and `cx` is woken when it may be.
    fn poll_transmit(
        &mut self,
        cx: &mut Context<'_>,
        waiting: &WaitingSend,
    ) -> Poll<io::Result<usize>> {
        let dont_fragment = waiting.dont_fragment;
        if !self.dont_fragment_refused
            && self.dont_fragment != Some(dont_fragment)
            && (dont_fragment || self.dont_fragment.is_some())
        {
            match self.socket.set_dont_fragment(dont_fragment) {
                Ok(()) => self.dont_fragment = Some(dont_fragment),
                Err(_) => {
                    self.dont_fragment_refused = true;
                    self.dont_fragment = None;
                }
            }
        }
        self.socket.poll_send(
            cx,
            &Transmit {
                destination: waiting.datagram.transport.peer_addr,
                contents: &waiting.datagram.message,
                traffic_class: waiting.traffic_class,
                segment_size: None,
                source: None,
            },
        )
    }

    /// Offers the first waiting datagram to the socket: it and the send's result once the
    /// socket took or refused it, `Pending` (the datagram kept first) while it is not ready.
    fn poll_waiting(&mut self, cx: &mut Context<'_>) -> Poll<(WaitingSend, io::Result<usize>)> {
        let Some(next) = self.waiting.pop_front() else {
            return Poll::Pending;
        };
        match self.poll_transmit(cx, &next) {
            Poll::Ready(result) => Poll::Ready((next, result)),
            Poll::Pending => {
                self.waiting.push_front(next);
                Poll::Pending
            }
        }
    }
}

impl Drop for HostSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Drives an `RTCPeerConnection` over sockets of its own (see the [module documentation](self)).
pub struct PeerDriver {
    runtime: Arc<dyn Runtime>,
    pc: RTCPeerConnection,
    streams: StreamDriver,
    config: PeerDriverConfig,
    sockets: Vec<HostSocket>,
    datagrams_tx: async_channel::Sender<Received>,
    /// Pinned so that the step polls it as a stream (its listener kept between steps).
    datagrams: Pin<Box<async_channel::Receiver<Received>>>,
    /// What the mDNS sockets received: bounded, the oldest dropped. Made when the first mDNS
    /// socket is bound: a bounded channel holds its places from the start (256 datagrams,
    /// about 32 KiB), which a connection without mDNS never uses.
    mdns_channel: Option<MdnsChannel>,
    /// Received mDNS datagrams dropped from a full queue ([`Self::mdns_datagrams_dropped`]).
    mdns_dropped: Arc<AtomicU64>,
    /// The driver's own events ([`Self::poll_driver_event`]).
    driver_events: VecDeque<PeerDriverEvent>,
    /// mDNS sends the system refused ([`Self::mdns_send_failures`]).
    mdns_send_failures: u64,
    /// mDNS socket binds that failed ([`Self::mdns_bind_failures`]).
    mdns_bind_failures: u64,
    /// [`Self::shutdown`] ran: nothing is left for `Drop` to do.
    shut_down: bool,
    /// The engine's events, for the application, after the driver had its look.
    events: VecDeque<RTCPeerConnectionEvent>,
    /// The transports whose generation the driver gathered for on an
    /// `OnLocalCandidatesNeeded`: their `gatheringstatechange` that follows needs nothing.
    gathered: HashSet<RTCTransportId>,
    /// Datagrams the engine wrote that no socket sent ([`Self::unsent_datagrams`]).
    unsent: u64,
    /// The connection's mDNS datagrams, held to the budget.
    mdns_egress: MdnsEgress,
    /// `None` until the connection writes its first mDNS datagram, or, with
    /// `QueryAndGather`, until it gathers.
    mdns_sockets: Option<MdnsSockets>,
    /// What the connection was last told about the families its names can be published for.
    mdns_publishing_told: Option<MulticastDnsPublishing>,
    /// mDNS datagrams sent ([`Self::mdns_datagrams_sent`]).
    mdns_sent: u64,
    /// The mDNS datagrams with a route waiting for its socket ([`MdnsFamily::waiting`]), by
    /// id: how many routes still wait, and whether a route already sent it.
    mdns_waiting: HashMap<u64, (usize, bool)>,
    /// The id of the next mDNS datagram.
    next_mdns_id: u64,
    /// mDNS datagrams received ([`Self::mdns_datagrams_received`]).
    mdns_received: u64,
    /// Sockets on which the platform refused a TOS / Traffic Class ([`Self::unmarked_sockets`]).
    unmarked_sockets: u64,
    /// Datagrams sent, by the TOS / Traffic Class their socket had ([`Self::sent_by_traffic_class`]).
    sent_by_traffic_class: std::collections::BTreeMap<u8, u64>,
    /// The latest time given to the engine with a datagram or a timeout: a received datagram's
    /// time is never earlier ([`Self::feed`]).
    engine_time: Instant,
    /// The selected addresses the interface monitor last saw (`None`: not yet).
    monitored: Option<Vec<IpAddr>>,
    /// When the monitor reads the interfaces next.
    next_interface_check: Option<Instant>,
    /// The monotonic and wall clocks at the monitor's last look, for wake detection.
    wall_mark: Option<(Instant, std::time::SystemTime)>,
    /// The step's timer, kept from one step to the next while its deadline still holds (a
    /// step that ends for a datagram or a command leaves it armed): no timer is made and
    /// registered again at every step.
    timer: Option<StepTimer>,
    /// Steps in a row that ran a deadline already due without waiting
    /// ([`MAX_IMMEDIATE_STEPS`]).
    immediate_steps: u32,
}

/// The queue of what the mDNS sockets received: its sender (the readers') and its receiver,
/// pinned so that the step polls it as a stream.
type MdnsChannel = (
    async_channel::Sender<Received>,
    Pin<Box<async_channel::Receiver<Received>>>,
);

/// The timer a step waits on ([`PeerDriver::step`]): when it fires, and whether that is the
/// step's longest wait (`soft`: firing earlier only costs a step that finds nothing due) or a
/// deadline of the connection or the driver (fired exactly then).
struct StepTimer {
    at: Instant,
    soft: bool,
    sleep: runtime::BoxFuture<'static, ()>,
}

/// How a step waits ([`plan_wait`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitPlan {
    /// Not at all: its deadline is due (`soft`: it is the step's longest wait, zero).
    Immediate { soft: bool },
    /// On the timer already armed.
    Armed,
    /// On a new timer at `at`.
    Arm { at: Instant, soft: bool },
}

/// How a step at `now` waits: until the earliest deadline of the connection and the driver
/// (`hard`), and at most `wait`. A deadline already due runs at once (the inputs are still
/// looked at first), with no timer, whose runtime would round "now" up to its next tick, unless
/// `immediate_steps` steps in a row did so already ([`MAX_IMMEDIATE_STEPS`]); a step asked
/// not to wait at all (`wait` zero) does not wait either. Otherwise the timer `armed` (when it
/// fires, whether it was a longest wait) still serves when it fires at the deadline, or when
/// it is a longest wait that fires before it (the step then finds nothing due and waits
/// again); else a new one is armed.
fn plan_wait(
    now: Instant,
    hard: Option<Instant>,
    wait: Duration,
    armed: Option<(Instant, bool)>,
    immediate_steps: u32,
) -> WaitPlan {
    let longest = now + wait;
    let (deadline, soft) = match hard {
        Some(at) if at < longest => (at.max(now), false),
        _ => (longest, true),
    };
    if deadline <= now && (soft || immediate_steps < MAX_IMMEDIATE_STEPS) {
        return WaitPlan::Immediate { soft };
    }
    match armed {
        Some((at, armed_soft)) if at == deadline || (armed_soft && at <= deadline) => {
            WaitPlan::Armed
        }
        _ => WaitPlan::Arm { at: deadline, soft },
    }
}

/// Steps in a row that run a deadline already due at once, without a timer. A runtime timer
/// does not fire "now": tokio's rounds every deadline up to the next millisecond, so each
/// "at once" of the connection (a connectivity check after a candidate is added, the next step
/// of a handshake) cost up to a millisecond of waiting. Past this many in a row with nothing
/// read or written in between, a due deadline waits for the runtime's timer again, as before,
/// so that a deadline the connection keeps reporting due (which no timeout clears) cannot spin
/// the loop.
const MAX_IMMEDIATE_STEPS: u32 = 32;

impl PeerDriver {
    /// A driver for `pc` on tokio ([`runtime::TokioRuntime::new`]: it must be used inside a
    /// tokio runtime), with no socket yet: it binds when the connection's first local
    /// description begins gathering. Feature `runtime-tokio` (on by default).
    #[cfg(feature = "runtime-tokio")]
    pub fn new(pc: RTCPeerConnection, config: PeerDriverConfig) -> Self {
        Self::with_runtime(Arc::new(runtime::TokioRuntime::new()), pc, config)
    }

    /// A driver for `pc` on `runtime`, with no socket yet: it binds when the connection's first
    /// local description begins gathering. Every time it gives the connection is the
    /// runtime's ([`Runtime::now`]).
    pub fn with_runtime(
        runtime: Arc<dyn Runtime>,
        pc: RTCPeerConnection,
        config: PeerDriverConfig,
    ) -> Self {
        // The driver hands each mDNS datagram over with its destination (the group's where it
        // knows the datagram arrived there: RFC 6762 section 11 then deems it on the link).
        let mut pc = pc;
        pc.set_multicast_dns_destination_reported(true);
        let virtual_clock = runtime.virtual_clock();
        let runtime_now = runtime.now();
        let (datagrams_tx, datagrams) = async_channel::unbounded();
        Self {
            streams: StreamDriver::with_runtime(runtime.clone(), config.streams),
            runtime,
            pc,
            sockets: Vec::new(),
            datagrams_tx,
            datagrams: Box::pin(datagrams),
            mdns_channel: None,
            mdns_dropped: Arc::new(AtomicU64::new(0)),
            driver_events: VecDeque::new(),
            mdns_send_failures: 0,
            mdns_bind_failures: 0,
            shut_down: false,
            events: VecDeque::new(),
            gathered: HashSet::new(),
            unsent: 0,
            // A driver on a virtual clock does not share the process's budget, whose times
            // are the wall clock's: a mock clock ahead would leave it empty for real drivers,
            // one behind would never see it refill.
            mdns_egress: MdnsEgress::new(match &config.mdns_rate_limit {
                None if virtual_clock => MdnsRateLimit::default(),
                _ => config.mdns_rate_limit(),
            }),
            mdns_sockets: None,
            mdns_publishing_told: None,
            mdns_sent: 0,
            mdns_waiting: HashMap::new(),
            next_mdns_id: 0,
            mdns_received: 0,
            config,
            unmarked_sockets: 0,
            sent_by_traffic_class: std::collections::BTreeMap::new(),
            engine_time: runtime_now,
            monitored: None,
            next_interface_check: None,
            wall_mark: None,
            timer: None,
            immediate_steps: 0,
        }
    }

    /// The runtime the driver runs on.
    pub fn runtime(&self) -> &Arc<dyn Runtime> {
        &self.runtime
    }

    /// The connection's `targetLatency` (webrtc-extensions section 16), which the driver, as
    /// what sets up the network link, reads: "lowest" asks it to optimise latency, with "a
    /// technique like network slicing" (ETSI TS 128 530) where one is available. None is: the
    /// socket interfaces the driver uses on Linux, macOS, Windows and the BSDs expose no
    /// network slice or latency class to a process (on Android a slice is requested through
    /// `ConnectivityManager`, outside any socket). The driver's sockets are therefore the same
    /// under both values; DSCP marking (RFC 8837) is the engine's per flow either way.
    pub fn target_latency(
        &self,
    ) -> rtci::peer_connection::configuration::RTCConfigurationTargetLatency {
        self.pc.get_configuration().target_latency()
    }

    /// The peer connection.
    pub fn pc(&self) -> &RTCPeerConnection {
        &self.pc
    }

    /// The peer connection, for signalling, media and data channels. Call
    /// [`flush`](Self::flush) (or [`step`](Self::step)) after changing it, so that what it
    /// wants to send leaves and the driver sees its events.
    pub fn pc_mut(&mut self) -> &mut RTCPeerConnection {
        &mut self.pc
    }

    /// The local addresses of the UDP sockets open, the previous ones still waiting for a new
    /// pair included.
    pub fn local_addresses(&self) -> Vec<SocketAddr> {
        self.sockets.iter().map(|s| s.local).collect()
    }

    /// How many datagrams the connection wrote that were not sent: from a local address with
    /// no open socket (one closed already), refused by the socket (an error, its send buffer
    /// full among them: UDP drops them, as the wire would), or still waiting for a socket that
    /// was not ready when it closed, or beyond the 64 such a socket holds. A socket that is
    /// only not ready yet (the runtime's reactor has not reported it writable, as before the
    /// first send after the bind) refuses nothing: the datagram waits for it. Counted so that
    /// none is lost unseen.
    pub fn unsent_datagrams(&self) -> u64 {
        self.unsent
    }

    /// How many mDNS datagrams the driver sent for the connection (queries, probes,
    /// announcements, answers, goodbyes), after the budget let them go.
    pub fn mdns_datagrams_sent(&self) -> u64 {
        self.mdns_sent
    }

    /// How many datagrams the driver's mDNS sockets received and handed to the connection
    /// (its own looped back by the host included).
    pub fn mdns_datagrams_received(&self) -> u64 {
        self.mdns_received
    }

    /// How many mDNS sends the system refused (to a group or an asker): a host without a
    /// multicast route, a Mac application without the Local Network permission.
    pub fn mdns_send_failures(&self) -> u64 {
        self.mdns_send_failures
    }

    /// How many times an mDNS socket could not be bound or joined.
    pub fn mdns_bind_failures(&self) -> u64 {
        self.mdns_bind_failures
    }

    /// How many received mDNS datagrams were dropped because the driver was not stepped fast
    /// enough (the oldest go first; at most 256 wait).
    pub fn mdns_datagrams_dropped(&self) -> u64 {
        self.mdns_dropped.load(Ordering::Relaxed)
    }

    /// Whether the driver can send mDNS for a family now: its socket is bound and its sends
    /// have not been refused since (see [`PeerDriverEvent::MdnsUnavailable`]).
    pub fn mdns_available(&self, ipv6: bool) -> bool {
        self.mdns_sockets.as_ref().is_some_and(|m| {
            let family = if ipv6 { &m.v6 } else { &m.v4 };
            family.socket.is_some() && !family.unavailable
        })
    }

    /// The next event of the driver itself (mDNS that cannot be sent, and that works again).
    pub fn poll_driver_event(&mut self) -> Option<PeerDriverEvent> {
        self.driver_events.pop_front()
    }

    /// How many sockets the platform refused a TOS / Traffic Class on: their datagrams leave
    /// without the DSCP the engine asked for (Windows without qWAVE, an IPv6 socket where the
    /// platform has no `IPV6_TCLASS`; see [`sockets::set_traffic_class`]).
    pub fn unmarked_sockets(&self) -> u64 {
        self.unmarked_sockets
    }

    /// How many datagrams were sent with each TOS / Traffic Class byte set on their socket
    /// (a socket the platform refused counts under 0).
    pub fn sent_by_traffic_class(&self) -> &std::collections::BTreeMap<u8, u64> {
        &self.sent_by_traffic_class
    }

    /// The TOS / Traffic Class byte the operating system reports for the UDP socket bound to
    /// `local` (`getsockopt` of `IP_TOS` / `IPV6_TCLASS`): what its next datagram carries.
    /// `None` without such a socket.
    pub fn socket_traffic_class(&self, local: SocketAddr) -> Option<io::Result<u32>> {
        let host = self.sockets.iter().find(|s| s.local == local)?;
        Some(host.socket.traffic_class())
    }

    /// The next event of the connection. The driver has already done what is its to do
    /// (gathering on `OnLocalCandidatesNeeded` and when a transport begins gathering, closing
    /// the previous sockets on a new selected pair, ending each generation's gathering with
    /// its end-of-candidates); the application signals the candidates of
    /// `OnIceCandidateEvent` to the peer, the end-of-candidates candidate included (W3C
    /// webrtc-pc 5.6.4: the peer's transport is "failed" only once it has it, "disconnected"
    /// until then), and handles the rest. The driver tears nothing down on "failed" or
    /// "disconnected": an application that does not relay the end-of-candidates candidate, or
    /// whose peer never sends its own, needs a timer of its own to restart or close.
    pub fn poll_event(&mut self) -> Option<RTCPeerConnectionEvent> {
        let event = self.events.pop_front();
        // Events come in bursts (a connection's start, a negotiation) and are rare between:
        // the queue's places (about 400 bytes each, dozens after a start) go once it is
        // drained, rather than staying with an idle connection.
        if event.is_none() && self.events.capacity() > EVENTS_KEPT {
            self.events = VecDeque::new();
        }
        event
    }

    /// Hands what the connection wants to send to the sockets and the stream driver, and
    /// reacts to its events, until nothing is left.
    ///
    /// # Errors
    ///
    /// A socket that cannot be bound for a transport that needs one, or a candidate the
    /// connection refuses.
    pub fn flush(&mut self) -> Result<()> {
        self.send_waiting();
        loop {
            let mut progress = false;
            while let Some(command) = self.pc.poll_stream_command() {
                self.streams.execute(command);
                progress = true;
            }
            while let Some(transmit) = self.pc.poll_stream_transmit() {
                self.streams.write(transmit);
                progress = true;
            }
            while let Some(datagram) = self.pc.poll_write() {
                self.send(datagram);
                progress = true;
            }
            while let Some(event) = self.pc.poll_event() {
                self.on_event(&event)?;
                self.events.push_back(event);
                progress = true;
            }
            if !progress {
                self.send_mdns(self.runtime.now());
                return Ok(());
            }
        }
    }

    /// Ends the connection and the driver in order: closes the connection, sends what it
    /// writes on closing (the mDNS goodbyes of its published names, RFC 6762 section 10.1:
    /// records with TTL 0, so that the link's caches drop them at once instead of holding them
    /// for their 120 s; draft-ietf-mmusic-mdns-ice-candidates section 7.1; and the deletion of
    /// each of the engine's TURN allocations over UDP, a Refresh of LIFETIME 0, RFC 8656
    /// section 8), waiting up to `linger` for the mDNS budget to let the goodbyes go and for
    /// the TURN releases to be answered (the closed connection retransmits them, RFC 8489
    /// section 6.2.1, and reads their answers from the driver's sockets:
    /// `OnTurnAllocationReleased` for each, in [`poll_event`](Self::poll_event)), then closes
    /// every socket of the driver, which leaves the mDNS groups. A server whose allocation is
    /// deleted at once accepts a new one from the same address and port at once (RFC 8656
    /// section 7.2: a live allocation on a 5-tuple refuses another with 437). An application
    /// that ends on a signal (SIGTERM, SIGINT) calls this from its handler. The driver is not
    /// to be stepped afterwards.
    ///
    /// Dropping a driver that was not shut down does what can be done without waiting (see
    /// [`Drop`](#impl-Drop-for-PeerDriver)).
    ///
    /// # Errors
    ///
    /// As [`flush`](Self::flush).
    pub async fn shutdown(&mut self, linger: Duration) -> Result<()> {
        // The connection may be closed already: the application's own `close()`.
        let _ = self.pc.close();
        self.shut_down = true;
        let until = self.runtime.now() + linger;
        loop {
            self.flush()?;
            let now = self.runtime.now();
            let mdns_waiting = self.mdns_egress.next_ready(now).is_some();
            // The closed connection keeps a timer exactly while a TURN transaction is left.
            let turn_waiting = self.pc.poll_timeout().is_some()
                && !self.pc.turn_local_addresses_in_use().is_empty();
            // Datagrams a socket was not ready for yet (a TURN release or an mDNS goodbye
            // among them).
            let sends_waiting =
                self.sockets.iter().any(|s| !s.waiting.is_empty()) || !self.mdns_waiting.is_empty();
            if now >= until || !(mdns_waiting || turn_waiting || sends_waiting) {
                break;
            }
            // Reads the sockets (the releases' answers), runs the timers (their
            // retransmissions), and lets the budget's goodbyes go.
            self.step(until - now).await?;
        }
        // Closing a socket leaves its groups (the system drops its memberships).
        self.drop_mdns_sockets();
        self.unsent += self
            .sockets
            .iter()
            .map(|s| s.waiting.len() as u64)
            .sum::<u64>();
        self.sockets.clear();
        Ok(())
    }

    /// One round: flushes, then waits up to `wait` (less when a timer of the connection or
    /// of the driver is due first) for a datagram, a stream input, a socket ready for a
    /// datagram that waited for it (one not ready when the connection wrote it, as before the
    /// first send after the bind) or the timer, hands it over, runs the connection's timers if
    /// they are due, and flushes again.
    ///
    /// The connection's `handle_timeout` runs only when its `poll_timeout` is due (the
    /// sans-I/O contract): a datagram that arrives before then is read, not followed by a
    /// pass over every timer of the pipeline.
    ///
    /// # Errors
    ///
    /// As [`flush`](Self::flush).
    pub async fn step(&mut self, wait: Duration) -> Result<()> {
        self.flush()?;
        self.step_flushed(wait).await
    }

    /// [`step`](Self::step) for a caller that flushed already and has not touched the
    /// connection since (the task loop: every round of it ends with a flush).
    pub(crate) async fn step_flushed(&mut self, wait: Duration) -> Result<()> {
        let now = self.runtime.now();
        let engine_deadline = self.pc.poll_timeout();
        let hard = engine_deadline
            .into_iter()
            .chain(self.mdns_egress.next_ready(now))
            .chain(self.next_interface_check)
            .chain(self.next_socket_close())
            .min();
        let plan = plan_wait(
            now,
            hard,
            wait,
            self.timer.as_ref().map(|t| (t.at, t.soft)),
            self.immediate_steps,
        );
        let (immediate, soft) = match plan {
            WaitPlan::Immediate { soft } => (true, soft),
            WaitPlan::Armed => (false, false),
            WaitPlan::Arm { at, soft } => {
                self.timer = Some(StepTimer {
                    at,
                    soft,
                    sleep: self.runtime.sleep_until(at),
                });
                (false, soft)
            }
        };
        let woke = {
            let datagrams = &mut self.datagrams;
            let mut mdns = self.mdns_channel.as_mut().map(|(_, rx)| rx);
            let streams = &mut self.streams;
            let timer = &mut self.timer;
            let sockets = &mut self.sockets;
            let mdns_sockets = &mut self.mdns_sockets;
            std::future::poll_fn(|cx| {
                // A socket that was not ready for a datagram: polled with this task's waker,
                // so that its readiness wakes the step.
                for (index, host) in sockets.iter_mut().enumerate() {
                    if let Poll::Ready((waiting, result)) = host.poll_waiting(cx) {
                        return Poll::Ready(Woke::Sent(index, waiting, result));
                    }
                }
                if let Some(mdns) = mdns_sockets.as_mut() {
                    for (ipv6, family) in [(false, &mut mdns.v4), (true, &mut mdns.v6)] {
                        if let Poll::Ready((waiting, result)) = family.poll_waiting(cx) {
                            return Poll::Ready(Woke::MdnsSent(ipv6, waiting, result));
                        }
                    }
                }
                // Polled as streams: a receiver keeps its listener across steps.
                if let Poll::Ready(Some(received)) = datagrams.as_mut().poll_next(cx) {
                    return Poll::Ready(Woke::Datagram(received));
                }
                if let Some(rx) = mdns.as_mut()
                    && let Poll::Ready(Some(received)) = rx.as_mut().poll_next(cx)
                {
                    return Poll::Ready(Woke::Mdns(received));
                }
                if let Poll::Ready(input) = streams.poll_next_input(cx) {
                    return Poll::Ready(Woke::Stream(input));
                }
                if immediate {
                    return Poll::Ready(Woke::Timer);
                }
                match timer.as_mut() {
                    Some(t) => t.sleep.as_mut().poll(cx).map(|()| Woke::Timer),
                    None => Poll::Pending,
                }
            })
            .await
        };
        // When the wait ended for its timer: the time it was armed for (a longest wait armed
        // by an earlier step may fire before this step's deadline).
        let mut fired_at = None;
        if matches!(woke, Woke::Timer) {
            if immediate {
                if !soft {
                    self.immediate_steps += 1;
                }
                fired_at = Some(now);
            } else {
                // A timer that fired is done with: polled again it may not be ready again.
                fired_at = self.timer.take().map(|t| t.at);
            }
        } else {
            self.immediate_steps = 0;
        }
        match woke {
            Woke::Datagram(received) => {
                self.feed(received);
                while let Ok(received) = self.datagrams.try_recv() {
                    self.feed(received);
                }
            }
            Woke::Mdns(received) => {
                self.mdns_received += 1;
                self.feed(received);
                while let Some(received) = self
                    .mdns_channel
                    .as_ref()
                    .and_then(|(_, rx)| rx.try_recv().ok())
                {
                    self.mdns_received += 1;
                    self.feed(received);
                }
            }
            Woke::Stream(input) => self.feed_stream(input),
            Woke::Sent(index, waiting, result) => {
                self.book_send(index, &waiting, result);
                self.send_waiting();
            }
            Woke::MdnsSent(ipv6, waiting, result) => {
                self.mdns_waiting_sent(ipv6, &waiting, result);
                self.send_waiting();
            }
            Woke::Timer => {}
        }
        // The engine's timers, when one is due: the one the wait was for (the timer fired),
        // or one that came due while something else woke the step. One that fails is the
        // connection's to report (its states).
        let now = self.runtime.now();
        let due_by = fired_at.map_or(now, |at| at.max(now));
        if engine_deadline.is_some_and(|at| at <= due_by) {
            self.engine_time = self.engine_time.max(now);
            let _ = self.pc.handle_timeout(now);
        }
        self.close_due_sockets(now);
        self.check_interfaces(now, false);
        self.flush()
    }

    /// Something other than the loop's own timers happened (an application command, in the
    /// task loop): the next deadline already due runs at once again
    /// ([`MAX_IMMEDIATE_STEPS`]).
    pub(crate) fn note_progress(&mut self) {
        self.immediate_steps = 0;
    }

    /// Hands a received datagram to the engine, with the time the reader took it off the
    /// socket (RFC 8888 section 3: arrival "recorded at the earliest available opportunity",
    /// not when the application next steps the driver) and the ECN codepoint the socket
    /// reported (RFC 6679 section 7.2.1: receivers "listen for ECT/CE"). The time is never
    /// earlier than one the engine was already given: a datagram that waited in the queue
    /// while the previous step ran is stamped with that step's time.
    fn feed(&mut self, received: Received) {
        let now = received.at.max(self.engine_time);
        self.engine_time = now;
        // A datagram the engine cannot take (a stray, a late one) is its business, not the
        // driver's: it goes on.
        let _ = self.pc.handle_read(tagged(received, now));
    }

    fn feed_stream(&mut self, input: DriverInput) {
        let now = self.runtime.now();
        match input {
            DriverInput::Event(event) => {
                let _ = self.pc.handle_stream_event(now, event);
            }
            DriverInput::Read { id, data } => {
                let _ = self.pc.handle_stream_read(now, id, &data);
            }
            DriverInput::Accepted(accepted) => {
                if let Some(id) = self.pc.handle_stream_accepted(
                    now,
                    accepted.listener,
                    accepted.local,
                    accepted.remote,
                ) {
                    self.streams.adopt(id, accepted);
                }
            }
        }
    }

    /// Sends a datagram of the engine on the socket of its local address, marked with the
    /// DSCP and ECN codepoint the engine gives it (`RTCPeerConnection::traffic_class`: RFC 8837
    /// Table 1 by flow and priority, RFC 8835 section 4.2): the socket's `IP_TOS` /
    /// `IPV6_TCLASS` is set before the datagram when it differs from the last one set.
    fn send(&mut self, datagram: TaggedBytesMut) {
        if datagram.transport.transport_protocol != TransportProtocol::UDP {
            return;
        }
        let local = datagram.transport.local_addr;
        if local.port() == MDNS_PORT && !self.sockets.iter().any(|s| s.local == local) {
            if !self.mdns_egress.push(datagram) {
                self.unsent += 1;
            }
            return;
        }
        let traffic_class = self.pc.traffic_class(&datagram);
        let Some(index) = self.sockets.iter().position(|s| s.local == local) else {
            self.unsent += 1;
            return;
        };
        let dont_fragment = self.pc.dont_fragment(&datagram);
        let waiting = WaitingSend {
            datagram,
            traffic_class,
            dont_fragment,
        };
        let host = &mut self.sockets[index];
        // Behind the datagrams already waiting for the socket, in order.
        if !host.waiting.is_empty() {
            if host.waiting.len() < MAX_WAITING_SENDS {
                host.waiting.push_back(waiting);
            } else {
                // UDP: a datagram the socket cannot take is lost, as on the wire.
                self.book_send(index, &waiting, Err(io::ErrorKind::WouldBlock.into()));
            }
            return;
        }
        // A socket that is not ready yet (`Pending`: its reactor has not reported it writable,
        // as before the first send after the bind) refuses nothing: the datagram waits for it
        // ([`Self::step`]). An error, `WouldBlock` included, is the system's refusal.
        let mut cx = Context::from_waker(Waker::noop());
        match host.poll_transmit(&mut cx, &waiting) {
            Poll::Ready(result) => self.book_send(index, &waiting, result),
            Poll::Pending => host.waiting.push_back(waiting),
        }
    }

    /// Sends what waits for the sockets that are ready now, in order, until each socket is
    /// not ready again or has nothing waiting.
    fn send_waiting(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        for index in 0..self.sockets.len() {
            while let Poll::Ready((waiting, result)) = self.sockets[index].poll_waiting(&mut cx) {
                self.book_send(index, &waiting, result);
            }
        }
        for ipv6 in [false, true] {
            while let Some(Poll::Ready((waiting, result))) =
                self.mdns_sockets.as_mut().map(|sockets| {
                    if ipv6 {
                        sockets.v6.poll_waiting(&mut cx)
                    } else {
                        sockets.v4.poll_waiting(&mut cx)
                    }
                })
            {
                self.mdns_waiting_sent(ipv6, &waiting, result);
            }
        }
    }

    /// Counts the end of a send on `self.sockets[index]`: sent (by its marking), or refused
    /// (unsent, and discarded on the pair; a refusal for its size told to the engine).
    fn book_send(&mut self, index: usize, waiting: &WaitingSend, result: io::Result<usize>) {
        let datagram = &waiting.datagram;
        let traffic_class = waiting.traffic_class;
        let host = &mut self.sockets[index];
        let sent = result.is_ok();
        // A send refused for its size is the one transport indication of RFC 6347 4.1.1.1 /
        // RFC 9147 section 4.4 these sockets observe: they do not read the ICMP error queue
        // (no IP_RECVERR), so an ICMP Packet Too Big never reaches the driver; a datagram
        // with DF that exceeds the path MTU the system knows is refused (EMSGSIZE), one
        // without it is fragmented by the system. A refusal names no MTU.
        let too_big = result.as_ref().is_err_and(refused_for_size);
        // The platform does not mark (RFC 8835 4.2: "appropriate to depart ... on platforms
        // where QoS marking is not implemented"): counted once per socket.
        let unmarked = host.socket.unmarked();
        if unmarked && !host.counted_unmarked {
            host.counted_unmarked = true;
            self.unmarked_sockets += 1;
        }
        if sent {
            let applied = if unmarked { 0 } else { traffic_class };
            *self.sent_by_traffic_class.entry(applied).or_default() += 1;
        } else {
            self.unsent += 1;
            // W3C webrtc-stats 8.20: `packetsDiscardedOnSend` / `bytesDiscardedOnSend` count
            // the pair's packets "discarded due to socket errors". What the engine sends on
            // other candidate pairs is STUN only (connectivity checks; RFC 7983 first byte 0
            // to 3); everything else (DTLS, SRTP / SRTCP, SCTP) is on the selected pair, which
            // `on_send_discarded` charges. A discard before a pair is selected counts nowhere.
            if !is_stun(&datagram.message) {
                self.pc.on_send_discarded(datagram.message.len());
            }
        }
        if too_big {
            let now = self.runtime.now();
            self.pc
                .handle_datagram_too_big(now, datagram.transport, None, Some(&datagram.message));
        }
    }

    /// Sends the held mDNS datagrams the budget lets go at `now`, binding the mDNS sockets at
    /// the first, each on the interface of the address the engine names for it
    /// ([`MdnsSockets::routes`]). A socket that is not ready yet (`Pending`: its reactor has
    /// not reported it writable, as right after the bind, which the first datagram of a
    /// connection always meets) refuses nothing: the route waits for it, behind the routes
    /// already waiting ([`MdnsFamily::waiting`]), and leaves from [`Self::step`]. A datagram no
    /// socket sent is unsent once none of its routes waits any more; a send the system refuses
    /// counts against its family ([`Self::mdns_send_result`]).
    fn send_mdns(&mut self, now: Instant) {
        while let Some(datagram) = self.mdns_egress.pop_ready(now) {
            self.ensure_mdns(now, false);
            let Some(sockets) = self.mdns_sockets.as_mut() else {
                self.unsent += 1;
                continue;
            };
            let routes = sockets.routes(
                datagram.transport.local_addr.ip(),
                datagram.transport.peer_addr,
            );
            let id = self.next_mdns_id;
            self.next_mdns_id += 1;
            let mut cx = Context::from_waker(Waker::noop());
            let mut results = Vec::new();
            let mut waiting = 0;
            for (destination, source) in routes {
                let ipv6 = destination.is_ipv6();
                let family = if ipv6 {
                    &mut sockets.v6
                } else {
                    &mut sockets.v4
                };
                let Some((socket, _)) = &family.socket else {
                    continue;
                };
                let route = MdnsWaiting {
                    id,
                    destination,
                    source,
                    message: datagram.message.clone(),
                };
                if !family.waiting.is_empty() {
                    // Behind the routes already waiting, in order.
                    if family.waiting.len() < MAX_WAITING_SENDS {
                        family.waiting.push_back(route);
                        waiting += 1;
                    } else {
                        // A datagram the socket cannot take is lost, as on the wire.
                        results.push((ipv6, Err(io::ErrorKind::WouldBlock.into())));
                    }
                    continue;
                }
                match route.poll_send(socket.as_ref(), &mut cx) {
                    Poll::Ready(result) => results.push((ipv6, result)),
                    Poll::Pending => {
                        family.waiting.push_back(route);
                        waiting += 1;
                    }
                }
            }
            let sent = results.iter().any(|(_, result)| result.is_ok());
            if waiting > 0 {
                self.mdns_waiting.insert(id, (waiting, sent));
            }
            for (ipv6, result) in results {
                self.mdns_send_result(ipv6, result, now);
            }
            if waiting == 0 {
                self.book_mdns(sent);
            }
        }
    }

    /// Counts an mDNS datagram whose routes have all been offered: sent by one at least, or
    /// unsent.
    fn book_mdns(&mut self, sent: bool) {
        if sent {
            self.mdns_sent += 1;
        } else {
            self.unsent += 1;
        }
    }

    /// One waiting route of mDNS datagram `id` is done, `sent` or not: the datagram is booked
    /// once none of its routes waits any more.
    fn mdns_route_done(&mut self, id: u64, sent: bool) {
        let Some((left, any_sent)) = self.mdns_waiting.get_mut(&id) else {
            return;
        };
        *left -= 1;
        *any_sent |= sent;
        if *left == 0 {
            let any_sent = *any_sent;
            self.mdns_waiting.remove(&id);
            self.book_mdns(any_sent);
        }
    }

    /// A waiting mDNS route took or refused by its socket: booked against its family and its
    /// datagram.
    fn mdns_waiting_sent(&mut self, ipv6: bool, waiting: &MdnsWaiting, result: io::Result<usize>) {
        let now = self.runtime.now();
        let sent = self.mdns_send_result(ipv6, result, now);
        self.mdns_route_done(waiting.id, sent);
    }

    /// Closes the mDNS sockets (they are bound again at their next use); the routes that
    /// waited for them are unsent.
    fn drop_mdns_sockets(&mut self) {
        let Some(mut sockets) = self.mdns_sockets.take() else {
            return;
        };
        let ids: Vec<u64> = sockets
            .v4
            .close()
            .into_iter()
            .chain(sockets.v6.close())
            .collect();
        for id in ids {
            self.mdns_route_done(id, false);
        }
    }

    /// Books one mDNS send of a family: a success makes the family available again (told
    /// once); a refusal counts, and declares the family unavailable at once when the error
    /// says there is no route or no permission, or after a few in a row. A full send buffer
    /// (`WouldBlock`, or a family with [`MAX_WAITING_SENDS`] routes waiting already) is a lost
    /// datagram, as on the wire, not a failure. (A socket only not ready yet refuses nothing:
    /// [`Self::send_mdns`].)
    fn mdns_send_result(&mut self, ipv6: bool, result: io::Result<usize>, now: Instant) -> bool {
        let Some(sockets) = self.mdns_sockets.as_mut() else {
            return false;
        };
        let family = if ipv6 {
            &mut sockets.v6
        } else {
            &mut sockets.v4
        };
        match result {
            Ok(_) => {
                family.failures = 0;
                if family.unavailable {
                    family.unavailable = false;
                    family.backoff = MDNS_RETRY_FIRST;
                    self.driver_events
                        .push_back(PeerDriverEvent::MdnsAvailable { ipv6 });
                    self.refresh_mdns_publishing();
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
            Err(e) => {
                self.mdns_send_failures += 1;
                family.failures += 1;
                if decisive(&e) || family.failures >= MDNS_FAILURES_BEFORE_UNAVAILABLE {
                    self.mdns_unavailable(ipv6, MdnsStage::Send, &e, now);
                }
                false
            }
        }
    }

    /// A family's mDNS cannot be used: its socket is closed (bound again at the next try),
    /// the next try waits a back-off, the application is told (once until it works again),
    /// and the connection learns that the family's names cannot be published.
    fn mdns_unavailable(&mut self, ipv6: bool, stage: MdnsStage, error: &io::Error, now: Instant) {
        let Some(sockets) = self.mdns_sockets.as_mut() else {
            return;
        };
        let family = if ipv6 {
            &mut sockets.v6
        } else {
            &mut sockets.v4
        };
        let dropped = family.close();
        family.failures = 0;
        family.retry_at = Some(now + family.backoff);
        family.backoff = (family.backoff * 2).min(MDNS_RETRY_MAX);
        if !family.unavailable {
            family.unavailable = true;
            self.driver_events
                .push_back(PeerDriverEvent::MdnsUnavailable(MdnsFailure::new(
                    ipv6, stage, error,
                )));
        }
        self.refresh_mdns_publishing();
        // What waited for the closed socket is lost with it.
        for id in dropped {
            self.mdns_route_done(id, false);
        }
    }

    /// The host's mDNS sockets (none with [`PeerDriverConfig::mdns_sockets`] off): each family
    /// without a socket is bound now when it never was, when `force` (a gathering), or when
    /// its back-off has passed. Each socket is joined to its group on the interface of every
    /// configured address of its family (RFC 6762 section 14: a name is answered, and a peer's
    /// asked for, on the link of its address). A bind that fails is reported
    /// ([`PeerDriverEvent::MdnsUnavailable`]) and tried again later.
    fn ensure_mdns(&mut self, now: Instant, force: bool) {
        let skips_loopback_v4 = self.config.skips_loopback_mdns_v4();
        let addresses = mdns_addresses(&self.config.addresses, skips_loopback_v4);
        if self.mdns_sockets.is_none() {
            let mut v4 = MdnsFamily::new(one_per_interface(&addresses, true));
            if addresses.len() < self.config.addresses.len() {
                note_loopback_mdns_skipped();
                // Only loopback IPv4 addresses: no IPv4 socket at all (one with no interface
                // would join and send on the system's default one).
                v4.off = !addresses.iter().any(IpAddr::is_ipv4);
            }
            let v6 = MdnsFamily::new(one_per_interface(&addresses, false));
            let companions = v6
                .links
                .iter()
                .filter_map(|ip6| {
                    let name = runtime::interface_name(*ip6)?;
                    let ip4 = v4
                        .links
                        .iter()
                        .find(|ip4| runtime::interface_name(**ip4).as_deref() == Some(&name))?;
                    Some((*ip6, *ip4))
                })
                .collect();
            self.mdns_sockets = Some(MdnsSockets {
                v4,
                v6,
                companions,
                skips_loopback_v4,
            });
        }
        if !self.config.mdns_sockets {
            return;
        }
        for ipv6 in [false, true] {
            let Some(sockets) = self.mdns_sockets.as_ref() else {
                return;
            };
            let family = if ipv6 { &sockets.v6 } else { &sockets.v4 };
            if family.off
                || family.socket.is_some()
                || !(force || family.retry_at.is_none_or(|at| now >= at))
            {
                continue;
            }
            let config = if ipv6 {
                mdns_v6(addresses.clone())
            } else {
                mdns_v4(addresses.clone())
            };
            let bound = self
                .runtime
                .bind_udp_multicast(&config)
                .and_then(|socket| Ok((socket.local_addr()?, socket)));
            match bound {
                Ok((local, socket)) => {
                    let tx = self
                        .mdns_channel
                        .get_or_insert_with(|| {
                            let (tx, rx) = async_channel::bounded(MAX_QUEUED_MDNS_RECEIVED);
                            (tx, Box::pin(rx))
                        })
                        .0
                        .clone();
                    let dropped = self.mdns_dropped.clone();
                    let reader = self.runtime.spawn(Box::pin(read_loop(
                        self.runtime.clone(),
                        socket.clone(),
                        local,
                        true,
                        move |received| match tx.force_send(received) {
                            Ok(None) => true,
                            Ok(Some(_)) => {
                                dropped.fetch_add(1, Ordering::Relaxed);
                                true
                            }
                            Err(_) => false,
                        },
                        MDNS_MAX_DATAGRAM,
                    )));
                    if let Some(sockets) = self.mdns_sockets.as_mut() {
                        let family = if ipv6 {
                            &mut sockets.v6
                        } else {
                            &mut sockets.v4
                        };
                        family.socket = Some((socket, reader));
                    }
                }
                Err(e) => {
                    self.mdns_bind_failures += 1;
                    self.mdns_unavailable(ipv6, MdnsStage::Bind, &e, now);
                }
            }
        }
        self.refresh_mdns_publishing();
    }

    /// Before the connection's host candidates, with `QueryAndGather`: binds the mDNS sockets
    /// (again, for a family that failed) and tells the connection for which address families
    /// its names can be published (draft-ietf-mmusic-mdns-ice-candidates section 3.1.1 step 4).
    fn prepare_mdns_publishing(&mut self) {
        if self.pc.multicast_dns_mode() != MulticastDnsMode::QueryAndGather {
            return;
        }
        let now = self.runtime.now();
        self.ensure_mdns(now, true);
        if self.mdns_publishing_told.is_none() {
            let publishing = self.mdns_publishing();
            self.mdns_publishing_told = Some(publishing);
            self.pc.set_multicast_dns_publishing(publishing);
        }
    }

    /// What is actually sent: an IPv4 record's messages need the IPv4 socket; an IPv6 record's
    /// leave on the IPv6 group, or on the IPv4 group of its interface.
    fn mdns_publishing(&self) -> MulticastDnsPublishing {
        let usable = |f: &MdnsFamily| f.socket.is_some() && !f.unavailable;
        self.mdns_sockets.as_ref().map_or(
            MulticastDnsPublishing {
                ipv4: false,
                ipv6: false,
            },
            |m| MulticastDnsPublishing {
                ipv4: usable(&m.v4),
                ipv6: usable(&m.v6) || (usable(&m.v4) && !m.companions.is_empty()),
            },
        )
    }

    /// Tells the connection again when what can be published changed, once it was told.
    fn refresh_mdns_publishing(&mut self) {
        let Some(told) = self.mdns_publishing_told else {
            return;
        };
        let now = self.mdns_publishing();
        if now != told {
            self.mdns_publishing_told = Some(now);
            self.pc.set_multicast_dns_publishing(now);
        }
    }

    /// With `QueryAndGather`, tells the connection which of the addresses it gathers on the
    /// operating system flags as RFC 4941 temporary IPv6 addresses
    /// (`RTCPeerConnection::set_temporary_ipv6_addresses`), so that
    /// `with_multicast_dns_expose_temporary_ipv6_addresses` can leave those unwrapped
    /// (draft-ietf-mmusic-mdns-ice-candidates section 3.1.2.3). Read from the interface list
    /// at each gathering (`shared::ifaces::temporary_ipv6_addresses`: Linux, Android, macOS
    /// and iOS report the flag; Windows and other systems mark nothing); where it cannot be
    /// read, nothing is marked and every address stays hidden.
    fn mark_temporary_addresses(&mut self) {
        if self.pc.multicast_dns_mode() != MulticastDnsMode::QueryAndGather {
            return;
        }
        let temporary: Vec<std::net::Ipv6Addr> = shared::ifaces::temporary_ipv6_addresses()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| self.config.addresses.contains(&IpAddr::V6(*t)))
            .collect();
        self.pc.set_temporary_ipv6_addresses(temporary);
    }

    fn on_event(&mut self, event: &RTCPeerConnectionEvent) -> Result<()> {
        match event {
            RTCPeerConnectionEvent::OnLocalCandidatesNeeded(needed) => {
                self.on_candidates_needed(needed)
            }
            RTCPeerConnectionEvent::OnSignalingStateChangeEvent(RTCSignalingState::Stable) => {
                self.match_sockets_to_candidates();
                Ok(())
            }
            RTCPeerConnectionEvent::OnTransportEvent(event) => match &event.event {
                RTCTransportEventKind::GatheringStateChange(RTCIceGatheringState::Gathering) => {
                    self.on_gathering_begins(event.ice_transport, event.dtls_transport)
                }
                RTCTransportEventKind::SelectedCandidatePairChange(pair) => {
                    let local = pair.local();
                    let udp = local.protocol == RTCIceProtocol::Udp;
                    for host in self.sockets.iter_mut() {
                        if udp && names_socket(&local.address, local.port, host.local) {
                            host.selected_by = Some(event.ice_transport);
                        } else if host.selected_by == Some(event.ice_transport) {
                            host.selected_by = None;
                        }
                    }
                    let on_retired = self.sockets.iter().any(|s| {
                        s.retired_for.is_some() && names_socket(&local.address, local.port, s.local)
                    });
                    if !on_retired {
                        self.release_after_linger(event.ice_transport);
                    }
                    Ok(())
                }
                RTCTransportEventKind::IceStateChange(RTCIceTransportState::Closed) => {
                    // A closed transport sends on no pair any more.
                    for host in self.sockets.iter_mut() {
                        if host.selected_by == Some(event.ice_transport) {
                            host.selected_by = None;
                        }
                    }
                    self.release(event.ice_transport);
                    Ok(())
                }
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }

    /// `OnLocalCandidatesNeeded`: new sockets for the transport, or (`DiscardedBySetting`,
    /// no address refused) the same sockets' candidates again.
    fn on_candidates_needed(&mut self, needed: &RTCLocalCandidatesNeededEvent) -> Result<()> {
        let Some(mid) = needed.mids.first().cloned() else {
            return Ok(());
        };
        let index = needed.sdp_mline_index;
        self.gathered.insert(needed.ice_transport);
        self.mark_temporary_addresses();
        if !needed.reason.needs_new_addresses() {
            // The candidates were discarded (`DiscardedBySetting`): the generation gathers on
            // the addresses the host has now (RFC 8445 section 5.1.1.1). The sockets of
            // addresses no longer selected are retired for the transport (closed once a pair
            // on a new one is selected); the others give their candidates again, and new
            // addresses get sockets.
            self.reselect_addresses();
            let addresses = self.config.addresses.clone();
            for host in self.sockets.iter_mut().filter(|s| {
                s.serves() && needed.mids.contains(&s.mid) && !addresses.contains(&s.local.ip())
            }) {
                host.retired_for = Some(needed.ice_transport);
            }
            let on: Vec<SocketAddr> = self
                .sockets
                .iter()
                .filter(|s| s.serves() && needed.mids.contains(&s.mid))
                .map(|s| s.local)
                .collect();
            if !on.is_empty() {
                let mut batch = Vec::new();
                for local in &on {
                    batch.push(host_candidate(*local, &mid, index)?);
                }
                let opened = addresses
                    .into_iter()
                    .filter(|ip| !on.iter().any(|local| local.ip() == *ip))
                    .try_for_each(|ip| {
                        batch.push(self.open_host_socket(ip, &mid, index)?);
                        Ok::<_, Error>(())
                    });
                self.pc.add_local_candidates(batch)?;
                opened?;
                return self.end_of_candidates(&mid, index);
            }
            return self.gather_section(&mid, index);
        }
        for host in self
            .sockets
            .iter_mut()
            .filter(|s| needed.refused_addresses.contains(&s.local))
        {
            host.retired_for = Some(needed.ice_transport);
        }
        if needed.reason == RTCLocalCandidatesNeededReason::TransportReplaced {
            // The transport they served is closed: nothing travels over them any more.
            self.release(needed.ice_transport);
        }
        self.gather_section(&mid, index)
    }

    /// Back in the stable state, the sockets are matched against the candidates the
    /// transports hold. A local offer that is rolled back takes its ICE restart back (RFC
    /// 9429 section 5.7: "any resources or candidates that were allocated by the abandoned
    /// local description are discarded"), the `OnLocalCandidatesNeeded` it fired included: a
    /// socket retired for it whose candidate the transport holds again carries the
    /// transport's packets as before (it is no longer retired), and a socket bound for the
    /// abandoned generation, whose candidate the transport dropped, is closed. The answer to
    /// the peer's colliding offer, if it sets up a new association, fires its own event. A
    /// socket whose candidate the transport dropped but which is still its selected pair's
    /// base (an answer's ICE restart for a new association: the stable state comes before its
    /// `OnLocalCandidatesNeeded`) is retired, not closed: the transport sends on that pair
    /// until the restart selects one.
    fn match_sockets_to_candidates(&mut self) {
        let held: Vec<(String, u16)> = self
            .pc
            .dtls_transports()
            .iter()
            .flat_map(|t| t.ice_transport().get_local_candidates())
            .filter(|c| c.protocol == RTCIceProtocol::Udp)
            .map(|c| (c.address, c.port))
            .collect();
        let holds = |local: &SocketAddr| {
            held.iter()
                .any(|(address, port)| names_socket(address, *port, *local))
        };
        let in_use = self.pc.turn_local_addresses_in_use();
        let now = self.runtime.now();
        let addresses = self.config.addresses.clone();
        for host in self.sockets.iter_mut() {
            // A socket of an address the host no longer has stays retired: the rollback
            // restores the session's candidates as they were, but the engine has withdrawn
            // that address's again (`withdraw_local_candidates_of_base`), and the socket
            // closes once the session's pair is elsewhere, as before the rollback.
            if host.retired_for.is_some()
                && holds(&host.local)
                && addresses.contains(&host.local.ip())
            {
                host.retired_for = None;
                host.close_at = None;
            } else if host.retired_for.is_none()
                && !holds(&host.local)
                && let Some(transport) = host.selected_by
            {
                // The base of the pair its transport still sends on: an ICE restart that
                // dropped the candidate keeps that pair for data until the restart selects one
                // (RFC 8445 section 9: "during the restart, data can continue to be sent using
                // existing data sessions"). An answer that sets up a new association reaches the
                // stable state before its `OnLocalCandidatesNeeded` retires the socket: it is
                // retired here, and closes once the new pair is selected plus the linger, as
                // every retired socket does.
                host.retired_for = Some(transport);
            } else if host.retired_for.is_none()
                && !holds(&host.local)
                && in_use.contains(&host.local)
            {
                // The abandoned generation's socket carries a TURN release (or an Allocate the
                // engine deletes) of the rollback: it closes once that is done.
                host.close_at = Some(now);
            }
        }
        let unsent = &mut self.unsent;
        self.sockets.retain(|s| {
            let keep = s.retired_for.is_some() || holds(&s.local) || s.close_at.is_some();
            if !keep {
                // What still waited for the socket is not sent.
                *unsent += s.waiting.len() as u64;
            }
            keep
        });
    }

    /// A transport begins gathering an ICE generation the driver was not told about: the
    /// first one (no socket of the transport yet: every section without one gets them), or a
    /// restart that kept the candidates (each is given to the new generation again).
    fn on_gathering_begins(
        &mut self,
        ice_transport: RTCTransportId,
        dtls_transport: RTCTransportId,
    ) -> Result<()> {
        if self.gathered.remove(&ice_transport) {
            return Ok(());
        }
        let Some(held) = self.pc.dtls_transport_by_id(dtls_transport).and_then(|t| {
            let ice = t.ice_transport();
            (ice.gathering_state() == RTCIceGatheringState::Gathering)
                .then(|| ice.get_local_candidates())
        }) else {
            return Ok(());
        };
        // With an address selection, the restart gathers on the addresses the host has now:
        // the sockets of addresses no longer selected are retired for the transport (closed
        // once a pair on a new one is selected, as on `OnLocalCandidatesNeeded`), and new
        // addresses get sockets.
        self.reselect_addresses();
        let addresses = self.config.addresses.clone();
        let mut gone = Vec::new();
        for host in self.sockets.iter_mut().filter(|s| {
            s.retired_for.is_none()
                && !addresses.contains(&s.local.ip())
                && held
                    .iter()
                    .any(|c| names_socket(&c.address, c.port, s.local))
        }) {
            host.retired_for = Some(ice_transport);
            gone.push(host.local);
        }
        // The restart kept their candidates (RFC 8445 section 9 with the default of
        // `with_discard_local_candidates_during_ice_restart`): the host no longer has those
        // addresses, so the new generation does not signal or pair them (section 5.1.1.4).
        // The selected pair, if on one, carries data until the restart selects another.
        for local in gone {
            self.pc.withdraw_local_candidates_of_base(local);
        }
        let kept: Vec<(SocketAddr, String)> = self
            .sockets
            .iter()
            .filter(|s| s.serves())
            .filter(|s| {
                held.iter()
                    .any(|c| names_socket(&c.address, c.port, s.local))
            })
            .map(|s| (s.local, s.mid.clone()))
            .collect();
        if kept.is_empty() {
            return self.gather();
        }
        let mid = kept[0].1.clone();
        let mut batch = Vec::new();
        for (local, _) in &kept {
            batch.push(host_candidate(*local, &mid, None)?);
        }
        let opened = addresses
            .into_iter()
            .filter(|ip| !kept.iter().any(|(local, _)| local.ip() == *ip))
            .try_for_each(|ip| {
                batch.push(self.open_host_socket(ip, &mid, None)?);
                Ok::<_, Error>(())
            });
        self.pc.add_local_candidates(batch)?;
        opened?;
        self.end_of_candidates(&mid, None)
    }

    /// Host candidates for every transport section (`ice_transport_sections`) that has no
    /// socket of its own yet, each ended with the end of its generation.
    ///
    /// # Errors
    ///
    /// As [`flush`](Self::flush).
    pub fn gather(&mut self) -> Result<()> {
        for (mid, index) in self.pc.ice_transport_sections() {
            if self.sockets.iter().any(|s| s.serves() && s.mid == mid) {
                continue;
            }
            self.gather_section(&mid, Some(index))?;
        }
        Ok(())
    }

    /// New sockets, one per configured address, for the transport of section `mid`: their
    /// host candidates, then the end of the generation.
    ///
    /// The sockets are bound first and their candidates added together
    /// (`RTCPeerConnection::add_local_candidates`): the agent ranks them in RFC 8421 section
    /// 4's order, IPv6 first with its head start, whatever order the addresses are in (a host
    /// whose preferred source is IPv4 and that has no preferred IPv6 one lists IPv4 first).
    fn gather_section(&mut self, mid: &str, index: Option<u16>) -> Result<()> {
        self.reselect_addresses();
        self.prepare_mdns_publishing();
        self.mark_temporary_addresses();
        let mut batch = Vec::new();
        let opened = self
            .config
            .addresses
            .clone()
            .into_iter()
            .try_for_each(|ip| {
                batch.push(self.open_host_socket(ip, mid, index)?);
                Ok::<_, Error>(())
            });
        // What was bound is added even when a later bind failed, as before one at a time.
        self.pc.add_local_candidates(batch)?;
        opened?;
        self.end_of_candidates(mid, index)
    }

    /// A new UDP socket on `ip` for the transport of section `mid`; its host candidate, for
    /// the caller to add.
    fn open_host_socket(
        &mut self,
        ip: IpAddr,
        mid: &str,
        index: Option<u16>,
    ) -> Result<RTCIceCandidateInit> {
        let (socket, local) = self.bind_unique_port(ip).map_err(io_error)?;
        let tx = self.datagrams_tx.clone();
        let reader = self.runtime.spawn(Box::pin(read_loop(
            self.runtime.clone(),
            socket.clone(),
            local,
            false,
            move |received| tx.try_send(received).is_ok(),
            2048,
        )));
        self.sockets.push(HostSocket {
            socket,
            local,
            mid: mid.to_owned(),
            retired_for: None,
            close_at: None,
            selected_by: None,
            counted_unmarked: false,
            dont_fragment: None,
            dont_fragment_refused: false,
            waiting: VecDeque::new(),
            reader,
        });
        host_candidate(local, mid, index)
    }

    /// With [`PeerDriverConfig::address_selection`]: the addresses the host has now. When they
    /// changed, the mDNS sockets (joined on the previous addresses' interfaces) are bound again
    /// at their next use. No address found, or no list: the previous addresses stay.
    fn reselect_addresses(&mut self) {
        let Some(selection) = self.effective_selection() else {
            return;
        };
        match selection.select(self.runtime.as_ref(), &self.config.addresses) {
            Ok(addresses) if !addresses.is_empty() => {
                if addresses != self.config.addresses {
                    log::debug!("addresses now {addresses:?}");
                    self.config.addresses = addresses;
                    self.drop_mdns_sockets();
                }
            }
            Ok(_) => log::debug!("address selection found no address; keeping the previous ones"),
            Err(e) => log::debug!("interfaces not listed ({e}); keeping the previous addresses"),
        }
        self.monitored = Some(self.config.addresses.clone());
    }

    /// [`PeerDriverConfig::address_selection`] with what the connection itself says: the IP
    /// addresses of its `turn:` / `turns:` servers as routes for Mode 2 (RFC 8828 section 5.2:
    /// "the preferred route MUST be through this TURN server"), and one address per family
    /// for a lite connection (RFC 8445 section 5.2).
    fn effective_selection(&self) -> Option<AddressSelection> {
        let mut selection = self.config.address_selection.clone()?;
        for server in self.pc.get_configuration().ice_servers() {
            for ip in server.urls.iter().filter_map(|url| turn_server_ip(url)) {
                if !selection.route_via.contains(&ip) {
                    selection.route_via.push(ip);
                }
            }
        }
        if self.pc.is_ice_lite() {
            selection.one_per_family = true;
        }
        Some(selection)
    }

    /// Gives the user's consent to Mode 1 (every interface, RFC 8828 section 5.2), or takes it
    /// back ([`AddressSelection::user_consent`]): from the next gathering on (an ICE restart's;
    /// the interface monitor does not restart ICE for it). Without an address selection it
    /// changes nothing.
    pub fn set_user_consent(&mut self, consent: bool) {
        if let Some(selection) = self.config.address_selection.as_mut() {
            selection.user_consent = consent;
            // The monitor takes the new mode's addresses as the base line.
            self.monitored = None;
        }
    }

    /// The application learnt that the network may have changed (an operating system
    /// notification: wake, link up, address change): the driver reads the interfaces now, as
    /// the monitor does ([`PeerDriverConfig::interface_check_interval`]), and tells the
    /// connection (`RTCPeerConnection::network_changed`) even when the addresses are the same.
    pub fn network_changed(&mut self) {
        let now = self.runtime.now();
        self.check_interfaces(now, true);
    }

    /// The interface monitor ([`PeerDriverConfig::interface_check_interval`]): `forced`, a
    /// check on the application's word.
    fn check_interfaces(&mut self, now: Instant, forced: bool) {
        let interval = self.config.interface_check_interval;
        if !forced {
            let Some(interval) = interval else {
                return;
            };
            if self.next_interface_check.is_some_and(|at| now < at) {
                return;
            }
            self.next_interface_check = Some(now + interval);
        }
        let woke = self.woke_from_sleep(now);
        let changed = match (self.effective_selection(), self.monitored.clone()) {
            // Before the first gathering there is nothing to change.
            (Some(selection), Some(previous)) if !self.sockets.is_empty() => {
                match selection.select(self.runtime.as_ref(), &self.config.addresses) {
                    Ok(current) if !current.is_empty() && current != previous => {
                        Some((previous, current))
                    }
                    _ => None,
                }
            }
            (Some(selection), None) => {
                if let Ok(current) = selection.select(self.runtime.as_ref(), &self.config.addresses)
                {
                    self.monitored = Some(current);
                }
                None
            }
            _ => None,
        };
        if let Some((previous, current)) = changed {
            let added: Vec<IpAddr> = current
                .iter()
                .copied()
                .filter(|ip| !previous.contains(ip))
                .collect();
            let removed: Vec<IpAddr> = previous
                .iter()
                .copied()
                .filter(|ip| !current.contains(ip))
                .collect();
            self.monitored = Some(current);
            // RFC 8445 section 5.1.1.4: candidates whose base went are invalid: withdrawn, so
            // that the restart below does not carry them into its generation; their sockets
            // close (once the engine's TURN client is done with them).
            let mut gone = Vec::new();
            for host in self
                .sockets
                .iter_mut()
                .filter(|s| removed.contains(&s.local.ip()) && s.close_at.is_none())
            {
                host.close_at = Some(now);
                gone.push(host.local);
            }
            for local in gone {
                self.pc.withdraw_local_candidates_of_base(local);
            }
            // What the engine let go with them leaves before their sockets close, if the
            // system still takes it: the Refresh of LIFETIME 0 of a TURN allocation made
            // through such an address (RFC 8656 section 8.1; sent once, the engine does not wait
            // for an answer that cannot come back).
            while let Some(datagram) = self.pc.poll_write() {
                self.send(datagram);
            }
            self.close_due_sockets(now);
            // A new generation gathers on the addresses the host has now.
            self.pc.restart_ice();
            self.pc.network_changed();
            self.driver_events
                .push_back(PeerDriverEvent::AddressesChanged { added, removed });
        } else if woke || forced {
            self.pc.network_changed();
            self.driver_events
                .push_back(PeerDriverEvent::NetworkChanged);
        }
    }

    /// Whether the host slept since the monitor's last look: the wall clock moved at least 5
    /// seconds further than the runtime's monotonic one (which stops in suspend on Linux and
    /// macOS). Never on a virtual clock.
    fn woke_from_sleep(&mut self, now: Instant) -> bool {
        if self.runtime.virtual_clock() {
            return false;
        }
        let wall = std::time::SystemTime::now();
        let woke = self.wall_mark.is_some_and(|(then, wall_then)| {
            let monotonic = now.saturating_duration_since(then);
            let walked = wall.duration_since(wall_then).unwrap_or_default();
            walked.saturating_sub(monotonic) >= Duration::from_secs(5)
        });
        self.wall_mark = Some((now, wall));
        woke
    }

    /// A UDP socket on `ip`; with `QueryAndGather`, one whose port no other socket of the
    /// driver has: a `.local` candidate names its socket by port alone ([`names_socket`]), so
    /// ports are kept unique across the driver's addresses (the system gives each address its
    /// own ports, and a port-range cursor comes round again). Where the range has no such port
    /// left after [`MAX_PORT_ATTEMPTS`] binds, the last one is taken: two sockets then share a
    /// port, and a retired one may stay open until its transport closes.
    fn bind_unique_port(&self, ip: IpAddr) -> io::Result<(Arc<dyn AsyncUdpSocket>, SocketAddr)> {
        let unique = self.pc.multicast_dns_mode() == MulticastDnsMode::QueryAndGather;
        // Sockets refused for their port stay bound until the end, so that the next bind
        // cannot be given the same port again.
        let mut refused = Vec::new();
        for _ in 0..MAX_PORT_ATTEMPTS {
            let socket = match self.config.udp_port_range {
                Some(range) => sockets::bind_runtime_udp_in_range(self.runtime.as_ref(), ip, range),
                None => self.runtime.bind_udp(SocketAddr::new(ip, 0)),
            };
            let socket = match socket {
                Ok(socket) => socket,
                // The range is full now that the refused sockets hold their ports.
                Err(e) if !refused.is_empty() && e.kind() == io::ErrorKind::AddrInUse => break,
                Err(e) => return Err(e),
            };
            let local = socket.local_addr()?;
            if !unique || !self.sockets.iter().any(|s| s.local.port() == local.port()) {
                return Ok((socket, local));
            }
            refused.push((socket, local));
        }
        refused
            .pop()
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrInUse))
    }

    fn end_of_candidates(&mut self, mid: &str, index: Option<u16>) -> Result<()> {
        self.pc.add_local_candidate(RTCIceCandidateInit {
            sdp_mid: Some(mid.to_owned()),
            sdp_mline_index: index,
            ..Default::default()
        })
    }

    /// Closes the sockets retired for `transport` (it is closed: nothing of ICE travels over
    /// them), except those the engine's TURN client still uses
    /// (`RTCPeerConnection::turn_local_addresses_in_use`: a release under way, RFC 8656
    /// section 8): those are closed by [`step`](Self::step) once it is done.
    fn release(&mut self, transport: RTCTransportId) {
        let in_use = self.pc.turn_local_addresses_in_use();
        let now = self.runtime.now();
        let unsent = &mut self.unsent;
        self.sockets.retain_mut(|s| {
            if s.retired_for != Some(transport) {
                return true;
            }
            if in_use.contains(&s.local) {
                s.close_at = Some(now);
                return true;
            }
            // What still waited for the socket is not sent.
            *unsent += s.waiting.len() as u64;
            false
        });
    }

    /// Closes the sockets whose time has come ([`HostSocket::close_at`]) and that the engine's
    /// TURN client no longer uses.
    /// When the next retired socket is due to close ([`Self::close_due_sockets`]).
    fn next_socket_close(&self) -> Option<Instant> {
        self.sockets.iter().filter_map(|s| s.close_at).min()
    }

    fn close_due_sockets(&mut self, now: Instant) {
        if !self
            .sockets
            .iter()
            .any(|s| s.close_at.is_some_and(|at| at <= now))
        {
            return;
        }
        let in_use = self.pc.turn_local_addresses_in_use();
        let unsent = &mut self.unsent;
        self.sockets.retain(|s| {
            let keep = s.close_at.is_none_or(|at| at > now) || in_use.contains(&s.local);
            if !keep {
                *unsent += s.waiting.len() as u64;
            }
            keep
        });
    }

    /// `transport` selected a pair on a new socket: its retired sockets are closed after
    /// [`PeerDriverConfig::retired_socket_linger`], for what the peer still sends to them.
    fn release_after_linger(&mut self, transport: RTCTransportId) {
        let close_at = self.runtime.now() + self.config.retired_socket_linger;
        for host in self
            .sockets
            .iter_mut()
            .filter(|s| s.retired_for == Some(transport) && s.close_at.is_none())
        {
            host.close_at = Some(close_at);
        }
    }
}

/// What a driver dropped without [`PeerDriver::shutdown`] can do: an async driver on a runtime
/// of the application's choice cannot wait in `drop` (no runtime may be blocked there, and
/// none may be running any more), so it closes the connection and sends at once, without
/// waiting, what the connection then writes: the mDNS goodbyes the budget lets go now (the
/// rest is lost, and the neighbours' caches hold those names until their TTL ends), each
/// socket's last datagrams if the system takes them. The sockets close as the driver goes,
/// leaving the mDNS groups. Use `shutdown` to have every goodbye sent.
impl Drop for PeerDriver {
    fn drop(&mut self) {
        if self.shut_down {
            return;
        }
        let _ = self.pc.close();
        while let Some(datagram) = self.pc.poll_write() {
            self.send(datagram);
        }
        if self.mdns_sockets.is_some() {
            self.send_mdns(self.runtime.now());
        }
    }
}

/// How many binds [`PeerDriver::bind_unique_port`] tries for a port no other socket has.
const MAX_PORT_ATTEMPTS: usize = 16;

/// Whether a local candidate of `address` and `port` is the one of the socket at `local`. With
/// mDNS (`QueryAndGather`) the engine has replaced the candidate's address with a `.local` name
/// (draft-ietf-mmusic-mdns-ice-candidates section 3.1.1): the port tells the socket then, and
/// it tells exactly one, because no two sockets of a driver share a port
/// ([`PeerDriver::bind_unique_port`]).
fn names_socket(address: &str, port: u16, local: SocketAddr) -> bool {
    port == local.port()
        && (address == local.ip().to_string() || address.to_ascii_lowercase().ends_with(".local"))
}

fn io_error(e: io::Error) -> Error {
    Error::Io(e)
}

/// The host candidate of `local` for section `mid`.
fn host_candidate(local: SocketAddr, mid: &str, index: Option<u16>) -> Result<RTCIceCandidateInit> {
    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: local.ip().to_string(),
            port: local.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    let mut init = RTCIceCandidate::from(&candidate).to_json()?;
    init.sdp_mid = Some(mid.to_owned());
    init.sdp_mline_index = index;
    Ok(init)
}

/// The IP address of a `turn:` / `turns:` URL's host, when the host is one (RFC 7065:
/// `turn:host[:port][?transport=...]`, an IPv6 address in brackets).
fn turn_server_ip(url: &str) -> Option<IpAddr> {
    let rest = url
        .strip_prefix("turn:")
        .or_else(|| url.strip_prefix("turns:"))?;
    let authority = rest.split('?').next()?;
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next()?.parse().ok();
    }
    authority.split(':').next()?.parse().ok()
}

/// What woke a [`PeerDriver::step`].
enum Woke {
    Datagram(Received),
    Mdns(Received),
    Stream(DriverInput),
    /// A socket that was not ready took or refused its first waiting datagram.
    Sent(usize, WaitingSend, io::Result<usize>),
    /// An mDNS socket (IPv6: `true`) that was not ready took or refused its first waiting
    /// route.
    MdnsSent(bool, MdnsWaiting, io::Result<usize>),
    Timer,
}

/// What the engine is given for a received datagram at `now`: its addresses, its bytes and the
/// ECN codepoint the socket reported (Not-ECT and an unreported field are both `None`).
fn tagged(received: Received, now: Instant) -> TaggedBytesMut {
    TaggedBytesMut {
        now,
        transport: TransportContext {
            local_addr: received.local,
            peer_addr: received.peer,
            ecn: received.ecn.and_then(EcnCodepoint::from_bits),
            transport_protocol: TransportProtocol::UDP,
        },
        message: received.data,
    }
}

/// Whether a datagram is a STUN message by its first byte (RFC 7983 section 7: 0 to 3).
fn is_stun(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|b| *b <= 3)
}

/// Whether a send was refused because the datagram is larger than the system sends
/// (`EMSGSIZE`, Windows `WSAEMSGSIZE`).
fn refused_for_size(e: &io::Error) -> bool {
    #[cfg(unix)]
    let code = libc::EMSGSIZE;
    #[cfg(windows)]
    let code = 10040;
    #[cfg(not(any(unix, windows)))]
    let code = -1;
    e.raw_os_error() == Some(code)
}

/// Whether an mDNS send error says sending cannot work (no route to the group, no
/// permission): the family is unavailable at once, without waiting for more failures.
fn decisive(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkDown
    )
}

/// Reads `socket` and hands each datagram to `deliver` (`false`: the driver is gone), with
/// `local` as its local address, or, with `destination`, the destination address of its IP
/// header where the socket reports it (else `local`'s: a socket bound to the mDNS group
/// receives only what was sent to the group).
async fn read_loop(
    runtime: Arc<dyn Runtime>,
    socket: Arc<dyn AsyncUdpSocket>,
    local: SocketAddr,
    destination: bool,
    mut deliver: impl FnMut(Received) -> bool + Send + 'static,
    max_datagram: usize,
) {
    let batch_size = if max_datagram > 4096 {
        1
    } else {
        socket.max_receive_batch().clamp(2, 8)
    };
    let mut slab = crate::udp_batch::RecvSlab::new(max_datagram, batch_size);
    loop {
        slab.ensure_slots(1);
        let received = std::future::poll_fn(|cx| {
            let mut meta = [runtime::RecvMeta::default()];
            let mut bufs = [std::io::IoSliceMut::new(slab.slots_mut(1))];
            socket
                .poll_recv(cx, &mut bufs, &mut meta)
                .map_ok(|_| meta[0])
        })
        .await;
        match received {
            Ok(meta) => {
                let to = match meta.dst_ip {
                    Some(ip) if destination && !ip.is_unspecified() => {
                        SocketAddr::new(ip, local.port())
                    }
                    _ => local,
                };
                let received = Received {
                    local: to,
                    peer: meta.addr,
                    data: slab.take_slot(meta.len),
                    at: runtime.now(),
                    ecn: meta.ecn,
                };
                if !deliver(received) {
                    return;
                }
            }
            // An ICMP error reported on the socket (Windows: a port unreachable) is not the
            // end of it.
            Err(_) => runtime::yield_now().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// A deadline of the connection already due runs at once, without a timer (a runtime timer
    /// rounds "now" up to its next tick: up to a millisecond on tokio), the inputs still looked
    /// at first; past `MAX_IMMEDIATE_STEPS` in a row it waits for a timer again.
    #[test]
    fn a_due_deadline_runs_at_once_up_to_the_limit() {
        let now = Instant::now();
        let wait = Duration::from_secs(1);
        let past = now.checked_sub(Duration::from_millis(3)).unwrap_or(now);
        for due in [now, past] {
            assert_eq!(
                plan_wait(now, Some(due), wait, None, 0),
                WaitPlan::Immediate { soft: false }
            );
            assert_eq!(
                plan_wait(now, Some(due), wait, None, MAX_IMMEDIATE_STEPS - 1),
                WaitPlan::Immediate { soft: false }
            );
            // At the limit: a timer at now (never in the past), as before.
            assert_eq!(
                plan_wait(now, Some(due), wait, None, MAX_IMMEDIATE_STEPS),
                WaitPlan::Arm {
                    at: now,
                    soft: false
                }
            );
        }
        // A step asked not to wait does not, whatever the count.
        assert_eq!(
            plan_wait(now, None, Duration::ZERO, None, MAX_IMMEDIATE_STEPS),
            WaitPlan::Immediate { soft: true }
        );
        // A deadline in the future is waited for.
        let later = now + Duration::from_millis(1);
        assert_eq!(
            plan_wait(now, Some(later), wait, None, 0),
            WaitPlan::Arm {
                at: later,
                soft: false
            }
        );
    }

    /// The step's timer is kept while it still fires in time: at the very deadline, or as a
    /// longest wait before it; a timer that would fire late, or a deadline's that has moved
    /// (a spurious early step), is replaced.
    #[test]
    fn the_armed_timer_is_kept_only_while_it_fires_in_time() {
        let now = Instant::now();
        let wait = Duration::from_secs(1);
        let at = now + Duration::from_millis(40);
        // The same deadline of the connection: kept.
        assert_eq!(
            plan_wait(now, Some(at), wait, Some((at, false)), 0),
            WaitPlan::Armed
        );
        // A deadline that moved later: replaced, not fired early for nothing.
        let moved = at + Duration::from_millis(10);
        assert_eq!(
            plan_wait(now, Some(moved), wait, Some((at, false)), 0),
            WaitPlan::Arm {
                at: moved,
                soft: false
            }
        );
        // A deadline that moved earlier: replaced (the armed timer would fire late).
        let sooner = now + Duration::from_millis(5);
        assert_eq!(
            plan_wait(now, Some(sooner), wait, Some((at, false)), 0),
            WaitPlan::Arm {
                at: sooner,
                soft: false
            }
        );
        // An earlier step's longest wait, before this step's: kept (it bounds the wait).
        let earlier_longest = now + Duration::from_millis(900);
        assert_eq!(
            plan_wait(now, None, wait, Some((earlier_longest, true)), 0),
            WaitPlan::Armed
        );
        assert_eq!(
            plan_wait(
                now,
                Some(now + wait - Duration::from_millis(1)),
                wait,
                Some((earlier_longest, true)),
                0
            ),
            WaitPlan::Armed
        );
        // A longest wait after a deadline of the connection: replaced.
        assert_eq!(
            plan_wait(now, Some(sooner), wait, Some((earlier_longest, true)), 0),
            WaitPlan::Arm {
                at: sooner,
                soft: false
            }
        );
        // No deadline: the longest wait.
        assert_eq!(
            plan_wait(now, None, wait, None, 0),
            WaitPlan::Arm {
                at: now + wait,
                soft: true
            }
        );
    }

    /// RFC 8888 section 3 ("the arrival time at the receiver needs to be recorded at the
    /// earliest available opportunity") and RFC 6679 section 7.2.1 (receivers "listen for
    /// ECT/CE"), the reader's part: a datagram is stamped with the runtime's time when the
    /// reader takes it off the socket, not later, and keeps the ECN field the socket reports.
    #[cfg(feature = "runtime-mock")]
    #[test]
    fn the_reader_stamps_each_datagram_on_receipt_and_keeps_its_ecn_field() {
        use crate::runtime::MockRuntime;
        let runtime = MockRuntime::new();
        let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
        let a: SocketAddr = "10.0.0.1:4000".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:4000".parse().unwrap();
        let sender = shared.bind_udp(a).unwrap();
        let receiver = shared.bind_udp(b).unwrap();
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = got.clone();
        let _reader = shared.spawn(Box::pin(read_loop(
            shared.clone(),
            receiver,
            b,
            false,
            move |received| {
                sink.lock().unwrap().push(received);
                true
            },
            2048,
        )));
        let sent_at = runtime.now();
        sender
            .try_send(&Transmit {
                destination: b,
                contents: b"ect1",
                // AF41 with ECT(1).
                traffic_class: (34 << 2) | 0b01,
                segment_size: None,
                source: None,
            })
            .unwrap();
        runtime.run_until_idle();
        runtime.clock().advance(Duration::from_millis(300));
        runtime.run_until_idle();
        let got = got.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].at, sent_at, "stamped when taken off the socket");
        assert_eq!(got[0].ecn, Some(0b01), "ECT(1) as sent");
        assert_eq!(got[0].peer, a);
        assert_eq!(&got[0].data[..], b"ect1");
    }

    /// RFC 6679 section 7.2.1, the driver's hand-over: the ECN field the socket reported
    /// reaches the engine's `TransportContext::ecn` (ECT(0), ECT(1), CE); Not-ECT and an
    /// unreported field are none.
    #[test]
    fn a_received_datagrams_ecn_field_reaches_the_engine() {
        let now = Instant::now();
        let mut received = Received {
            local: "10.0.0.2:4000".parse().unwrap(),
            peer: "10.0.0.1:4000".parse().unwrap(),
            data: BytesMut::from(&[0x80, 0, 0, 1][..]),
            at: now,
            ecn: None,
        };
        for (field, expected) in [
            (Some(0b10), Some(EcnCodepoint::Ect0)),
            (Some(0b01), Some(EcnCodepoint::Ect1)),
            (Some(0b11), Some(EcnCodepoint::Ce)),
            (Some(0b00), None),
            (None, None),
        ] {
            received.ecn = field;
            let tagged = tagged(received.clone(), now);
            assert_eq!(tagged.transport.ecn, expected, "{field:?}");
            assert_eq!(tagged.transport.peer_addr, received.peer);
            assert_eq!(&tagged.message[..], &received.data[..]);
        }
    }

    const NIC: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn sockets(addresses: &[IpAddr], skips_loopback_v4: bool) -> MdnsSockets {
        let addresses = mdns_addresses(addresses, skips_loopback_v4);
        MdnsSockets {
            v4: MdnsFamily::new(one_per_interface(&addresses, true)),
            v6: MdnsFamily::new(one_per_interface(&addresses, false)),
            companions: vec![],
            skips_loopback_v4,
        }
    }

    // The 0.3.0 default on Windows: IPv4 loopback addresses get no mDNS interface; the others,
    // IPv6 loopback included (not measured to leave a route), keep theirs. With the setting (and
    // on other systems) nothing is taken out.
    #[test]
    fn ipv4_loopback_addresses_get_no_mdns_interface_when_skipped() {
        let all = [NIC, LO, IpAddr::V6(Ipv6Addr::LOCALHOST)];
        assert_eq!(
            mdns_addresses(&all, true),
            vec![NIC, IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );
        assert_eq!(mdns_addresses(&all, false), all.to_vec());
    }

    // A message about the loopback address's name is sent nowhere on the group when skipped, and
    // on the loopback interface otherwise; a query leaves on the other interfaces only.
    #[test]
    fn a_loopback_record_leaves_on_no_group_when_skipped() {
        let group = SocketAddr::new(MDNS_MULTICAST_IPV4.into(), MDNS_PORT);
        let skipped = sockets(&[NIC, LO], true);
        assert!(skipped.routes(LO, group).is_empty());
        assert_eq!(skipped.routes(NIC, group), vec![(group, Some(NIC))]);
        assert_eq!(
            skipped.routes(Ipv4Addr::UNSPECIFIED.into(), group),
            vec![(group, Some(NIC))],
            "the query leaves on the network interface only"
        );
        let asked = sockets(&[NIC, LO], false);
        assert_eq!(asked.routes(LO, group), vec![(group, Some(LO))]);
    }

    // The default decides on Windows only; the setting turns it off there.
    #[test]
    fn loopback_mdns_is_skipped_by_default_on_windows_only() {
        let config = PeerDriverConfig::on(vec![LO]);
        assert!(!config.mdns_on_loopback_on_windows, "the default");
        assert_eq!(config.skips_loopback_mdns_v4(), cfg!(windows));
        let asked = PeerDriverConfig {
            mdns_on_loopback_on_windows: true,
            ..config
        };
        assert!(!asked.skips_loopback_mdns_v4());
    }

    /// The events of a burst (a start, a negotiation) are handed out and their queue's places
    /// let go: an idle connection does not keep room for dozens of events (about 400 bytes
    /// each). A queue of a few keeps its places, so events one at a time make no allocation.
    #[cfg(feature = "runtime-mock")]
    #[test]
    fn a_drained_burst_of_events_leaves_no_places_behind() {
        use crate::runtime::MockRuntime;
        let runtime: Arc<dyn Runtime> = Arc::new(MockRuntime::new());
        let pc = rtci::peer_connection::RTCPeerConnectionBuilder::new()
            .build(runtime.now())
            .unwrap();
        let mut driver = PeerDriver::with_runtime(
            runtime,
            pc,
            PeerDriverConfig::on(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
        );
        while driver.poll_event().is_some() {}
        for _ in 0..40 {
            driver
                .events
                .push_back(RTCPeerConnectionEvent::OnNegotiationNeededEvent);
        }
        assert!(driver.events.capacity() >= 40);
        let mut handed = 0;
        while driver.poll_event().is_some() {
            handed += 1;
        }
        assert_eq!(handed, 40, "every event is handed out");
        assert_eq!(driver.events.capacity(), 0, "the burst's places are let go");
        driver
            .events
            .push_back(RTCPeerConnectionEvent::OnNegotiationNeededEvent);
        assert!(driver.poll_event().is_some());
        assert!(driver.poll_event().is_none());
        assert!(
            driver.events.capacity() <= EVENTS_KEPT && driver.events.capacity() > 0,
            "one event's places are kept"
        );
    }
}
