//! Linux eBPF XDP & TC kernel fast-path offload for `rtci-turn` `ChannelData` relaying.
//!
//! This crate provides:
//! - [`abi`]: C-compatible `#[repr(C)]` map keys, values, and per-CPU stats structs
//!   matching `bpf/turn_offload.c` (available on all platforms).
//! - [`rewrite`]: Pure-Rust reference implementation of the RFC 1624 incremental checksum
//!   and TURN `ChannelData` packet rewrite logic (available on all platforms).
//! - [`TurnOffload`]: User-space controller that loads `turn_offload.o` via `aya` on
//!   Linux (`XdpNative`, `XdpGeneric`, `Tc`, or `Auto` with graceful fallback) and
//!   returns [`OffloadError::UnsupportedPlatform`] on non-Linux targets so callers fall
//!   back cleanly to user-space relaying.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod abi;
pub mod rewrite;

#[cfg(test)]
mod lean_oracle_test;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(target_os = "linux"))]
mod stub;

use std::fmt;
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use thiserror::Error;

pub use abi::{
    CHANNEL_MAX, CHANNEL_MIN, ClientToPeerKey, ClientToPeerVal, OffloadStats, PeerToClientKey,
    PeerToClientVal, TURN_FLAG_STATIC_L2, TURN_FLAG_ZERO_UDP_CSUM, TURN_OFFLOAD_MAX_ENTRIES,
};

#[cfg(target_os = "linux")]
use linux::LinuxOffload as PlatformOffload;
#[cfg(not(target_os = "linux"))]
use stub::StubOffload as PlatformOffload;

/// Returns the current Linux `CLOCK_MONOTONIC` timestamp in nanoseconds matching
/// kernel `bpf_ktime_get_ns()`, or `0` on non-Linux platforms.
#[inline]
#[must_use]
pub fn monotonic_now_ns() -> u64 {
    #[cfg(target_os = "linux")]
    {
        linux::monotonic_now_ns()
    }
    #[cfg(not(target_os = "linux"))]
    {
        stub::monotonic_now_ns()
    }
}

/// Computes a monotonic expiry timestamp `ttl` nanoseconds from now (`>= 1` on Linux,
/// `0` on non-Linux).
#[inline]
#[must_use]
pub fn expiry_after(ttl: Duration) -> u64 {
    let now = monotonic_now_ns();
    if now == 0 {
        return 0;
    }
    let delta = u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX);
    now.saturating_add(delta).max(1)
}

/// Requested or active eBPF offload attachment mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum OffloadEngine {
    /// Disable kernel offload; relay entirely in user space.
    #[default]
    None,
    /// Prefer native driver XDP (`XdpNative`) and fall back to TC ingress (`Tc`).
    Auto,
    /// Native driver XDP (`XDP_FLAGS_DRV_MODE`).
    XdpNative,
    /// Generic SKB-mode XDP (`XDP_FLAGS_SKB_MODE`).
    XdpGeneric,
    /// Linux Traffic Control (`clsact` / TCX) ingress classifier (`BPF_PROG_TYPE_SCHED_CLS`).
    Tc,
}

impl fmt::Display for OffloadEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Auto => "auto",
            Self::XdpNative => "xdp",
            Self::XdpGeneric => "xdp-generic",
            Self::Tc => "tc",
        })
    }
}

/// Error returned when parsing an [`OffloadEngine`] string fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid offload engine {value:?}: expected one of none, auto, xdp, xdp-generic, tc")]
pub struct ParseOffloadEngineError {
    /// The unrecognized value.
    pub value: String,
}

impl FromStr for OffloadEngine {
    type Err = ParseOffloadEngineError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Ok(Self::None),
            "auto" => Ok(Self::Auto),
            "xdp" | "xdp-native" => Ok(Self::XdpNative),
            "xdp-generic" | "xdp-skb" => Ok(Self::XdpGeneric),
            "tc" => Ok(Self::Tc),
            _ => Err(ParseOffloadEngineError {
                value: s.to_owned(),
            }),
        }
    }
}

/// Configuration for attaching [`TurnOffload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffloadConfig {
    /// Offload engine mode (`None`, `Auto`, `XdpNative`, `XdpGeneric`, or `Tc`).
    pub engine: OffloadEngine,
    /// Network interfaces to attach the ingress BPF program to (e.g. `["eth0"]`).
    pub interfaces: Vec<String>,
    /// Optional explicit path to the compiled `turn_offload.o` BPF ELF object.
    /// When `None`, standard locations and `RTCI_TURN_EBPF_ELF` are searched.
    pub bpf_elf_path: Option<PathBuf>,
    /// Maximum number of active channel routes per direction (`CLIENT_TO_PEER` and
    /// `PEER_TO_CLIENT`). Defaults to [`TURN_OFFLOAD_MAX_ENTRIES`] (65,536).
    pub max_entries: u32,
}

impl Default for OffloadConfig {
    fn default() -> Self {
        Self {
            engine: OffloadEngine::None,
            interfaces: Vec::new(),
            bpf_elf_path: None,
            max_entries: TURN_OFFLOAD_MAX_ENTRIES,
        }
    }
}

/// A bidirectional IPv4 UDP TURN `ChannelData` route to install in kernel BPF maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelOffloadRoute {
    /// Client socket address (`client_ip:client_port`).
    pub client: SocketAddrV4,
    /// TURN server listener socket address (`server_ip:server_port`).
    pub server: SocketAddrV4,
    /// Allocated TURN relay socket address (`relay_ip:relay_port`).
    pub relay: SocketAddrV4,
    /// Authorized peer socket address (`peer_ip:peer_port`).
    pub peer: SocketAddrV4,
    /// Bound TURN ChannelData channel number (`0x4000..=0x7FFF`).
    pub channel: u16,
    /// Kernel `CLOCK_MONOTONIC` expiry timestamp in nanoseconds (`0` = no expiry).
    pub expiry_ns: u64,
    /// Bitmask of `TURN_FLAG_*` options.
    pub flags: u16,
    /// Optional static egress interface index for client -> peer packets (`0` = FIB lookup).
    pub out_ifindex_c2p: u32,
    /// Optional static source MAC for client -> peer packets.
    pub src_mac_c2p: [u8; 6],
    /// Optional static destination MAC for client -> peer packets.
    pub dst_mac_c2p: [u8; 6],
    /// Optional static egress interface index for peer -> client packets (`0` = FIB lookup).
    pub out_ifindex_p2c: u32,
    /// Optional static source MAC for peer -> client packets.
    pub src_mac_p2c: [u8; 6],
    /// Optional static destination MAC for peer -> client packets.
    pub dst_mac_p2c: [u8; 6],
}

impl ChannelOffloadRoute {
    /// Creates a route using dynamic kernel `bpf_fib_lookup` resolution (`flags = 0`).
    #[inline]
    #[must_use]
    pub const fn new(
        client: SocketAddrV4,
        server: SocketAddrV4,
        relay: SocketAddrV4,
        peer: SocketAddrV4,
        channel: u16,
        expiry_ns: u64,
    ) -> Self {
        Self {
            client,
            server,
            relay,
            peer,
            channel,
            expiry_ns,
            flags: 0,
            out_ifindex_c2p: 0,
            src_mac_c2p: [0; 6],
            dst_mac_c2p: [0; 6],
            out_ifindex_p2c: 0,
            src_mac_p2c: [0; 6],
            dst_mac_p2c: [0; 6],
        }
    }

    /// Converts this route into the C-ABI `(c2p_key, c2p_val, p2c_key, p2c_val)` tuple.
    pub fn to_abi(
        &self,
    ) -> Result<
        (
            ClientToPeerKey,
            ClientToPeerVal,
            PeerToClientKey,
            PeerToClientVal,
        ),
        OffloadError,
    > {
        if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&self.channel) {
            return Err(OffloadError::InvalidChannel {
                channel: self.channel,
            });
        }
        if self.server.ip().is_unspecified()
            || self.relay.ip().is_unspecified()
            || self.client.ip().is_unspecified()
            || self.peer.ip().is_unspecified()
        {
            return Err(OffloadError::InvalidRoute {
                reason: "offload routes require concrete non-zero IPv4 addresses",
            });
        }
        if self.client.port() == 0
            || self.server.port() == 0
            || self.relay.port() == 0
            || self.peer.port() == 0
        {
            return Err(OffloadError::InvalidRoute {
                reason: "offload routes require non-zero UDP ports",
            });
        }

        let c2p_key = ClientToPeerKey::new(
            *self.client.ip(),
            *self.server.ip(),
            self.client.port(),
            self.server.port(),
            self.channel,
        );
        let mut c2p_val = ClientToPeerVal::new(
            *self.relay.ip(),
            *self.peer.ip(),
            self.relay.port(),
            self.peer.port(),
            self.expiry_ns,
        );
        c2p_val.flags = self.flags;
        c2p_val.out_ifindex = self.out_ifindex_c2p;
        c2p_val.src_mac = self.src_mac_c2p;
        c2p_val.dst_mac = self.dst_mac_c2p;

        let p2c_key = PeerToClientKey::new(
            *self.peer.ip(),
            *self.relay.ip(),
            self.peer.port(),
            self.relay.port(),
        );
        let mut p2c_val = PeerToClientVal::new(
            *self.server.ip(),
            *self.client.ip(),
            self.server.port(),
            self.client.port(),
            self.channel,
            self.expiry_ns,
        );
        p2c_val.flags = self.flags;
        p2c_val.out_ifindex = self.out_ifindex_p2c;
        p2c_val.src_mac = self.src_mac_p2c;
        p2c_val.dst_mac = self.dst_mac_p2c;

        Ok((c2p_key, c2p_val, p2c_key, p2c_val))
    }
}

/// Errors produced while loading, attaching, or updating [`TurnOffload`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OffloadError {
    /// Kernel eBPF offload is only available on Linux.
    #[error("TURN eBPF kernel offload is only supported on Linux")]
    UnsupportedPlatform,
    /// `OffloadEngine::None` was passed to [`TurnOffload::attach`].
    #[error("TURN eBPF kernel offload is disabled (`engine = none`)")]
    Disabled,
    /// No network interfaces were configured.
    #[error("no network interfaces configured for TURN eBPF offload")]
    NoInterfaces,
    /// No compiled `turn_offload.o` BPF ELF object was found.
    #[error(
        "compiled BPF ELF object `turn_offload.o` not found; pass `--offload-bpf <path>` or set `RTCI_TURN_EBPF_ELF`"
    )]
    MissingBpfObject,
    /// Failed to read the BPF ELF file from disk.
    #[error("failed to read BPF object `{path}`: {source}")]
    BpfObjectRead {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed to load or verify the BPF ELF object in the kernel.
    #[error("failed to load BPF program: {detail}")]
    LoadFailed {
        /// Error detail from `aya` / kernel verifier.
        detail: String,
    },
    /// Expected BPF program section was missing from the ELF object.
    #[error("BPF program `{name}` not found in ELF object")]
    ProgramNotFound {
        /// Missing program symbol name.
        name: &'static str,
    },
    /// Expected BPF map was missing from the ELF object.
    #[error("BPF map `{name}` not found in ELF object")]
    MapNotFound {
        /// Missing map symbol name.
        name: &'static str,
    },
    /// Failed to attach the BPF program to an interface.
    #[error("failed to attach `{engine}` program to interface `{interface}`: {detail}")]
    AttachFailed {
        /// Engine that failed to attach.
        engine: OffloadEngine,
        /// Target interface name.
        interface: String,
        /// Error detail from netlink / `bpf_link_create`.
        detail: String,
    },
    /// A BPF map read, insert, or delete operation failed.
    #[error("BPF map `{map}` operation failed: {detail}")]
    MapOpFailed {
        /// Target map name.
        map: &'static str,
        /// Error detail from `aya`.
        detail: String,
    },
    /// Channel number is outside the RFC 8656 `0x4000..=0x7FFF` range.
    #[error("invalid TURN ChannelData channel number 0x{channel:04x} (expected 0x4000..=0x7fff)")]
    InvalidChannel {
        /// Out-of-range channel number.
        channel: u16,
    },
    /// Route contains an unspecified address or zero port.
    #[error("invalid offload route: {reason}")]
    InvalidRoute {
        /// Why the route was rejected.
        reason: &'static str,
    },
    /// Internal controller mutex was poisoned.
    #[error("internal offload controller lock poisoned")]
    LockPoisoned,
}

/// Handle to an attached Linux eBPF TURN `ChannelData` offload program and its maps.
///
/// Dropping `TurnOffload` cleanly detaches all XDP / TC links and closes map file
/// descriptors so traffic reverts seamlessly to user space.
#[derive(Debug)]
pub struct TurnOffload {
    inner: PlatformOffload,
}

impl TurnOffload {
    /// Loads `turn_offload.o` and attaches the requested offload engine.
    ///
    /// On [`OffloadEngine::Auto`], tries [`OffloadEngine::XdpNative`] first and falls
    /// back to [`OffloadEngine::Tc`]. Returns an [`OffloadError`] on non-Linux hosts or
    /// when BPF loading/attachment fails so callers can fall back to user-space relaying.
    pub fn attach(cfg: OffloadConfig) -> Result<Self, OffloadError> {
        Ok(Self {
            inner: PlatformOffload::attach(cfg)?,
        })
    }

    /// Returns the active offload engine (resolving [`OffloadEngine::Auto`] to the actual
    /// attached engine).
    #[must_use]
    pub const fn active_engine(&self) -> OffloadEngine {
        self.inner.active_engine()
    }

    /// Returns the list of network interfaces to which the offload program is attached.
    #[must_use]
    pub fn interfaces(&self) -> &[String] {
        self.inner.interfaces()
    }

    /// Returns the number of bidirectional channel routes currently installed.
    #[must_use]
    pub fn route_count(&self) -> usize {
        self.inner.route_count()
    }

    /// Inserts or updates a bidirectional `ChannelData` offload route in `CLIENT_TO_PEER`
    /// and `PEER_TO_CLIENT`.
    pub fn upsert_channel_route(&self, route: ChannelOffloadRoute) -> Result<(), OffloadError> {
        self.inner.upsert_channel_route(route)
    }

    /// Removes a single channel route for `(client, server, channel)`.
    pub fn remove_channel_route(
        &self,
        client: SocketAddrV4,
        server: SocketAddrV4,
        channel: u16,
    ) -> Result<(), OffloadError> {
        self.inner.remove_channel_route(client, server, channel)
    }

    /// Removes all channel routes belonging to the allocation identified by `(client, server)`.
    ///
    /// Returns the number of channel routes removed.
    pub fn remove_allocation(
        &self,
        client: SocketAddrV4,
        server: SocketAddrV4,
    ) -> Result<usize, OffloadError> {
        self.inner.remove_allocation(client, server)
    }

    /// Updates `expiry_ns` on every active channel route belonging to `(client, server)`.
    ///
    /// Returns the number of channel routes refreshed.
    pub fn refresh_allocation_expiry(
        &self,
        client: SocketAddrV4,
        server: SocketAddrV4,
        expiry_ns: u64,
    ) -> Result<usize, OffloadError> {
        self.inner
            .refresh_allocation_expiry(client, server, expiry_ns)
    }

    /// Aggregates per-CPU packet and byte counters from `OFFLOAD_STATS`.
    pub fn stats(&self) -> Result<OffloadStats, OffloadError> {
        self.inner.stats()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn offload_engine_parse_and_display_round_trip() {
        for (raw, expected, canonical) in [
            ("none", OffloadEngine::None, "none"),
            ("off", OffloadEngine::None, "none"),
            ("auto", OffloadEngine::Auto, "auto"),
            ("xdp", OffloadEngine::XdpNative, "xdp"),
            ("xdp-native", OffloadEngine::XdpNative, "xdp"),
            ("xdp-generic", OffloadEngine::XdpGeneric, "xdp-generic"),
            ("xdp-skb", OffloadEngine::XdpGeneric, "xdp-generic"),
            ("tc", OffloadEngine::Tc, "tc"),
        ] {
            let parsed: OffloadEngine = raw.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), canonical);
        }
        assert!("bogus".parse::<OffloadEngine>().is_err());
    }

    #[test]
    fn route_validation_rejects_bad_channel_and_unspecified_addrs() {
        let client = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 50000);
        let server = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 3478);
        let relay = SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 1), 49152);
        let peer = SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 2), 60000);

        let ok_route = ChannelOffloadRoute::new(client, server, relay, peer, 0x4000, 123_456);
        let (c2p_k, c2p_v, p2c_k, p2c_v) = ok_route.to_abi().unwrap();
        assert_eq!(c2p_v.expiry_ns, 123_456);
        assert_eq!(p2c_v.expiry_ns, 123_456);
        assert_eq!(abi::be_to_u16(c2p_k.channel_num), 0x4000);
        assert_eq!(abi::be_to_u16(p2c_v.channel_num), 0x4000);
        assert_eq!(abi::be_to_ipv4(p2c_k.peer_ip), *peer.ip());

        // Channel outside 0x4000..=0x7FFF fails.
        let bad_ch = ChannelOffloadRoute::new(client, server, relay, peer, 0x3FFF, 0);
        assert!(matches!(
            bad_ch.to_abi(),
            Err(OffloadError::InvalidChannel { channel: 0x3FFF })
        ));
        let bad_ch_hi = ChannelOffloadRoute::new(client, server, relay, peer, 0x8000, 0);
        assert!(matches!(
            bad_ch_hi.to_abi(),
            Err(OffloadError::InvalidChannel { channel: 0x8000 })
        ));

        // Unspecified server IP (0.0.0.0) fails.
        let unspec = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3478);
        let bad_ip = ChannelOffloadRoute::new(client, unspec, relay, peer, 0x4001, 0);
        assert!(matches!(
            bad_ip.to_abi(),
            Err(OffloadError::InvalidRoute { .. })
        ));

        // Zero port fails.
        let zero_port = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 0);
        let bad_port = ChannelOffloadRoute::new(zero_port, server, relay, peer, 0x4001, 0);
        assert!(matches!(
            bad_port.to_abi(),
            Err(OffloadError::InvalidRoute { .. })
        ));
    }

    #[test]
    fn attach_disabled_and_missing_interfaces_return_typed_errors() {
        let disabled = TurnOffload::attach(OffloadConfig::default());
        assert!(matches!(disabled, Err(OffloadError::Disabled)));

        let no_if = TurnOffload::attach(OffloadConfig {
            engine: OffloadEngine::Tc,
            interfaces: vec![],
            bpf_elf_path: None,
            max_entries: TURN_OFFLOAD_MAX_ENTRIES,
        });
        assert!(matches!(
            no_if,
            Err(OffloadError::NoInterfaces | OffloadError::UnsupportedPlatform)
        ));
    }
}
