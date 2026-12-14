//! turn-server: a TURN server (RFC 8656) on UDP and TCP, built on `rtci_turn::server`.
//!
//! The protocol, the credentials and the hardening are the sans-I/O core's
//! (`rtci::turn::server::Server`); this program owns the sockets: client listeners, one UDP
//! relay socket per allocation in a port range, and the timer. One task runs the core; every
//! socket task hands it what arrives over a channel, and it sends what the core returns.
//!
//! ```text
//! cargo run --release --example turn-server -- --config turnserver.conf
//! cargo run --release --example turn-server -- --listening-ip 203.0.113.10 \
//!     --realm example.org --use-auth-secret --static-auth-secret-file /etc/turn/secret
//! ```
//!
//! Options are coturn's names, on the command line (`--name value`) or in a file of
//! `name=value` lines (`--config`); see `examples/turn-server/README.md` and
//! `docs/turn-server.md`. The REST secret comes from a file, the environment
//! (`RTCI_TURN_STATIC_AUTH_SECRET`) or the configuration file, and is never logged.
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use log::{debug, info, warn};
use rtci::turn::crypto::RTCCryptoProvider;
use rtci::turn::server::{
    AddressFamily, FiveTuple, IpRange, MAX_STREAM_FRAME, Output, RelayId, Server, ServerConfig,
    ServerEvent, TransportProtocol, stream_frame_len,
};
use rtci::turn::{self as turn};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use turn_ebpf::{
    ChannelOffloadRoute, OffloadConfig, OffloadEngine, TURN_OFFLOAD_MAX_ENTRIES, TurnOffload,
};

/// The environment variable the REST secret may come from.
const SECRET_ENV: &str = "RTCI_TURN_STATIC_AUTH_SECRET";
/// The largest UDP datagram read from a client or a peer.
const MAX_DATAGRAM: usize = 65_536;

/// Everything the configuration says, after the file and the command line are read.
#[derive(Debug)]
struct Settings {
    listening_ips: Vec<IpAddr>,
    listening_port: u16,
    tls_listening_port: u16,
    udp: bool,
    tcp: bool,
    tls: bool,
    tcp_relay: bool,
    cert: Option<String>,
    pkey: Option<String>,
    relay_ips: Vec<IpAddr>,
    /// Public address for a relay (or listening) address behind a NAT: (public, private).
    external_ips: Vec<(IpAddr, Option<IpAddr>)>,
    min_port: u16,
    max_port: u16,
    max_connections: usize,
    idle_timeout: Duration,
    metrics_interval: Duration,
    no_stdout_log: bool,
    offload_engine: OffloadEngine,
    offload_interfaces: Vec<String>,
    offload_bpf: Option<PathBuf>,
    config: ServerConfig,
}

/// One `name[=value]` option, from the command line or the file.
fn apply(
    settings: &mut Settings,
    name: &str,
    value: Option<&str>,
    secret: &mut Option<Vec<u8>>,
) -> Result<()> {
    let need = || value.ok_or_else(|| anyhow!("{name} needs a value"));
    let flag = || -> Result<bool> {
        Ok(match value {
            None => true,
            Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        })
    };
    let c = &mut settings.config;
    match name {
        "listening-ip" | "L" => settings
            .listening_ips
            .push(need()?.parse().context(name.to_owned())?),
        "listening-port" | "p" => {
            settings.listening_port = need()?.parse().context("listening-port")?
        }
        "tls-listening-port" => {
            settings.tls_listening_port = need()?.parse().context("tls-listening-port")?
        }
        "cert" => settings.cert = Some(need()?.to_owned()),
        "pkey" => settings.pkey = Some(need()?.to_owned()),
        "no-tls" => settings.tls = !flag()?,
        "no-tcp-relay" => settings.tcp_relay = !flag()?,
        "relay-ip" | "E" => settings
            .relay_ips
            .push(need()?.parse().context("relay-ip")?),
        "external-ip" | "X" => {
            let v = need()?;
            let (public, private) = match v.split_once('/') {
                Some((public, private)) => (public, Some(private.parse().context("external-ip")?)),
                None => (v, None),
            };
            settings
                .external_ips
                .push((public.parse().context("external-ip")?, private));
        }
        "min-port" => settings.min_port = need()?.parse().context("min-port")?,
        "max-port" => settings.max_port = need()?.parse().context("max-port")?,
        "no-udp" => settings.udp = !flag()?,
        "no-tcp" => settings.tcp = !flag()?,
        "realm" | "r" => c.realm = need()?.to_owned(),
        "user" | "u" => {
            let v = need()?;
            let (user, secret) = v
                .split_once(':')
                .ok_or_else(|| anyhow!("user takes name:password or name:0x<key>"))?;
            c.credentials = match secret.strip_prefix("0x") {
                Some(hex) => {
                    let key = decode_hex(hex)
                        .ok_or_else(|| anyhow!("user {user}: the key is not hex"))?;
                    std::mem::take(&mut c.credentials).with_user_key(user, key)
                }
                None => std::mem::take(&mut c.credentials).with_user(user, secret),
            };
        }
        // Read by `settings`, which needs every option first.
        "use-auth-secret" => {}
        "static-auth-secret" => *secret = Some(need()?.as_bytes().to_vec()),
        "static-auth-secret-file" => {
            let path = need()?;
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("static-auth-secret-file {path}"))?;
            let text = text.trim();
            if text.is_empty() {
                bail!("static-auth-secret-file {path} is empty");
            }
            *secret = Some(text.as_bytes().to_vec());
        }
        "rest-api-separator" => {
            let v = need()?;
            let mut chars = v.chars();
            let (Some(sep), None) = (chars.next(), chars.next()) else {
                bail!("rest-api-separator is one character");
            };
            c.credentials = std::mem::take(&mut c.credentials).with_rest_separator(sep);
        }
        "user-quota" => c.user_quota = need()?.parse().context("user-quota")?,
        "total-quota" => c.total_quota = need()?.parse().context("total-quota")?,
        "max-bps" => c.max_bps = need()?.parse().context("max-bps")?,
        "max-allocate-lifetime" => c.max_lifetime = secs(need()?)?,
        "channel-lifetime" => c.channel_lifetime = secs(need()?)?,
        "permission-lifetime" => c.permission_lifetime = secs(need()?)?,
        "stale-nonce" => c.nonce_lifetime = secs(value.unwrap_or("600"))?,
        "max-permissions" => c.max_permissions = need()?.parse().context("max-permissions")?,
        "denied-peer-ip" => {
            for range in parse_ranges(need()?)? {
                c.peer_policy = std::mem::take(&mut c.peer_policy).deny(range);
            }
        }
        "allowed-peer-ip" => {
            for range in parse_ranges(need()?)? {
                c.peer_policy = std::mem::take(&mut c.peer_policy).allow(range);
            }
        }
        "allow-loopback-peers" => {
            if flag()? {
                for range in ["127.0.0.0/8", "::1"] {
                    c.peer_policy = std::mem::take(&mut c.peer_policy)
                        .allow(range.parse().map_err(|e| anyhow!("{e}"))?);
                }
            }
        }
        "no-software-attribute" => {
            if flag()? {
                c.software = None;
            }
        }
        "software" => c.software = Some(need()?.to_owned()),
        "max-connections" => {
            settings.max_connections = need()?.parse().context("max-connections")?
        }
        "idle-timeout" => settings.idle_timeout = secs(need()?)?,
        "metrics-interval" => settings.metrics_interval = secs(need()?)?,
        "no-stdout-log" => settings.no_stdout_log = flag()?,
        "offload" => {
            settings.offload_engine = need()?.parse().context("offload")?;
        }
        "offload-iface" => {
            settings.offload_interfaces.push(need()?.to_owned());
        }
        "offload-bpf" => {
            settings.offload_bpf = Some(PathBuf::from(need()?));
        }
        // What this server always does, or never does: accepted so a coturn file loads.
        "lt-cred-mech"
        | "fingerprint"
        | "no-multicast-peers"
        | "no-loopback-peers"
        | "no-cli"
        | "no-dtls"
        | "no-rfc5780"
        | "no-stun-backward-compatibility"
        | "response-origin-only-with-rfc5780"
        | "verbose"
        | "v"
        | "Verbose"
        | "V"
        | "simple-log"
        | "log-file"
        | "syslog"
        | "pidfile"
        | "proc-user"
        | "proc-group"
        | "new-log-timestamp" => {}
        other => warn!("{other}: not supported by this server; ignored"),
    }
    Ok(())
}

fn secs(v: &str) -> Result<Duration> {
    Ok(Duration::from_secs(
        v.trim().parse().with_context(|| format!("{v:?} seconds"))?,
    ))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// A CIDR range, a single address, or coturn's `first-last`, as the CIDR blocks that cover it.
fn parse_ranges(v: &str) -> Result<Vec<IpRange>> {
    let Some((first, last)) = v.split_once('-') else {
        return Ok(vec![v.parse().map_err(|e| anyhow!("{v}: {e}"))?]);
    };
    let first: IpAddr = first.trim().parse().with_context(|| v.to_owned())?;
    let last: IpAddr = last.trim().parse().with_context(|| v.to_owned())?;
    let (lo, hi, bits) = match (first, last) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (u128::from(u32::from(a)), u128::from(u32::from(b)), 32u32)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128u32),
        _ => bail!("{v}: the two ends are of different families"),
    };
    if lo > hi {
        bail!("{v}: the first address is above the last");
    }
    let to_ip = |n: u128| -> IpAddr {
        if bits == 32 {
            IpAddr::V4(Ipv4Addr::from(n as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(n))
        }
    };
    // The last address of the block of 2^size addresses from `start` (aligned to it).
    let block_end = |start: u128, size: u32| {
        if size >= 128 {
            u128::MAX
        } else {
            start + ((1u128 << size) - 1)
        }
    };
    let mut out = vec![];
    let mut start = lo;
    loop {
        // The largest aligned block from `start` that stays within `hi`.
        let mut size = if start == 0 {
            bits
        } else {
            start.trailing_zeros().min(bits)
        };
        while size > 0 && block_end(start, size) > hi {
            size -= 1;
        }
        let prefix = u8::try_from(bits - size).expect("a prefix fits a byte");
        out.push(IpRange::new(to_ip(start), prefix).map_err(|e| anyhow!("{e}"))?);
        let end = block_end(start, size);
        if end >= hi {
            break;
        }
        start = end + 1;
    }
    Ok(out)
}

fn usage() -> ! {
    eprintln!(
        "usage: turn-server [--config FILE] [--NAME[=VALUE] | --NAME VALUE]...\n\
         options are coturn's names; see examples/turn-server/README.md\n\
         eBPF kernel offload (Linux): --offload <none|auto|xdp|xdp-generic|tc>\n\
         \x20 --offload-iface <iface> (repeatable) --offload-bpf <path>"
    );
    std::process::exit(2);
}

/// Reads `--config FILE` and the command line (the command line wins, being read last).
fn settings() -> Result<Settings> {
    let mut settings = Settings {
        listening_ips: vec![],
        listening_port: turn::proto::DEFAULT_PORT,
        tls_listening_port: 5349,
        udp: true,
        tcp: true,
        tls: true,
        tcp_relay: true,
        cert: None,
        pkey: None,
        relay_ips: vec![],
        external_ips: vec![],
        min_port: 49152,
        max_port: 65535,
        max_connections: 4096,
        idle_timeout: Duration::from_secs(600),
        metrics_interval: Duration::from_secs(60),
        no_stdout_log: false,
        offload_engine: OffloadEngine::None,
        offload_interfaces: vec![],
        offload_bpf: None,
        config: ServerConfig::default(),
    };
    let mut secret: Option<Vec<u8>> = None;
    let mut use_auth_secret = false;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cli: Vec<(String, Option<String>)> = vec![];
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let Some(body) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            usage();
        };
        if body == "help" || body == "h" {
            usage();
        }
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
            None => {
                let next = args.get(i + 1).filter(|n| !n.starts_with('-'));
                match next {
                    Some(v) if !is_flag(body) => {
                        i += 1;
                        (body.to_owned(), Some(v.clone()))
                    }
                    _ => (body.to_owned(), None),
                }
            }
        };
        cli.push((name, value));
        i += 1;
    }

    let mut options: Vec<(String, Option<String>)> = vec![];
    if let Some((_, Some(path))) = cli.iter().find(|(n, _)| n == "config" || n == "c") {
        let text = std::fs::read_to_string(path).with_context(|| format!("--config {path}"))?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("--").unwrap_or(line);
            options.push(match line.split_once('=') {
                Some((n, v)) => (
                    n.trim().to_owned(),
                    Some(v.trim().trim_matches('"').to_owned()),
                ),
                None => (line.to_owned(), None),
            });
        }
    }
    options.extend(cli.into_iter().filter(|(n, _)| n != "config" && n != "c"));
    if let Ok(env_secret) = std::env::var(SECRET_ENV)
        && !env_secret.is_empty()
    {
        secret = Some(env_secret.into_bytes());
    }
    for (name, value) in &options {
        if name == "use-auth-secret" {
            use_auth_secret = !matches!(value.as_deref(), Some("0" | "false" | "no" | "off"));
        }
        apply(&mut settings, name, value.as_deref(), &mut secret)?;
    }
    if use_auth_secret {
        let secret = secret.ok_or_else(|| {
            anyhow!(
                "use-auth-secret needs static-auth-secret-file, {SECRET_ENV} or static-auth-secret"
            )
        })?;
        let c = &mut settings.config;
        c.credentials = std::mem::take(&mut c.credentials).with_rest_secret(secret);
    } else if secret.is_some() {
        warn!(
            "a static auth secret is set but use-auth-secret is not: REST credentials are refused"
        );
    }
    if settings.config.credentials.user_count() == 0
        && !settings.config.credentials.has_rest_secret()
    {
        bail!("no credentials: give user=name:password, or use-auth-secret with a secret");
    }
    if !settings.udp
        && !settings.tcp
        && !(settings.tls && settings.cert.is_some() && settings.pkey.is_some())
    {
        bail!("no-udp and no-tcp leave no listener");
    }
    if settings.min_port == 0 || settings.min_port > settings.max_port {
        bail!("min-port..max-port is not a port range");
    }
    if settings.listening_ips.is_empty() {
        settings
            .listening_ips
            .push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    Ok(settings)
}

/// Options that take no value, so a following argument is not read as theirs.
fn is_flag(name: &str) -> bool {
    matches!(
        name,
        "use-auth-secret"
            | "no-udp"
            | "no-tcp"
            | "lt-cred-mech"
            | "fingerprint"
            | "no-multicast-peers"
            | "no-loopback-peers"
            | "allow-loopback-peers"
            | "no-tcp-relay"
            | "no-software-attribute"
            | "no-cli"
            | "no-tls"
            | "no-dtls"
            | "no-stdout-log"
            | "verbose"
            | "v"
    )
}

/// What the socket tasks hand the core.
enum Input {
    Client(FiveTuple, Vec<u8>),
    Peer(RelayId, SocketAddr, Vec<u8>),
    TcpOpened(
        FiveTuple,
        mpsc::Sender<Vec<u8>>,
        oneshot::Sender<(RelayId, u32, TcpStream)>,
        Arc<Notify>,
    ),
    TcpClosed(FiveTuple),
    PeerTcpAccepted(RelayId, SocketAddr, TcpStream),
    PeerTcpConnectDone(FiveTuple, RelayId, u32, Option<TcpStream>),
    PeerTcpClosed(RelayId, u32),
}

/// The relay addresses per family: the address to bind and the one to hand out.
#[derive(Debug, Clone, Copy)]
struct RelayAddress {
    bind: IpAddr,
    advertised: IpAddr,
}

struct RelayUdpSocket {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    task: JoinHandle<()>,
    ipv6: bool,
    df_enabled: bool,
}

impl RelayUdpSocket {
    fn send_to(&mut self, data: &[u8], peer: SocketAddr, dont_fragment: bool, relay: RelayId) {
        if self.df_enabled != dont_fragment {
            match stream_driver::runtime::set_dont_fragment(
                SockRef::from(&*self.socket),
                self.ipv6,
                dont_fragment,
            ) {
                Ok(()) => self.df_enabled = dont_fragment,
                Err(e) => {
                    debug!("relay {relay:?} set_dont_fragment({dont_fragment}): {e}");
                }
            }
        }
        let _ = self.socket.try_send_to(data, peer);
    }
}

struct Relays {
    v4: Option<RelayAddress>,
    v6: Option<RelayAddress>,
    min_port: u16,
    max_port: u16,
    provider: Arc<dyn RTCCryptoProvider>,
    sockets: HashMap<RelayId, RelayUdpSocket>,
    tcp_listeners: HashMap<RelayId, JoinHandle<()>>,
    pending_peer_streams: HashMap<(RelayId, u32), TcpStream>,
    used_v4_ports: HashSet<u16>,
    used_v6_ports: HashSet<u16>,
    relay_ports: HashMap<RelayId, (AddressFamily, u16)>,
}

impl Relays {
    fn random_start_port(&self) -> u16 {
        let span = u32::from(self.max_port - self.min_port) + 1;
        let mut bytes = [0u8; 4];
        let _ = self.provider.random().fill(&mut bytes);
        let offset = u32::from_be_bytes(bytes) % span;
        self.min_port + offset as u16
    }

    fn relay_addr(&self, family: AddressFamily) -> Result<RelayAddress> {
        match family {
            AddressFamily::Ipv4 => self.v4,
            AddressFamily::Ipv6 => self.v6,
        }
        .ok_or_else(|| anyhow!("no relay address of this family"))
    }

    fn used_ports(&self, family: AddressFamily) -> &HashSet<u16> {
        match family {
            AddressFamily::Ipv4 => &self.used_v4_ports,
            AddressFamily::Ipv6 => &self.used_v6_ports,
        }
    }

    fn mark_port_used(&mut self, relay: RelayId, family: AddressFamily, port: u16) {
        match family {
            AddressFamily::Ipv4 => {
                self.used_v4_ports.insert(port);
            }
            AddressFamily::Ipv6 => {
                self.used_v6_ports.insert(port);
            }
        }
        self.relay_ports.insert(relay, (family, port));
    }

    fn release_port(&mut self, relay: RelayId) {
        if let Some((family, port)) = self.relay_ports.remove(&relay) {
            match family {
                AddressFamily::Ipv4 => {
                    self.used_v4_ports.remove(&port);
                }
                AddressFamily::Ipv6 => {
                    self.used_v6_ports.remove(&port);
                }
            }
        }
    }

    /// Binds a UDP relay socket of `family` on a randomized free port of the range (RFC 8656 §7.2).
    fn open(
        &mut self,
        relay: RelayId,
        family: AddressFamily,
    ) -> Result<(Arc<UdpSocket>, SocketAddr)> {
        let address = self.relay_addr(family)?;
        let span = u32::from(self.max_port - self.min_port) + 1;
        let start = self.random_start_port();
        for step in 0..span {
            let offset = (u32::from(start - self.min_port) + step) % span;
            let port = self.min_port + offset as u16;
            if self.used_ports(family).contains(&port) {
                continue;
            }
            let addr = SocketAddr::new(address.bind, port);
            let Ok(socket) = bind(addr, Type::DGRAM, Protocol::UDP) else {
                continue;
            };
            let socket = UdpSocket::from_std(socket.into())?;
            self.mark_port_used(relay, family, port);
            return Ok((Arc::new(socket), SocketAddr::new(address.advertised, port)));
        }
        bail!("no free relay port")
    }

    /// Binds an RFC 6062 TCP relay listener of `family` on a randomized free port of the range.
    fn open_tcp(
        &mut self,
        relay: RelayId,
        family: AddressFamily,
    ) -> Result<(TcpListener, SocketAddr)> {
        let address = self.relay_addr(family)?;
        let span = u32::from(self.max_port - self.min_port) + 1;
        let start = self.random_start_port();
        for step in 0..span {
            let offset = (u32::from(start - self.min_port) + step) % span;
            let port = self.min_port + offset as u16;
            if self.used_ports(family).contains(&port) {
                continue;
            }
            let addr = SocketAddr::new(address.bind, port);
            let Ok(socket) = bind(addr, Type::STREAM, Protocol::TCP) else {
                continue;
            };
            if socket.listen(128).is_err() {
                continue;
            }
            let listener = TcpListener::from_std(socket.into())?;
            self.mark_port_used(relay, family, port);
            return Ok((listener, SocketAddr::new(address.advertised, port)));
        }
        bail!("no free TCP relay port")
    }
}

/// Fast-path forwarding target for a bound UDP ChannelData route (`max_bps == 0`).
#[derive(Clone)]
struct FastRoute {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    valid_until: Instant,
}

/// Shared read-mostly ChannelData route table populated by `Core` and read directly by
/// UDP/TCP/TLS listener tasks so steady-state ChannelData relays with zero channel hops
/// and zero per-packet heap allocations.
struct FastRoutes {
    routes: RwLock<HashMap<(FiveTuple, u16), FastRoute>>,
    generation: AtomicU64,
    packets_to_peers: AtomicU64,
    bytes_to_peers: AtomicU64,
}

impl FastRoutes {
    fn new() -> Self {
        Self {
            routes: RwLock::new(HashMap::new()),
            generation: AtomicU64::new(1),
            packets_to_peers: AtomicU64::new(0),
            bytes_to_peers: AtomicU64::new(0),
        }
    }

    #[inline]
    fn epoch(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn insert(&self, tuple: FiveTuple, channel: u16, route: FastRoute) {
        if let Ok(mut map) = self.routes.write() {
            map.insert((tuple, channel), route);
        }
    }

    fn remove_tuple(&self, tuple: FiveTuple) {
        if let Ok(mut map) = self.routes.write() {
            let before = map.len();
            map.retain(|(t, _), _| *t != tuple);
            if map.len() != before {
                self.generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    fn lookup(&self, tuple: FiveTuple, channel: u16, now: Instant) -> Option<(u64, FastRoute)> {
        let epoch = self.epoch();
        let map = self.routes.read().ok()?;
        let route = map.get(&(tuple, channel))?;
        if now < route.valid_until {
            Some((epoch, route.clone()))
        } else {
            None
        }
    }

    #[inline]
    fn record_relayed(&self, packets: u64, bytes: u64) {
        if packets > 0 {
            self.packets_to_peers.fetch_add(packets, Ordering::Relaxed);
            self.bytes_to_peers.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}

/// Validates a ChannelData header and returns `(channel_number, payload_slice)` without copying.
#[inline]
fn parse_channel_data(data: &[u8]) -> Option<(u16, &[u8])> {
    if data.len() < 4 || (data[0] >> 6) != 0b01 {
        return None;
    }
    let number = u16::from_be_bytes([data[0], data[1]]);
    if !(0x4000..=0x7FFF).contains(&number) {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    if len > data.len() - 4 {
        return None;
    }
    Some((number, &data[4..4 + len]))
}

/// A socket bound to `addr`; an IPv6 one is IPv6-only, so it can share its port with an IPv4
/// one.
fn bind(addr: SocketAddr, kind: Type, protocol: Protocol) -> Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn bind_udp_reuseport(addr: SocketAddr) -> Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(2 * 1024 * 1024);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    inputs: mpsc::Sender<Input>,
    fast_routes: Arc<FastRoutes>,
) {
    let local = match socket.local_addr() {
        Ok(local) => local,
        Err(e) => return warn!("udp listener: {e}"),
    };
    let mut buf = vec![0u8; MAX_DATAGRAM];
    // Tiny per-worker direct cache (up to 8 hot client channels) to avoid RwLock acquisition.
    let mut cache: Vec<(FiveTuple, u16, u64, FastRoute)> = Vec::with_capacity(8);
    let mut next_evict = 0usize;
    loop {
        if let Err(e) = socket.readable().await {
            debug!("udp readable: {e}");
            continue;
        }
        let now = Instant::now();
        let epoch = fast_routes.epoch();
        let mut batch_pkts = 0u64;
        let mut batch_bytes = 0u64;
        for _ in 0..64 {
            let (n, from) = match socket.try_recv_from(&mut buf) {
                Ok(received) => received,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    debug!("udp receive: {e}");
                    break;
                }
            };
            let tuple = FiveTuple {
                client: from,
                server: local,
                protocol: TransportProtocol::UDP,
            };
            let slice = &buf[..n];
            if let Some((ch, payload)) = parse_channel_data(slice) {
                if let Some((_, _, _, route)) = cache.iter().find(|(t, c, g, r)| {
                    *t == tuple && *c == ch && *g == epoch && now < r.valid_until
                }) {
                    let _ = route.socket.try_send_to(payload, route.peer);
                    batch_pkts += 1;
                    batch_bytes += payload.len() as u64;
                    continue;
                }
                if let Some((rgen, route)) = fast_routes.lookup(tuple, ch, now) {
                    let _ = route.socket.try_send_to(payload, route.peer);
                    batch_pkts += 1;
                    batch_bytes += payload.len() as u64;
                    if let Some(slot) = cache
                        .iter_mut()
                        .find(|(t, c, _, _)| *t == tuple && *c == ch)
                    {
                        *slot = (tuple, ch, rgen, route);
                    } else if cache.len() < 8 {
                        cache.push((tuple, ch, rgen, route));
                    } else {
                        cache[next_evict % 8] = (tuple, ch, rgen, route);
                        next_evict = next_evict.wrapping_add(1);
                    }
                    continue;
                }
            }
            // Control message or uncached channel: forward to core.
            let _ = inputs.try_send(Input::Client(tuple, slice.to_vec()));
        }
        fast_routes.record_relayed(batch_pkts, batch_bytes);
    }
}

thread_local! {
    static RELAY_RECV_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

async fn serve_relay(socket: Arc<UdpSocket>, relay: RelayId, inputs: mpsc::Sender<Input>) {
    loop {
        if let Err(e) = socket.readable().await {
            debug!("relay {relay:?} readable: {e}");
            continue;
        }
        for _ in 0..64 {
            let recv_res = RELAY_RECV_BUF.with(|cell| {
                let mut buf = cell.borrow_mut();
                if buf.len() < MAX_DATAGRAM {
                    buf.resize(MAX_DATAGRAM, 0);
                }
                match socket.try_recv_from(&mut buf) {
                    Ok((n, from)) => Ok(Some((from, buf[..n].to_vec()))),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                    Err(e) => Err(e),
                }
            });
            match recv_res {
                Ok(Some((from, data))) => {
                    let _ = inputs.try_send(Input::Peer(relay, from, data));
                }
                Ok(None) => break,
                Err(e) => {
                    debug!("relay {relay:?} receive: {e}");
                    break;
                }
            }
        }
    }
}

/// Token-bucket byte rate limiter for RFC 6062 TCP data connections (`max-bps`).
///
/// Matches the core's `ByteBucket`: `max_bps` bytes/second sustained with 1 second of burst
/// capacity (`max_bps == 0` disables limiting).
#[derive(Debug, Clone)]
struct RateLimiter {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: tokio::time::Instant,
}

impl RateLimiter {
    fn new(max_bps: u64) -> Self {
        Self::at(max_bps, tokio::time::Instant::now())
    }

    fn at(max_bps: u64, now: tokio::time::Instant) -> Self {
        let rate = max_bps as f64;
        Self {
            rate,
            capacity: rate,
            tokens: rate,
            last: now,
        }
    }

    /// Consumes `bytes` from the bucket at `now`, returning how long the caller should wait
    /// before reading or forwarding the next chunk so sustained throughput stays within `max-bps`.
    fn delay_for(&mut self, now: tokio::time::Instant, bytes: usize) -> Duration {
        if self.rate <= 0.0 || bytes == 0 {
            return Duration::ZERO;
        }
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        if now > self.last {
            self.last = now;
        }
        let need = bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            Duration::ZERO
        } else {
            let deficit = need - self.tokens;
            self.tokens = 0.0;
            let wait = Duration::from_secs_f64(deficit / self.rate);
            self.last = now + wait;
            wait
        }
    }

    async fn acquire(&mut self, bytes: usize) {
        let wait = self.delay_for(tokio::time::Instant::now(), bytes);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

fn rate_chunk_size(max_bps: u64) -> usize {
    if max_bps == 0 {
        16 * 1024
    } else {
        usize::try_from(max_bps)
            .unwrap_or(16 * 1024)
            .clamp(256, 16 * 1024)
    }
}

async fn write_limited<W: AsyncWrite + Unpin>(
    dst: &mut W,
    data: &[u8],
    limiter: &mut RateLimiter,
    chunk_size: usize,
) -> std::io::Result<()> {
    for slice in data.chunks(chunk_size) {
        limiter.acquire(slice.len()).await;
        dst.write_all(slice).await?;
    }
    Ok(())
}

async fn copy_one_way_limited<R, W>(
    mut src: R,
    mut dst: W,
    initial: &[u8],
    max_bps: u64,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let chunk_size = rate_chunk_size(max_bps);
    let mut limiter = RateLimiter::new(max_bps);
    let mut total = 0u64;
    if !initial.is_empty() {
        write_limited(&mut dst, initial, &mut limiter, chunk_size).await?;
        total += initial.len() as u64;
    }
    let mut buf = vec![0u8; chunk_size];
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            let _ = dst.shutdown().await;
            return Ok(total);
        }
        limiter.acquire(n).await;
        dst.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

/// Bidirectional stream relay enforcing `max_bps` per direction (0 = unlimited).
async fn copy_bidirectional_limited<A, B>(
    a: A,
    b: B,
    initial_a_to_b: &[u8],
    max_bps: u64,
) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let a_to_b = copy_one_way_limited(a_read, b_write, initial_a_to_b, max_bps);
    let b_to_a = copy_one_way_limited(b_read, a_write, &[], max_bps);
    let (ab, ba) = tokio::join!(a_to_b, b_to_a);
    (ab.unwrap_or(0), ba.unwrap_or(0))
}

/// Feeds a slice of TLS ciphertext into `conn`, looping until all bytes are consumed so multiple
/// TLS records or partial reads in one TCP chunk never drop trailing ciphertext.
/// Returns `Ok(true)` when the peer sends a clean TLS `close_notify`.
fn feed_tls_ciphertext(
    conn: &mut rustls::ServerConnection,
    mut slice: &[u8],
    plain_chunk: &mut [u8],
    plain_buf: &mut Vec<u8>,
) -> std::io::Result<bool> {
    let mut saw_eof = false;
    let mut zero_reads = 0u8;
    while !slice.is_empty() {
        let before = slice.len();
        match conn.read_tls(&mut slice) {
            Ok(0) => {
                zero_reads += 1;
                if zero_reads > 1 && slice.len() == before {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "TLS deframer stalled",
                    ));
                }
            }
            Ok(_) => {
                zero_reads = 0;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
        let state = conn
            .process_new_packets()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if state.plaintext_bytes_to_read() > 0 {
            loop {
                match conn.reader().read(plain_chunk) {
                    Ok(0) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(m) => plain_buf.extend_from_slice(&plain_chunk[..m]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        saw_eof = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if state.peer_has_closed() {
            saw_eof = true;
        }
    }
    Ok(saw_eof)
}

/// Bidirectional relay between a rustls-terminated client connection and a plaintext peer
/// stream (RFC 6062 `ConnectionBind` over TLS), enforcing `max_bps` independently per direction.
async fn copy_tls_peer_limited<C, P>(
    client: &mut C,
    conn: &mut rustls::ServerConnection,
    peer: &mut P,
    initial_to_peer: &[u8],
    max_bps: u64,
) -> (u64, u64)
where
    C: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    let chunk_size = rate_chunk_size(max_bps);
    let mut to_peer = RateLimiter::new(max_bps);
    let mut to_client = RateLimiter::new(max_bps);
    let mut client_to_peer_bytes = 0u64;
    let mut peer_to_client_bytes = 0u64;

    if !initial_to_peer.is_empty() {
        if write_limited(peer, initial_to_peer, &mut to_peer, chunk_size)
            .await
            .is_err()
        {
            return (0, 0);
        }
        client_to_peer_bytes += initial_to_peer.len() as u64;
    }

    let mut cipher_in = vec![0u8; 16 * 1024];
    let mut cipher_out = Vec::with_capacity(16 * 1024);
    let mut plain_chunk = vec![0u8; 16 * 1024];
    let mut plain_buf = Vec::new();
    let mut peer_in = vec![0u8; chunk_size];
    let mut client_eof = false;
    let mut peer_eof = false;
    let now = tokio::time::Instant::now();
    let mut client_ready_at = now;
    let mut peer_ready_at = now;

    while !client_eof || !peer_eof {
        while conn.wants_write() {
            cipher_out.clear();
            if conn.write_tls(&mut cipher_out).is_err() {
                return (client_to_peer_bytes, peer_to_client_bytes);
            }
            if !cipher_out.is_empty() && client.write_all(&cipher_out).await.is_err() {
                return (client_to_peer_bytes, peer_to_client_bytes);
            }
        }
        let now = tokio::time::Instant::now();
        let client_can_read = !client_eof && now >= client_ready_at;
        let peer_can_read = !peer_eof && now >= peer_ready_at;
        let client_waiting = !client_eof && client_ready_at > now;
        let peer_waiting = !peer_eof && peer_ready_at > now;

        tokio::select! {
            _ = tokio::time::sleep_until(client_ready_at), if client_waiting => {}
            _ = tokio::time::sleep_until(peer_ready_at), if peer_waiting => {}
            res = client.read(&mut cipher_in), if client_can_read => {
                match res {
                    Ok(0) => {
                        client_eof = true;
                        let _ = peer.shutdown().await;
                    }
                    Ok(n) => {
                        let eof = match feed_tls_ciphertext(
                            conn,
                            &cipher_in[..n],
                            &mut plain_chunk,
                            &mut plain_buf,
                        ) {
                            Ok(eof) => eof,
                            Err(_) => return (client_to_peer_bytes, peer_to_client_bytes),
                        };
                        if !plain_buf.is_empty() {
                            if peer.write_all(&plain_buf).await.is_err() {
                                return (client_to_peer_bytes, peer_to_client_bytes);
                            }
                            let len = plain_buf.len();
                            client_to_peer_bytes += len as u64;
                            plain_buf.clear();
                            let wait = to_peer.delay_for(tokio::time::Instant::now(), len);
                            if !wait.is_zero() {
                                client_ready_at = tokio::time::Instant::now() + wait;
                            }
                        }
                        if eof {
                            client_eof = true;
                            let _ = peer.shutdown().await;
                        }
                    }
                    Err(_) => return (client_to_peer_bytes, peer_to_client_bytes),
                }
            }
            res = peer.read(&mut peer_in), if peer_can_read => {
                match res {
                    Ok(0) => {
                        peer_eof = true;
                        conn.send_close_notify();
                        while conn.wants_write() {
                            cipher_out.clear();
                            if conn.write_tls(&mut cipher_out).is_err() {
                                return (client_to_peer_bytes, peer_to_client_bytes);
                            }
                            if !cipher_out.is_empty() && client.write_all(&cipher_out).await.is_err() {
                                return (client_to_peer_bytes, peer_to_client_bytes);
                            }
                        }
                        let _ = client.shutdown().await;
                    }
                    Ok(n) => {
                        if conn.writer().write_all(&peer_in[..n]).is_err() {
                            return (client_to_peer_bytes, peer_to_client_bytes);
                        }
                        peer_to_client_bytes += n as u64;
                        let wait = to_client.delay_for(tokio::time::Instant::now(), n);
                        if !wait.is_zero() {
                            peer_ready_at = tokio::time::Instant::now() + wait;
                        }
                    }
                    Err(_) => {
                        conn.send_close_notify();
                        return (client_to_peer_bytes, peer_to_client_bytes);
                    }
                }
            }
        }
    }
    (client_to_peer_bytes, peer_to_client_bytes)
}

/// Connects an outbound TCP socket to `peer`, binding its local IP to `bind_ip` when set
/// so multi-homed hosts use the allocation's configured relay address (RFC 6062 §5.2).
async fn connect_tcp_from(bind_ip: Option<IpAddr>, peer: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = match peer {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    if let Some(ip) = bind_ip {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    let stream = socket.connect(peer).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn write_all_or_abort<W: AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
    close: &Notify,
    timeout: Duration,
) -> bool {
    tokio::select! {
        biased;
        _ = close.notified() => false,
        res = tokio::time::timeout(timeout, stream.write_all(data)) => matches!(res, Ok(Ok(()))),
    }
}

/// TURN over TCP: STUN and (padded) ChannelData messages back to back (RFC 8656 section
/// 12.5), or transitions into raw bidirectional TCP relay after RFC 6062 `ConnectionBind`.
async fn serve_connection(
    mut stream: TcpStream,
    tuple: FiveTuple,
    inputs: mpsc::Sender<Input>,
    fast_routes: Arc<FastRoutes>,
    idle: Duration,
    max_bps: u64,
) {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let (bind_tx, mut bind_rx) = oneshot::channel::<(RelayId, u32, TcpStream)>();
    let close = Arc::new(Notify::new());
    if inputs
        .send(Input::TcpOpened(tuple, tx, bind_tx, close.clone()))
        .await
        .is_err()
    {
        return;
    }
    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut chunk = vec![0u8; 64 * 1024];
    let mut bound_peer: Option<(RelayId, u32, TcpStream)> = None;
    let mut cached_route: Option<(u16, u64, FastRoute)> = None;
    let mut last_activity = tokio::time::Instant::now();
    let idle_sleep = tokio::time::sleep(idle);
    tokio::pin!(idle_sleep);
    'read: loop {
        if !buf.is_empty() {
            let now = Instant::now();
            let epoch = fast_routes.epoch();
            let mut pos = 0usize;
            let mut frame_err = false;
            let mut batch_pkts = 0u64;
            let mut batch_bytes = 0u64;
            while pos < buf.len() {
                match stream_frame_len(&buf[pos..], MAX_STREAM_FRAME) {
                    Ok(Some(len)) if buf.len() - pos >= len => {
                        let frame = &buf[pos..pos + len];
                        pos += len;
                        if max_bps == 0
                            && let Some((ch, payload)) = parse_channel_data(frame)
                        {
                            if let Some((c, g, r)) = &cached_route
                                && *c == ch
                                && *g == epoch
                                && now < r.valid_until
                            {
                                let _ = r.socket.try_send_to(payload, r.peer);
                                batch_pkts += 1;
                                batch_bytes += payload.len() as u64;
                                continue;
                            }
                            if let Some((rgen, route)) = fast_routes.lookup(tuple, ch, now) {
                                let _ = route.socket.try_send_to(payload, route.peer);
                                batch_pkts += 1;
                                batch_bytes += payload.len() as u64;
                                cached_route = Some((ch, rgen, route));
                                continue;
                            }
                        }
                        if inputs
                            .send(Input::Client(tuple, frame.to_vec()))
                            .await
                            .is_err()
                        {
                            fast_routes.record_relayed(batch_pkts, batch_bytes);
                            break 'read;
                        }
                    }
                    Ok(_) => break,
                    Err(e) => {
                        debug!("tcp {}: {e}; closing", tuple.client);
                        frame_err = true;
                        break;
                    }
                }
            }
            fast_routes.record_relayed(batch_pkts, batch_bytes);
            if pos == buf.len() {
                buf.clear();
            } else if pos > 0 {
                buf.copy_within(pos.., 0);
                buf.truncate(buf.len() - pos);
            }
            if frame_err {
                break 'read;
            }
        }
        tokio::select! {
            biased;
            _ = close.notified() => {
                break 'read;
            }
            msg = rx.recv() => {
                let Some(message) = msg else {
                    if let Ok(bound) = bind_rx.try_recv() {
                        bound_peer = Some(bound);
                    }
                    break 'read;
                };
                if !write_all_or_abort(&mut stream, &message, &close, idle).await {
                    break 'read;
                }
            }
            Ok(bound) = &mut bind_rx => {
                // Drain the ConnectionBind success response before switching to raw byte relay.
                while let Ok(message) = rx.try_recv() {
                    if !write_all_or_abort(&mut stream, &message, &close, idle).await {
                        break 'read;
                    }
                }
                bound_peer = Some(bound);
                break 'read;
            }
            read_res = stream.read(&mut chunk) => {
                match read_res {
                    Ok(0) | Err(_) => break 'read,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        last_activity = tokio::time::Instant::now();
                    }
                }
            }
            () = &mut idle_sleep => {
                let now = tokio::time::Instant::now();
                if now.saturating_duration_since(last_activity) >= idle {
                    debug!("tcp {}: idle; closing", tuple.client);
                    break 'read;
                }
                idle_sleep.as_mut().reset(last_activity + idle);
            }
        }
    }
    if let Some((relay, cid, peer_stream)) = bound_peer {
        let _ = copy_bidirectional_limited(stream, peer_stream, &buf, max_bps).await;
        let _ = inputs.send(Input::PeerTcpClosed(relay, cid)).await;
        return;
    }
    let _ = inputs.send(Input::TcpClosed(tuple)).await;
}

/// Builds a rustls `ServerConfig` with BCP 195 + PQ hybrid key exchange and ALPN `stun.turn`.
fn build_tls_server_config(cert_path: &str, key_path: &str) -> Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("reading cert {cert_path}"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("parsing PEM certs in {cert_path}"))?;
    if certs.is_empty() {
        bail!("cert file {cert_path} contained no certificates");
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("reading private key {key_path}"))?;
    #[cfg(feature = "crypto-aws-lc-rs")]
    let crypto_provider = rtci::dtls::rustls_provider::aws_lc_rs_crypto_provider();
    #[cfg(all(not(feature = "crypto-aws-lc-rs"), feature = "crypto-ring"))]
    let crypto_provider = rtci::dtls::rustls_provider::ring_crypto_provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider))
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("TLS certificate/key")?;
    cfg.alpn_protocols = vec![b"stun.turn".to_vec()];
    Ok(Arc::new(cfg))
}

/// TURN over TLS (RFC 8656 / RFC 7350): drives `rustls::ServerConnection` over `TcpStream`,
/// or transitions into raw bidirectional TLS<->TCP relay after RFC 6062 `ConnectionBind`.
async fn serve_tls_connection(
    mut stream: TcpStream,
    tls_cfg: Arc<rustls::ServerConfig>,
    tuple: FiveTuple,
    inputs: mpsc::Sender<Input>,
    fast_routes: Arc<FastRoutes>,
    idle: Duration,
    max_bps: u64,
) {
    let Ok(mut conn) = rustls::ServerConnection::new(tls_cfg) else {
        return;
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let (bind_tx, mut bind_rx) = oneshot::channel::<(RelayId, u32, TcpStream)>();
    let close = Arc::new(Notify::new());
    if inputs
        .send(Input::TcpOpened(tuple, tx, bind_tx, close.clone()))
        .await
        .is_err()
    {
        return;
    }
    let mut cipher_in = vec![0u8; 64 * 1024];
    let mut cipher_out = Vec::with_capacity(16 * 1024);
    let mut plain_buf = Vec::with_capacity(64 * 1024);
    let mut plain_chunk = vec![0u8; 64 * 1024];
    let mut bound_peer: Option<(RelayId, u32, TcpStream)> = None;
    let mut cached_route: Option<(u16, u64, FastRoute)> = None;
    let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut last_activity = tokio::time::Instant::now();
    let idle_sleep = tokio::time::sleep(Duration::from_secs(10).min(idle));
    tokio::pin!(idle_sleep);

    'outer: loop {
        // Flush any pending TLS records out to the socket.
        while conn.wants_write() {
            cipher_out.clear();
            if conn.write_tls(&mut cipher_out).is_err() {
                break 'outer;
            }
            if !cipher_out.is_empty()
                && !write_all_or_abort(&mut stream, &cipher_out, &close, idle).await
            {
                break 'outer;
            }
        }
        // Drain complete STUN/ChannelData frames from decrypted plaintext directly.
        if !plain_buf.is_empty() {
            let now = Instant::now();
            let epoch = fast_routes.epoch();
            let mut pos = 0usize;
            let mut frame_err = false;
            let mut batch_pkts = 0u64;
            let mut batch_bytes = 0u64;
            while pos < plain_buf.len() {
                match stream_frame_len(&plain_buf[pos..], MAX_STREAM_FRAME) {
                    Ok(Some(len)) if plain_buf.len() - pos >= len => {
                        let frame = &plain_buf[pos..pos + len];
                        pos += len;
                        if max_bps == 0
                            && let Some((ch, payload)) = parse_channel_data(frame)
                        {
                            if let Some((c, g, r)) = &cached_route
                                && *c == ch
                                && *g == epoch
                                && now < r.valid_until
                            {
                                let _ = r.socket.try_send_to(payload, r.peer);
                                batch_pkts += 1;
                                batch_bytes += payload.len() as u64;
                                continue;
                            }
                            if let Some((rgen, route)) = fast_routes.lookup(tuple, ch, now) {
                                let _ = route.socket.try_send_to(payload, route.peer);
                                batch_pkts += 1;
                                batch_bytes += payload.len() as u64;
                                cached_route = Some((ch, rgen, route));
                                continue;
                            }
                        }
                        if inputs
                            .send(Input::Client(tuple, frame.to_vec()))
                            .await
                            .is_err()
                        {
                            fast_routes.record_relayed(batch_pkts, batch_bytes);
                            break 'outer;
                        }
                    }
                    Ok(_) => break,
                    Err(e) => {
                        debug!("tls {}: {e}; closing", tuple.client);
                        frame_err = true;
                        break;
                    }
                }
            }
            fast_routes.record_relayed(batch_pkts, batch_bytes);
            if pos == plain_buf.len() {
                plain_buf.clear();
            } else if pos > 0 {
                plain_buf.copy_within(pos.., 0);
                plain_buf.truncate(plain_buf.len() - pos);
            }
            if frame_err {
                break 'outer;
            }
        }
        tokio::select! {
            biased;
            _ = close.notified() => {
                break 'outer;
            }
            msg = rx.recv(), if !conn.is_handshaking() => {
                let Some(message) = msg else {
                    if let Ok(bound) = bind_rx.try_recv() {
                        bound_peer = Some(bound);
                    }
                    break 'outer;
                };
                if conn.writer().write_all(&message).is_err() {
                    break 'outer;
                }
            }
            Ok(bound) = &mut bind_rx, if !conn.is_handshaking() => {
                // Drain the ConnectionBind success response and flush TLS before switching to raw relay.
                while let Ok(message) = rx.try_recv() {
                    if conn.writer().write_all(&message).is_err() {
                        break 'outer;
                    }
                }
                while conn.wants_write() {
                    cipher_out.clear();
                    if conn.write_tls(&mut cipher_out).is_err() {
                        break 'outer;
                    }
                    if !cipher_out.is_empty()
                        && !write_all_or_abort(&mut stream, &cipher_out, &close, idle).await
                    {
                        break 'outer;
                    }
                }
                bound_peer = Some(bound);
                break 'outer;
            }
            res = stream.read(&mut cipher_in) => {
                match res {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => {
                        last_activity = tokio::time::Instant::now();
                        match feed_tls_ciphertext(
                            &mut conn,
                            &cipher_in[..n],
                            &mut plain_chunk,
                            &mut plain_buf,
                        ) {
                            Ok(true) => break 'outer,
                            Ok(false) => {}
                            Err(e) => {
                                debug!("tls {}: {e}; closing", tuple.client);
                                break 'outer;
                            }
                        }
                    }
                }
            }
            () = &mut idle_sleep => {
                let now = tokio::time::Instant::now();
                if conn.is_handshaking() {
                    if now >= handshake_deadline {
                        debug!("tls {}: handshake timed out; closing", tuple.client);
                        break 'outer;
                    }
                    idle_sleep.as_mut().reset(handshake_deadline);
                } else if now.saturating_duration_since(last_activity) >= idle {
                    debug!("tls {}: idle; closing", tuple.client);
                    break 'outer;
                } else {
                    idle_sleep.as_mut().reset(last_activity + idle);
                }
            }
        }
    }
    if let Some((relay, cid, mut peer_stream)) = bound_peer {
        // Ensure any remaining TLS records (such as the ConnectionBind response) are flushed first.
        while conn.wants_write() {
            cipher_out.clear();
            if conn.write_tls(&mut cipher_out).is_err() {
                let _ = inputs.send(Input::PeerTcpClosed(relay, cid)).await;
                return;
            }
            if !cipher_out.is_empty() && stream.write_all(&cipher_out).await.is_err() {
                let _ = inputs.send(Input::PeerTcpClosed(relay, cid)).await;
                return;
            }
        }
        let _ = copy_tls_peer_limited(
            &mut stream,
            &mut conn,
            &mut peer_stream,
            &plain_buf,
            max_bps,
        )
        .await;
        let _ = inputs.send(Input::PeerTcpClosed(relay, cid)).await;
        return;
    }
    let _ = inputs.send(Input::TcpClosed(tuple)).await;
}

async fn serve_tls(
    listener: TcpListener,
    tls_cfg: Arc<rustls::ServerConfig>,
    inputs: mpsc::Sender<Input>,
    fast_routes: Arc<FastRoutes>,
    connections: Arc<Semaphore>,
    idle: Duration,
    max_bps: u64,
) {
    let local = match listener.local_addr() {
        Ok(local) => local,
        Err(e) => return warn!("tls listener: {e}"),
    };
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!("tls accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let tuple = FiveTuple {
            client: from,
            server: local,
            protocol: TransportProtocol::TCP,
        };
        let tls_cfg = tls_cfg.clone();
        let inputs = inputs.clone();
        let fast_routes = fast_routes.clone();
        tokio::spawn(async move {
            serve_tls_connection(stream, tls_cfg, tuple, inputs, fast_routes, idle, max_bps).await;
            drop(permit);
        });
    }
}

async fn serve_tcp_relay(listener: TcpListener, relay: RelayId, inputs: mpsc::Sender<Input>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let _ = inputs
                    .send(Input::PeerTcpAccepted(relay, peer, stream))
                    .await;
            }
            Err(e) => {
                debug!("tcp relay {relay:?} accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    inputs: mpsc::Sender<Input>,
    fast_routes: Arc<FastRoutes>,
    connections: Arc<Semaphore>,
    idle: Duration,
    max_bps: u64,
) {
    let local = match listener.local_addr() {
        Ok(local) => local,
        Err(e) => return warn!("tcp listener: {e}"),
    };
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!("tcp accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else {
            debug!("tcp {from}: too many connections; refused");
            continue;
        };
        let _ = stream.set_nodelay(true);
        let tuple = FiveTuple {
            client: from,
            server: local,
            protocol: TransportProtocol::TCP,
        };
        let inputs = inputs.clone();
        let fast_routes = fast_routes.clone();
        tokio::spawn(async move {
            serve_connection(stream, tuple, inputs, fast_routes, idle, max_bps).await;
            drop(permit);
        });
    }
}

type BindSender = oneshot::Sender<(RelayId, u32, TcpStream)>;

struct TcpConnEntry {
    tx: mpsc::Sender<Vec<u8>>,
    bind_tx: Option<BindSender>,
    close: Arc<Notify>,
}

/// The core task: the only owner of the server.
struct Core {
    server: Server,
    listeners: HashMap<SocketAddr, Arc<UdpSocket>>,
    connections: HashMap<FiveTuple, TcpConnEntry>,
    relays: Relays,
    inputs: mpsc::Sender<Input>,
    fast_routes: Arc<FastRoutes>,
    offload: Option<Arc<TurnOffload>>,
    offloaded_channels: HashMap<FiveTuple, HashSet<u16>>,
    peer_out_buf: Vec<u8>,
}

impl Core {
    fn sync_offload_channel(
        &mut self,
        now: Instant,
        tuple: FiveTuple,
        channel: u16,
        relay_local: SocketAddr,
        peer: SocketAddr,
        valid_until: Instant,
    ) {
        let Some(offload) = &self.offload else {
            return;
        };
        if tuple.protocol != TransportProtocol::UDP || self.server.config().max_bps > 0 {
            return;
        }
        let (
            SocketAddr::V4(client_v4),
            SocketAddr::V4(server_v4),
            SocketAddr::V4(relay_v4),
            SocketAddr::V4(peer_v4),
        ) = (tuple.client, tuple.server, relay_local, peer)
        else {
            return;
        };
        if server_v4.ip().is_unspecified() || relay_v4.ip().is_unspecified() {
            return;
        }
        let ttl = valid_until.saturating_duration_since(now);
        let expiry_ns = turn_ebpf::expiry_after(ttl);
        let route =
            ChannelOffloadRoute::new(client_v4, server_v4, relay_v4, peer_v4, channel, expiry_ns);
        match offload.upsert_channel_route(route) {
            Ok(()) => {
                self.offloaded_channels
                    .entry(tuple)
                    .or_default()
                    .insert(channel);
            }
            Err(e) => {
                debug!("ebpf offload upsert ({tuple}, ch=0x{channel:04x}): {e}");
            }
        }
    }

    fn sync_offload_control_refresh(&mut self, now: Instant, tuple: FiveTuple) {
        if self.offload.is_none() {
            return;
        }
        let Some(channels) = self.offloaded_channels.get(&tuple) else {
            return;
        };
        let channels: Vec<u16> = channels.iter().copied().collect();
        for ch in channels {
            if let Some((r_id, r_peer, valid_until)) = self.server.channel_route(now, tuple, ch)
                && let Some(entry) = self.relays.sockets.get(&r_id)
            {
                let relay_local = entry.local_addr;
                self.sync_offload_channel(now, tuple, ch, relay_local, r_peer, valid_until);
            } else if let (Some(offload), SocketAddr::V4(client_v4), SocketAddr::V4(server_v4)) =
                (&self.offload, tuple.client, tuple.server)
            {
                let _ = offload.remove_channel_route(client_v4, server_v4, ch);
                if let Some(set) = self.offloaded_channels.get_mut(&tuple) {
                    set.remove(&ch);
                    if set.is_empty() {
                        self.offloaded_channels.remove(&tuple);
                    }
                }
            }
        }
    }

    fn remove_offload_allocation(&mut self, tuple: FiveTuple) {
        self.offloaded_channels.remove(&tuple);
        let Some(offload) = &self.offload else {
            return;
        };
        if let (SocketAddr::V4(client_v4), SocketAddr::V4(server_v4)) = (tuple.client, tuple.server)
            && let Err(e) = offload.remove_allocation(client_v4, server_v4)
        {
            debug!("ebpf offload remove_allocation ({tuple}): {e}");
        }
    }

    #[inline]
    fn handle_client_slice(&mut self, now: Instant, tuple: FiveTuple, data: &[u8]) {
        if data.first().map(|b| b >> 6) == Some(0b01) {
            if let Some((relay, peer, payload)) = self.server.relay_channel_data(now, tuple, data)
                && let Some(entry) = self.relays.sockets.get_mut(&relay)
            {
                entry.send_to(payload, peer, false, relay);
                let relay_socket = entry.socket.clone();
                let relay_local = entry.local_addr;
                if data.len() >= 2 {
                    let ch = u16::from_be_bytes([data[0], data[1]]);
                    if let Some((r_id, r_peer, valid_until)) =
                        self.server.channel_route(now, tuple, ch)
                        && r_id == relay
                    {
                        self.fast_routes.insert(
                            tuple,
                            ch,
                            FastRoute {
                                socket: relay_socket,
                                peer: r_peer,
                                valid_until,
                            },
                        );
                        self.sync_offload_channel(now, tuple, ch, relay_local, r_peer, valid_until);
                    }
                }
            }
            return;
        }
        self.server.handle_client(now, tuple, data);
        self.dispatch(now);
        self.sync_offload_control_refresh(now, tuple);
    }

    fn handle_peer_slice(&mut self, now: Instant, relay: RelayId, peer: SocketAddr, data: &[u8]) {
        if let Some(tuple) =
            self.server
                .relay_peer_into(now, relay, peer, data, &mut self.peer_out_buf)
        {
            match tuple.protocol {
                TransportProtocol::TCP => {
                    if let Some(entry) = self.connections.get(&tuple) {
                        match entry.tx.try_send(self.peer_out_buf.clone()) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                warn!(
                                    "tcp {}: outbound queue full; closing slow client",
                                    tuple.client
                                );
                                if let Some(removed) = self.connections.remove(&tuple) {
                                    removed.close.notify_one();
                                }
                                self.server.client_closed(tuple);
                                self.dispatch(now);
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                self.connections.remove(&tuple);
                                self.server.client_closed(tuple);
                                self.dispatch(now);
                            }
                        }
                    }
                }
                _ => {
                    if let Some(socket) = self.listeners.get(&tuple.server) {
                        let _ = socket.try_send_to(&self.peer_out_buf, tuple.client);
                    }
                    // If the peer sent first on a bound ChannelData channel, also populate
                    // FastRoutes and eBPF offload immediately.
                    if self.peer_out_buf.len() >= 4 && (self.peer_out_buf[0] >> 6) == 0b01 {
                        let ch = u16::from_be_bytes([self.peer_out_buf[0], self.peer_out_buf[1]]);
                        if let Some((r_id, r_peer, valid_until)) =
                            self.server.channel_route(now, tuple, ch)
                            && r_id == relay
                            && let Some(entry) = self.relays.sockets.get(&relay)
                        {
                            let relay_socket = entry.socket.clone();
                            let relay_local = entry.local_addr;
                            self.fast_routes.insert(
                                tuple,
                                ch,
                                FastRoute {
                                    socket: relay_socket,
                                    peer: r_peer,
                                    valid_until,
                                },
                            );
                            self.sync_offload_channel(
                                now,
                                tuple,
                                ch,
                                relay_local,
                                r_peer,
                                valid_until,
                            );
                        }
                    }
                }
            }
        }
    }

    fn handle_input(&mut self, now: Instant, input: Input) {
        match input {
            Input::Client(tuple, data) => self.handle_client_slice(now, tuple, &data),
            Input::Peer(relay, peer, data) => self.handle_peer_slice(now, relay, peer, &data),
            Input::TcpOpened(tuple, sender, bind_tx, close) => {
                self.connections.insert(
                    tuple,
                    TcpConnEntry {
                        tx: sender,
                        bind_tx: Some(bind_tx),
                        close,
                    },
                );
            }
            Input::TcpClosed(tuple) => {
                self.connections.remove(&tuple);
                self.server.client_closed(tuple);
                self.dispatch(now);
            }
            Input::PeerTcpAccepted(relay, peer, stream) => {
                if let Some(cid) = self.server.peer_connected(now, relay, peer) {
                    self.relays
                        .pending_peer_streams
                        .insert((relay, cid), stream);
                }
                self.dispatch(now);
            }
            Input::PeerTcpConnectDone(tuple, relay, cid, stream) => {
                let ok = if let Some(s) = stream {
                    self.relays.pending_peer_streams.insert((relay, cid), s);
                    true
                } else {
                    false
                };
                self.server.peer_connect_result(now, tuple, cid, ok);
                self.dispatch(now);
            }
            Input::PeerTcpClosed(relay, cid) => {
                self.relays.pending_peer_streams.remove(&(relay, cid));
                self.server.peer_connection_closed(relay, cid);
                self.dispatch(now);
            }
        }
    }

    fn dispatch(&mut self, now: Instant) {
        while let Some(output) = self.server.poll_output() {
            match output {
                Output::ToClient { tuple, data } => match tuple.protocol {
                    TransportProtocol::TCP => {
                        if let Some(entry) = self.connections.get(&tuple) {
                            match entry.tx.try_send(data) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    warn!(
                                        "tcp {}: outbound queue full; closing slow client",
                                        tuple.client
                                    );
                                    if let Some(removed) = self.connections.remove(&tuple) {
                                        removed.close.notify_one();
                                    }
                                    self.server.client_closed(tuple);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    self.connections.remove(&tuple);
                                    self.server.client_closed(tuple);
                                }
                            }
                        }
                    }
                    _ => {
                        if let Some(socket) = self.listeners.get(&tuple.server) {
                            let _ = socket.try_send_to(&data, tuple.client);
                        }
                    }
                },
                Output::ToPeer { relay, peer, data } => {
                    if let Some(entry) = self.relays.sockets.get_mut(&relay) {
                        entry.send_to(&data, peer, false, relay);
                    }
                }
                Output::ToPeerDontFragment { relay, peer, data } => {
                    if let Some(entry) = self.relays.sockets.get_mut(&relay) {
                        entry.send_to(&data, peer, true, relay);
                    }
                }
                Output::OpenRelay {
                    relay,
                    family,
                    tuple,
                } => match self.relays.open(relay, family) {
                    Ok((socket, advertised)) => {
                        let local_addr = socket.local_addr().unwrap_or(advertised);
                        let task =
                            tokio::spawn(serve_relay(socket.clone(), relay, self.inputs.clone()));
                        self.relays.sockets.insert(
                            relay,
                            RelayUdpSocket {
                                socket,
                                local_addr,
                                task,
                                ipv6: family == AddressFamily::Ipv6,
                                df_enabled: false,
                            },
                        );
                        self.server.relay_opened(now, relay, Some(advertised));
                        debug!("relay {relay:?} for {tuple} at {advertised}");
                    }
                    Err(e) => {
                        warn!("relay for {tuple}: {e}");
                        self.server.relay_opened(now, relay, None);
                    }
                },
                Output::OpenTcpRelay {
                    relay,
                    family,
                    tuple,
                } => match self.relays.open_tcp(relay, family) {
                    Ok((listener, advertised)) => {
                        let task =
                            tokio::spawn(serve_tcp_relay(listener, relay, self.inputs.clone()));
                        self.relays.tcp_listeners.insert(relay, task);
                        self.server.relay_opened(now, relay, Some(advertised));
                        debug!("tcp relay {relay:?} for {tuple} at {advertised}");
                    }
                    Err(e) => {
                        warn!("tcp relay for {tuple}: {e}");
                        self.server.relay_opened(now, relay, None);
                    }
                },
                Output::ConnectPeer {
                    relay,
                    connection_id,
                    peer,
                    tuple,
                } => {
                    let family = if peer.is_ipv4() {
                        AddressFamily::Ipv4
                    } else {
                        AddressFamily::Ipv6
                    };
                    let bind_ip = self.relays.relay_addr(family).ok().map(|r| r.bind);
                    let inputs = self.inputs.clone();
                    tokio::spawn(async move {
                        let res = tokio::time::timeout(
                            Duration::from_secs(25),
                            connect_tcp_from(bind_ip, peer),
                        )
                        .await;
                        let stream = match res {
                            Ok(Ok(s)) => Some(s),
                            Ok(Err(e)) => {
                                debug!("tcp peer connect {peer} (bind {bind_ip:?}): {e}");
                                None
                            }
                            Err(_) => {
                                debug!("tcp peer connect {peer}: timed out");
                                None
                            }
                        };
                        let _ = inputs
                            .send(Input::PeerTcpConnectDone(
                                tuple,
                                relay,
                                connection_id,
                                stream,
                            ))
                            .await;
                    });
                }
                Output::BindDataConnection {
                    data_tuple,
                    relay,
                    connection_id,
                    ..
                } => {
                    if let Some(peer_stream) = self
                        .relays
                        .pending_peer_streams
                        .remove(&(relay, connection_id))
                        && let Some(mut entry) = self.connections.remove(&data_tuple)
                        && let Some(tx) = entry.bind_tx.take()
                    {
                        let _ = tx.send((relay, connection_id, peer_stream));
                    }
                }
                Output::ClosePeerConnection {
                    relay,
                    connection_id,
                } => {
                    self.relays
                        .pending_peer_streams
                        .remove(&(relay, connection_id));
                }
                Output::CloseRelay { relay } => {
                    self.relays.release_port(relay);
                    if let Some(entry) = self.relays.sockets.remove(&relay) {
                        entry.task.abort();
                    }
                    if let Some(task) = self.relays.tcp_listeners.remove(&relay) {
                        task.abort();
                    }
                    self.relays
                        .pending_peer_streams
                        .retain(|(r, _), _| *r != relay);
                }
                Output::Event(event) => match event {
                    ServerEvent::AllocationCreated {
                        tuple,
                        relayed,
                        username,
                        ..
                    } => debug!("allocation {tuple} at {relayed} for {username:?}"),
                    ServerEvent::AllocationDeleted { tuple, reason, .. } => {
                        self.fast_routes.remove_tuple(tuple);
                        self.remove_offload_allocation(tuple);
                        debug!("allocation {tuple} ended: {reason:?}")
                    }
                    ServerEvent::PeerDenied { tuple, peer } => {
                        debug!("{tuple}: peer {peer} denied")
                    }
                    ServerEvent::QuotaReached { tuple, username } => {
                        debug!("{tuple}: quota reached for {username:?}")
                    }
                    other => debug!("{other:?}"),
                },
                _ => {}
            }
        }
    }

    fn log_metrics(&self) {
        let m = self.server.metrics();
        info!(
            "allocations {} (created {}, ended {}); relayed to peers {} packets / {} bytes, \
             to clients {} / {}; tcp_conns {}/{} fail; icmp {}; 401 {} challenges, {} failures; \
             438 {}; 403 {}; 486 {}; dropped: bandwidth {}, permission {}, loop {}, malformed {}; \
             bindings {}",
            self.server.allocation_count(),
            m.allocations_created,
            m.allocations_deleted,
            m.packets_to_peers + self.fast_routes.packets_to_peers.load(Ordering::Relaxed),
            m.bytes_to_peers + self.fast_routes.bytes_to_peers.load(Ordering::Relaxed),
            m.packets_to_clients,
            m.bytes_to_clients,
            m.tcp_connections_created,
            m.tcp_connections_failed,
            m.icmp_indications,
            m.challenges,
            m.auth_failures,
            m.stale_nonces,
            m.peers_denied,
            m.quota_refusals,
            m.bandwidth_drops,
            m.permission_drops,
            m.loop_drops,
            m.malformed,
            m.bindings,
        );
        if let Some(offload) = &self.offload {
            match offload.stats() {
                Ok(s) => info!(
                    "ebpf offload ({}, routes {}): c2p {} packets / {} bytes, \
                     p2c {} packets / {} bytes; pass(control {}, miss {}, expired {}, fib {}); \
                     drop(malformed {})",
                    offload.active_engine(),
                    offload.route_count(),
                    s.c2p_packets,
                    s.c2p_bytes,
                    s.p2c_packets,
                    s.p2c_bytes,
                    s.pass_control,
                    s.pass_miss,
                    s.pass_expired,
                    s.pass_fib,
                    s.drop_malformed,
                ),
                Err(e) => debug!("ebpf offload stats: {e}"),
            }
        }
    }
}

/// The relay address of `family`: the first relay-ip of the family, or else the first
/// listening ip of the family that is not unspecified; handed out as its external-ip mapping.
fn relay_address(settings: &Settings, v4: bool) -> Option<RelayAddress> {
    let family = |ip: &IpAddr| ip.is_ipv4() == v4;
    let bind = settings
        .relay_ips
        .iter()
        .copied()
        .find(family)
        .or_else(|| {
            settings
                .listening_ips
                .iter()
                .copied()
                .find(|ip| family(ip) && !ip.is_unspecified())
        })?;
    let advertised = settings
        .external_ips
        .iter()
        .find(|(public, private)| match private {
            Some(private) => *private == bind,
            None => family(public),
        })
        .map_or(bind, |(public, _)| *public);
    Some(RelayAddress { bind, advertised })
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut settings = settings()?;
    let default_log = if settings.no_stdout_log {
        "error"
    } else {
        "info"
    };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default_log)).init();

    let v4 = relay_address(&settings, true);
    let v6 = relay_address(&settings, false);
    if v4.is_none() && v6.is_none() {
        bail!("no relay address: give relay-ip (or a listening-ip that is not 0.0.0.0 / ::)");
    }
    settings.config.relay_ipv4 = v4.is_some();
    settings.config.relay_ipv6 = v6.is_some();
    for relay in [v4, v6].into_iter().flatten() {
        info!(
            "relaying from {} (handed out as {})",
            relay.bind, relay.advertised
        );
    }

    let tls_cfg = if settings.tls {
        match (&settings.cert, &settings.pkey) {
            (Some(cert), Some(pkey)) => Some(build_tls_server_config(cert, pkey)?),
            (Some(_), None) | (None, Some(_)) => {
                bail!("TLS requires both --cert and --pkey");
            }
            (None, None) => None,
        }
    } else {
        None
    };

    let (inputs, mut rx) = mpsc::channel::<Input>(2048);
    let fast_routes = Arc::new(FastRoutes::new());
    let mut tasks = tokio::task::JoinSet::new();
    let mut listeners = HashMap::new();
    let mut own = vec![];
    let connections = Arc::new(Semaphore::new(settings.max_connections));
    for ip in &settings.listening_ips {
        let addr = SocketAddr::new(*ip, settings.listening_port);
        own.push(addr);
        if settings.udp {
            #[cfg(target_os = "linux")]
            {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(1, 4))
                    .unwrap_or(2);
                let mut bound_local = None;
                for i in 0..workers {
                    let bind_addr = bound_local.unwrap_or(addr);
                    let socket = bind_udp_reuseport(bind_addr)
                        .with_context(|| format!("udp {bind_addr} worker {i}"))?;
                    let socket = Arc::new(UdpSocket::from_std(socket.into())?);
                    let local = socket.local_addr()?;
                    if bound_local.is_none() {
                        bound_local = Some(local);
                        info!("TURN over UDP on {local} ({workers} SO_REUSEPORT workers)");
                        listeners.insert(local, socket.clone());
                    }
                    tasks.spawn(serve_udp(socket, inputs.clone(), fast_routes.clone()));
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let socket = bind(addr, Type::DGRAM, Protocol::UDP)
                    .with_context(|| format!("udp {addr}"))?;
                let socket = Arc::new(UdpSocket::from_std(socket.into())?);
                let local = socket.local_addr()?;
                info!("TURN over UDP on {local}");
                listeners.insert(local, socket.clone());
                tasks.spawn(serve_udp(socket, inputs.clone(), fast_routes.clone()));
            }
        }
        if settings.tcp {
            let socket =
                bind(addr, Type::STREAM, Protocol::TCP).with_context(|| format!("tcp {addr}"))?;
            socket.listen(1024)?;
            let listener = TcpListener::from_std(socket.into())?;
            info!("TURN over TCP on {}", listener.local_addr()?);
            tasks.spawn(serve_tcp(
                listener,
                inputs.clone(),
                fast_routes.clone(),
                connections.clone(),
                settings.idle_timeout,
                settings.config.max_bps,
            ));
        }
        if let Some(tls_cfg) = &tls_cfg {
            let tls_addr = SocketAddr::new(*ip, settings.tls_listening_port);
            own.push(tls_addr);
            let socket = bind(tls_addr, Type::STREAM, Protocol::TCP)
                .with_context(|| format!("tls {tls_addr}"))?;
            socket.listen(1024)?;
            let listener = TcpListener::from_std(socket.into())?;
            info!("TURN over TLS on {}", listener.local_addr()?);
            tasks.spawn(serve_tls(
                listener,
                tls_cfg.clone(),
                inputs.clone(),
                fast_routes.clone(),
                connections.clone(),
                settings.idle_timeout,
                settings.config.max_bps,
            ));
        }
    }
    // Loop prevention: the listening port on every address the server is known by.
    for ip in settings
        .relay_ips
        .iter()
        .chain(settings.external_ips.iter().map(|(public, _)| public))
    {
        own.push(SocketAddr::new(*ip, settings.listening_port));
        if tls_cfg.is_some() {
            own.push(SocketAddr::new(*ip, settings.tls_listening_port));
        }
    }
    settings.config.own_addresses = own;

    let provider = turn::crypto::default_provider().map_err(|e| anyhow!("crypto provider: {e}"))?;
    let server = Server::new(
        settings.config.clone(),
        provider.clone(),
        Instant::now(),
        SystemTime::now(),
    )
    .map_err(|e| anyhow!("{e}"))?
    .with_tcp_relay(settings.tcp_relay);
    info!(
        "realm {:?}; {} users{}; quotas: user {}, total {}; max-bps {}; tcp-relay {}",
        settings.config.realm,
        settings.config.credentials.user_count(),
        if settings.config.credentials.has_rest_secret() {
            ", REST secret set"
        } else {
            ""
        },
        settings.config.user_quota,
        settings.config.total_quota,
        settings.config.max_bps,
        settings.tcp_relay,
    );
    let offload = if settings.offload_engine != OffloadEngine::None {
        if settings.config.max_bps > 0 {
            warn!(
                "max-bps={} is set; per-allocation rate-limited routes stay in user space",
                settings.config.max_bps
            );
        }
        if settings.listening_ips.iter().any(|ip| ip.is_unspecified()) {
            warn!(
                "offload enabled with unspecified listening-ip (0.0.0.0/::); bind concrete \
                 IPv4 addresses with --listening-ip for kernel offload"
            );
        }
        let cfg = OffloadConfig {
            engine: settings.offload_engine,
            interfaces: settings.offload_interfaces.clone(),
            bpf_elf_path: settings.offload_bpf.clone(),
            max_entries: TURN_OFFLOAD_MAX_ENTRIES,
        };
        match TurnOffload::attach(cfg) {
            Ok(attached) => {
                info!(
                    "eBPF TURN offload active: engine={}, interfaces=[{}]",
                    attached.active_engine(),
                    attached.interfaces().join(", ")
                );
                Some(Arc::new(attached))
            }
            Err(e) if settings.offload_engine == OffloadEngine::Auto => {
                warn!("eBPF TURN offload unavailable ({e}); continuing with user-space fast path");
                None
            }
            Err(e) => bail!(
                "eBPF TURN offload ({}) failed to attach: {e}",
                settings.offload_engine
            ),
        }
    } else {
        None
    };

    let mut core = Core {
        server,
        listeners,
        connections: HashMap::new(),
        relays: Relays {
            v4,
            v6,
            min_port: settings.min_port,
            max_port: settings.max_port,
            provider,
            sockets: HashMap::new(),
            tcp_listeners: HashMap::new(),
            pending_peer_streams: HashMap::new(),
            used_v4_ports: HashSet::new(),
            used_v6_ports: HashSet::new(),
            relay_ports: HashMap::new(),
        },
        inputs,
        fast_routes,
        offload,
        offloaded_channels: HashMap::new(),
        peer_out_buf: Vec::with_capacity(MAX_DATAGRAM),
    };

    let mut metrics = tokio::time::interval(settings.metrics_interval);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let shutdown = async {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    };
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            input = rx.recv() => {
                let Some(input) = input else { break };
                let now = Instant::now();
                core.handle_input(now, input);
                for _ in 0..31 {
                    match rx.try_recv() {
                        Ok(next) => core.handle_input(now, next),
                        Err(_) => break,
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                core.server.set_unix_time(now, SystemTime::now());
                if core.server.poll_timeout().is_some_and(|at| at <= now) {
                    core.server.handle_timeout(now);
                }
                core.dispatch(now);
            }
            _ = metrics.tick() => core.log_metrics(),
            _ = &mut shutdown => {
                info!("stopping");
                break;
            }
            _ = tasks.join_next() => {
                warn!("a listener stopped");
                break;
            }
        }
    }
    core.log_metrics();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coturn_ranges_become_cidr_blocks() {
        let blocks = |v: &str| -> Vec<String> {
            parse_ranges(v)
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(blocks("10.0.0.0-10.255.255.255"), ["10.0.0.0/8"]);
        assert_eq!(blocks("0.0.0.0-0.255.255.255"), ["0.0.0.0/8"]);
        assert_eq!(blocks("192.168.1.1"), ["192.168.1.1/32"]);
        assert_eq!(blocks("172.16.0.0/12"), ["172.16.0.0/12"]);
        assert_eq!(
            blocks("10.0.0.1-10.0.0.6"),
            ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]
        );
        assert_eq!(blocks("0.0.0.0-255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(
            blocks("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ["::/0"]
        );
        assert_eq!(
            blocks("fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ["fc00::/7"]
        );
        assert_eq!(
            blocks("::ffff:0.0.0.0-::ffff:255.255.255.255"),
            ["::ffff:0.0.0.0/96"]
        );
        assert!(parse_ranges("10.0.0.2-10.0.0.1").is_err());
        assert!(parse_ranges("10.0.0.1-::1").is_err());
    }

    #[test]
    fn hex_keys_decode() {
        assert_eq!(
            decode_hex("bc807ee29df3c9ffa736523fb2c4e8ee").map(|k| k.len()),
            Some(16)
        );
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    #[test]
    fn offload_cli_options_parse_and_repeat_interfaces() {
        let mut s = Settings {
            listening_ips: vec![],
            listening_port: turn::proto::DEFAULT_PORT,
            tls_listening_port: 5349,
            udp: true,
            tcp: true,
            tls: true,
            tcp_relay: true,
            cert: None,
            pkey: None,
            relay_ips: vec![],
            external_ips: vec![],
            min_port: 49152,
            max_port: 65535,
            max_connections: 4096,
            idle_timeout: Duration::from_secs(600),
            metrics_interval: Duration::from_secs(60),
            no_stdout_log: false,
            offload_engine: OffloadEngine::None,
            offload_interfaces: vec![],
            offload_bpf: None,
            config: ServerConfig::default(),
        };
        let mut secret = None;
        apply(&mut s, "offload", Some("auto"), &mut secret).unwrap();
        apply(&mut s, "offload-iface", Some("eth0"), &mut secret).unwrap();
        apply(&mut s, "offload-iface", Some("eth1"), &mut secret).unwrap();
        apply(
            &mut s,
            "offload-bpf",
            Some("/opt/turn_offload.o"),
            &mut secret,
        )
        .unwrap();
        assert_eq!(s.offload_engine, OffloadEngine::Auto);
        assert_eq!(s.offload_interfaces, vec!["eth0", "eth1"]);
        assert_eq!(s.offload_bpf, Some(PathBuf::from("/opt/turn_offload.o")));

        apply(&mut s, "offload", Some("xdp-generic"), &mut secret).unwrap();
        assert_eq!(s.offload_engine, OffloadEngine::XdpGeneric);
        apply(&mut s, "offload", Some("tc"), &mut secret).unwrap();
        assert_eq!(s.offload_engine, OffloadEngine::Tc);
        assert!(apply(&mut s, "offload", Some("invalid"), &mut secret).is_err());
    }

    #[test]
    fn rate_limiter_enforces_burst_and_sustained_bps() {
        let t0 = tokio::time::Instant::now();
        let mut unlimited = RateLimiter::at(0, t0);
        assert_eq!(unlimited.delay_for(t0, 1_000_000), Duration::ZERO);

        let mut rl = RateLimiter::at(1000, t0);
        // Full 1s burst is allowed immediately.
        assert_eq!(rl.delay_for(t0, 1000), Duration::ZERO);
        // Next 500 bytes require 500 ms pacing.
        assert_eq!(rl.delay_for(t0, 500), Duration::from_millis(500));
        // Advancing past the paced instant refills tokens at 1000 B/s.
        let t1 = t0 + Duration::from_millis(1500);
        assert_eq!(rl.delay_for(t1, 1000), Duration::ZERO);
        assert_eq!(rl.delay_for(t1, 250), Duration::from_millis(250));
    }

    fn test_tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        #[cfg(feature = "crypto-aws-lc-rs")]
        let provider = Arc::new(rtci::dtls::rustls_provider::aws_lc_rs_crypto_provider());
        #[cfg(all(not(feature = "crypto-aws-lc-rs"), feature = "crypto-ring"))]
        let provider = Arc::new(rtci::dtls::rustls_provider::ring_crypto_provider());

        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"stun.turn".to_vec()];

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"stun.turn".to_vec()];
        (Arc::new(server_cfg), Arc::new(client_cfg))
    }

    #[test]
    fn feed_tls_ciphertext_consumes_multiple_records_without_truncation() {
        let (server_cfg, client_cfg) = test_tls_configs();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut client = rustls::ClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();

        let mut plain_chunk = vec![0u8; 4096];
        let mut server_plain = Vec::new();
        let mut wire = Vec::new();

        // Complete the TLS handshake in memory.
        for _ in 0..16 {
            wire.clear();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            if !wire.is_empty() {
                let eof =
                    feed_tls_ciphertext(&mut server, &wire, &mut plain_chunk, &mut server_plain)
                        .unwrap();
                assert!(!eof);
            }
            wire.clear();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            if !wire.is_empty() {
                let mut slice = wire.as_slice();
                while !slice.is_empty() {
                    client.read_tls(&mut slice).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());

        // Produce >48 KiB of plaintext across multiple TLS records and feed the entire
        // concatenated ciphertext buffer in a single call.
        let payload: Vec<u8> = (0..50_000usize).map(|i| (i % 251) as u8).collect();
        client.writer().write_all(&payload).unwrap();
        wire.clear();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        assert!(wire.len() > 50_000);

        let eof =
            feed_tls_ciphertext(&mut server, &wire, &mut plain_chunk, &mut server_plain).unwrap();
        assert!(!eof);
        assert_eq!(server_plain, payload);
    }

    #[tokio::test]
    async fn copy_bidirectional_limited_transfers_and_enforces_max_bps() {
        let (mut client, relay_client) = tokio::io::duplex(64 * 1024);
        let (relay_peer, mut peer) = tokio::io::duplex(64 * 1024);

        let initial = b"early-bytes:".to_vec();
        let client_body = vec![0xABu8; 4096];
        let peer_body = vec![0xCDu8; 4096];

        let initial_clone = initial.clone();
        let relay_task = tokio::spawn(async move {
            copy_bidirectional_limited(relay_client, relay_peer, &initial_clone, 32 * 1024).await
        });

        let c_body = client_body.clone();
        let client_task = tokio::spawn(async move {
            client.write_all(&c_body).await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });

        let p_body = peer_body.clone();
        let peer_task = tokio::spawn(async move {
            peer.write_all(&p_body).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap();
            got
        });

        let (ab, ba) = relay_task.await.unwrap();
        let client_got = client_task.await.unwrap();
        let peer_got = peer_task.await.unwrap();

        let mut expected_peer = initial;
        expected_peer.extend_from_slice(&client_body);
        assert_eq!(peer_got, expected_peer);
        assert_eq!(client_got, peer_body);
        assert_eq!(ab as usize, expected_peer.len());
        assert_eq!(ba as usize, peer_body.len());
    }

    #[tokio::test]
    async fn copy_tls_peer_limited_relays_bidirectionally_with_initial_bytes() {
        let (server_cfg, client_cfg) = test_tls_configs();
        let mut server_conn = rustls::ServerConnection::new(server_cfg).unwrap();
        let mut client_conn = rustls::ClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();

        let (mut client_io, mut relay_client_io) = tokio::io::duplex(64 * 1024);
        let (mut relay_peer_io, mut peer_io) = tokio::io::duplex(64 * 1024);

        // Complete TLS handshake over the duplex channel.
        let mut c_out = Vec::new();
        let mut s_out = Vec::new();
        let mut c_in = vec![0u8; 16 * 1024];
        let mut s_in = vec![0u8; 16 * 1024];
        let mut p_chunk = vec![0u8; 4096];
        let mut p_buf = Vec::new();
        while client_conn.is_handshaking() || server_conn.is_handshaking() {
            c_out.clear();
            while client_conn.wants_write() {
                client_conn.write_tls(&mut c_out).unwrap();
            }
            if !c_out.is_empty() {
                client_io.write_all(&c_out).await.unwrap();
                let n = relay_client_io.read(&mut s_in).await.unwrap();
                feed_tls_ciphertext(&mut server_conn, &s_in[..n], &mut p_chunk, &mut p_buf)
                    .unwrap();
            }
            s_out.clear();
            while server_conn.wants_write() {
                server_conn.write_tls(&mut s_out).unwrap();
            }
            if !s_out.is_empty() {
                relay_client_io.write_all(&s_out).await.unwrap();
                let n = client_io.read(&mut c_in).await.unwrap();
                let mut slice = &c_in[..n];
                while !slice.is_empty() {
                    client_conn.read_tls(&mut slice).unwrap();
                    client_conn.process_new_packets().unwrap();
                }
            }
        }

        let initial = b"pre-bound-tls:".to_vec();
        let to_peer_msg = vec![0x42u8; 8192];
        let to_client_msg = vec![0x77u8; 8192];

        let initial_clone = initial.clone();
        let relay_task = tokio::spawn(async move {
            copy_tls_peer_limited(
                &mut relay_client_io,
                &mut server_conn,
                &mut relay_peer_io,
                &initial_clone,
                64 * 1024,
            )
            .await
        });

        let to_peer_clone = to_peer_msg.clone();
        let client_task = tokio::spawn(async move {
            client_conn.writer().write_all(&to_peer_clone).unwrap();
            client_conn.send_close_notify();
            let mut out = Vec::new();
            while client_conn.wants_write() {
                client_conn.write_tls(&mut out).unwrap();
            }
            client_io.write_all(&out).await.unwrap();

            let mut received = Vec::new();
            let mut wire = vec![0u8; 16 * 1024];
            let mut dec = vec![0u8; 16 * 1024];
            loop {
                let n = client_io.read(&mut wire).await.unwrap();
                if n == 0 {
                    break;
                }
                let mut slice = &wire[..n];
                while !slice.is_empty() {
                    client_conn.read_tls(&mut slice).unwrap();
                    let state = client_conn.process_new_packets().unwrap();
                    if state.plaintext_bytes_to_read() > 0 {
                        loop {
                            match client_conn.reader().read(&mut dec) {
                                Ok(0) => break,
                                Ok(m) => received.extend_from_slice(&dec[..m]),
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                                Err(e) => panic!("client read: {e}"),
                            }
                        }
                    }
                    if state.peer_has_closed() {
                        return received;
                    }
                }
            }
            received
        });

        let to_client_clone = to_client_msg.clone();
        let peer_task = tokio::spawn(async move {
            peer_io.write_all(&to_client_clone).await.unwrap();
            peer_io.shutdown().await.unwrap();
            let mut got = Vec::new();
            peer_io.read_to_end(&mut got).await.unwrap();
            got
        });

        let (ab, ba) = relay_task.await.unwrap();
        let client_got = client_task.await.unwrap();
        let peer_got = peer_task.await.unwrap();

        let mut expected_peer = initial;
        expected_peer.extend_from_slice(&to_peer_msg);
        assert_eq!(peer_got, expected_peer);
        assert_eq!(client_got, to_client_msg);
        assert_eq!(ab as usize, expected_peer.len());
        assert_eq!(ba as usize, to_client_msg.len());
    }

    #[tokio::test]
    async fn connect_tcp_from_binds_specified_relay_ip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().1 });
        let stream = connect_tcp_from(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), target)
            .await
            .unwrap();
        let peer_seen = accept.await.unwrap();
        assert_eq!(
            stream.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(peer_seen, stream.local_addr().unwrap());
    }
}
