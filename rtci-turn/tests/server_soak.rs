//! Deterministic virtual-time soak tests and real loopback integration tests for
//! `rtci_turn::server::Server` against `rtci_turn::client::Client`.
//!
//! Covers:
//! - Sustained multi-allocation churn over simulated hours of virtual time with refresh cycles,
//!   438 stale-nonce rotations, permission & channel refreshes, and bidirectional traffic.
//! - Quota enforcement (`user_quota`, `total_quota`, REST user-key tracking) and `max_bps`
//!   token-bucket limiting under burst load, followed by full state reclamation.
//! - Real loopback UDP, TCP, and RFC 6062 TCP-relay end-to-end tests.

use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::BytesMut;
use crypto::RTCCryptoProvider;
use rtci_turn::client::data_connection::{DataConnection, DataConnectionEvent};
use rtci_turn::client::{AllocateOptions, Client, ClientConfig, Event, RelayTransport};
use rtci_turn::rest::rest_password;
use rtci_turn::server::{
    AddressFamily, Credentials, FiveTuple, MAX_STREAM_FRAME, Output, PeerPolicy, RelayId, Server,
    ServerConfig, TransportProtocol, stream_frame_len,
};
use sansio::Protocol;
use shared::{TransportContext, TransportMessage};

const REALM: &str = "soak.example";
const REST_SECRET: &[u8] = b"soak-test-shared-secret-value";

fn test_provider() -> Arc<dyn RTCCryptoProvider> {
    crypto::default_provider().expect("built-in crypto provider")
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address")
}

fn rest_pass(username: &str) -> String {
    let secret = rest_password(REST_SECRET, username, test_provider().crypto()).unwrap();
    String::from_utf8(secret.as_ref().to_vec()).unwrap()
}

struct VirtualClient {
    client: Client,
    peer: SocketAddr,
    relayed: Option<SocketAddr>,
    relay_id: Option<RelayId>,
    channel_bound: bool,
    permission_granted: bool,
    received_from_peer: Vec<Vec<u8>>,
    unexpected_errors: Vec<String>,
    /// When this client should gracefully release (or drop for TCP), or `None` to expire.
    release_at: Option<Instant>,
    /// Whether to simulate abrupt TCP close instead of Refresh(0).
    abrupt_tcp_close: bool,
    closed: bool,
}

struct VirtualHarness {
    server: Server,
    listener: SocketAddr,
    clients: HashMap<FiveTuple, VirtualClient>,
    open_relays: HashSet<RelayId>,
    relay_to_tuple: HashMap<RelayId, FiveTuple>,
    next_relay_port: u16,
    peer_received: HashMap<SocketAddr, Vec<(RelayId, Vec<u8>)>>,
}

impl VirtualHarness {
    fn new(config: ServerConfig, t0: Instant, unix_t0: SystemTime) -> Self {
        let listener = addr("192.0.2.10:3478");
        let server = Server::new(config, test_provider(), t0, unix_t0).unwrap();
        Self {
            server,
            listener,
            clients: HashMap::new(),
            open_relays: HashSet::new(),
            relay_to_tuple: HashMap::new(),
            next_relay_port: 49152,
            peer_received: HashMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_client(
        &mut self,
        idx: u16,
        protocol: TransportProtocol,
        username: String,
        password: String,
        peer: SocketAddr,
        release_at: Option<Instant>,
        abrupt_tcp_close: bool,
        now: Instant,
    ) -> FiveTuple {
        let local = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100 + (idx / 200) as u8)),
            20_000 + idx,
        );
        let tuple = FiveTuple {
            client: local,
            server: self.listener,
            protocol,
        };
        let mut client = Client::new(
            ClientConfig {
                turn_serv_addr: self.listener.to_string(),
                local_addr: local,
                transport_protocol: protocol,
                username,
                password,
                ..Default::default()
            },
            test_provider(),
        )
        .unwrap();
        client.allocate(now).unwrap();
        self.clients.insert(
            tuple,
            VirtualClient {
                client,
                peer,
                relayed: None,
                relay_id: None,
                channel_bound: false,
                permission_granted: false,
                received_from_peer: Vec::new(),
                unexpected_errors: Vec::new(),
                release_at,
                abrupt_tcp_close,
                closed: false,
            },
        );
        tuple
    }

    fn pump(&mut self, now: Instant) {
        for _ in 0..200 {
            let mut moved = false;

            let tuples: Vec<FiveTuple> = self.clients.keys().copied().collect();
            for tuple in tuples {
                let mut outbound = Vec::new();
                if let Some(vc) = self.clients.get_mut(&tuple) {
                    while let Some(tx) = vc.client.poll_write() {
                        outbound.push(tx.message.to_vec());
                    }
                }
                for msg in outbound {
                    moved = true;
                    self.server.handle_client(now, tuple, &msg);
                }
            }

            while let Some(output) = self.server.poll_output() {
                moved = true;
                match output {
                    Output::ToClient { tuple, data } => {
                        if let Some(vc) = self.clients.get_mut(&tuple)
                            && !vc.closed
                        {
                            let _ = vc.client.handle_read(TransportMessage {
                                now,
                                transport: TransportContext {
                                    local_addr: tuple.client,
                                    peer_addr: self.listener,
                                    transport_protocol: tuple.protocol,
                                    ecn: None,
                                },
                                message: BytesMut::from(&data[..]),
                            });
                        }
                    }
                    Output::OpenRelay {
                        relay,
                        family,
                        tuple,
                    } => {
                        assert_eq!(family, AddressFamily::Ipv4);
                        let port = self.next_relay_port;
                        self.next_relay_port = if self.next_relay_port == u16::MAX {
                            49152
                        } else {
                            self.next_relay_port + 1
                        };
                        let relayed = SocketAddr::new(self.listener.ip(), port);
                        self.open_relays.insert(relay);
                        self.relay_to_tuple.insert(relay, tuple);
                        if let Some(vc) = self.clients.get_mut(&tuple) {
                            vc.relay_id = Some(relay);
                        }
                        self.server.relay_opened(now, relay, Some(relayed));
                    }
                    Output::ToPeer { relay, peer, data }
                    | Output::ToPeerDontFragment { relay, peer, data } => {
                        self.peer_received
                            .entry(peer)
                            .or_default()
                            .push((relay, data));
                    }
                    Output::CloseRelay { relay } => {
                        assert!(
                            self.open_relays.remove(&relay),
                            "double close of relay {relay:?}"
                        );
                        self.relay_to_tuple.remove(&relay);
                    }
                    _ => {}
                }
            }

            for vc in self.clients.values_mut() {
                while let Some(ev) = vc.client.poll_event() {
                    moved = true;
                    match ev {
                        Event::AllocateResponse(_, relayed) => {
                            vc.relayed = Some(relayed);
                            let _ = vc
                                .client
                                .relay(relayed)
                                .unwrap()
                                .create_permission(now, vc.peer);
                        }
                        Event::CreatePermissionResponse(_, p) if p == vc.peer => {
                            vc.permission_granted = true;
                        }
                        Event::DataIndicationOrChannelData(_, _, data) => {
                            vc.received_from_peer.push(data.to_vec());
                        }
                        Event::AllocationLost(_, err)
                        | Event::PermissionLost(_, _, err)
                        | Event::RefreshError(_, err)
                            if !vc.closed =>
                        {
                            vc.unexpected_errors.push(format!("{err:?}"));
                        }
                        _ => {}
                    }
                }
            }

            if !moved {
                break;
            }
        }
    }

    fn step_timers(&mut self, now: Instant, unix_now: SystemTime) {
        self.server.set_unix_time(now, unix_now);
        for vc in self.clients.values_mut() {
            if !vc.closed && vc.client.poll_timeout().is_some_and(|t| t <= now) {
                let _ = vc.client.handle_timeout(now);
            }
        }
        if self.server.poll_timeout().is_some_and(|t| t <= now) {
            self.server.handle_timeout(now);
        }
        self.pump(now);
    }
}

#[test]
fn sustained_multi_allocation_churn_over_virtual_hours() {
    let t0 = Instant::now();
    let unix_t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let listener = addr("192.0.2.10:3478");

    // Nonce lifetime (240s) is shorter than the allocation refresh interval (~300s for 600s
    // allocations), guaranteeing 438 Stale Nonce rotations on every refresh cycle.
    let config = ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new()
            .with_user("static-a", "pass-a")
            .with_user("static-b", "pass-b")
            .with_rest_secret(REST_SECRET.to_vec()),
        own_addresses: vec![listener],
        peer_policy: PeerPolicy::new().allow("198.51.100.0/24".parse().unwrap()),
        default_lifetime: Duration::from_secs(600),
        max_lifetime: Duration::from_secs(600),
        permission_lifetime: Duration::from_secs(300),
        channel_lifetime: Duration::from_secs(600),
        nonce_lifetime: Duration::from_secs(240),
        ..Default::default()
    };

    let mut h = VirtualHarness::new(config, t0, unix_t0);

    // 20 long-lived clients (10 UDP, 10 TCP) spanning 2 full simulated hours of refreshes,
    // plus 40 churning clients across waves = 60 allocations total.
    let mut long_lived = Vec::new();
    for i in 0..20u16 {
        let proto = if i.is_multiple_of(2) {
            TransportProtocol::UDP
        } else {
            TransportProtocol::TCP
        };
        let (user, pass) = if i.is_multiple_of(3) {
            let expiry = 1_800_000_000 + 20_000;
            let u = format!("{expiry}:rest-long-{i}");
            let p = rest_pass(&u);
            (u, p)
        } else {
            ("static-a".to_owned(), "pass-a".to_owned())
        };
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i + 1) as u8)), 5000);
        let tuple = h.add_client(
            i,
            proto,
            user,
            pass,
            peer,
            Some(t0 + Duration::from_secs(7200)),
            false,
            t0,
        );
        long_lived.push(tuple);
    }
    h.pump(t0);

    // Bind channels on half of the long-lived clients to exercise both Send/Data and ChannelData.
    for (idx, &tuple) in long_lived.iter().enumerate() {
        let vc = h.clients.get_mut(&tuple).unwrap();
        let relayed = vc.relayed.expect("long-lived client allocated");
        assert!(vc.permission_granted);
        if idx.is_multiple_of(2) {
            vc.client
                .relay(relayed)
                .unwrap()
                .bind_channel(t0, vc.peer)
                .unwrap();
            vc.channel_bound = true;
        }
    }
    h.pump(t0);

    let mut next_client_idx = 20u16;
    let total_sim_secs = 7200u64; // 2 simulated hours of active traffic + churn
    let step_secs = 30u64;

    for sec in (0..=total_sim_secs).step_by(step_secs as usize) {
        let now = t0 + Duration::from_secs(sec);
        let unix_now = unix_t0 + Duration::from_secs(sec);
        h.step_timers(now, unix_now);

        // Spawn a new wave of 2 churning clients every 300s (40 extra clients across 2 hours).
        if sec > 0 && sec <= 6000 && sec.is_multiple_of(300) {
            for k in 0..2u16 {
                let idx = next_client_idx;
                next_client_idx += 1;
                let proto = if k == 0 {
                    TransportProtocol::UDP
                } else {
                    TransportProtocol::TCP
                };
                let peer = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100 + (idx % 100) as u8)),
                    6000 + idx,
                );
                // Mix graceful releases, abrupt TCP disconnects, and natural expiry.
                let (release_at, abrupt) = match idx % 3 {
                    0 => (Some(now + Duration::from_secs(420)), false),
                    1 => (
                        Some(now + Duration::from_secs(360)),
                        proto == TransportProtocol::TCP,
                    ),
                    _ => (None, false),
                };
                let tuple = h.add_client(
                    idx,
                    proto,
                    "static-b".to_owned(),
                    "pass-b".to_owned(),
                    peer,
                    release_at,
                    abrupt,
                    now,
                );
                h.pump(now);
                if let Some(vc) = h.clients.get_mut(&tuple)
                    && let Some(relayed) = vc.relayed
                    && idx.is_multiple_of(2)
                {
                    let _ = vc.client.relay(relayed).unwrap().bind_channel(now, peer);
                    vc.channel_bound = true;
                }
                h.pump(now);
            }
        }

        // Send bidirectional traffic on active clients every 120s.
        if sec > 0 && sec.is_multiple_of(120) {
            let active_tuples: Vec<FiveTuple> = h
                .clients
                .iter()
                .filter(|(_, vc)| !vc.closed && vc.relayed.is_some() && vc.permission_granted)
                .map(|(t, _)| *t)
                .collect();
            for tuple in active_tuples {
                let (relayed, relay_id, peer, expect_live) = {
                    let vc = h.clients.get(&tuple).unwrap();
                    (
                        vc.relayed.unwrap(),
                        vc.relay_id.unwrap(),
                        vc.peer,
                        vc.release_at.is_some(),
                    )
                };
                if !expect_live && !h.open_relays.contains(&relay_id) {
                    continue;
                }
                let payload = format!("c2p-{sec}-{}", tuple.client.port()).into_bytes();
                let vc = h.clients.get_mut(&tuple).unwrap();
                if let Ok(mut r) = vc.client.relay(relayed) {
                    let _ = r.send_to(now, &payload, peer);
                }
                h.pump(now);
                let reply = format!("p2c-{sec}-{}", tuple.client.port()).into_bytes();
                h.server.handle_peer(now, relay_id, peer, &reply);
                h.pump(now);
            }
        }

        // Perform scheduled releases / TCP closes.
        let to_close: Vec<(FiveTuple, bool)> = h
            .clients
            .iter()
            .filter(|(_, vc)| !vc.closed && vc.release_at.is_some_and(|at| now >= at))
            .map(|(t, vc)| (*t, vc.abrupt_tcp_close))
            .collect();
        for (tuple, abrupt) in to_close {
            if abrupt {
                h.clients.get_mut(&tuple).unwrap().closed = true;
                h.server.client_closed(tuple);
            } else {
                let vc = h.clients.get_mut(&tuple).unwrap();
                if let Some(relayed) = vc.relayed
                    && let Ok(mut r) = vc.client.relay(relayed)
                {
                    let _ = r.close(now);
                }
                vc.closed = true;
            }
            h.pump(now);
        }
    }

    // Verify all 20 long-lived clients suffered zero unexpected errors and received data.
    for &tuple in &long_lived {
        let vc = h.clients.get(&tuple).unwrap();
        assert!(
            vc.unexpected_errors.is_empty(),
            "long-lived client {tuple} saw errors: {:?}",
            vc.unexpected_errors
        );
        assert!(
            vc.received_from_peer.len() >= 50,
            "long-lived client {tuple} received only {} replies",
            vc.received_from_peer.len()
        );
    }

    // Advance past the maximum lifetime of any remaining non-released clients so every
    // allocation expires cleanly.
    let mut final_now = t0 + Duration::from_secs(total_sim_secs);
    let mut final_unix = unix_t0 + Duration::from_secs(total_sim_secs);
    for _ in 0..700 {
        final_now += Duration::from_secs(1);
        final_unix += Duration::from_secs(1);
        h.server.set_unix_time(final_now, final_unix);
        if h.server.poll_timeout().is_some_and(|t| t <= final_now) {
            h.server.handle_timeout(final_now);
        }
        h.pump(final_now);
        if h.server.allocation_count() == 0 {
            break;
        }
    }

    let m = h.server.metrics();
    assert_eq!(m.allocations_created, 60, "expected 60 total allocations");
    assert_eq!(
        m.allocations_deleted, m.allocations_created,
        "every created allocation must be deleted"
    );
    assert!(
        m.stale_nonces >= 20,
        "expected >= 20 stale-nonce 438 rotations across 2 simulated hours, got {}",
        m.stale_nonces
    );
    assert!(
        m.packets_to_peers >= 1000,
        "packets_to_peers={}",
        m.packets_to_peers
    );
    assert!(
        m.packets_to_clients >= 1000,
        "packets_to_clients={}",
        m.packets_to_clients
    );
    assert_eq!(
        h.server.allocation_count(),
        0,
        "all allocations must be reclaimed after teardown/expiry"
    );
    assert!(
        h.open_relays.is_empty(),
        "every opened relay must be closed (leaked: {:?})",
        h.open_relays
    );
    assert!(
        h.server.poll_timeout().is_none(),
        "poll_timeout must be None when no allocations remain"
    );
}

#[test]
fn quota_and_bandwidth_enforcement_under_burst_load() {
    let t0 = Instant::now();
    let unix_t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let listener = addr("192.0.2.10:3478");
    let peer = addr("198.51.100.55:7000");

    let config = ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new()
            .with_user("bob", "bob-pass")
            .with_user("charlie", "charlie-pass")
            .with_rest_secret(REST_SECRET.to_vec()),
        own_addresses: vec![listener],
        peer_policy: PeerPolicy::new().allow("198.51.100.0/24".parse().unwrap()),
        default_lifetime: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(60),
        user_quota: 3,
        total_quota: 5,
        max_bps: 4096,
        ..Default::default()
    };

    let mut h = VirtualHarness::new(config, t0, unix_t0);

    // Alice uses 4 distinct REST timestamps with the same user ID "alice":
    // 3 must succeed and the 4th must hit user_quota (486).
    let mut alice_tuples = Vec::new();
    for i in 0..4u16 {
        let u = format!("{}:alice", 1_800_000_000 + 3600 + u64::from(i));
        let p = rest_pass(&u);
        let tuple = h.add_client(i, TransportProtocol::UDP, u, p, peer, None, false, t0);
        h.pump(t0);
        alice_tuples.push(tuple);
    }
    assert_eq!(h.server.allocation_count(), 3);
    assert_eq!(h.server.metrics().quota_refusals, 1);
    assert!(h.clients[&alice_tuples[3]].relayed.is_none());

    // Bob takes 2 allocations -> total reaches total_quota = 5.
    for i in 4..6u16 {
        h.add_client(
            i,
            TransportProtocol::UDP,
            "bob".to_owned(),
            "bob-pass".to_owned(),
            peer,
            None,
            false,
            t0,
        );
    }
    h.pump(t0);
    assert_eq!(h.server.allocation_count(), 5);

    // Charlie's 1st allocation must be refused by total_quota (486).
    let charlie = h.add_client(
        6,
        TransportProtocol::UDP,
        "charlie".to_owned(),
        "charlie-pass".to_owned(),
        peer,
        None,
        false,
        t0,
    );
    h.pump(t0);
    assert_eq!(h.server.allocation_count(), 5);
    assert!(h.clients[&charlie].relayed.is_none());
    assert_eq!(h.server.metrics().quota_refusals, 2);

    // Burst load against max_bps = 4096 B/s (1s burst = 4096 bytes each direction).
    let active_tuple = alice_tuples[0];
    let (relayed, relay_id) = {
        let vc = &h.clients[&active_tuple];
        (vc.relayed.unwrap(), vc.relay_id.unwrap())
    };
    let pkt = vec![0x5Au8; 1000];
    h.peer_received.clear();
    for _ in 0..12 {
        h.clients
            .get_mut(&active_tuple)
            .unwrap()
            .client
            .relay(relayed)
            .unwrap()
            .send_to(t0, &pkt, peer)
            .unwrap();
    }
    h.pump(t0);
    let forwarded_to_peer = h.peer_received.get(&peer).map_or(0, Vec::len);
    assert_eq!(forwarded_to_peer, 4, "4x1000B fits in 4096B burst");
    assert_eq!(h.server.metrics().bandwidth_drops, 8);

    // Reverse direction burst (peer -> client).
    h.clients
        .get_mut(&active_tuple)
        .unwrap()
        .received_from_peer
        .clear();
    for _ in 0..12 {
        h.server.handle_peer(t0, relay_id, peer, &pkt);
    }
    h.pump(t0);
    assert_eq!(
        h.clients[&active_tuple].received_from_peer.len(),
        4,
        "4x1000B fits in 4096B reverse burst"
    );
    assert_eq!(h.server.metrics().bandwidth_drops, 16);

    // Advance 2 seconds: token buckets refill to full 4096B burst.
    let t_refill = t0 + Duration::from_secs(2);
    h.peer_received.clear();
    for _ in 0..4 {
        h.clients
            .get_mut(&active_tuple)
            .unwrap()
            .client
            .relay(relayed)
            .unwrap()
            .send_to(t_refill, &pkt, peer)
            .unwrap();
    }
    h.pump(t_refill);
    assert_eq!(h.peer_received.get(&peer).map_or(0, Vec::len), 4);
    assert_eq!(h.server.metrics().bandwidth_drops, 16);

    // Expire all 5 allocations and confirm quota + relay state are fully reclaimed.
    let t_expired = t0 + Duration::from_secs(65);
    h.server
        .set_unix_time(t_expired, unix_t0 + Duration::from_secs(65));
    h.server.handle_timeout(t_expired);
    h.pump(t_expired);
    assert_eq!(h.server.allocation_count(), 0);
    assert!(h.open_relays.is_empty());
    assert!(h.server.poll_timeout().is_none());

    // Alice can allocate up to user_quota = 3 again (quota map did not leak).
    let mut fresh = Vec::new();
    for i in 10..13u16 {
        let u = format!("{}:alice", 1_800_000_000 + 7200 + u64::from(i));
        let p = rest_pass(&u);
        let tuple = h.add_client(
            i,
            TransportProtocol::UDP,
            u,
            p,
            peer,
            None,
            false,
            t_expired,
        );
        fresh.push(tuple);
    }
    h.pump(t_expired);
    assert_eq!(h.server.allocation_count(), 3);
    for tuple in fresh {
        let relayed = h.clients[&tuple]
            .relayed
            .expect("re-allocated after reclaim");
        h.clients
            .get_mut(&tuple)
            .unwrap()
            .client
            .relay(relayed)
            .unwrap()
            .close(t_expired)
            .unwrap();
    }
    h.pump(t_expired);
    assert_eq!(h.server.allocation_count(), 0);
    assert!(h.open_relays.is_empty());
    assert!(h.server.poll_timeout().is_none());
}

fn loopback_server_config(listener: SocketAddr) -> ServerConfig {
    ServerConfig {
        realm: REALM.to_owned(),
        credentials: Credentials::new().with_user("loop", "secret"),
        own_addresses: vec![listener],
        peer_policy: PeerPolicy::new().allow("127.0.0.0/8".parse().unwrap()),
        ..Default::default()
    }
}

#[test]
fn loopback_udp_client_and_server_round_trip() {
    let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    server_sock.set_nonblocking(true).unwrap();
    let server_addr = server_sock.local_addr().unwrap();

    let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_sock.set_nonblocking(true).unwrap();
    let client_addr = client_sock.local_addr().unwrap();

    let peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();

    let now = Instant::now();
    let mut server = Server::new(
        loopback_server_config(server_addr),
        test_provider(),
        now,
        SystemTime::now(),
    )
    .unwrap();
    let mut client = Client::new(
        ClientConfig {
            turn_serv_addr: server_addr.to_string(),
            local_addr: client_addr,
            transport_protocol: TransportProtocol::UDP,
            username: "loop".to_owned(),
            password: "secret".to_owned(),
            ..Default::default()
        },
        test_provider(),
    )
    .unwrap();

    let mut relays: HashMap<RelayId, UdpSocket> = HashMap::new();
    let mut relayed_addr = None;
    let mut got_send_data = false;
    let mut got_channel_data = false;
    let mut channel_bound = false;
    let mut closed_sent = false;
    let mut buf = [0u8; 4096];

    client.allocate(now).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let now = Instant::now();

        while let Some(tx) = client.poll_write() {
            client_sock
                .send_to(&tx.message, tx.transport.peer_addr)
                .unwrap();
        }
        while let Ok((n, from)) = server_sock.recv_from(&mut buf) {
            let tuple = FiveTuple {
                client: from,
                server: server_addr,
                protocol: TransportProtocol::UDP,
            };
            server.handle_client(now, tuple, &buf[..n]);
        }
        let relay_ids: Vec<RelayId> = relays.keys().copied().collect();
        for rid in relay_ids {
            if let Some(sock) = relays.get(&rid) {
                while let Ok((n, from)) = sock.recv_from(&mut buf) {
                    server.handle_peer(now, rid, from, &buf[..n]);
                }
            }
        }
        while let Ok((n, from)) = peer_sock.recv_from(&mut buf) {
            // Echo back with a prefix.
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            peer_sock.send_to(&reply, from).unwrap();
        }

        while let Some(output) = server.poll_output() {
            match output {
                Output::ToClient { tuple, data } => {
                    server_sock.send_to(&data, tuple.client).unwrap();
                }
                Output::ToPeer { relay, peer, data }
                | Output::ToPeerDontFragment { relay, peer, data } => {
                    if let Some(sock) = relays.get(&relay) {
                        sock.send_to(&data, peer).unwrap();
                    }
                }
                Output::OpenRelay { relay, .. } => {
                    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                    s.set_nonblocking(true).unwrap();
                    let local = s.local_addr().unwrap();
                    relays.insert(relay, s);
                    server.relay_opened(now, relay, Some(local));
                }
                Output::CloseRelay { relay } => {
                    relays.remove(&relay);
                }
                _ => {}
            }
        }

        while let Ok((n, from)) = client_sock.recv_from(&mut buf) {
            client
                .handle_read(TransportMessage {
                    now,
                    transport: TransportContext {
                        local_addr: client_addr,
                        peer_addr: from,
                        transport_protocol: TransportProtocol::UDP,
                        ecn: None,
                    },
                    message: BytesMut::from(&buf[..n]),
                })
                .unwrap();
        }

        while let Some(ev) = client.poll_event() {
            match ev {
                Event::AllocateResponse(_, addr) => {
                    relayed_addr = Some(addr);
                    client
                        .relay(addr)
                        .unwrap()
                        .create_permission(now, peer_addr)
                        .unwrap();
                }
                Event::CreatePermissionResponse(_, p) if p == peer_addr => {
                    // Use send_indication_to so the first echo exercises Send/Data indications
                    // before binding a channel for ChannelData.
                    client
                        .relay(relayed_addr.unwrap())
                        .unwrap()
                        .send_indication_to(now, b"hello-udp", peer_addr)
                        .unwrap();
                }
                Event::DataIndicationOrChannelData(ch, from, data) => {
                    assert_eq!(from, peer_addr);
                    if ch.is_none() && data.as_ref() == b"echo:hello-udp" {
                        got_send_data = true;
                        client
                            .relay(relayed_addr.unwrap())
                            .unwrap()
                            .bind_channel(now, peer_addr)
                            .unwrap();
                    } else if ch.is_some() && data.as_ref() == b"echo:hello-chan" {
                        got_channel_data = true;
                        client
                            .relay(relayed_addr.unwrap())
                            .unwrap()
                            .close(now)
                            .unwrap();
                        closed_sent = true;
                    }
                }
                _ => {}
            }
        }

        if got_send_data
            && !channel_bound
            && let Some(r) = relayed_addr
            && client.relay(r).unwrap().channel_ready(now, peer_addr)
        {
            channel_bound = true;
            client
                .relay(r)
                .unwrap()
                .send_to(now, b"hello-chan", peer_addr)
                .unwrap();
        }

        if closed_sent && server.allocation_count() == 0 && relays.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(got_send_data, "UDP Send/Data echo did not complete");
    assert!(got_channel_data, "UDP ChannelData echo did not complete");
    assert_eq!(server.allocation_count(), 0);
    assert!(relays.is_empty());
}

fn drain_framed_tcp(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    let mut frames = Vec::new();
    while let Ok(Some(len)) = stream_frame_len(buf, MAX_STREAM_FRAME) {
        if buf.len() < len {
            break;
        }
        frames.push(buf.drain(..len).collect());
    }
    frames
}

#[test]
fn loopback_tcp_client_and_server_round_trip() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = tcp_listener.local_addr().unwrap();

    let mut client_stream = TcpStream::connect(server_addr).unwrap();
    let (mut server_stream, client_addr) = tcp_listener.accept().unwrap();
    client_stream.set_nonblocking(true).unwrap();
    client_stream.set_nodelay(true).unwrap();
    server_stream.set_nonblocking(true).unwrap();
    server_stream.set_nodelay(true).unwrap();

    let peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer_sock.set_nonblocking(true).unwrap();
    let peer_addr = peer_sock.local_addr().unwrap();

    let tuple = FiveTuple {
        client: client_addr,
        server: server_addr,
        protocol: TransportProtocol::TCP,
    };

    let now = Instant::now();
    let mut server = Server::new(
        loopback_server_config(server_addr),
        test_provider(),
        now,
        SystemTime::now(),
    )
    .unwrap();
    let mut client = Client::new(
        ClientConfig {
            turn_serv_addr: server_addr.to_string(),
            local_addr: client_addr,
            transport_protocol: TransportProtocol::TCP,
            username: "loop".to_owned(),
            password: "secret".to_owned(),
            ..Default::default()
        },
        test_provider(),
    )
    .unwrap();

    let mut relays: HashMap<RelayId, UdpSocket> = HashMap::new();
    let mut srv_buf = Vec::new();
    let mut cli_buf = Vec::new();
    let mut udp_buf = [0u8; 4096];
    let mut relayed_addr = None;
    let mut channel_bound = false;
    let mut got_channel_echo = false;

    client.allocate(now).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !got_channel_echo {
        let now = Instant::now();

        while let Some(tx) = client.poll_write() {
            client_stream.write_all(&tx.message).unwrap();
        }
        for frame in drain_framed_tcp(&mut server_stream, &mut srv_buf) {
            server.handle_client(now, tuple, &frame);
        }
        let relay_ids: Vec<RelayId> = relays.keys().copied().collect();
        for rid in relay_ids {
            if let Some(sock) = relays.get(&rid) {
                while let Ok((n, from)) = sock.recv_from(&mut udp_buf) {
                    server.handle_peer(now, rid, from, &udp_buf[..n]);
                }
            }
        }
        while let Ok((n, from)) = peer_sock.recv_from(&mut udp_buf) {
            peer_sock.send_to(&udp_buf[..n], from).unwrap();
        }

        while let Some(output) = server.poll_output() {
            match output {
                Output::ToClient { data, .. } => {
                    server_stream.write_all(&data).unwrap();
                }
                Output::ToPeer { relay, peer, data }
                | Output::ToPeerDontFragment { relay, peer, data } => {
                    if let Some(sock) = relays.get(&relay) {
                        sock.send_to(&data, peer).unwrap();
                    }
                }
                Output::OpenRelay { relay, .. } => {
                    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                    s.set_nonblocking(true).unwrap();
                    let local = s.local_addr().unwrap();
                    relays.insert(relay, s);
                    server.relay_opened(now, relay, Some(local));
                }
                Output::CloseRelay { relay } => {
                    relays.remove(&relay);
                }
                _ => {}
            }
        }

        for frame in drain_framed_tcp(&mut client_stream, &mut cli_buf) {
            client
                .handle_read(TransportMessage {
                    now,
                    transport: TransportContext {
                        local_addr: client_addr,
                        peer_addr: server_addr,
                        transport_protocol: TransportProtocol::TCP,
                        ecn: None,
                    },
                    message: BytesMut::from(&frame[..]),
                })
                .unwrap();
        }

        while let Some(ev) = client.poll_event() {
            match ev {
                Event::AllocateResponse(_, addr) => {
                    relayed_addr = Some(addr);
                    client
                        .relay(addr)
                        .unwrap()
                        .create_permission(now, peer_addr)
                        .unwrap();
                }
                Event::CreatePermissionResponse(_, p) if p == peer_addr => {
                    client
                        .relay(relayed_addr.unwrap())
                        .unwrap()
                        .bind_channel(now, peer_addr)
                        .unwrap();
                }
                Event::DataIndicationOrChannelData(ch, from, data) => {
                    assert_eq!(from, peer_addr);
                    assert!(ch.is_some(), "expected padded ChannelData over TCP");
                    // Unaligned payload length (13 bytes) verifies 4-byte TCP ChannelData padding.
                    assert_eq!(data.as_ref(), b"tcp-pad-13byt");
                    got_channel_echo = true;
                }
                _ => {}
            }
        }

        if !channel_bound
            && let Some(r) = relayed_addr
            && client.relay(r).unwrap().channel_ready(now, peer_addr)
        {
            channel_bound = true;
            client
                .relay(r)
                .unwrap()
                .send_to(now, b"tcp-pad-13byt", peer_addr)
                .unwrap();
        }

        std::thread::sleep(Duration::from_millis(2));
    }

    assert!(got_channel_echo, "TCP padded ChannelData round trip failed");

    // Closing the TCP control connection deletes the allocation and closes its relay.
    server.client_closed(tuple);
    while let Some(output) = server.poll_output() {
        if let Output::CloseRelay { relay } = output {
            relays.remove(&relay);
        }
    }
    assert_eq!(server.allocation_count(), 0);
    assert!(relays.is_empty());
}

#[test]
fn loopback_rfc6062_tcp_relay_round_trip() {
    let turn_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    turn_listener.set_nonblocking(true).unwrap();
    let server_addr = turn_listener.local_addr().unwrap();

    // Target TCP echo peer.
    let peer_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    peer_listener.set_nonblocking(true).unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();

    let mut ctrl_client = TcpStream::connect(server_addr).unwrap();
    ctrl_client.set_nonblocking(true).unwrap();
    ctrl_client.set_nodelay(true).unwrap();
    let client_ctrl_addr = ctrl_client.local_addr().unwrap();

    let mut ctrl_server = loop {
        match turn_listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(true).unwrap();
                s.set_nodelay(true).unwrap();
                break s;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("accept control: {e}"),
        }
    };
    let ctrl_tuple = FiveTuple {
        client: client_ctrl_addr,
        server: server_addr,
        protocol: TransportProtocol::TCP,
    };

    let now = Instant::now();
    let mut server = Server::new(
        loopback_server_config(server_addr),
        test_provider(),
        now,
        SystemTime::now(),
    )
    .unwrap()
    .with_tcp_relay(true);
    let mut client = Client::new(
        ClientConfig {
            turn_serv_addr: server_addr.to_string(),
            local_addr: client_ctrl_addr,
            transport_protocol: TransportProtocol::TCP,
            username: "loop".to_owned(),
            password: "secret".to_owned(),
            ..Default::default()
        },
        test_provider(),
    )
    .unwrap();

    client
        .allocate_with(
            now,
            AllocateOptions {
                transport: RelayTransport::Tcp,
                ..Default::default()
            },
        )
        .unwrap();

    let mut tcp_relays: HashMap<RelayId, TcpListener> = HashMap::new();
    let mut pending_peers: HashMap<(RelayId, u32), TcpStream> = HashMap::new();
    let mut srv_ctrl_buf = Vec::new();
    let mut cli_ctrl_buf = Vec::new();
    let mut srv_data_buf = Vec::new();

    let mut data_client_stream: Option<TcpStream> = None;
    let mut data_server_stream: Option<TcpStream> = None;
    let mut data_tuple: Option<FiveTuple> = None;
    let mut data_conn: Option<DataConnection> = None;
    let mut spliced: Option<(RelayId, u32, TcpStream)> = None;
    let mut peer_echo_stream: Option<TcpStream> = None;

    let mut relayed_addr = None;
    let mut sent_app_payload = false;
    let mut received_app_payload = Vec::new();
    let payload = b"rfc6062-tcp-relay-payload-1234567890";

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && received_app_payload.len() < payload.len() {
        let now = Instant::now();

        // Accept peer-side TCP echo connection.
        if peer_echo_stream.is_none()
            && let Ok((s, _)) = peer_listener.accept()
        {
            s.set_nonblocking(true).unwrap();
            peer_echo_stream = Some(s);
        }
        // Echo anything the peer receives.
        if let Some(peer_s) = peer_echo_stream.as_mut() {
            let mut tmp = [0u8; 4096];
            if let Ok(n) = peer_s.read(&mut tmp)
                && n > 0
            {
                peer_s.write_all(&tmp[..n]).unwrap();
            }
        }

        // Control connection: client -> server.
        while let Some(tx) = client.poll_write() {
            ctrl_client.write_all(&tx.message).unwrap();
        }
        for frame in drain_framed_tcp(&mut ctrl_server, &mut srv_ctrl_buf) {
            server.handle_client(now, ctrl_tuple, &frame);
        }

        // Data connection (before and after ConnectionBind).
        if let Some(dc) = data_conn.as_mut()
            && let Some(cs) = data_client_stream.as_mut()
        {
            while let Some(tx) = dc.poll_write() {
                cs.write_all(&tx.message).unwrap();
            }
        }

        if let Some((_, _, ref mut peer_s)) = spliced {
            // Raw bidirectional splice between data_server_stream and peer_s.
            if let Some(ds) = data_server_stream.as_mut() {
                let mut tmp = [0u8; 4096];
                if let Ok(n) = ds.read(&mut tmp)
                    && n > 0
                {
                    peer_s.write_all(&tmp[..n]).unwrap();
                }
                if let Ok(n) = peer_s.read(&mut tmp)
                    && n > 0
                {
                    ds.write_all(&tmp[..n]).unwrap();
                }
            }
        } else if let (Some(ds), Some(dt)) = (data_server_stream.as_mut(), data_tuple) {
            for frame in drain_framed_tcp(ds, &mut srv_data_buf) {
                server.handle_client(now, dt, &frame);
            }
        }

        // Dispatch server outputs.
        while let Some(output) = server.poll_output() {
            match output {
                Output::ToClient { tuple, data } => {
                    if tuple == ctrl_tuple {
                        ctrl_server.write_all(&data).unwrap();
                    } else if Some(tuple) == data_tuple
                        && let Some(ds) = data_server_stream.as_mut()
                    {
                        ds.write_all(&data).unwrap();
                    }
                }
                Output::OpenTcpRelay { relay, .. } => {
                    let l = TcpListener::bind("127.0.0.1:0").unwrap();
                    l.set_nonblocking(true).unwrap();
                    let local = l.local_addr().unwrap();
                    tcp_relays.insert(relay, l);
                    server.relay_opened(now, relay, Some(local));
                }
                Output::ConnectPeer {
                    relay,
                    connection_id,
                    peer,
                    tuple,
                } => {
                    let s = TcpStream::connect(peer).unwrap();
                    s.set_nonblocking(true).unwrap();
                    s.set_nodelay(true).unwrap();
                    pending_peers.insert((relay, connection_id), s);
                    server.peer_connect_result(now, tuple, connection_id, true);
                }
                Output::BindDataConnection {
                    relay,
                    connection_id,
                    ..
                } => {
                    let peer_s = pending_peers.remove(&(relay, connection_id)).unwrap();
                    spliced = Some((relay, connection_id, peer_s));
                }
                Output::CloseRelay { relay } => {
                    tcp_relays.remove(&relay);
                }
                _ => {}
            }
        }

        // Control connection: server -> client.
        for frame in drain_framed_tcp(&mut ctrl_client, &mut cli_ctrl_buf) {
            client
                .handle_read(TransportMessage {
                    now,
                    transport: TransportContext {
                        local_addr: client_ctrl_addr,
                        peer_addr: server_addr,
                        transport_protocol: TransportProtocol::TCP,
                        ecn: None,
                    },
                    message: BytesMut::from(&frame[..]),
                })
                .unwrap();
        }

        // Data connection: server -> client.
        if let (Some(dc), Some(cs)) = (data_conn.as_mut(), data_client_stream.as_mut()) {
            let mut tmp = [0u8; 4096];
            if let Ok(n) = cs.read(&mut tmp)
                && n > 0
            {
                dc.handle_read(TransportMessage {
                    now,
                    transport: TransportContext {
                        local_addr: dc.local_addr(),
                        peer_addr: server_addr,
                        transport_protocol: TransportProtocol::TCP,
                        ecn: None,
                    },
                    message: BytesMut::from(&tmp[..n]),
                })
                .unwrap();
            }
            while let Some(ev) = dc.poll_event() {
                if matches!(ev, DataConnectionEvent::Bound) && !sent_app_payload {
                    dc.send(now, payload).unwrap();
                    sent_app_payload = true;
                }
            }
            while let Some(msg) = dc.poll_read() {
                received_app_payload.extend_from_slice(&msg);
            }
        }

        while let Some(ev) = client.poll_event() {
            match ev {
                Event::AllocateResponse(_, addr) => {
                    relayed_addr = Some(addr);
                    client.relay(addr).unwrap().connect(now, peer_addr).unwrap();
                }
                Event::ConnectResponse(_, _, cid) => {
                    let cs = TcpStream::connect(server_addr).unwrap();
                    cs.set_nonblocking(true).unwrap();
                    cs.set_nodelay(true).unwrap();
                    let local = cs.local_addr().unwrap();
                    let ds = loop {
                        match turn_listener.accept() {
                            Ok((s, _)) => {
                                s.set_nonblocking(true).unwrap();
                                s.set_nodelay(true).unwrap();
                                break s;
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err(e) => panic!("accept data: {e}"),
                        }
                    };
                    let dc = client
                        .relay(relayed_addr.unwrap())
                        .unwrap()
                        .data_connection(now, cid, local)
                        .unwrap();
                    data_tuple = Some(FiveTuple {
                        client: local,
                        server: server_addr,
                        protocol: TransportProtocol::TCP,
                    });
                    data_client_stream = Some(cs);
                    data_server_stream = Some(ds);
                    data_conn = Some(dc);
                }
                _ => {}
            }
        }

        std::thread::sleep(Duration::from_millis(2));
    }

    assert_eq!(received_app_payload, payload);
    assert_eq!(server.metrics().tcp_connections_created, 1);

    if let Some((relay, cid, _)) = spliced {
        server.peer_connection_closed(relay, cid);
    }
    server.client_closed(ctrl_tuple);
    while let Some(output) = server.poll_output() {
        if let Output::CloseRelay { relay } = output {
            tcp_relays.remove(&relay);
        }
    }
    assert_eq!(server.allocation_count(), 0);
    assert!(tcp_relays.is_empty());
}
