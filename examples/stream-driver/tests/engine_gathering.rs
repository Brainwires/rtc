//! The engine's own STUN and TURN-over-UDP gathering (`ReflexiveGathering::Engine`,
//! `RelayGathering::Engine`, the defaults) driven by a `PeerDriver` over its own sockets, and
//! the driver's address selection, on `MockRuntime`: virtual time, an in-memory network, no
//! socket of the host. The STUN server is a task answering Binding requests on the mock
//! network; the TURN server is the in-memory coturn-like one of the `rtci` crate's tests
//! (`tests/common/turn_server.rs`) behind a mock UDP socket.

mod common;
#[path = "../../../tests/common/turn_server.rs"]
mod turn_server;

use common::{Peer, Result, negotiate, round, run_until};
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{RTCConfigurationBuilder, RTCIceServer};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::stun::message::{
    BINDING_REQUEST, BINDING_SUCCESS, METHOD_ALLOCATE, METHOD_REFRESH, Message, Setter,
};
use rtci::stun::xoraddr::XorMappedAddress;
use rtci_stream_driver::peer::{PeerDriver, PeerDriverConfig, PeerDriverEvent};
use rtci_stream_driver::runtime::mock::LinkConfig;
use rtci_stream_driver::runtime::{LocalInterface, MockRuntime, Runtime};
use rtci_stream_driver::sockets::AddressSelection;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use turn_server::{Auth, TurnServer};

const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
/// The address the STUN server reports: as if a NAT stood in front of A.
const MAPPED: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
const STUN: &str = "192.0.2.10:3478";
const TURN: &str = "192.0.2.20:3478";
const RELAY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21));
const STEP: Duration = Duration::from_millis(10);

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("an address")
}

/// A peer whose connection has `servers`, its driver configured by `config`.
fn peer_with(
    runtime: Arc<dyn Runtime>,
    servers: Vec<RTCIceServer>,
    config: PeerDriverConfig,
) -> Result<Peer> {
    peer_with_settings(runtime, servers, config, SettingEngineBuilder::new())
}

/// As [`peer_with`], with `settings` (TCP candidates off).
fn peer_with_settings(
    runtime: Arc<dyn Runtime>,
    servers: Vec<RTCIceServer>,
    config: PeerDriverConfig,
    settings: SettingEngineBuilder,
) -> Result<Peer> {
    let pc = RTCPeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(servers)
                .build(),
        )
        .with_setting_engine(
            settings
                .ice(|s| s.with_tcp_candidate_gathering(false))
                .build(),
        )
        .build(runtime.now())?;
    Ok(Peer {
        driver: PeerDriver::with_runtime(runtime, pc, config),
        outgoing: vec![],
        open: None,
        received: vec![],
        states: vec![],
        ice_states: vec![],
        relay_end_of_candidates: false,
    })
}

/// A STUN server at `at` on the mock network answering each Binding request with `MAPPED` and
/// the sender's port; how many it answered.
fn stun_server(runtime: &MockRuntime, at: SocketAddr) -> Arc<Mutex<usize>> {
    let answered = Arc::new(Mutex::new(0));
    let count = answered.clone();
    let socket = runtime.bind_udp(at).expect("the server's socket");
    let _detached = runtime.spawn(Box::pin(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            if let Some(response) = binding_success(&buf[..n], from) {
                let _ = socket.send_to(&response, from).await;
                *count.lock().unwrap() += 1;
            }
        }
    }));
    answered
}

/// The success response to a Binding request in `datagram` from `from`: `MAPPED` with the
/// sender's port. `None` for anything else.
fn binding_success(datagram: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let mut request = Message::new();
    if request.unmarshal_binary(datagram).is_err() || request.typ != BINDING_REQUEST {
        return None;
    }
    let mut response = Message::new();
    let setters: Vec<Box<dyn Setter>> = vec![
        Box::new(request.transaction_id),
        Box::new(BINDING_SUCCESS),
        Box::new(XorMappedAddress {
            ip: MAPPED,
            port: from.port(),
        }),
    ];
    response.build(&setters).ok()?;
    Some(response.raw)
}

/// The in-memory TURN server behind a mock UDP socket at `TURN`. What it would send from a
/// relayed address to a peer is dropped (the tests here relay nothing).
fn turn_server(runtime: &MockRuntime) -> Arc<Mutex<TurnServer>> {
    let server = Arc::new(Mutex::new(TurnServer::new(
        Auth::Static(vec![("u1".to_owned(), "p1".to_owned())]),
        vec![addr(TURN)],
        RELAY_IP,
        runtime.now(),
    )));
    let shared = server.clone();
    let socket = runtime.bind_udp(addr(TURN)).expect("the server's socket");
    let clock = runtime.clone();
    let _detached = runtime.spawn(Box::pin(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let out = {
                let mut s = shared.lock().unwrap();
                let _ = s.client_sent(clock.now(), from, addr(TURN), &buf[..n]);
                std::mem::take(&mut s.out)
            };
            for (source, to, data) in out {
                if source == addr(TURN) {
                    let _ = socket.send_to(&data, to).await;
                }
            }
        }
    }));
    server
}

fn candidates_of(peer: &Peer, typ: &str) -> Vec<String> {
    peer.outgoing
        .iter()
        .map(|c| c.candidate.clone())
        .filter(|c| c.contains(&format!("typ {typ}")))
        .collect()
}

/// RFC 8445 section 5.1.1.2: the engine sends a Binding request from the driver's host socket
/// to the configured server and announces the mapped address as a server-reflexive candidate;
/// the request and the answer cross the driver's own (mock) socket. No application STUN
/// client.
#[test]
fn the_engine_gathers_a_server_reflexive_candidate_through_the_drivers_socket() -> Result<()> {
    let runtime = MockRuntime::new();
    runtime
        .net()
        .set_default_link(LinkConfig::new().with_delay(Duration::from_millis(15)));
    let answered = stun_server(&runtime, addr(STUN));
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let servers = vec![RTCIceServer {
        urls: vec![format!("stun:{STUN}")],
        ..Default::default()
    }];
    let mut a = peer_with(shared.clone(), servers, PeerDriverConfig::on(vec![A]))?;
    let mut b = Peer::new(shared, B)?;
    let gathered = runtime.run(async {
        // Keep A's candidates for inspection: `round` would move them to B.
        negotiate(&mut a, &mut b)?;
        for _ in 0..500 {
            a.driver.step(STEP).await?;
            a.collect();
            if !candidates_of(&a, "srflx").is_empty() {
                return Ok::<_, Box<dyn std::error::Error>>(true);
            }
        }
        Ok(false)
    })?;
    assert!(gathered, "a server-reflexive candidate: {:?}", a.outgoing);
    let srflx = candidates_of(&a, "srflx");
    assert!(srflx[0].contains(&MAPPED.to_string()), "{srflx:?}");
    assert!(srflx[0].contains(&format!("raddr {A}")), "{srflx:?}");
    assert!(*answered.lock().unwrap() >= 1);
    // The Binding request left from the driver's host socket.
    let host = a.driver.local_addresses()[0];
    assert!(
        runtime
            .net()
            .log()
            .iter()
            .any(|d| d.from == host && d.to == addr(STUN)),
        "the request left from {host}"
    );
    Ok(())
}

/// The engine allocates on the TURN server over the driver's socket (RFC 8656), and
/// `PeerDriver::shutdown` lets the allocation go before it closes the socket: RFC 8656 section
/// 8 ("a client SHOULD ... delete the allocation" it no longer needs: a Refresh of LIFETIME
/// 0, RFC8656-8-2), the request retransmitted and its answer read from the socket (RFC 8489
/// section 6.2.1), so the server holds no allocation afterwards and the next process on the
/// same address and port is not refused with 437 (RFC 8656 section 7.2). Before 0.6 the driver
/// closed its sockets right after `close()`: the answer never arrived and the release was
/// never reported.
#[test]
fn shutdown_waits_for_the_turn_release_to_be_answered() -> Result<()> {
    let runtime = MockRuntime::new();
    runtime
        .net()
        .set_default_link(LinkConfig::new().with_delay(Duration::from_millis(25)));
    let server = turn_server(&runtime);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let servers = vec![RTCIceServer {
        urls: vec![format!("turn:{TURN}")],
        username: "u1".to_owned(),
        credential: "p1".to_owned(),
    }];
    let mut a = peer_with(shared.clone(), servers, PeerDriverConfig::on(vec![A]))?;
    let mut b = Peer::new(shared, B)?;
    let released = runtime.run(async {
        negotiate(&mut a, &mut b)?;
        let mut relayed = false;
        for _ in 0..1000 {
            a.driver.step(STEP).await?;
            a.collect();
            if !candidates_of(&a, "relay").is_empty() {
                relayed = true;
                break;
            }
        }
        assert!(relayed, "a relayed candidate: {:?}", a.outgoing);
        assert_eq!(server.lock().unwrap().allocations.len(), 1);
        a.driver.shutdown(Duration::from_secs(5)).await?;
        let mut released = Vec::new();
        while let Some(event) = a.driver.poll_event() {
            if let RTCPeerConnectionEvent::OnTurnAllocationReleased { local_address, .. } = event {
                released.push(local_address);
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(released)
    })?;
    let s = server.lock().unwrap();
    assert!(s.count(METHOD_ALLOCATE) >= 1);
    assert!(
        s.requests
            .iter()
            .any(|r| r.2 == METHOD_REFRESH && r.4 == Some(Duration::ZERO)),
        "a Refresh of LIFETIME 0 reached the server"
    );
    assert!(
        s.allocations.is_empty(),
        "the server deleted the allocation"
    );
    assert_eq!(released.len(), 1, "the release was answered and reported");
    assert_eq!(released[0].ip(), A);
    // Only then were the sockets closed.
    assert!(a.driver.local_addresses().is_empty());
    Ok(())
}

/// RFC8445-5.1.1.1-1, -4, -7, RFC8835-3.3-1, RFC8828-5.2-7: with an address selection the
/// driver gathers on the host's interfaces as the runtime reports them: by default those of
/// the default route only (RFC 8828 Mode 2), without the loopback address and, beside a
/// temporary IPv6 address, without the permanent (EUI-64) one; the selection is read again at
/// an ICE restart, so a host that moved to another network gathers on its new address.
#[test]
fn the_driver_selects_its_addresses_from_the_runtimes_interfaces_at_every_gathering() -> Result<()>
{
    let runtime = MockRuntime::new();
    let eui64: IpAddr = "2001:db8:1::211:22ff:fe33:4455".parse()?;
    let temporary: IpAddr = "2001:db8:1::a1b2:c3d4:e5f6:1234".parse()?;
    runtime.net().set_interfaces(vec![
        LocalInterface::new("lo", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth0", eui64).with_prefix_len(64),
        LocalInterface::new("eth0", temporary)
            .with_prefix_len(64)
            .with_temporary(true),
        LocalInterface::new("vpn0", IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))),
    ]);
    // The default route is eth0's (RFC 8828 Mode 2: vpn0 is not gathered on).
    runtime.net().set_preferred_source(A);
    runtime.net().set_preferred_source(temporary);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = peer_with(
        shared.clone(),
        vec![],
        PeerDriverConfig::on_interfaces(AddressSelection::new()),
    )?;
    let mut b = Peer::new(shared, B)?;
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        a.driver.step(STEP).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    let mut ips: Vec<IpAddr> = a.driver.local_addresses().iter().map(|l| l.ip()).collect();
    ips.sort();
    let mut expected = vec![A, temporary];
    expected.sort();
    assert_eq!(ips, expected);

    // The host moves: a new address, the old ones gone. An ICE restart gathers on it.
    let moved = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 7));
    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("wlan0", moved)]);
    runtime.net().set_preferred_source(moved);
    // What the first generation produced was never carried across (the test only looked at
    // the sockets): those candidates belong to the ICE credentials the restart replaces, and
    // handing them to the peer afterwards is refused. Drop them.
    a.collect();
    b.collect();
    a.outgoing.clear();
    b.outgoing.clear();
    runtime.run(async {
        a.driver.pc_mut().restart_ice();
        negotiate(&mut a, &mut b)?;
        run_until(&mut a, &mut b, STEP, 50, |a, _| {
            a.driver.local_addresses().iter().any(|l| l.ip() == moved)
        })
        .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert!(
        a.driver.local_addresses().iter().any(|l| l.ip() == moved),
        "{:?}",
        a.driver.local_addresses()
    );
    Ok(())
}

fn driver_events(peer: &mut Peer) -> Vec<PeerDriverEvent> {
    std::iter::from_fn(|| peer.driver.poll_driver_event()).collect()
}

fn local_ips(peer: &Peer) -> Vec<IpAddr> {
    peer.driver
        .local_addresses()
        .iter()
        .map(|l| l.ip())
        .collect()
}

/// RFC8445-5.1.1.4-3: "ICE agents SHOULD monitor the interfaces ... invalidate candidates
/// whose base has gone away ... gather new candidates": with no application action the
/// driver sees the host move to another address, closes the socket of the address that went,
/// restarts ICE (the offer the application then sends gathers on the new address) and reports
/// it; and the application's own word that the network changed with the same addresses is
/// told to the connection (`NetworkChanged`, the mDNS restart with QU questions, RFC6762-5.4-1).
#[test]
fn the_interface_monitor_follows_a_host_that_moves_and_restarts_ice() -> Result<()> {
    let runtime = MockRuntime::new();
    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("eth0", A)]);
    runtime.net().set_preferred_source(A);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = peer_with(
        shared.clone(),
        vec![],
        PeerDriverConfig::on_interfaces(AddressSelection::new())
            .with_interface_check_interval(Some(Duration::from_millis(500))),
    )?;
    let mut b = Peer::new(shared, B)?;
    runtime.run(common::connect_and_exchange(&mut a, &mut b, STEP, 10_000))?;
    assert_eq!(local_ips(&a), vec![A]);
    assert!(driver_events(&mut a).is_empty());

    // The same addresses, the application's word: the connection is told, nothing restarts.
    a.driver.network_changed();
    assert_eq!(driver_events(&mut a), vec![PeerDriverEvent::NetworkChanged]);

    let moved = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 7));
    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("wlan0", moved)]);
    runtime.net().set_preferred_source(moved);
    let mut seen = Vec::new();
    runtime.run(async {
        for _ in 0..200 {
            a.driver.step(STEP).await?;
            seen.extend(driver_events(&mut a));
            if !seen.is_empty() {
                break;
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(
        seen,
        vec![PeerDriverEvent::AddressesChanged {
            added: vec![moved],
            removed: vec![A],
        }]
    );
    assert!(
        !local_ips(&a).contains(&A),
        "the gone address's socket is closed"
    );
    // The restart's offer gathers on the new address.
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        run_until(&mut a, &mut b, STEP, 100, |a, _| {
            local_ips(a).contains(&moved)
        })
        .await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert!(local_ips(&a).contains(&moved), "{:?}", local_ips(&a));
    Ok(())
}

/// RFC8445-5.2-2: a lite connection's driver gathers on one address of each family; RFC
/// 8828-5.2-3: with a `turn:` server given by IP address, Mode 2 takes the interface of the
/// route to it.
#[test]
fn a_lite_connection_gets_one_address_per_family_and_mode_2_follows_the_turn_route() -> Result<()> {
    let runtime = MockRuntime::new();
    let corp = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 7));
    let second = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    runtime.net().set_interfaces(vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth0", second),
        LocalInterface::new("corp0", corp),
    ]);
    runtime.net().set_preferred_source(A);
    runtime.net().set_route(addr(TURN).ip(), corp);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());

    let mut lite = peer_with_settings(
        shared.clone(),
        vec![],
        PeerDriverConfig::on_interfaces(AddressSelection::new()),
        SettingEngineBuilder::new().ice(|s| s.with_lite(true)),
    )?;
    let mut b = Peer::new(shared.clone(), B)?;
    runtime.run(async {
        negotiate(&mut b, &mut lite)?;
        lite.driver.step(STEP).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(local_ips(&lite), vec![A], "one IPv4 address of eth0's two");

    let servers = vec![RTCIceServer {
        urls: vec![format!("turn:{TURN}")],
        username: "u1".to_owned(),
        credential: "p1".to_owned(),
    }];
    let mut routed = peer_with(
        shared.clone(),
        servers,
        PeerDriverConfig::on_interfaces(AddressSelection::new()),
    )?;
    let mut c = Peer::new(shared, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)))?;
    runtime.run(async {
        negotiate(&mut routed, &mut c)?;
        routed.driver.step(STEP).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert_eq!(
        local_ips(&routed),
        vec![corp],
        "the route to the TURN server's interface"
    );
    Ok(())
}

/// The UDP host candidates of `peer`'s local description (its offer): address and priority.
fn offered_host_priorities(peer: &Peer) -> Result<Vec<(IpAddr, u32)>> {
    let offer = peer
        .driver
        .pc()
        .local_description()
        .ok_or("a local description")?;
    let mut found = Vec::new();
    for line in offer.sdp.lines() {
        let Some(value) = line.trim().strip_prefix("a=candidate:") else {
            continue;
        };
        let fields: Vec<&str> = value.split_whitespace().collect();
        if fields.len() >= 8
            && fields[2].eq_ignore_ascii_case("udp")
            && fields[6] == "typ"
            && fields[7] == "host"
        {
            found.push((fields[4].parse()?, fields[3].parse()?));
        }
    }
    Ok(found)
}

/// RFC8445-5.1.2-1, RFC8421-5-2 (RFC 8445 section 5.1.2.1: "if there are multiple candidates
/// for a particular component for a particular data stream that have the same type, the local
/// preference MUST be unique for each one") and RFC8421-4-1 / 4-3 (the families interleaved,
/// IPv6 ahead), through the driver: on a host with an IPv4 and an IPv6 interface (the IPv4 one
/// listed first), the host candidates the driver adds through
/// `RTCPeerConnection::add_local_candidates` get distinct priorities in the offer, the IPv6
/// candidate's the higher; the candidates trickled carry the same priorities.
#[test]
fn the_offers_host_candidates_of_two_families_have_unique_priorities_ipv6_first() -> Result<()> {
    let runtime = MockRuntime::new();
    let v6: IpAddr = "2001:db8:1::7".parse()?;
    runtime.net().set_interfaces(vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth1", v6).with_prefix_len(64),
    ]);
    runtime.net().set_preferred_source(A);
    runtime.net().set_preferred_source(v6);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = peer_with(
        shared.clone(),
        vec![],
        PeerDriverConfig::on_interfaces(AddressSelection::new()),
    )?;
    let mut b = Peer::new(shared, B)?;
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        a.driver.step(STEP).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    a.collect();

    let offered = offered_host_priorities(&a)?;
    let priority_of = |ip: IpAddr| {
        offered
            .iter()
            .find(|(at, _)| *at == ip)
            .map(|(_, priority)| *priority)
    };
    let (Some(p6), Some(p4)) = (priority_of(v6), priority_of(A)) else {
        panic!("a host candidate of each family in the offer: {offered:?}");
    };
    assert_eq!(offered.len(), 2, "{offered:?}");
    assert_ne!(p6, p4, "unique local preferences: {offered:?}");
    assert!(p6 > p4, "the IPv6 candidate ahead: {offered:?}");
    // Type preference 126 (host) and component 1 in both; the local preferences differ.
    for p in [p6, p4] {
        assert_eq!(p >> 24, 126, "{p}");
        assert_eq!(p & 0xff, 255, "{p}");
    }
    assert_eq!((p6 >> 8) & 0xffff, 65535, "the first candidate keeps 65535");

    // What was trickled is what the offer says.
    let mut trickled: Vec<(IpAddr, u32)> = a
        .outgoing
        .iter()
        .filter_map(|init| {
            let fields: Vec<&str> = init
                .candidate
                .strip_prefix("candidate:")
                .unwrap_or(&init.candidate)
                .split_whitespace()
                .collect();
            (fields.len() >= 8 && fields[2].eq_ignore_ascii_case("udp") && fields[7] == "host")
                .then(|| Some((fields[4].parse().ok()?, fields[3].parse().ok()?)))
                .flatten()
        })
        .collect();
    trickled.sort();
    let mut expected = offered.clone();
    expected.sort();
    assert_eq!(trickled, expected);
    Ok(())
}

/// RFC8421-4-1 / 4-3 / 5-2 through the driver, with RFC 8421 section 4's head start: a host
/// whose preferred source is IPv4 and that has no preferred IPv6 source lists the IPv4
/// address first (`select_addresses`), with two IPv6 interfaces besides (Mode 1). The driver
/// adds the gathering's host candidates together (`RTCPeerConnection::add_local_candidates`),
/// so the offer ranks them IPv6 first by family with `Hi = (1 + 2) / 1 = 3`: both IPv6
/// candidates, then IPv4; IPv6 keeps 65535; the priorities are unique and the trickled ones
/// are the offer's. One at a time, the IPv4 candidate came first and kept 65535.
#[test]
fn the_offer_gives_ipv6_its_head_start_when_the_host_prefers_an_ipv4_source() -> Result<()> {
    let runtime = MockRuntime::new();
    let v6a: IpAddr = "2001:db8:1::7".parse()?;
    let v6b: IpAddr = "2001:db8:2::7".parse()?;
    runtime.net().set_interfaces(vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth1", v6a).with_prefix_len(64),
        LocalInterface::new("eth2", v6b).with_prefix_len(64),
    ]);
    runtime.net().set_preferred_source(A);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = peer_with(
        shared.clone(),
        vec![],
        PeerDriverConfig::on_interfaces(AddressSelection::new().with_user_consent(true)),
    )?;
    let mut b = Peer::new(shared, B)?;
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        a.driver.step(STEP).await?;
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    a.collect();

    let mut offered = offered_host_priorities(&a)?;
    assert_eq!(offered.len(), 3, "{offered:?}");
    offered.sort_by_key(|(_, priority)| std::cmp::Reverse(*priority));
    assert_eq!(
        offered.iter().map(|(ip, _)| *ip).collect::<Vec<_>>(),
        vec![v6a, v6b, A],
        "IPv6 first with its head start: {offered:?}"
    );
    assert_eq!(
        offered
            .iter()
            .map(|(_, p)| (p >> 8) & 0xffff)
            .collect::<Vec<_>>(),
        vec![65535, 65534, 65533],
        "{offered:?}"
    );

    let mut trickled: Vec<(IpAddr, u32)> = a
        .outgoing
        .iter()
        .filter_map(|init| {
            let fields: Vec<&str> = init
                .candidate
                .strip_prefix("candidate:")
                .unwrap_or(&init.candidate)
                .split_whitespace()
                .collect();
            (fields.len() >= 8 && fields[2].eq_ignore_ascii_case("udp") && fields[7] == "host")
                .then(|| Some((fields[4].parse().ok()?, fields[3].parse().ok()?)))
                .flatten()
        })
        .collect();
    trickled.sort();
    offered.sort();
    assert_eq!(trickled, offered);
    Ok(())
}

/// The UDP host candidates of `peer`'s local description: their transport addresses.
fn offered_hosts(peer: &Peer) -> Result<Vec<SocketAddr>> {
    let description = peer
        .driver
        .pc()
        .local_description()
        .ok_or("a local description")?;
    let mut found = Vec::new();
    for line in description.sdp.lines() {
        let Some(value) = line.trim().strip_prefix("a=candidate:") else {
            continue;
        };
        let fields: Vec<&str> = value.split_whitespace().collect();
        if fields.len() >= 8
            && fields[2].eq_ignore_ascii_case("udp")
            && fields[6] == "typ"
            && fields[7] == "host"
        {
            found.push(SocketAddr::new(fields[4].parse()?, fields[5].parse()?));
        }
    }
    Ok(found)
}

/// How the ICE restart after the host lost an address comes about.
#[derive(Clone, Copy, Debug)]
enum RestartBy {
    /// The application: `restart_ice`, then an offer (the interface monitor off).
    Application,
    /// The driver's interface monitor (`interface_check_interval`), which restarts by itself.
    Monitor,
    /// The application, with `with_discard_local_candidates_during_ice_restart(true)`.
    ApplicationDiscarding,
}

/// A host with an IPv4 and an IPv6 address connects, loses the IPv4 address and restarts
/// ICE: the restart offer's host candidates, and the candidates trickled for the new
/// generation, are those of the IPv6 address alone, on the socket it had (the candidate of an
/// address still present is kept).
fn restart_after_losing_an_address(by: RestartBy) -> Result<()> {
    let runtime = MockRuntime::new();
    let v6: IpAddr = "2001:db8:1::7".parse()?;
    let both = vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth1", v6).with_prefix_len(64),
    ];
    runtime.net().set_interfaces(both);
    runtime.net().set_preferred_source(A);
    runtime.net().set_preferred_source(v6);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let config = PeerDriverConfig::on_interfaces(AddressSelection::new());
    let config = match by {
        RestartBy::Monitor => {
            config.with_interface_check_interval(Some(Duration::from_millis(500)))
        }
        _ => config.with_interface_check_interval(None),
    };
    let settings = SettingEngineBuilder::new().ice(|s| {
        s.with_discard_local_candidates_during_ice_restart(matches!(
            by,
            RestartBy::ApplicationDiscarding
        ))
    });
    let mut a = peer_with_settings(shared.clone(), vec![], config, settings)?;
    let mut b = Peer::new(shared, B)?;
    runtime.run(common::connect_and_exchange(&mut a, &mut b, STEP, 10_000))?;
    let before = offered_hosts(&a)?;
    let v6_host = *before
        .iter()
        .find(|h| h.ip() == v6)
        .ok_or_else(|| format!("{by:?}: an IPv6 host candidate first: {before:?}"))?;
    assert!(before.iter().any(|h| h.ip() == A), "{by:?}: {before:?}");

    // The host loses its IPv4 address.
    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("eth1", v6).with_prefix_len(64)]);
    a.collect();
    b.collect();
    a.outgoing.clear();
    b.outgoing.clear();
    match by {
        RestartBy::Monitor => {
            let mut changed = false;
            runtime.run(async {
                for _ in 0..200 {
                    a.driver.step(STEP).await?;
                    if driver_events(&mut a).iter().any(|e| {
                        matches!(e, PeerDriverEvent::AddressesChanged { removed, .. }
                            if removed == &vec![A])
                    }) {
                        changed = true;
                        break;
                    }
                }
                Ok::<_, Box<dyn std::error::Error>>(())
            })?;
            assert!(changed, "the monitor saw the address go");
        }
        RestartBy::Application | RestartBy::ApplicationDiscarding => {
            a.driver.pc_mut().restart_ice();
        }
    }
    // The candidates trickled for the new generation, as the application would carry them.
    let mut trickled: Vec<String> = Vec::new();
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        for _ in 0..5 {
            a.driver.step(STEP).await?;
            b.driver.step(STEP).await?;
            a.collect();
            b.collect();
            for candidate in std::mem::take(&mut a.outgoing) {
                trickled.push(candidate.candidate.clone());
                b.driver.pc_mut().add_remote_candidate(candidate)?;
            }
            for candidate in std::mem::take(&mut b.outgoing) {
                a.driver.pc_mut().add_remote_candidate(candidate)?;
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    let after = offered_hosts(&a)?;
    assert_eq!(
        after,
        vec![v6_host],
        "{by:?}: the restart offers the address the host has now, on its socket"
    );
    let lost = A.to_string();
    let host_of = |candidate: &String| {
        candidate
            .split_whitespace()
            .nth(4)
            .is_some_and(|address| address == lost)
    };
    assert!(
        !trickled.iter().any(host_of),
        "{by:?}: nothing of the lost address is trickled: {trickled:?}"
    );
    assert!(
        trickled
            .iter()
            .any(|c| c.split_whitespace().nth(4) == Some(v6.to_string().as_str())),
        "{by:?}: the IPv6 candidate is given to the new generation: {trickled:?}"
    );
    Ok(())
}

/// RFC8445-5.1.1.1-1, RFC8445-9-2 and the driver's address selection on an ICE restart the
/// application asks for (the interface monitor off): the restart keeps the candidates of the
/// addresses still present (the default of `with_discard_local_candidates_during_ice_restart`)
/// and does not carry the candidate of an address the host lost into its offer
/// (`RTCPeerConnection::withdraw_local_candidates_of_base`).
#[test]
fn an_application_restart_offers_only_the_addresses_the_host_has_now() -> Result<()> {
    restart_after_losing_an_address(RestartBy::Application)
}

/// RFC8445-5.1.1.4-3: the driver's interface monitor sees an address go, withdraws its
/// candidates and restarts ICE: the restart offer does not carry them.
#[test]
fn the_monitors_restart_offers_only_the_addresses_the_host_has_now() -> Result<()> {
    restart_after_losing_an_address(RestartBy::Monitor)
}

/// With `with_discard_local_candidates_during_ice_restart(true)` the driver gives the restart
/// the candidates of the addresses the host has now, selected again, not of every socket it
/// still holds.
#[test]
fn a_discarding_restart_offers_only_the_addresses_the_host_has_now() -> Result<()> {
    restart_after_losing_an_address(RestartBy::ApplicationDiscarding)
}

/// RFC8445-5.1.1.4-3, RFC8445-9-2, RFC 9429 section 5.3.1, on the answering side: a host with an
/// IPv4 and an IPv6 address answers, loses the IPv4 address, and then answers its peer's ICE
/// restart (the interface monitor off: the answerer learns of the change from the restart).
/// The answer as the application reads it once its gathering is done (what a non-trickle
/// application sends) lists the IPv6 host candidate alone, on the socket it had, and nothing of
/// the lost address is trickled. The engine writes the kept candidates into the answer when it
/// is created; the driver withdraws the lost one when the restart's gathering begins, after the
/// answer is set.
#[test]
fn a_restart_answer_lists_only_the_addresses_the_host_has_now() -> Result<()> {
    let runtime = MockRuntime::new();
    let v6: IpAddr = "2001:db8:1::7".parse()?;
    runtime.net().set_interfaces(vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth1", v6).with_prefix_len(64),
    ]);
    runtime.net().set_preferred_source(A);
    runtime.net().set_preferred_source(v6);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let config = PeerDriverConfig::on_interfaces(AddressSelection::new())
        .with_interface_check_interval(None);
    let mut offerer = Peer::new(shared.clone(), B)?;
    let mut answerer = peer_with(shared, vec![], config)?;
    runtime.run(common::connect_and_exchange(
        &mut offerer,
        &mut answerer,
        STEP,
        10_000,
    ))?;
    let before = offered_hosts(&answerer)?;
    let v6_host = *before
        .iter()
        .find(|h| h.ip() == v6)
        .ok_or_else(|| format!("an IPv6 host candidate first: {before:?}"))?;
    assert!(before.iter().any(|h| h.ip() == A), "{before:?}");

    // The answering host loses its IPv4 address; the offerer restarts ICE.
    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("eth1", v6).with_prefix_len(64)]);
    offerer.collect();
    answerer.collect();
    offerer.outgoing.clear();
    answerer.outgoing.clear();
    offerer.driver.pc_mut().restart_ice();
    let mut trickled: Vec<String> = Vec::new();
    runtime.run(async {
        negotiate(&mut offerer, &mut answerer)?;
        for _ in 0..5 {
            offerer.driver.step(STEP).await?;
            answerer.driver.step(STEP).await?;
            offerer.collect();
            answerer.collect();
            for candidate in std::mem::take(&mut answerer.outgoing) {
                trickled.push(candidate.candidate.clone());
                offerer.driver.pc_mut().add_remote_candidate(candidate)?;
            }
            for candidate in std::mem::take(&mut offerer.outgoing) {
                answerer.driver.pc_mut().add_remote_candidate(candidate)?;
            }
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    let answer = answerer
        .driver
        .pc()
        .local_description()
        .ok_or("the answer")?;
    assert_eq!(
        offered_hosts(&answerer)?,
        vec![v6_host],
        "the restart's answer lists the address the host has now, on its socket\n{}",
        answer.sdp
    );
    assert!(
        !answer.sdp.contains(&format!("c=IN IP4 {A}")),
        "the default destination is not the lost address\n{}",
        answer.sdp
    );
    let lost = A.to_string();
    assert!(
        !trickled
            .iter()
            .any(|c| c.split_whitespace().nth(4) == Some(lost.as_str())),
        "nothing of the lost address is trickled: {trickled:?}"
    );
    Ok(())
}

/// A host with an IPv4 and an IPv6 address whose driver watches its interfaces, the engine's
/// TURN allocation made from the IPv4 address (the server is IPv4), connected to `b`.
fn turn_through_ipv4(runtime: &MockRuntime) -> Result<(Peer, Peer, Arc<Mutex<TurnServer>>)> {
    runtime
        .net()
        .set_default_link(LinkConfig::new().with_delay(Duration::from_millis(15)));
    let v6: IpAddr = "2001:db8:1::7".parse()?;
    runtime.net().set_interfaces(vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth1", v6).with_prefix_len(64),
    ]);
    runtime.net().set_preferred_source(A);
    runtime.net().set_preferred_source(v6);
    let server = turn_server(runtime);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let servers = vec![RTCIceServer {
        urls: vec![format!("turn:{TURN}")],
        username: "u1".to_owned(),
        credential: "p1".to_owned(),
    }];
    let config = PeerDriverConfig::on_interfaces(AddressSelection::new())
        .with_interface_check_interval(Some(Duration::from_millis(500)));
    let mut a = peer_with(shared.clone(), servers, config)?;
    let mut b = Peer::new(shared, B)?;
    let relayed = runtime.run(async {
        negotiate(&mut a, &mut b)?;
        for _ in 0..1000 {
            a.driver.step(STEP).await?;
            a.collect();
            if !candidates_of(&a, "relay").is_empty() {
                return Ok::<_, Box<dyn std::error::Error>>(true);
            }
        }
        Ok(false)
    })?;
    assert!(relayed, "a relayed candidate: {:?}", a.outgoing);
    Ok((a, b, server))
}

/// RFC8656-8-2, RFC8445-5.1.1.4-3: the interface monitor sees the IPv4 address go. The TURN
/// allocation made from it is let go (a Refresh of LIFETIME 0 from its socket, sent once,
/// before the socket closes: libwebrtc's `TurnPort` does the same as the port of a network
/// that went is pruned), and the socket closes at once instead of being kept open for the
/// engine's TURN client: nothing of the address stays behind. Before, the allocation lived on
/// (refreshed from an address the host no longer had) and kept the socket open.
#[test]
fn the_monitor_lets_the_turn_allocation_of_a_lost_address_go() -> Result<()> {
    let runtime = MockRuntime::new();
    let (mut a, _b, server) = turn_through_ipv4(&runtime)?;
    {
        let s = server.lock().unwrap();
        assert_eq!(
            s.allocations.keys().map(|k| k.0.ip()).collect::<Vec<_>>(),
            vec![A],
            "allocated from the IPv4 address"
        );
    }
    let v6: IpAddr = "2001:db8:1::7".parse()?;
    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("eth1", v6).with_prefix_len(64)]);
    let mut changed = false;
    runtime.run(async {
        for _ in 0..300 {
            a.driver.step(STEP).await?;
            if driver_events(&mut a).iter().any(|e| {
                matches!(e, PeerDriverEvent::AddressesChanged { removed, .. } if removed == &vec![A])
            }) {
                changed = true;
            }
            if changed && !local_ips(&a).contains(&A) {
                break;
            }
        }
        // Long enough for a refresh or a retransmission to show.
        for _ in 0..100 {
            a.driver.step(Duration::from_secs(10)).await?;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert!(changed, "the monitor saw the address go");
    let s = server.lock().unwrap();
    let releases: Vec<_> = s
        .requests
        .iter()
        .filter(|r| r.0.ip() == A && r.2 == METHOD_REFRESH && r.4 == Some(Duration::ZERO))
        .collect();
    assert_eq!(releases.len(), 1, "one Refresh of LIFETIME 0 from {A}");
    assert!(
        s.allocations.is_empty(),
        "the server deleted the allocation"
    );
    assert!(
        !s.requests
            .iter()
            .any(|r| r.0.ip() == A && r.2 == METHOD_REFRESH && r.4 != Some(Duration::ZERO)),
        "no refresh keeps it alive"
    );
    assert!(!local_ips(&a).contains(&A), "the socket of {A} is closed");
    assert!(
        !a.driver
            .pc()
            .turn_local_addresses_in_use()
            .iter()
            .any(|l| l.ip() == A)
    );
    Ok(())
}

/// RFC 9429 section 5.7 with RFC8445-5.1.1.4-3: the application restarts ICE and sets its
/// offer after the host lost its IPv4 address (the driver retires that socket and withdraws
/// its candidates as the new generation begins), then rolls the offer back. The rollback
/// restores the session as it was, but not the lost address: its socket stays retired, and
/// closes once the session's pair (on the IPv6 address) is announced again, and the next
/// restart's offer does not carry its candidate. Before, the rollback brought the candidate
/// back and the driver took the socket back into service.
#[test]
fn a_rollback_does_not_bring_back_the_socket_of_a_lost_address() -> Result<()> {
    use rtci::peer_connection::sdp::RTCSessionDescription;
    let runtime = MockRuntime::new();
    let v6: IpAddr = "2001:db8:1::7".parse()?;
    let v6_b: IpAddr = "2001:db8:2::9".parse()?;
    runtime.net().set_interfaces(vec![
        LocalInterface::new("eth0", A),
        LocalInterface::new("eth1", v6).with_prefix_len(64),
    ]);
    runtime.net().set_preferred_source(A);
    runtime.net().set_preferred_source(v6);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let config = PeerDriverConfig::on_interfaces(AddressSelection::new())
        .with_interface_check_interval(None);
    let mut a = peer_with(shared.clone(), vec![], config)?;
    // The peer has an IPv6 address only: the session's pair is on a's IPv6 address.
    let mut b = Peer::new(shared, v6_b)?;
    runtime.run(common::connect_and_exchange(&mut a, &mut b, STEP, 10_000))?;
    assert!(local_ips(&a).contains(&A) && local_ips(&a).contains(&v6));

    runtime
        .net()
        .set_interfaces(vec![LocalInterface::new("eth1", v6).with_prefix_len(64)]);
    a.driver.pc_mut().restart_ice();
    let offer = a.driver.pc_mut().create_offer(None)?;
    let now = a.now();
    a.driver.pc_mut().set_local_description(now, offer)?;
    runtime.run(async {
        for _ in 0..5 {
            a.driver.step(STEP).await?;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    let now = a.now();
    a.driver
        .pc_mut()
        .set_local_description(now, RTCSessionDescription::rollback(None)?)?;
    a.collect();
    a.outgoing.clear();
    runtime.run(async {
        // Past the retired sockets' linger (5 s by default).
        for _ in 0..800 {
            round(&mut a, &mut b, STEP).await?;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    assert!(
        !local_ips(&a).contains(&A),
        "the socket of the lost address stays retired and closes: {:?}",
        local_ips(&a)
    );
    assert!(a.connected(), "the session goes on on the IPv6 address");

    // The next restart does not offer the lost address.
    a.driver.pc_mut().restart_ice();
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        for _ in 0..5 {
            round(&mut a, &mut b, STEP).await?;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })?;
    let offered = offered_hosts(&a)?;
    assert!(
        !offered.iter().any(|h| h.ip() == A),
        "the restart after the rollback does not offer {A}: {offered:?}"
    );
    Ok(())
}
