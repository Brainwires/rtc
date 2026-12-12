//! `PeerDriver`'s mDNS on virtual time: two drivers whose connections publish their host
//! addresses behind `.local` names (draft-ietf-mmusic-mdns-ice-candidates section 3.1), on one
//! `MockRuntime`'s in-memory network. Their mDNS sockets meet on the mock network's multicast
//! group, so the whole path (the driver's mDNS sockets, its socket bookkeeping for `.local`
//! candidates, the engine's resolver) runs on every platform without a multicast route and
//! without a privacy prompt. The real-multicast tests are `tests/mdns.rs`.
#![cfg(feature = "runtime-mock")]

mod common;

use common::{Peer, Result, negotiate, round, run_until};
use rtci::ice::mdns::MulticastDnsMode;
use rtci::mdns::{MDNS_MULTICAST_IPV4, MDNS_PORT, MdnsRateLimit};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::transport::{RTCIceCandidateInit, RTCIceCandidateType};
use rtci_stream_driver::peer::PeerDriverConfig;
use rtci_stream_driver::runtime::mock::LinkConfig;
use rtci_stream_driver::runtime::{MockRuntime, Runtime};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
/// The longest a driver waits in one step.
const STEP: Duration = Duration::from_millis(10);

/// `QueryAndGather` over UDP only: an ICE-TCP pair would connect without the UDP sockets whose
/// bookkeeping this test is about (0.1.0 closed every UDP socket of a `.local` candidate when
/// the signalling state returned to stable, and a TCP pair hid it).
fn publishing() -> SettingEngineBuilder {
    SettingEngineBuilder::new()
        .mdns(|s| s.with_mode(MulticastDnsMode::QueryAndGather))
        .ice(|s| s.with_tcp_candidate_gathering(false))
}

/// Both connections offer only `.local` names; each driver's mDNS socket carries the other's
/// queries and answers, the names resolve, and the connections connect over UDP on the sockets
/// the drivers keep for their `.local` candidates.
#[test]
fn two_publishing_drivers_resolve_each_other_and_connect_on_virtual_time() -> Result<()> {
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_settings(shared.clone(), A, publishing())?;
    let mut b = Peer::with_settings(shared, B, publishing())?;
    let mut up = false;
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        up = run_until(&mut a, &mut b, STEP, 2_000, |a, b| {
            a.connected() && b.connected()
        })
        .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let mdns: Vec<_> = runtime
        .net()
        .log()
        .into_iter()
        .filter(|d| d.to.port() == MDNS_PORT)
        .collect();
    let state = |p: &Peer| {
        format!(
            "{:?}, mDNS sent {} received {}, unsent {}",
            p.driver.pc().connection_state(),
            p.driver.mdns_datagrams_sent(),
            p.driver.mdns_datagrams_received(),
            p.driver.unsent_datagrams()
        )
    };
    assert!(
        up,
        "connected over the resolved .local candidates: a {} / b {}",
        state(&a),
        state(&b)
    );
    assert!(
        mdns.iter().any(|d| d.from.ip() == A) && mdns.iter().any(|d| d.from.ip() == B),
        "each driver's mDNS answers left from the address of their record: {mdns:?}"
    );
    assert_eq!(
        (
            a.driver.local_addresses().len(),
            b.driver.local_addresses().len()
        ),
        (1, 1),
        "each driver still holds the UDP socket of its .local candidate"
    );
    Ok(())
}

/// The first mDNS datagram of a connection goes on the mDNS socket bound for it, which the
/// runtime's reactor has not reported writable yet (tokio: a new socket's readiness is empty
/// until the reactor's next turn), so the send is `Pending`. The driver keeps the datagram
/// and sends it when the socket is ready: not lost, not counted unsent. Here that datagram is
/// a's query for the peer's `.local` name (a resolves, the default `QueryOnly`; b publishes
/// nothing, so a is the only mDNS sender): it leaves within the engine's first-query delay
/// (RFC 6762 section 5.2: 20 to 120 ms), not one second later with the resolver's
/// retransmission, which is when a lost query would have been asked again. Until the name
/// resolves the engine forms no pair with the candidate (draft-ietf-mmusic-mdns-ice-candidates
/// section 3.2.1), so nothing is sent to it in the meantime; the query itself was the one
/// thing that could be lost.
#[test]
fn a_first_mdns_query_its_socket_is_not_ready_for_waits_for_it_and_is_not_lost() -> Result<()> {
    const PEER_NAME: &str = "9b36eaac-bb2e-49bb-bb78-21c41c499900.local";
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::new(shared.clone(), A)?;
    let mut b = Peer::new(shared, B)?;
    let mdns_from_a = |runtime: &MockRuntime| {
        runtime
            .net()
            .log()
            .into_iter()
            .filter(|d| d.to.port() == MDNS_PORT && d.from.ip() == A)
            .collect::<Vec<_>>()
    };
    runtime.run(async {
        negotiate(&mut a, &mut b)?;
        round(&mut a, &mut b, STEP).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert!(
        mdns_from_a(&runtime).is_empty(),
        "no mDNS before a .local candidate"
    );
    assert!(
        !a.driver.mdns_available(false),
        "a's mDNS socket is bound at its first datagram, not before"
    );
    let unsent = a.driver.unsent_datagrams();
    // The IPv4 mDNS socket (bound to 0.0.0.0:5353) is not ready for its first send.
    runtime
        .net()
        .set_send_not_ready(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1);
    let added = a.now();
    a.driver
        .pc_mut()
        .add_remote_candidate(RTCIceCandidateInit {
            candidate: format!("candidate:1 1 udp 2113939711 {PEER_NAME} 50000 typ host"),
            sdp_mid: Some("0".to_owned()),
            sdp_mline_index: Some(0),
            ..Default::default()
        })?;
    let window = Duration::from_millis(900);
    runtime.run(async {
        while a.now() < added + window {
            round(&mut a, &mut b, STEP).await?;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let queries = mdns_from_a(&runtime);
    let first = queries.first().unwrap_or_else(|| {
        panic!(
            "a's first query left within {window:?} of the candidate (a lost one is asked \
             again only after a second): mDNS sent {}, unsent {} (was {unsent})",
            a.driver.mdns_datagrams_sent(),
            a.driver.unsent_datagrams()
        )
    });
    assert!(
        first.at.duration_since(added) < window,
        "the first query left {:?} after the candidate",
        first.at.duration_since(added)
    );
    assert_eq!(
        a.driver.unsent_datagrams(),
        unsent,
        "the query that waited for its socket is not counted unsent"
    );
    assert_eq!(
        a.driver.mdns_datagrams_sent(),
        queries.len() as u64,
        "every mDNS datagram a sent is on the wire, the one that waited included"
    );
    Ok(())
}

/// Both ways blocked between `a` and `b`.
fn cut(runtime: &MockRuntime, a: IpAddr, b: IpAddr) {
    runtime
        .net()
        .set_links(a, b, LinkConfig::new().with_blocked(true));
}

/// Runs `a` and `b` (negotiated) until both are connected and each selected pair's remote
/// candidate is the peer's resolved `.local` one, at most 2000 rounds.
fn resolve_and_connect(runtime: &MockRuntime, a: &mut Peer, b: &mut Peer) -> Result<bool> {
    runtime.run(async {
        negotiate(a, b)?;
        run_until(a, b, STEP, 2_000, |a, b| {
            a.connected()
                && b.connected()
                && a.selected_remote_type() == Some(RTCIceCandidateType::Host)
                && b.selected_remote_type() == Some(RTCIceCandidateType::Host)
        })
        .await
    })
}

/// RFC 6762 section 14: a driver takes part in mDNS on the link of its candidates' addresses,
/// not only on the host's default multicast interface. Here the default interface (10.9.9.9)
/// is on another link than both drivers' addresses: each driver joins the group on its own
/// address's interface and sends there, and the names resolve. (A driver that joined on the
/// default interface only heard nothing from the peer's link.)
#[test]
fn drivers_whose_link_is_not_the_default_multicast_interface_resolve_each_other() -> Result<()> {
    const DEFAULT: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9));
    const A1: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    const B1: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
    let runtime = MockRuntime::new();
    runtime.net().set_default_multicast_interface(DEFAULT);
    cut(&runtime, DEFAULT, A1);
    cut(&runtime, DEFAULT, B1);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_settings(shared.clone(), A1, publishing())?;
    let mut b = Peer::with_settings(shared, B1, publishing())?;
    let up = resolve_and_connect(&runtime, &mut a, &mut b)?;
    assert!(
        up,
        "both resolved the other's name and connected over it: a {:?} {:?}, b {:?} {:?}",
        a.driver.pc().connection_state(),
        a.selected_remote_type(),
        b.driver.pc().connection_state(),
        b.selected_remote_type()
    );
    Ok(())
}

/// RFC 6762 section 14 on a multi-homed host: `a` has an address on the host's default
/// interface (10.0.0.1) and one on the link it shares with `b` (192.168.1.1), and the two
/// links do not reach each other. Each mDNS message about a name leaves from that name's
/// address, on its interface: the answer for `a`'s 192.168.1.1 name reaches `b`, and `b`
/// resolves it. (Sent from the default interface it never arrives, and `b` connects only
/// through a peer-reflexive candidate learnt from `a`'s checks.)
#[test]
fn a_multi_homed_driver_answers_for_each_name_on_the_interface_of_its_address() -> Result<()> {
    const A0: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const A1: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    const B1: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
    let runtime = MockRuntime::new();
    runtime.net().set_default_multicast_interface(A0);
    cut(&runtime, A0, B1);
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_config(
        shared.clone(),
        publishing(),
        PeerDriverConfig::on(vec![A0, A1]),
    )?;
    let mut b = Peer::with_settings(shared, B1, publishing())?;
    let up = resolve_and_connect(&runtime, &mut a, &mut b)?;
    let answers_from_a1 = runtime
        .net()
        .log()
        .iter()
        .filter(|d| d.to.port() == MDNS_PORT && d.from.ip() == A1)
        .count();
    assert!(
        up,
        "b resolved a's name on their shared link: a {:?} {:?}, b {:?} {:?}",
        a.driver.pc().connection_state(),
        a.selected_remote_type(),
        b.driver.pc().connection_state(),
        b.selected_remote_type()
    );
    assert!(
        answers_from_a1 > 0,
        "a's mDNS for its 192.168.1.1 name left from it"
    );
    Ok(())
}

/// With `.local` candidates the driver can tell its sockets apart only by port (the engine
/// signals a name, not the address), so a publishing driver keeps the ports of its sockets
/// unique across its addresses, though each address has its own ports (the mock network gives
/// each address the same first ephemeral port, as two interfaces of a host can).
#[test]
fn a_publishing_driver_gives_each_of_its_sockets_a_port_of_its_own() -> Result<()> {
    const A0: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    const A1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_config(
        shared.clone(),
        publishing(),
        PeerDriverConfig::on(vec![A0, A1]),
    )?;
    let mut b = Peer::with_settings(shared, B, publishing())?;
    let up = resolve_and_connect(&runtime, &mut a, &mut b)?;
    let ports: Vec<u16> = a
        .driver
        .local_addresses()
        .iter()
        .map(|l| l.port())
        .collect();
    assert_eq!(ports.len(), 2, "{ports:?}");
    assert_ne!(ports[0], ports[1], "one port per socket: {ports:?}");
    assert!(up, "connected over the resolved names");
    Ok(())
}

/// RFC 6762 section 11: a response that arrived at the mDNS group is on the link "regardless
/// of source IP address". On a LAN of public addresses the drivers' answers come from public
/// sources; the driver reports that they arrived at the group (the mock reports each
/// datagram's destination as `IP_PKTINFO` would), so the names resolve. (Judged by the scope of
/// the source alone, every answer was refused and nothing resolved.)
#[test]
fn drivers_on_a_lan_of_public_addresses_resolve_each_other() -> Result<()> {
    const A1: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    const B1: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_settings(shared.clone(), A1, publishing())?;
    let mut b = Peer::with_settings(shared, B1, publishing())?;
    let up = resolve_and_connect(&runtime, &mut a, &mut b)?;
    assert!(
        up,
        "resolved over the group from public sources: a {:?} {:?}, b {:?} {:?}",
        a.driver.pc().connection_state(),
        a.selected_remote_type(),
        b.driver.pc().connection_state(),
        b.selected_remote_type()
    );
    Ok(())
}

/// draft-ietf-mmusic-mdns-ice-candidates section 7.1: one rate limit over all mDNS queries and
/// responses. Two connections whose drivers share a small budget (1 at once, then 1 a second)
/// send together no more than it allows over the whole exchange (probes, announcements,
/// queries and answers of both), and still connect: what the budget refused waited, and
/// leaves later at the budget's rate. (On the mock network and clock: it was a test of
/// `tests/mdns.rs` on the host's mDNS group, where it failed whenever the host did not
/// deliver multicast to itself, which says nothing of the budget.)
#[test]
fn two_drivers_send_their_mdns_within_one_shared_budget_on_virtual_time() -> Result<()> {
    const BURST: u32 = 1;
    const PER_SECOND: u32 = 1;
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let limit = MdnsRateLimit::new(BURST, PER_SECOND);
    let config = |ip: IpAddr| PeerDriverConfig::on(vec![ip]).with_mdns_rate_limit(limit.clone());
    let mut a = Peer::with_config(shared.clone(), publishing(), config(A))?;
    let mut b = Peer::with_config(shared, publishing(), config(B))?;
    let start = runtime.now();
    let up = runtime.run(async {
        negotiate(&mut a, &mut b)?;
        let up = run_until(&mut a, &mut b, STEP, 10_000, |a, b| {
            a.connected() && b.connected()
        })
        .await?;
        // The exchange goes on for a while, and what the budget held leaves at its rate.
        run_until(&mut a, &mut b, STEP, 10_000, |a, _| {
            a.now().duration_since(start) >= Duration::from_secs(4)
        })
        .await?;
        Ok::<bool, Box<dyn std::error::Error>>(up)
    })?;
    let elapsed = runtime.now().duration_since(start);
    let sent = a.driver.mdns_datagrams_sent() + b.driver.mdns_datagrams_sent();
    let allowed = u64::from(BURST) + (elapsed.as_secs_f64() * f64::from(PER_SECOND)).ceil() as u64;
    assert!(
        elapsed >= Duration::from_secs(4),
        "the exchange ran {elapsed:?} of virtual time"
    );
    assert!(
        sent <= allowed,
        "{sent} mDNS datagrams in {elapsed:?}: the shared budget allows {allowed}"
    );
    assert!(
        sent > u64::from(BURST),
        "the held mDNS left after the burst: {sent}"
    );
    assert!(
        up,
        "connected, the held mDNS sent as the budget allowed: a {:?} / b {:?}",
        a.driver.pc().connection_state(),
        b.driver.pc().connection_state()
    );
    Ok(())
}

/// What two publishing drivers whose only address is 127.0.0.1 did on the mock network.
struct OnLoopback {
    /// Datagrams sent to the IPv4 mDNS group from 127.0.0.1.
    group_from_loopback: usize,
    /// Whether the IPv4 mDNS socket of each was bound and usable.
    available: (bool, bool),
    /// Both connected over the peer's resolved name.
    up: bool,
}

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Two drivers on 127.0.0.1 configured by `config` (one each), run to a connection over each
/// other's resolved `.local` name (at most 2000 rounds).
fn drivers_on_loopback(config: impl Fn() -> PeerDriverConfig) -> Result<OnLoopback> {
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_config(shared.clone(), publishing(), config())?;
    let mut b = Peer::with_config(shared, publishing(), config())?;
    let up = resolve_and_connect(&runtime, &mut a, &mut b)?;
    let group_from_loopback = runtime
        .net()
        .log()
        .iter()
        .filter(|d| d.to == SocketAddr::from((MDNS_MULTICAST_IPV4, MDNS_PORT)))
        .filter(|d| d.from.ip() == LOOPBACK)
        .count();
    Ok(OnLoopback {
        group_from_loopback,
        available: (
            a.driver.mdns_available(false),
            b.driver.mdns_available(false),
        ),
        up,
    })
}

/// With `PeerDriverConfig::mdns_on_loopback_on_windows` (and on every system other than
/// Windows whatever it says), drivers on loopback announce and answer their names on the IPv4
/// group from 127.0.0.1, resolve each other's and connect: the baseline of the next test, which
/// varies only the setting.
#[test]
fn drivers_asked_for_mdns_on_loopback_send_it_there_and_connect() -> Result<()> {
    let run = drivers_on_loopback(|| {
        PeerDriverConfig::on(vec![LOOPBACK]).with_mdns_on_loopback_on_windows(true)
    })?;
    assert!(
        run.group_from_loopback > 0,
        "mDNS went to the group from 127.0.0.1"
    );
    assert_eq!(run.available, (true, true), "both IPv4 mDNS sockets bound");
    assert!(run.up, "connected over the resolved loopback names");
    Ok(())
}

/// The 0.3.0 default on Windows: a driver sends no mDNS to the IPv4 group from a loopback
/// address and binds no IPv4 mDNS socket for loopback-only addresses, since on Windows that
/// traffic leaves the group's destination-cache route on loopback for the whole host
/// (`peer` module documentation). On other systems the default changes nothing: the same
/// exchange as the test above.
#[test]
fn by_default_drivers_on_loopback_send_no_mdns_there_on_windows_only() -> Result<()> {
    // `PeerDriverConfig::on`'s default, not set here: what is tested is the default itself.
    let run = drivers_on_loopback(|| PeerDriverConfig::on(vec![LOOPBACK]))?;
    if cfg!(windows) {
        assert_eq!(
            run.group_from_loopback, 0,
            "no mDNS to the group from 127.0.0.1"
        );
        assert_eq!(run.available, (false, false), "no IPv4 mDNS socket");
    } else {
        assert!(run.group_from_loopback > 0, "unchanged off Windows");
        assert_eq!(run.available, (true, true));
        assert!(run.up);
    }
    Ok(())
}

/// RFC 6762 section 5.2: a continuous querier's queries "MUST be sent from UDP source port
/// 5353". The engine names 5353 as the flow's local port; the driver's mDNS socket is bound to
/// it, so every datagram the two publishing drivers send to the group (queries, probes and
/// announcements alike) leaves from port 5353.
#[test]
fn every_mdns_datagram_to_the_group_leaves_from_port_5353() -> Result<()> {
    let runtime = MockRuntime::new();
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_settings(shared.clone(), A, publishing())?;
    let mut b = Peer::with_settings(shared, B, publishing())?;
    assert!(
        resolve_and_connect(&runtime, &mut a, &mut b)?,
        "resolved and connected"
    );
    let to_group: Vec<SocketAddr> = runtime
        .net()
        .log()
        .iter()
        .filter(|d| d.to == SocketAddr::new(MDNS_MULTICAST_IPV4.into(), MDNS_PORT))
        .map(|d| d.from)
        .collect();
    assert!(!to_group.is_empty(), "mDNS was sent to the group");
    assert!(
        to_group.iter().all(|from| from.port() == MDNS_PORT),
        "sources: {to_group:?}"
    );
    Ok(())
}

/// An mDNS probe (RFC 6762 section 8.1, sent QM so that the defence is multicast) for `name`
/// that proposes `proposed` as its address: a question of type ANY and, in the Authority
/// section, the A record the prober wants.
fn probe_for(name: &str, proposed: Ipv4Addr) -> Vec<u8> {
    // Header: id 0, a query, one question, one authority record.
    let mut m = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&[0, 255, 0, 1]); // QTYPE ANY, QCLASS IN, QM
    m.extend_from_slice(&[0xc0, 12]); // the question's name
    m.extend_from_slice(&[0, 1, 0, 1]); // TYPE A, CLASS IN
    m.extend_from_slice(&120u32.to_be_bytes());
    m.extend_from_slice(&[0, 4]);
    m.extend_from_slice(&proposed.octets());
    m
}

/// Every datagram waiting in `socket`: its sender and bytes.
fn drain(socket: &dyn rtci_stream_driver::runtime::AsyncUdpSocket) -> Vec<(SocketAddr, Vec<u8>)> {
    use rtci_stream_driver::runtime::RecvMeta;
    let mut out = vec![];
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        let mut buf = [0u8; 1500];
        let mut meta = [RecvMeta::default()];
        let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
        match socket.poll_recv(&mut cx, &mut bufs, &mut meta) {
            std::task::Poll::Ready(Ok(_)) => out.push((meta[0].addr, buf[..meta[0].len].to_vec())),
            _ => return out,
        }
    }
}

/// Whether `datagram` is an mDNS response from `from` with an A record for `address` under
/// `name` (its first label, the name's UUID, and the address are in it).
fn defends(datagram: &(SocketAddr, Vec<u8>), from: IpAddr, address: Ipv4Addr, name: &str) -> bool {
    let (sender, bytes) = datagram;
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    sender.ip() == from
        && bytes.len() > 12
        && bytes[2] & 0x80 != 0
        && contains(name.split('.').next().unwrap_or_default().as_bytes())
        && contains(&address.octets())
}

/// Both drivers stepped for `duration` of the runtime's time (at most 100 000 steps each),
/// keeping `a`'s `.local` names with their candidates' ports. No candidate is carried to the
/// other side: nobody queries for `a`'s names, so the only answers about them are its
/// announcements and its defences.
async fn named_rounds(
    duration: Duration,
    a: &mut Peer,
    b: &mut Peer,
    names: &mut Vec<(String, u16)>,
) -> Result<()> {
    let until = a.now() + duration;
    for _ in 0..100_000 {
        if a.now() >= until {
            break;
        }
        a.driver.step(STEP).await?;
        b.driver.step(STEP).await?;
        a.collect();
        b.collect();
        for candidate in std::mem::take(&mut a.outgoing) {
            let fields: Vec<&str> = candidate.candidate.split_whitespace().collect();
            if let (Some(name), Some(Ok(port))) = (
                fields.get(4).filter(|n| n.ends_with(".local")),
                fields.get(5).map(|p| p.parse::<u16>()),
            ) && !names.iter().any(|(n, _)| n == name)
            {
                names.push(((*name).to_owned(), port));
            }
        }
        b.outgoing.clear();
    }
    Ok(())
}

/// RFC 6762 section 14: "A host SHOULD defend its dot-local host name on all active interfaces
/// on which it is answering Multicast DNS queries." `a` publishes a name for each of its two
/// addresses, on two links that do not reach each other (10.0.0.0/24, the default multicast
/// interface's, and 192.168.1.0/24, shared with `b`). A host on each link probes for the name
/// of `a`'s address there, proposing its own address: `a` hears each probe on its link and
/// defends the name there at once. Nothing of the kind arrives in a quiet stretch before the
/// probes, so what arrives after them is the defence. (A driver that heard only its default
/// interface, or sent the defence by it, leaves the 192.168.1.0/24 name undefended.)
#[test]
fn a_multi_homed_driver_defends_each_name_on_the_link_of_its_address() -> Result<()> {
    use rtci_stream_driver::runtime::{MulticastConfig, Transmit};
    const A0: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const A1: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const B1: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
    const P0: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
    const P1: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 9);
    let runtime = MockRuntime::new();
    runtime.net().set_default_multicast_interface(A0.into());
    for (x, y) in [(A0, B1), (A0, P1), (P0, A1), (P0, B1), (P0, P1)] {
        cut(&runtime, x.into(), y.into());
    }
    let shared: Arc<dyn Runtime> = Arc::new(runtime.clone());
    let mut a = Peer::with_config(
        shared.clone(),
        publishing(),
        PeerDriverConfig::on(vec![A0.into(), A1.into()]),
    )?;
    let mut b = Peer::with_settings(shared.clone(), B1.into(), publishing())?;
    let group = SocketAddr::new(MDNS_MULTICAST_IPV4.into(), MDNS_PORT);
    let prober = |ip: Ipv4Addr| {
        shared.bind_udp_multicast(&MulticastConfig::mdns(
            MDNS_MULTICAST_IPV4.into(),
            vec![ip.into()],
        ))
    };
    let probers = [(prober(P0)?, P0, A0), (prober(P1)?, P1, A1)];
    let mut names: Vec<(String, u16)> = vec![];
    let mut probed: Vec<(Ipv4Addr, String)> = vec![];
    let (quiet, defences) = runtime.run(async {
        negotiate(&mut a, &mut b)?;
        // Gathered, announced, and past the one-second spacing of multicast answers.
        named_rounds(Duration::from_secs(4), &mut a, &mut b, &mut names).await?;
        let locals = a.driver.local_addresses();
        for (socket, _, _) in &probers {
            drain(socket.as_ref());
        }
        named_rounds(Duration::from_millis(300), &mut a, &mut b, &mut names).await?;
        let quiet: Vec<_> = probers.iter().map(|(s, _, _)| drain(s.as_ref())).collect();
        for (socket, ip, address) in &probers {
            // The name of `a`'s candidate on the socket of `address`.
            let Some((name, _)) = names
                .iter()
                .find(|(_, port)| locals.contains(&SocketAddr::new((*address).into(), *port)))
            else {
                continue;
            };
            probed.push((*address, name.clone()));
            let probe = probe_for(name, *ip);
            std::future::poll_fn(|cx| {
                socket.poll_send(
                    cx,
                    &Transmit {
                        destination: group,
                        contents: &probe,
                        traffic_class: 0,
                        segment_size: None,
                        source: Some((*ip).into()),
                    },
                )
            })
            .await?;
        }
        named_rounds(Duration::from_millis(300), &mut a, &mut b, &mut names).await?;
        let defences: Vec<_> = probers.iter().map(|(s, _, _)| drain(s.as_ref())).collect();
        Ok::<_, Box<dyn std::error::Error>>((quiet, defences))
    })?;
    assert_eq!(
        probed
            .iter()
            .map(|(address, _)| *address)
            .collect::<Vec<_>>(),
        vec![A0, A1],
        "a published a name for each address ({names:?} on {:?})",
        a.driver.local_addresses()
    );
    for (((address, name), before), after) in probed.iter().zip(&quiet).zip(&defences) {
        let from = IpAddr::V4(*address);
        assert!(
            !before.iter().any(|d| defends(d, from, *address, name)),
            "{address}: no answer for its name before the probe"
        );
        assert!(
            after.iter().any(|d| defends(d, from, *address, name)),
            "{address}: a defended {name} on its link: {} datagrams there, from {:?}",
            after.len(),
            after.iter().map(|(from, _)| *from).collect::<Vec<_>>()
        );
    }
    Ok(())
}
