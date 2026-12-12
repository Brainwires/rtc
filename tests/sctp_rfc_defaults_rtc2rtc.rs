//! What a peer connection's SCTP association does by default, between two engines in memory on
//! a virtual clock: user message interleaving (RFC 8260, as RFC 8831 sections 6.1 and 6.6 ask),
//! the zero checksum over DTLS (RFC 9653), the 16 KB message limit without interleaving
//! (RFC 8831 section 6.6) and packets sized for the path (RFC 8831 section 5); each against a
//! peer with the feature turned off, with which the association falls back.
//!
//! What goes on the wire under DTLS (I-DATA or DATA chunks, a zero checksum or a CRC32c, the
//! order two channels are served in) is asserted in the SCTP handler's unit tests, which see
//! the SCTP packets; here the two whole stacks are run against each other.

mod dc_common;

use anyhow::Result;
use dc_common::Pair;
use dtls::cipher_suite::{CipherSuite, CipherSuiteId, cipher_suite_for_id};
use dtls::record_layer::record_layer_header::RECORD_LAYER_HEADER_SIZE;
use rtci::Error;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::transport::RTCSctpTransportState;
use rtci::sansio::Protocol;
use rtci::statistics::StatsSelector;

const OFFERER: &str = "127.0.0.1:50010";
const ANSWERER: &str = "127.0.0.1:50011";

/// A pair built from the two setting engines, connected over one channel the offerer opened.
/// Returns the pair and the channel's handle on the offerer and on the answerer.
fn connected(
    offerer: SettingEngineBuilder,
    answerer: SettingEngineBuilder,
) -> Result<(
    Pair,
    rtci::data_channel::RTCDataChannelId,
    rtci::data_channel::RTCDataChannelId,
)> {
    connected_at(OFFERER, offerer, ANSWERER, answerer)
}

fn connected_at(
    offerer_addr: &str,
    offerer: SettingEngineBuilder,
    answerer_addr: &str,
    answerer: SettingEngineBuilder,
) -> Result<(
    Pair,
    rtci::data_channel::RTCDataChannelId,
    rtci::data_channel::RTCDataChannelId,
)> {
    let mut pair = Pair::with_setting_engines(offerer_addr, offerer, answerer_addr, answerer)?;
    let local = pair.open_channel("data")?;
    let remote = *pair
        .answerer
        .opened()
        .last()
        .expect("the answerer's channel");
    for peer in [&pair.offerer, &pair.answerer] {
        assert_eq!(
            peer.pc.sctp().expect("SCTP").state(),
            RTCSctpTransportState::Connected
        );
    }
    Ok((pair, local, remote))
}

/// The engine's defaults but path MTU discovery, which is off: these tests look at the initial
/// packet size of RFC 8831 section 5, which discovery would grow on the in-memory network
/// (it carries datagrams of any size). The `path_mtu_discovery_*` tests have it on.
fn default() -> SettingEngineBuilder {
    SettingEngineBuilder::new().sctp(|s| s.with_path_mtu_discovery(None))
}

/// `maxMessageSize` of both peers.
fn max_message_sizes(pair: &Pair) -> (Option<u32>, Option<u32>) {
    (
        pair.offerer.pc.sctp().expect("SCTP").max_message_size(),
        pair.answerer.pc.sctp().expect("SCTP").max_message_size(),
    )
}

/// RFC 8831 section 6.6: "As long as message interleaving is not supported, the sender SHOULD
/// limit the maximum message size to 16 KB". Two engines interleave by default, so the limit
/// between them is the peer's `max-message-size` (64 KiB here) and a message of that size
/// crosses in both directions.
#[test]
fn two_engines_interleave_and_send_messages_up_to_the_negotiated_size() -> Result<()> {
    let (mut pair, local, remote) = connected(default(), default())?;
    assert_eq!(max_message_sizes(&pair), (Some(65536), Some(65536)));
    assert!(pair.deliver(false, local, &vec![1u8; 65536])?);
    assert!(pair.deliver(true, remote, &vec![2u8; 65536])?);
    assert!(pair.deliver(false, local, b"small")?);
    Ok(())
}

/// The same against a peer that does not announce interleaving, whichever side it is: the
/// association is established all the same and uses DATA chunks, `maxMessageSize` is 16384 on
/// both sides (neither interleaves on this association), a message of that size crosses in
/// both directions and a larger one is refused when it is sent.
#[test]
fn without_interleaving_the_association_falls_back_and_messages_are_held_to_16_kb() -> Result<()> {
    let off = || default().sctp(|s| s.with_message_interleaving(false));
    for (offerer, answerer) in [(default(), off()), (off(), default()), (off(), off())] {
        let (mut pair, local, remote) = connected(offerer, answerer)?;
        assert_eq!(max_message_sizes(&pair), (Some(16384), Some(16384)));
        assert!(pair.deliver(false, local, &vec![1u8; 16384])?);
        assert!(pair.deliver(true, remote, &vec![2u8; 16384])?);

        let now = pair.now;
        for (peer, channel) in [(&mut pair.offerer, local), (&mut pair.answerer, remote)] {
            let refused = peer
                .pc
                .data_channel(channel)
                .expect("the channel")
                .send(now, bytes::BytesMut::from(&vec![3u8; 16385][..]));
            assert!(matches!(
                refused,
                Err(Error::ErrMessageTooLargeWithoutInterleaving {
                    size: 16385,
                    limit: 16384
                })
            ));
        }
        assert!(
            pair.deliver(false, local, b"after the refusal")?,
            "a refused message leaves the channel usable"
        );
    }
    Ok(())
}

/// The 16 KB limit is the one of an association without interleaving, and only of that: with
/// I-DATA negotiated (both peers announce it) `maxMessageSize` is the peer's
/// `max-message-size` and a message over 16 KB is sent, whichever peer sends it; when either
/// peer does not announce it, `maxMessageSize` is 16384 on both sides and `send` refuses a
/// larger message with an error that names the limit and the setting that lifts it.
#[test]
fn the_16_kb_limit_applies_only_when_i_data_was_not_negotiated() -> Result<()> {
    let off = || default().sctp(|s| s.with_message_interleaving(false));
    let cases = [
        (default(), default(), true),
        (default(), off(), false),
        (off(), default(), false),
        (off(), off(), false),
    ];
    for (offerer, answerer, interleaved) in cases {
        let (mut pair, local, remote) = connected(offerer, answerer)?;
        let expected = if interleaved { 65536 } else { 16384 };
        assert_eq!(
            max_message_sizes(&pair),
            (Some(expected), Some(expected)),
            "interleaved: {interleaved}"
        );
        let over = vec![4u8; 16385];
        if interleaved {
            assert!(pair.deliver(false, local, &over)?);
            assert!(pair.deliver(true, remote, &over)?);
            continue;
        }
        let now = pair.now;
        for (peer, channel) in [(&mut pair.offerer, local), (&mut pair.answerer, remote)] {
            let refused = peer
                .pc
                .data_channel(channel)
                .expect("the channel")
                .send(now, bytes::BytesMut::from(&over[..]))
                .expect_err("over 16 KB without interleaving");
            let text = refused.to_string();
            assert!(
                text.contains("16384")
                    && text.contains(
                        "SctpSettings::with_message_size_limit_without_interleaving(false)",
                    ),
                "the error names the limit and the setting: {text}"
            );
        }
    }
    Ok(())
}

/// What browsers do is a setting: with the limit lifted on the sending side, a message over
/// 16 KB goes to a peer that does not interleave, up to that peer's `max-message-size`.
#[test]
fn the_16_kb_limit_can_be_lifted_for_a_peer_that_does_not_interleave() -> Result<()> {
    let (mut pair, local, remote) = connected(
        default().sctp(|s| s.with_message_size_limit_without_interleaving(false)),
        default().sctp(|s| s.with_message_interleaving(false)),
    )?;
    assert_eq!(
        max_message_sizes(&pair),
        (Some(65536), Some(16384)),
        "the offerer lifted its limit; the answerer keeps the default"
    );
    assert!(pair.deliver(false, local, &vec![1u8; 65536])?);
    assert!(pair.deliver(true, remote, &vec![2u8; 16384])?);
    Ok(())
}

/// RFC 9653 section 5.2: the zero checksum is used only towards a peer that announced it
/// accepts one. Against a peer that does not announce it, whichever side it is, the
/// association is established and data crosses in both directions; a packet with a zero
/// checksum would be dropped by that peer, and one without a CRC32c from it would be dropped
/// here, so nothing would arrive if either side got it wrong.
#[test]
fn a_peer_that_does_not_accept_a_zero_checksum_gets_a_crc32c() -> Result<()> {
    let off = || default().sctp(|s| s.with_zero_checksum(false));
    for (offerer, answerer) in [(default(), off()), (off(), default()), (off(), off())] {
        let (mut pair, local, remote) = connected(offerer, answerer)?;
        assert!(pair.deliver(false, local, &vec![1u8; 40_000])?);
        assert!(pair.deliver(true, remote, &vec![2u8; 40_000])?);
    }
    Ok(())
}

/// The scheduler is this side's own affair (RFC 8260 section 3: each sender chooses): a peer
/// that sends first come, first served and one that sends by weighted fair queueing exchange
/// data on several channels of different priority, every message arriving on its channel in
/// the order it was sent.
#[test]
fn channels_of_different_priority_deliver_in_order_under_either_scheduler() -> Result<()> {
    use rtci::data_channel::RTCDataChannelInit;

    for weighted in [true, false] {
        // 40 messages of 2000 bytes queued at once on each channel: within the W3C
        // [[MaxBufferSize]] between two default peers (the 16 MiB send buffer).
        let (mut pair, _, _) = connected(
            default().sctp(|s| s.with_weighted_fair_queueing(weighted)),
            default(),
        )?;
        let mut channels = vec![];
        for (label, priority) in [("low", 128u16), ("high", 1024u16)] {
            let before = pair.answerer.opened().len();
            let id = pair
                .offerer
                .pc
                .create_data_channel(
                    label,
                    Some(RTCDataChannelInit {
                        priority,
                        ..Default::default()
                    }),
                )?
                .id();
            assert!(pair.run_until(
                |p| p.offerer.opened().contains(&id) && p.answerer.opened().len() > before
            )?);
            channels.push((id, *pair.answerer.opened().last().expect("opened")));
        }
        let now = pair.now;
        let before = pair.answerer.received.len();
        for n in 0..40u8 {
            for (local, _) in &channels {
                pair.offerer
                    .pc
                    .data_channel(*local)
                    .expect("the channel")
                    .send(now, bytes::BytesMut::from(&vec![n; 2000][..]))?;
            }
        }
        assert!(pair.run_until(|p| p.answerer.received.len() == before + 80)?);
        for (_, remote) in &channels {
            let order: Vec<u8> = pair.answerer.received[before..]
                .iter()
                .filter(|(id, _, _)| id == remote)
                .map(|(_, _, data)| data[0])
                .collect();
            assert_eq!(order, (0..40u8).collect::<Vec<_>>(), "weighted: {weighted}");
        }
    }
    Ok(())
}

/// A setting engine to build a peer from.
type Settings = fn() -> SettingEngineBuilder;

/// The DTLS versions the tests run under: the default, with which two engines negotiate
/// DTLS 1.3, and a cipher suite list without the TLS 1.3 suites, which gives DTLS 1.2.
fn dtls_versions() -> [(&'static str, Settings); 2] {
    [
        ("DTLS 1.3", default),
        ("DTLS 1.2", || {
            default().dtls(|s| {
                s.with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256])
            })
        }),
    ]
}

/// What each DTLS record the offerer sends adds to its content, from the version and cipher
/// suite the connection reports in its statistics (`tlsVersion`, `dtlsCipher`): the record
/// header of that version and what `rtci-dtls` says the suite adds to a record
/// (`CipherSuite::record_expansion`). Neither side asks for a connection id.
fn negotiated_record_overhead(pair: &mut Pair) -> usize {
    let now = pair.now;
    let stats = pair.offerer.pc.get_stats(now, StatsSelector::None);
    let transport = stats.transport().expect("a transport");
    let header = match transport.tls_version.as_str() {
        // RFC 9147 section 4: the unified header with a 16-bit sequence number and the
        // length, and no connection id: 1 + 2 + 2 bytes.
        "FEFC" => 5,
        // RFC 6347 section 4.1.
        "FEFD" => RECORD_LAYER_HEADER_SIZE,
        other => panic!("tlsVersion {other}"),
    };
    let suite = (0..=u16::MAX)
        .map(CipherSuiteId::from)
        .find(|id| id.to_string() == transport.dtls_cipher)
        .unwrap_or_else(|| panic!("dtlsCipher {}", transport.dtls_cipher));
    let suite: Box<dyn CipherSuite> = cipher_suite_for_id(suite).expect("a suite rtci-dtls has");
    header + suite.record_expansion()
}

/// The largest datagram that carries a full SCTP packet on a path whose UDP payload is at
/// most `limit` bytes, under DTLS records that add `overhead` bytes: the largest SCTP packet
/// (a multiple of four bytes long) that fits, in its record.
fn full_datagram(limit: usize, overhead: usize) -> usize {
    let packet = limit - overhead;
    packet - packet % 4 + overhead
}

/// RFC 8831 section 5: "The initial Path MTU at the IP layer SHOULD NOT exceed 1200 bytes for
/// IPv4 and 1280 bytes for IPv6." The association takes its packet size from the selected
/// candidate pair and the DTLS association's record overhead (RFC 8261 section 5), so a full
/// packet of a large message, in its DTLS record, is a UDP payload that fills what
/// 1200 - 20 - 8 bytes leave over IPv4, and 1280 - 40 - 8 over IPv6, to within the three
/// bytes an SCTP packet (a multiple of four bytes long) may fall short, under DTLS 1.3 and
/// DTLS 1.2 alike. It used to be 1191 + 37 = 1228 bytes on either, which is an IPv4 packet of
/// 1256; with the DTLS 1.2 record header counted for DTLS 1.3 records it was 8 bytes short.
#[test]
fn full_packets_fill_the_initial_path_mtu_of_the_address_family_and_no_more() -> Result<()> {
    for (dtls, settings) in dtls_versions() {
        for (family, offerer, answerer, path_mtu, ip_header) in [
            ("IPv4", "127.0.0.1:50010", "127.0.0.1:50011", 1200, 20),
            ("IPv6", "[fd00::1]:50010", "[fd00::2]:50011", 1280, 40),
        ] {
            let (mut pair, local, remote) =
                connected_at(offerer, settings(), answerer, settings())?;
            let overhead = negotiated_record_overhead(&mut pair);
            let largest = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
            let limit = path_mtu - ip_header - 8;
            assert_eq!(
                largest,
                full_datagram(limit, overhead),
                "{dtls}, {family}: records of {overhead} bytes of overhead, a limit of {limit}"
            );
        }
    }
    Ok(())
}

/// The largest datagram either peer writes while a 64 KiB message crosses in each direction
/// of the connected `pair`.
fn largest_datagram_of_a_large_message(
    pair: &mut Pair,
    local: rtci::data_channel::RTCDataChannelId,
    remote: rtci::data_channel::RTCDataChannelId,
) -> Result<usize> {
    pair.offerer.written_sizes.clear();
    pair.answerer.written_sizes.clear();
    assert!(pair.deliver(false, local, &vec![1u8; 65536])?);
    assert!(pair.deliver(true, remote, &vec![2u8; 65536])?);
    Ok(pair
        .offerer
        .written_sizes
        .iter()
        .chain(&pair.answerer.written_sizes)
        .copied()
        .max()
        .unwrap_or(0))
}

/// The address families the datagrams `peer` wrote since its record was last cleared went
/// to: (to an IPv4 address, to an IPv6 address).
fn families_written_to(peer: &dc_common::Peer) -> (bool, bool) {
    (
        peer.written_to.iter().any(|to| to.is_ipv4()),
        peer.written_to.iter().any(|to| to.is_ipv6()),
    )
}

/// RFC 8831 section 5: "The ICE/UDP layer can handle IP address changes during a session
/// without needing interaction with the DTLS and SCTP layers. However, SCTP SHOULD be notified
/// when an address change has happened. In this case, SCTP SHOULD retest the Path MTU and
/// reset the congestion state to the initial state." Two connected peers move from IPv4 to
/// IPv6 addresses by an ICE restart that discards the old local candidates, so the new
/// generation has IPv6 candidates only and the pair it selects is an IPv6 pair. The
/// association, which goes on with its channel open, learns of the new selected pair and
/// sends packets of the size that fits it (an IPv6 packet of 1280 bytes, where it was an
/// IPv4 packet of 1200: RFC 9260 section 7.2 counts congestion control in packets of the
/// path's PMTU, and RFC 8261 section 5 has the SCTP packet fit the DTLS record the path
/// carries). Nothing used to tell SCTP of a new pair.
///
/// RFC 8841 section 12.2: "the SCTP association MUST NOT be affected by such a change in the
/// candidate pair. The DTLS and SCTP handshakes MUST NOT be repeated": no DTLS handshake
/// record leaves either peer after the move, and the channel opened before it is the only one
/// and stays open.
#[test]
fn a_move_to_another_candidate_pair_reaches_sctp() -> Result<()> {
    let settings = || default().ice(|s| s.with_discard_local_candidates_during_ice_restart(true));
    let (mut pair, local, remote) =
        connected_at("127.0.0.1:50010", settings(), "127.0.0.1:50011", settings())?;
    pair.offerer.written_to.clear();
    pair.answerer.written_to.clear();
    let overhead = negotiated_record_overhead(&mut pair);
    let over_ipv4 = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
    assert_eq!(
        over_ipv4,
        full_datagram(1200 - 20 - 8, overhead),
        "over IPv4"
    );
    assert_eq!(families_written_to(&pair.offerer), (true, false));

    pair.offerer.written_first_bytes.clear();
    pair.answerer.written_first_bytes.clear();
    pair.offerer.move_to("[fd00::1]:50010".parse()?);
    pair.answerer.move_to("[fd00::2]:50011".parse()?);
    pair.offerer.pc.restart_ice();
    pair.negotiate()?;
    pair.trickle()?;
    // The restart selects the IPv6 pair; until then the session goes on over the old one.
    let mut over_ipv6 = 0;
    for _ in 0..20 {
        pair.run_for(std::time::Duration::from_millis(500))?;
        pair.offerer.written_to.clear();
        pair.answerer.written_to.clear();
        over_ipv6 = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
        if families_written_to(&pair.offerer) == (false, true)
            && families_written_to(&pair.answerer) == (false, true)
        {
            break;
        }
    }
    for peer in [&pair.offerer, &pair.answerer] {
        assert_eq!(
            families_written_to(peer),
            (false, true),
            "the restart moved the session to the IPv6 pair"
        );
    }
    assert_eq!(
        over_ipv6,
        full_datagram(1280 - 40 - 8, overhead),
        "over IPv6"
    );
    for peer in [&pair.offerer, &pair.answerer] {
        assert_eq!(
            peer.pc.sctp().expect("SCTP").state(),
            RTCSctpTransportState::Connected
        );
        assert!(peer.connected());
    }
    // RFC 7983 section 7: a DTLS handshake record has content type 22.
    for peer in [&pair.offerer, &pair.answerer] {
        assert!(
            !peer.written_first_bytes.contains(&22),
            "no DTLS handshake after the move"
        );
        assert_eq!(peer.opened().len(), 1, "no channel opened again");
    }
    let closed = |peer: &dc_common::Peer| {
        peer.events.iter().any(|event| {
            matches!(
                event,
                rtci::peer_connection::event::RTCDataChannelEvent::OnClose(_)
                    | rtci::peer_connection::event::RTCDataChannelEvent::OnError(_)
            )
        })
    };
    assert!(
        !closed(&pair.offerer) && !closed(&pair.answerer),
        "the channel stayed open: {:?} / {:?}",
        pair.offerer.events,
        pair.answerer.events
    );
    Ok(())
}

/// An SCTP packet budget the application sets is used as it is, on any path and under either
/// DTLS version: 900 bytes of SCTP and the record around them.
#[test]
fn a_configured_sctp_mtu_takes_the_place_of_the_paths() -> Result<()> {
    for (dtls, settings) in dtls_versions() {
        let (mut pair, local, _) = connected(settings().sctp(|s| s.with_mtu(900)), settings())?;
        let overhead = negotiated_record_overhead(&mut pair);
        pair.offerer.written_sizes.clear();
        assert!(pair.deliver(false, local, &vec![1u8; 65536])?);
        assert_eq!(
            pair.offerer.written_sizes.iter().copied().max(),
            Some(900 + overhead),
            "{dtls}"
        );
    }
    Ok(())
}

/// The engine's defaults, path MTU discovery included, under DTLS 1.3 and DTLS 1.2.
fn with_discovery() -> [(&'static str, Settings); 2] {
    [
        ("DTLS 1.3", SettingEngineBuilder::new),
        ("DTLS 1.2", || {
            SettingEngineBuilder::new().dtls(|s| {
                s.with_cipher_suites(vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256])
            })
        }),
    ]
}

/// RFC 8261 section 4 and RFC 8831 section 5: SCTP over DTLS discovers the path MTU without
/// ICMP, by RFC 8899 section 6.2.3 (HEARTBEAT and PAD probes whose size counts the DTLS
/// record). On a path that carries UDP payloads up to 1400 bytes the association's packets,
/// which start at what a 1200-byte IPv4 packet leaves, grow until their datagrams nearly fill
/// 1400 bytes, and never pass it. When the path shrinks to 1250 bytes, the data sent at the
/// larger size is lost, the association falls back to the initial size and every message
/// arrives (small messages, which retransmissions bundle anew); the next search settles under
/// 1250.
#[test]
fn path_mtu_discovery_grows_the_packets_to_the_path_and_back_when_it_shrinks() -> Result<()> {
    for (dtls, settings) in with_discovery() {
        // The path carries 1400 bytes from the start: a message fragmented for a larger
        // PLPMTU before the path narrowed would keep its fragments (RFC 9260 6.9).
        let mut pair = Pair::with_setting_engines(OFFERER, settings(), ANSWERER, settings())?;
        for peer in [&mut pair.offerer, &mut pair.answerer] {
            peer.max_datagram = Some(1400);
        }
        let local = pair.open_channel("data")?;
        let remote = *pair
            .answerer
            .opened()
            .last()
            .expect("the answerer's channel");
        let overhead = negotiated_record_overhead(&mut pair);
        // The search: confirmations take a round trip, each lost probe a 16-second timer.
        pair.run_for(std::time::Duration::from_secs(200))?;
        let largest = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
        assert!(
            largest <= 1400 && largest > 1400 - 64,
            "{dtls}: {largest}-byte datagrams on a path of 1400 (record overhead {overhead})"
        );
        assert!(largest > full_datagram(1200 - 20 - 8, overhead), "{dtls}");

        // The path shrinks.
        for peer in [&mut pair.offerer, &mut pair.answerer] {
            peer.max_datagram = Some(1250);
        }
        let before = pair.answerer.received.len();
        let now = pair.now;
        let mut channel = pair.offerer.pc.data_channel(local).expect("the channel");
        for i in 0..200u8 {
            channel.send(now, bytes::BytesMut::from(&[i; 200][..]))?;
        }
        assert!(
            pair.run_until(|p| p.answerer.received.len() >= before + 200)?,
            "{dtls}: {} of 200 messages after the path shrank",
            pair.answerer.received.len() - before
        );
        pair.run_for(std::time::Duration::from_secs(200))?;
        pair.offerer.written_sizes.clear();
        pair.answerer.written_sizes.clear();
        assert!(pair.deliver(false, local, &vec![3u8; 65536])?, "{dtls}");
        let largest = pair
            .offerer
            .written_sizes
            .iter()
            .copied()
            .max()
            .unwrap_or(0);
        assert!(largest <= 1250 && largest > 1250 - 64, "{dtls}: {largest}");
        assert_eq!(
            pair.offerer.pc.sctp().expect("SCTP").state(),
            RTCSctpTransportState::Connected,
            "{dtls}"
        );
    }
    Ok(())
}

/// RFC 6347 4.1.1.1 / RFC 9147 section 4.4: "If there is a transport protocol indication
/// that the PMTU was exceeded [...], then the DTLS record layer MUST inform the upper layer
/// protocol of the error." Discovery has grown the offerer's packets to the 1400-byte path;
/// the path shrinks to 1250 and the driver reports an ICMP Packet Too Big quoting one of the
/// large datagrams, with an MTU of 1278 (1250 + IPv4 and UDP headers). The application gets
/// `OnPathMtuExceeded` (the reported path MTU, the 1250-byte datagram it carries and the
/// largest write that fits: 1250 less the negotiated record overhead), and SCTP, told because
/// the quote matched a datagram sent, goes back to BASE_PLPMTU at once (RFC 8899 section 4.6.2): the next large message is sent in
/// packets that cross the path (at most the one probe for MAX_PLPMTU is larger), not lost
/// until a black hole is detected. Reports the texts say to ignore are ignored: an MTU below
/// IPv4's 576 (RFC 9147 section 4.4) and a quote of nothing sent (RFC 8899 section 4.6.1).
#[test]
fn a_datagram_too_big_report_reaches_sctp_and_the_application() -> Result<()> {
    for (dtls, settings) in with_discovery() {
        let mut pair = Pair::with_setting_engines(OFFERER, settings(), ANSWERER, settings())?;
        for peer in [&mut pair.offerer, &mut pair.answerer] {
            peer.max_datagram = Some(1400);
        }
        let local = pair.open_channel("data")?;
        let remote = *pair
            .answerer
            .opened()
            .last()
            .expect("the answerer's channel");
        pair.run_for(std::time::Duration::from_secs(200))?;
        let largest = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
        assert!(
            largest > 1300,
            "{dtls}: precondition: discovery grew the packets past 1250: {largest}"
        );
        pair.offerer.keep_written = true;
        assert!(pair.deliver(false, local, &vec![1u8; 65536])?, "{dtls}");
        pair.offerer.keep_written = false;
        let too_big = pair
            .offerer
            .kept
            .iter()
            .rev()
            .find(|datagram| datagram.message.len() > 1250)
            .map(|datagram| (datagram.transport, datagram.message[..48].to_vec()))
            .expect("a datagram larger than 1250");
        let overhead = negotiated_record_overhead(&mut pair);
        // The path shrinks.
        pair.answerer.max_datagram = Some(1250);
        let now = pair.now;
        let (transport, quote) = too_big;
        assert!(
            !pair
                .offerer
                .pc
                .handle_datagram_too_big(now, transport, Some(575), Some(&quote)),
            "{dtls}: below IPv4's minimum"
        );
        assert!(
            !pair
                .offerer
                .pc
                .handle_datagram_too_big(now, transport, Some(1278), Some(&[0x17; 48])),
            "{dtls}: a quote of nothing sent"
        );
        pair.offerer.other_events.clear();
        assert!(
            pair.offerer
                .pc
                .handle_datagram_too_big(now, transport, Some(1278), Some(&quote)),
            "{dtls}: the report is taken"
        );
        // The event comes out at the next turn.
        pair.run_for(std::time::Duration::from_millis(1))?;
        let event = pair
            .offerer
            .other_events
            .iter()
            .find_map(|event| match event {
                RTCPeerConnectionEvent::OnPathMtuExceeded {
                    path_mtu,
                    max_datagram,
                    max_write,
                    validated,
                    ..
                } => Some((*path_mtu, *max_datagram, *max_write, *validated)),
                _ => None,
            });
        assert_eq!(
            event,
            Some((1278, 1250, Some(1250 - overhead), true)),
            "{dtls}: the application is told"
        );
        pair.offerer.written_sizes.clear();
        assert!(
            pair.deliver(false, local, &vec![4u8; 65536])?,
            "{dtls}: the message after the report arrives"
        );
        let over = pair
            .offerer
            .written_sizes
            .iter()
            .filter(|&&size| size > 1250)
            .count();
        assert!(
            over <= 1,
            "{dtls}: {over} datagrams larger than the path after the report"
        );
        assert_eq!(
            pair.offerer.pc.sctp().expect("SCTP").state(),
            RTCSctpTransportState::Connected,
            "{dtls}"
        );
    }
    Ok(())
}

/// With discovery off (`with_sctp_path_mtu_discovery(None)`) the packets keep the initial
/// size of RFC 8831 section 5 however long the connection runs, on a path that would carry
/// more.
#[test]
fn path_mtu_discovery_can_be_turned_off() -> Result<()> {
    let (mut pair, local, remote) = connected_at(OFFERER, default(), ANSWERER, default())?;
    let overhead = negotiated_record_overhead(&mut pair);
    pair.run_for(std::time::Duration::from_secs(200))?;
    let largest = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
    assert_eq!(largest, full_datagram(1200 - 20 - 8, overhead));
    Ok(())
}

/// RFC 9260 section 6.9: "Once a user message is fragmented, it cannot be re-fragmented.
/// Instead, if the PMTU has been reduced, then IP fragmentation MUST be used." Path MTU
/// discovery has grown the packets to a 1400-byte path; a 65 536-byte message is cut into
/// fragments of that size and its first datagrams are lost; then the path shrinks to 1250
/// bytes and the driver reports it. The path fragments a datagram sent with DF clear and
/// drops one sent with DF set, as IPv4 routers do. The older fragments, which SCTP sends as
/// they are, leave with DF clear (`dont_fragment` false), reach the peer by IP fragmentation,
/// and the message arrives whole (with DF set they would be lost on every retransmission);
/// every DTLS datagram within the new size goes with DF set (so do the probes above it), and a
/// message written after the report is cut to the new size.
#[test]
fn fragments_made_before_a_reduction_leave_without_df_and_new_ones_with_it() -> Result<()> {
    for (dtls, settings) in with_discovery() {
        let mut pair = Pair::with_setting_engines(OFFERER, settings(), ANSWERER, settings())?;
        for peer in [&mut pair.offerer, &mut pair.answerer] {
            peer.max_datagram = Some(1400);
            peer.ip_fragmentation = true;
        }
        let local = pair.open_channel("data")?;
        let remote = *pair
            .answerer
            .opened()
            .last()
            .expect("the answerer's channel");
        pair.run_for(std::time::Duration::from_secs(200))?;
        let largest = largest_datagram_of_a_large_message(&mut pair, local, remote)?;
        assert!(largest > 1300, "{dtls}: precondition: {largest}");
        pair.offerer.keep_written = true;
        assert!(pair.deliver(false, local, &vec![1u8; 65536])?, "{dtls}");
        pair.offerer.keep_written = false;
        let (transport, quote, quote_from_len) = pair
            .offerer
            .kept
            .iter()
            .rev()
            .find(|datagram| datagram.message.len() > 1250)
            .map(|datagram| {
                (
                    datagram.transport,
                    datagram.message[..48].to_vec(),
                    datagram.message.len(),
                )
            })
            .expect("a datagram larger than 1250");

        // The message is cut at the large size; what leaves of it at once is lost.
        let now = pair.now;
        let before = pair.answerer.received.len();
        // The largest message the peer takes (a=max-message-size 65536, RFC 8841 6.1).
        let message = vec![2u8; 65_536];
        pair.offerer
            .pc
            .data_channel(local)
            .expect("the channel")
            .send(now, bytes::BytesMut::from(&message[..]))?;
        let mut lost_sizes = vec![];
        while let Some(datagram) = pair.offerer.pc.poll_write() {
            lost_sizes.push(datagram.message.len());
        }
        assert!(!lost_sizes.is_empty(), "{dtls}: some of it left");

        // The path shrinks, and the driver says so.
        pair.answerer.max_datagram = Some(1250);
        assert!(
            pair.offerer
                .pc
                .handle_datagram_too_big(now, transport, Some(1278), Some(&quote)),
            "{dtls}: the report is taken"
        );
        // Where each of the offerer's records of written datagrams stands now. They are not
        // the same length: `largest_datagram_of_a_large_message` clears `written_sizes` alone,
        // so one index into all three would pair a datagram's size with another's DF bit.
        let mark = |pair: &Pair| {
            (
                pair.offerer.written_sizes.len(),
                pair.offerer.written_dont_fragment.len(),
                pair.offerer.written_first_bytes.len(),
            )
        };
        let from = mark(&pair);
        assert!(
            pair.run_until(|p| p.answerer.received.len() > before)?,
            "{dtls}: the message cut before the reduction did not arrive"
        );
        assert_eq!(
            pair.answerer.received.last().map(|(_, _, data)| data.len()),
            Some(message.len()),
            "{dtls}"
        );
        let written = |pair: &Pair, (sizes, df, first): (usize, usize, usize)| {
            pair.offerer.written_sizes[sizes..]
                .iter()
                .zip(&pair.offerer.written_dont_fragment[df..])
                .zip(&pair.offerer.written_first_bytes[first..])
                .map(|((size, df), first)| (*size, *df, *first))
                .filter(|(_, _, first)| (20..=63).contains(first))
                .collect::<Vec<(usize, bool, u8)>>()
        };
        let after_report = written(&pair, from);
        let larger: Vec<_> = after_report
            .iter()
            .filter(|(size, ..)| *size > 1250)
            .collect();
        assert!(
            !larger.is_empty(),
            "{dtls}: the older fragments are sent as they are"
        );
        let clear: Vec<_> = after_report.iter().filter(|(_, df, _)| !df).collect();
        let reports: Vec<String> = pair
            .offerer
            .other_events
            .iter()
            .filter(|event| matches!(event, RTCPeerConnectionEvent::OnPathMtuExceeded { .. }))
            .map(|event| format!("{event:?}"))
            .collect();
        assert!(
            larger.iter().any(|(_, df, _)| !df),
            "{dtls}: no older fragment left with DF clear: {} larger than 1250 ({:?}), \
             DF clear at any size: {clear:?}; lost before the report: {lost_sizes:?}; \
             quoted datagram {} bytes; reports {reports:?}",
            larger.len(),
            larger
                .iter()
                .map(|(size, ..)| *size)
                .collect::<std::collections::BTreeSet<_>>(),
            quote_from_len
        );
        assert!(
            after_report
                .iter()
                .filter(|(size, ..)| *size <= 1250)
                .all(|(_, df, _)| *df),
            "{dtls}: a datagram within the new size left without DF"
        );

        // A message written after the report: cut to the new size, DF set.
        let from = mark(&pair);
        assert!(pair.deliver(false, local, &vec![3u8; 65536])?, "{dtls}");
        let new = written(&pair, from);
        assert!(new.iter().all(|(_, df, _)| *df), "{dtls}: {new:?}");
        assert!(
            new.iter().filter(|(size, ..)| *size > 1250).count() <= 1,
            "{dtls}: at most the one probe is larger than the path: {new:?}"
        );
    }
    Ok(())
}
