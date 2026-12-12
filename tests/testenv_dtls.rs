//! A DTLS handshake against a certificate that does not match the signalled fingerprint ends
//! the connection as `failed`, over real sockets in the test environment
//! (`scripts/test-env/run.sh`); ignored elsewhere.
//!
//! RFC 5763 5 / RFC 8122 5: an endpoint that receives a certificate whose fingerprint does not
//! match the one in the remote description must not complete the association. W3C webrtc 5.5.1:
//! the RTCDtlsTransport then goes to "failed", and the connection state with it (4.3.3). A
//! handshake error that is only logged leaves the connection "connecting" for good.
//!
//! Also RFC 8842 section 5.5 (data on the old DTLS association while a new one forms), rtci to
//! rtci over the same real network.

mod common;
mod testenv;

use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use std::time::{Duration, Instant};
use testenv::{Env, EnvPeer, Gather, negotiate_with, pump, with_wrong_fingerprint};

const FAIL_WITHIN: Duration = Duration::from_secs(30);

fn channel_opened(p: &EnvPeer) -> bool {
    p.events.iter().any(|e| {
        matches!(
            e,
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_))
        )
    })
}

/// `tamper_offer`: b receives a's offer with a wrong fingerprint (b, the answerer, is the one
/// that checks a's certificate against it); otherwise a receives the wrong fingerprint in b's
/// answer.
fn wrong_fingerprint_fails(tamper_offer: bool) {
    common::install_crypto_provider();
    let env = Env::get();
    let new_pc = || {
        RTCPeerConnectionBuilder::new()
            .build(Instant::now())
            .unwrap()
    };
    let mut a = EnvPeer::new("a", "open-a", Gather::HOST, &env, new_pc()).expect("peer a");
    let mut b = EnvPeer::new("b", "open-b", Gather::HOST, &env, new_pc()).expect("peer b");
    a.pc.create_data_channel("fingerprint", None).unwrap();
    let keep = |sdp: &str| sdp.to_owned();
    if tamper_offer {
        negotiate_with(&mut a, &mut b, with_wrong_fingerprint, keep).unwrap();
    } else {
        negotiate_with(&mut a, &mut b, keep, with_wrong_fingerprint).unwrap();
    }
    let ever_connected = |p: &EnvPeer| {
        p.events.iter().any(|e| {
            matches!(
                e,
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    rtci::peer_connection::state::RTCPeerConnectionState::Connected
                )
            )
        })
    };
    let failed = pump(&mut [&mut a, &mut b], FAIL_WITHIN, |p| {
        let checker = if tamper_offer { &*p[1] } else { &*p[0] };
        checker.failed()
    })
    .unwrap();
    let (checker, other) = if tamper_offer { (&b, &a) } else { (&a, &b) };
    eprintln!(
        "wrong fingerprint in the {}: checker {} state {:?}, other {} state {:?}",
        if tamper_offer { "offer" } else { "answer" },
        checker.name,
        checker.connection_state(),
        other.name,
        other.connection_state()
    );
    assert!(
        !ever_connected(checker),
        "{} connected to a peer whose certificate does not match the fingerprint",
        checker.name
    );
    assert!(
        !channel_opened(&a) && !channel_opened(&b),
        "a data channel opened over a DTLS association with the wrong certificate"
    );
    assert!(
        failed,
        "{} never reached \"failed\" within {FAIL_WITHIN:?} (state {:?})",
        checker.name,
        checker.connection_state()
    );
}

#[test]
#[ignore = "needs the real-network test environment: scripts/test-env/run.sh"]
fn wrong_fingerprint_in_the_answer_fails_the_offerer() {
    wrong_fingerprint_fails(false);
}

#[test]
#[ignore = "needs the real-network test environment: scripts/test-env/run.sh"]
fn wrong_fingerprint_in_the_offer_fails_the_answerer() {
    wrong_fingerprint_fails(true);
}

/// RFC 8842 section 5.5 over real sockets, rtci to rtci: "each endpoint needs to be prepared to
/// receive data on both the new and old DTLS associations as long as both are alive". Both
/// peers keep their one socket (`with_dtls_new_association_on_previous_addresses(true)`), so
/// the new association runs on the old one's 5-tuple and the records tell them apart. A renews
/// the association; B applies the offer and its answer, and so runs the new association beside
/// the old one; before the answer reaches A, A sends a data channel message on the old one,
/// which B delivers while its new association is still connecting. Then the new association
/// carries the channel.
#[test]
#[ignore = "needs the real-network test environment: scripts/test-env/run.sh"]
fn renewing_the_association_delivers_what_is_sent_on_the_old_one_meanwhile() {
    use bytes::BytesMut;
    use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
    use rtci::peer_connection::message::RTCMessage;
    use rtci::peer_connection::sdp::RTCSessionDescription;
    use rtci::peer_connection::transport::RTCDtlsTransportState;
    use rtci::statistics::StatsSelector;
    use testenv::negotiate;

    common::install_crypto_provider();
    let env = Env::get();
    let new_pc = || {
        RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .dtls(|s| s.with_new_association_on_previous_addresses(true))
                    .build(),
            )
            .build(Instant::now())
            .unwrap()
    };
    let mut a = EnvPeer::new("a", "open-a", Gather::HOST, &env, new_pc()).expect("peer a");
    let mut b = EnvPeer::new("b", "open-b", Gather::HOST, &env, new_pc()).expect("peer b");
    a.pc.create_data_channel("renew", None).unwrap();
    negotiate(&mut a, &mut b).unwrap();
    let opened = pump(&mut [&mut a, &mut b], Duration::from_secs(30), |p| {
        p.iter().all(|p| p.connected() && channel_opened(p))
    })
    .unwrap();
    assert!(opened, "the first association and its channel");
    let channel = a
        .events
        .iter()
        .find_map(|e| match e {
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => Some(*id),
            _ => None,
        })
        .expect("a's channel");
    let messages = |p: &EnvPeer| -> Vec<Vec<u8>> {
        p.reads
            .iter()
            .filter_map(|m| match &m.message {
                RTCMessage::DataChannelMessage(_, m) => Some(m.data.to_vec()),
                _ => None,
            })
            .collect()
    };
    let dtls_state = |p: &mut EnvPeer| {
        p.pc.get_stats(Instant::now(), StatsSelector::None)
            .transport()
            .map(|t| t.dtls_state)
            .unwrap_or_default()
    };

    a.pc.renew_dtls_association();
    let offer = a.pc.create_offer(None).unwrap();
    a.pc.set_local_description(Instant::now(), offer.clone())
        .unwrap();
    b.pc.set_remote_description(
        Instant::now(),
        RTCSessionDescription::offer(offer.sdp).unwrap(),
    )
    .unwrap();
    let answer = b.pc.create_answer(None).unwrap();
    b.pc.set_local_description(Instant::now(), answer.clone())
        .unwrap();
    assert_eq!(dtls_state(&mut b), RTCDtlsTransportState::Connecting);

    a.pc.data_channel(channel)
        .expect("the channel")
        .send(Instant::now(), BytesMut::from(&b"meanwhile"[..]))
        .unwrap();
    let delivered = pump(&mut [&mut a, &mut b], Duration::from_secs(5), |p| {
        messages(p[1]).iter().any(|m| m == b"meanwhile")
    })
    .unwrap();
    assert!(delivered, "b delivers what a sent on the old association");
    assert_eq!(
        dtls_state(&mut b),
        RTCDtlsTransportState::Connecting,
        "it came on the old association: a has no answer, the new one cannot be up"
    );

    a.pc.set_remote_description(
        Instant::now(),
        RTCSessionDescription::answer(answer.sdp).unwrap(),
    )
    .unwrap();
    for p in [&mut a, &mut b] {
        for candidate in p.local_candidates.clone() {
            let _ = p.pc.add_local_candidate(candidate);
        }
    }
    a.pc.data_channel(channel)
        .expect("the channel")
        .send(Instant::now(), BytesMut::from(&b"afterwards"[..]))
        .unwrap();
    let carried = pump(&mut [&mut a, &mut b], Duration::from_secs(30), |p| {
        messages(p[1]).iter().any(|m| m == b"afterwards") && p.iter().all(|p| p.connected())
    })
    .unwrap();
    assert!(
        carried,
        "the new association carries the channel (states {:?} / {:?})",
        a.connection_state(),
        b.connection_state()
    );
    assert_eq!(dtls_state(&mut b), RTCDtlsTransportState::Connected);
}
