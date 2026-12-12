//! An SCTP association learns of a new path from ICE's selected candidate pair (#118), between
//! two engines in memory on a virtual clock.
//!
//! RFC 8831 section 5: "SCTP SHOULD be notified when an address change has happened. In this
//! case, SCTP SHOULD retest the Path MTU and reset the congestion state to the initial state";
//! RFC 9260 section 7.2.5: what the association learned about one path says nothing about
//! another. The association's datagrams all carry one placeholder 5-tuple (DTLS is bound to the
//! ICE transport, not to an address: RFC 8842 section 5), so the association cannot see a move
//! in its packets; the selected pair's route tells it. A transfer runs while ICE restarts: when
//! the new generation selects a pair over other addresses, the sender's congestion window
//! starts over mid-transfer; when it selects one over the same addresses (the same sockets, new
//! credentials), no address changed and the window goes on growing.

mod dc_common;

use anyhow::Result;
use bytes::BytesMut;
use dc_common::{Pair, Path};
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use std::cell::RefCell;
use std::time::Duration;

/// Messages of the transfer that runs through the restart, of `MESSAGE` bytes each: 8 MiB,
/// many round trips of `DELAY` at any window the first transfer can have grown to.
const MESSAGES: usize = 512;
const MESSAGE: usize = 16 * 1024;

/// The one-way delay of the path: the new generation's checks take round trips of it while
/// the transfer is under way.
const DELAY: Duration = Duration::from_millis(20);

/// Path MTU discovery off, so that only a path change moves the packet size and the
/// congestion window can only grow on a lossless path unless congestion control starts over;
/// a restart that discards the local candidates, so that the new generation's pair is over
/// the addresses trickled after it.
fn settings() -> SettingEngineBuilder {
    SettingEngineBuilder::new()
        .sctp(|s| s.with_path_mtu_discovery(None))
        .ice(|s| s.with_discard_local_candidates_during_ice_restart(true))
}

/// The offerer's congestion window.
fn cwnd(pair: &Pair) -> u32 {
    pair.offerer
        .pc
        .sctp()
        .and_then(|s| s.congestion_window())
        .expect("a live association")
}

fn selected_pair_changes(pair: &Pair) -> usize {
    pair.offerer
        .other_events
        .iter()
        .filter(|event| {
            matches!(
                event,
                RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_)
            )
        })
        .count()
}

/// What [`transfer_through_a_restart`] saw: the pair afterwards, the offerer's initial
/// congestion window, and its window after every turn of the restart with how many messages
/// had arrived then.
struct Run {
    pair: Pair,
    initial: u32,
    samples: Vec<(u32, usize)>,
}

/// Connects the pair, grows the offerer's window with a first transfer, then queues a second
/// one, restarts ICE (after `move_peers` has moved the peers, or not) and runs until the second
/// has arrived.
fn transfer_through_a_restart(move_peers: impl FnOnce(&mut Pair) -> Result<()>) -> Result<Run> {
    let mut pair =
        Pair::with_setting_engines("127.0.0.1:50030", settings(), "127.0.0.1:50031", settings())?;
    let channel: RTCDataChannelId = pair.open_channel("bulk")?;
    let initial = cwnd(&pair);

    let send = |pair: &mut Pair, count: usize| -> Result<()> {
        let now = pair.now;
        let mut dc = pair.offerer.pc.data_channel(channel).expect("open");
        for _ in 0..count {
            dc.send(now, BytesMut::from(&[7u8; MESSAGE][..]))?;
        }
        Ok(())
    };
    send(&mut pair, 64)?;
    assert!(pair.run_until(|p| p.answerer.received.len() >= 64)?);
    let grown = cwnd(&pair);
    assert!(
        grown > initial,
        "the first transfer grew the window: {initial} -> {grown}"
    );

    let changes_before = selected_pair_changes(&pair);
    send(&mut pair, MESSAGES)?;
    move_peers(&mut pair)?;
    pair.offerer.pc.restart_ice();
    pair.negotiate()?;
    pair.trickle()?;

    let samples = RefCell::new(vec![(grown, pair.answerer.received.len())]);
    let total = 64 + MESSAGES;
    let mut path = Path::with_delay(DELAY);
    let arrived = pair.run_over(&mut path, |p| {
        samples
            .borrow_mut()
            .push((cwnd(p), p.answerer.received.len()));
        p.answerer.received.len() >= total
    })?;
    assert!(arrived, "the transfer through the restart arrived");
    assert!(
        pair.offerer.connected() && pair.answerer.connected(),
        "connected through the restart"
    );
    assert!(
        selected_pair_changes(&pair) > changes_before,
        "the restart's new generation selected a pair"
    );
    Ok(Run {
        pair,
        initial,
        samples: samples.into_inner(),
    })
}

/// The peers move to other addresses: the pair the restart selects is over another route, and
/// the sender's congestion window starts over while the transfer is under way (it drops, which
/// nothing else does on this lossless path), then grows again in slow start.
#[test]
fn a_move_to_other_addresses_mid_transfer_restarts_congestion_control() -> Result<()> {
    let Run {
        pair,
        initial,
        samples,
    } = transfer_through_a_restart(|pair| {
        pair.offerer.move_to("127.0.0.1:50032".parse()?);
        pair.answerer.move_to("127.0.0.1:50033".parse()?);
        Ok(())
    })?;
    let total = 64 + MESSAGES;
    let drop = samples
        .windows(2)
        .find(|w| w[1].0 < w[0].0)
        .map(|w| (w[0], w[1]));
    let Some(((before, _), (after, arrived))) = drop else {
        panic!("the congestion window never started over: {samples:?}");
    };
    assert!(
        arrived < total,
        "it started over mid-transfer ({arrived} of {total} messages had arrived)"
    );
    // The turn that started it over may also have taken SACKs that grew the new window in
    // slow start (by one packet each at most, RFC 9260 section 7.2.1), so the sample is not
    // the initial window itself.
    assert!(
        after < before,
        "the window went back towards its initial {initial}: {before} -> {after}"
    );
    // The session moved: the offerer wrote to the answerer's new address.
    assert!(
        pair.offerer
            .written_to
            .contains(&"127.0.0.1:50033".parse()?)
    );
    Ok(())
}

/// The peers stay where they are: the restart's new generation selects a pair over the same
/// route, no address changed, and the sender's congestion window never drops.
#[test]
fn a_pair_selected_again_over_the_same_addresses_keeps_congestion_control() -> Result<()> {
    let Run { samples, .. } = transfer_through_a_restart(|_| Ok(()))?;
    assert!(
        samples.windows(2).all(|w| w[1].0 >= w[0].0),
        "the congestion window never started over: {samples:?}"
    );
    Ok(())
}
