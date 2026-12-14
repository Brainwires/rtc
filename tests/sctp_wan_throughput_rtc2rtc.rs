//! Deterministic virtual-time DataChannel bulk throughput over a 50 ms RTT lossless WAN path.
//!
//! Models batched socket reception (`recvmmsg` / `SctpHandler` batch-drain SACK coalescing),
//! where each flight arriving over the 25 ms one-way delay path is fed into `handle_read` before
//! `poll_write` emits a single coalesced SACK. Verifies that slow-start ramps rapidly enough to
//! fill high-BDP WAN links for both 16 KiB and 64 KiB messages.

mod dc_common;

use anyhow::Result;
use bytes::BytesMut;
use dc_common::{Pair, Path};
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCDataChannelEvent;
use std::time::Duration;

/// 50 ms RTT (25 ms one-way delay), matching `benchmarks/compare` `wan` 50 ms / 0% loss cells.
const ONE_WAY_DELAY: Duration = Duration::from_millis(25);
const WARMUP: Duration = Duration::from_secs(2);
const WINDOW: Duration = Duration::from_secs(1);

fn measure_wan_throughput_mbps(
    msg_size: usize,
    high_water: usize,
    low_water: usize,
) -> Result<(f64, u32)> {
    let settings = || SettingEngineBuilder::new().sctp(|s| s.with_path_mtu_discovery(None));
    let mut pair =
        Pair::with_setting_engines("127.0.0.1:50130", settings(), "127.0.0.1:50131", settings())?;
    let dc_id: RTCDataChannelId = pair.open_channel("wan-bulk")?;
    let payload = vec![0x5Au8; msg_size];

    {
        let mut dc = pair.offerer.pc.data_channel(dc_id).expect("open");
        dc.set_buffered_amount_low_threshold(low_water as u32);
        while (dc.buffered_amount() as usize) < high_water {
            dc.send(pair.now, BytesMut::from(&payload[..]))?;
        }
    }

    let mut path = Path::with_delay(ONE_WAY_DELAY);
    let t0 = pair.now;
    let window_start = t0 + WARMUP;
    let window_end = window_start + WINDOW;
    let mut bytes_at_window_start: Option<u64> = None;
    let mut total_bytes_received: u64 = 0;

    // Drive virtual time through warmup + measurement window, refilling on OnBufferedAmountLow.
    let mut turns = 0usize;
    let max_turns = 200_000;
    while pair.now < window_end && turns < max_turns {
        turns += 1;

        // Run one micro-step via `run_over` until the next event/delivery or window_end.
        let step_done = |p: &Pair| {
            p.now >= window_end
                || !p.answerer.received.is_empty()
                || p.offerer
                    .events
                    .iter()
                    .any(|e| matches!(e, RTCDataChannelEvent::OnBufferedAmountLow(_)))
        };
        if !pair.run_over(&mut path, step_done)? {
            break;
        }

        // Drain received messages so memory stays bounded.
        for (_, _, data) in pair.answerer.received.drain(..) {
            total_bytes_received += data.len() as u64;
        }
        if bytes_at_window_start.is_none() && pair.now >= window_start {
            bytes_at_window_start = Some(total_bytes_received);
        }

        // Refill sender when buffered_amount drops to/below low_water.
        let low = pair
            .offerer
            .events
            .drain(..)
            .any(|e| matches!(e, RTCDataChannelEvent::OnBufferedAmountLow(_)));
        if low || pair.now < window_end {
            let now = pair.now;
            if let Some(mut dc) = pair.offerer.pc.data_channel(dc_id)
                && (dc.buffered_amount() as usize) <= low_water
            {
                while (dc.buffered_amount() as usize) < high_water {
                    if dc.send(now, BytesMut::from(&payload[..])).is_err() {
                        break;
                    }
                }
            }
        }
    }

    let start_bytes = bytes_at_window_start.unwrap_or(0);
    let window_bytes = total_bytes_received.saturating_sub(start_bytes);
    let mbps = (window_bytes as f64) * 8.0 / WINDOW.as_secs_f64() / 1e6;
    let final_cwnd = pair
        .offerer
        .pc
        .sctp()
        .and_then(|s| s.congestion_window())
        .unwrap_or(0);
    Ok((mbps, final_cwnd))
}

#[test]
fn wan_50ms_rtt_16kib_and_64kib_throughput_ramps_fast() -> Result<()> {
    // 1. High-BDP transfer (4 MiB send buffer, within the 5 MiB default SCTP rwnd):
    //    must exceed 200 Mbit/s over 50 ms RTT for both 16 KiB and 64 KiB messages.
    let (mbps_16k_full, cwnd_16k_full) =
        measure_wan_throughput_mbps(16 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024)?;
    let (mbps_64k_full, cwnd_64k_full) =
        measure_wan_throughput_mbps(64 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024)?;
    eprintln!(
        "50ms RTT (4 MiB buf): 16 KiB = {mbps_16k_full:.1} Mbit/s (cwnd={cwnd_16k_full}), \
         64 KiB = {mbps_64k_full:.1} Mbit/s (cwnd={cwnd_64k_full})"
    );

    // 2. Compare-harness watermarks (HIGH_WATER = 1 MiB, LOW_WATER = 512 KiB):
    //    must saturate the watermark ceiling (> 120 Mbit/s, beating ~50 Mbit/s linear ramp).
    let (mbps_16k_bench, cwnd_16k_bench) =
        measure_wan_throughput_mbps(16 * 1024, 1024 * 1024, 512 * 1024)?;
    let (mbps_64k_bench, cwnd_64k_bench) =
        measure_wan_throughput_mbps(64 * 1024, 1024 * 1024, 512 * 1024)?;
    eprintln!(
        "50ms RTT (1 MiB buf): 16 KiB = {mbps_16k_bench:.1} Mbit/s (cwnd={cwnd_16k_bench}), \
         64 KiB = {mbps_64k_bench:.1} Mbit/s (cwnd={cwnd_64k_bench})"
    );

    assert!(
        mbps_16k_full > 200.0,
        "16 KiB over 50 ms RTT (4 MiB buf) must exceed 200 Mbit/s, got {mbps_16k_full:.1} Mbit/s (cwnd={cwnd_16k_full})"
    );
    assert!(
        mbps_64k_full > 200.0,
        "64 KiB over 50 ms RTT (4 MiB buf) must exceed 200 Mbit/s, got {mbps_64k_full:.1} Mbit/s (cwnd={cwnd_64k_full})"
    );
    assert!(
        mbps_16k_bench > 120.0,
        "16 KiB over 50 ms RTT (1 MiB buf) must exceed 120 Mbit/s, got {mbps_16k_bench:.1} Mbit/s (cwnd={cwnd_16k_bench})"
    );
    assert!(
        mbps_64k_bench > 120.0,
        "64 KiB over 50 ms RTT (1 MiB buf) must exceed 120 Mbit/s, got {mbps_64k_bench:.1} Mbit/s (cwnd={cwnd_64k_bench})"
    );
    Ok(())
}
