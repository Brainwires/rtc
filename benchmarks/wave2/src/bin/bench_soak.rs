//! Long-Duration Soak & Churn Stability Benchmark.
//!
//! Continuously drives:
//!   - Active multi-peer SRTP media + DataChannel echo rooms
//!   - Continuous new peer connect / exchange / teardown churn
//!   - Periodic ICE restarts on an active room
//!   - Continuous DTLS-SRTP key usage
//!
//! Periodically samples RSS, PSS (Linux), open FDs, thread count, cumulative sessions completed,
//! and rolling p50/p99 latency, computing linear RSS slope (bytes/session & KiB/min), FD delta,
//! and latency drift %.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::peer_connection::configuration::RTCOfferOptions;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_bench_wave2::{
    BenchArgs, LOOPBACK, LatencyStats, build_pc, emit_outputs, linear_slope, process_snapshot,
};
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandle, ShardHandler, ShardPeerConfig, ShardPeerId,
    ShardPool,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
struct SoakSample {
    elapsed_s: f64,
    rss_mib: f64,
    pss_mib: Option<f64>,
    open_fds: usize,
    threads: usize,
    sessions_completed: u64,
    ice_restarts_completed: u64,
    srtp_echoed: u64,
    dc_echoed: u64,
    window_lat_samples: usize,
    window_lat_p50_us: f64,
    window_lat_p99_us: f64,
}

#[derive(Debug, Serialize)]
struct SoakSummary {
    duration_s: f64,
    sample_interval_s: u64,
    steady_rooms: usize,
    sessions_completed: u64,
    sessions_per_sec: f64,
    ice_restarts_completed: u64,
    srtp_packets_echoed: u64,
    dc_messages_echoed: u64,
    rss_initial_mib: f64,
    rss_final_mib: f64,
    rss_peak_mib: f64,
    rss_slope_kib_per_min: f64,
    rss_slope_bytes_per_session: f64,
    fd_initial: usize,
    fd_peak: usize,
    fd_final: usize,
    fd_delta_final: i64,
    fd_delta_peak: i64,
    threads_initial: usize,
    threads_final: usize,
    latency_p50_first_us: f64,
    latency_p50_last_us: f64,
    latency_p50_drift_pct: f64,
    latency_p99_first_us: f64,
    latency_p99_last_us: f64,
    latency_p99_drift_pct: f64,
}

#[derive(Debug, Serialize)]
struct SoakReport {
    suite: &'static str,
    summary: SoakSummary,
    samples: Vec<SoakSample>,
}

struct SteadyCallerHandler {
    connected: Arc<AtomicBool>,
    epoch: Instant,
    other_shard: ShardHandle,
    other_id: Arc<Mutex<Option<ShardPeerId>>>,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    pt: u8,
    dc_id: Option<RTCDataChannelId>,
    rtp_seq: u16,
    tick_started: bool,
    srtp_echoed: Arc<AtomicU64>,
    dc_echoed: Arc<AtomicU64>,
    rolling_lats: Arc<Mutex<Vec<f64>>>,
}

impl ShardHandler for SteadyCallerHandler {
    fn on_connection_event(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        match event {
            RTCPeerConnectionEvent::OnIceCandidateEvent(e) => {
                if let Some(c) = e.candidate.filter(|c| !c.end_of_candidates)
                    && let Ok(init) = c.to_json()
                    && let Some(other) = *self.other_id.lock().unwrap()
                {
                    let _ = self.other_shard.post(move |octx| {
                        if let Some(pc) = octx.pc_mut(other) {
                            let _ = pc.add_remote_candidate(init);
                        }
                    });
                }
            }
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) => {
                self.connected.store(true, Ordering::Release);
                if !self.tick_started {
                    self.tick_started = true;
                    ctx.schedule_tick(id, ctx.now() + Duration::from_millis(20));
                }
            }
            RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnOpen(dc) | RTCDataChannelEvent::OnDataChannel(dc),
            ) => {
                self.dc_id = Some(dc);
            }
            _ => {}
        }
    }

    fn on_tick(&mut self, ctx: &mut ShardContext<'_>, id: ShardPeerId) {
        let now = ctx.now();
        let ts_ns = now.saturating_duration_since(self.epoch).as_nanos() as u64;
        if let Some(pc) = ctx.pc_mut(id) {
            if let Some(mut sender) = pc.rtp_sender(self.sender_id) {
                let mut payload = vec![0x33u8; 240];
                payload[0..8].copy_from_slice(&ts_ns.to_le_bytes());
                let pkt = rtci::rtp::Packet {
                    header: rtci::rtp::header::Header {
                        version: 2,
                        payload_type: self.pt,
                        sequence_number: self.rtp_seq,
                        timestamp: u32::from(self.rtp_seq).wrapping_mul(1800),
                        ssrc: self.ssrc,
                        marker: true,
                        ..Default::default()
                    },
                    payload: Bytes::from(payload),
                };
                self.rtp_seq = self.rtp_seq.wrapping_add(1);
                let _ = sender.write_rtp(now, pkt);
            }
            if let Some(dc_id) = self.dc_id
                && let Some(mut dc) = pc.data_channel(dc_id)
            {
                let mut msg = BytesMut::with_capacity(16);
                msg.extend_from_slice(&ts_ns.to_le_bytes());
                msg.extend_from_slice(&u64::from(self.rtp_seq).to_le_bytes());
                let _ = dc.send(now, msg);
            }
        }
        ctx.schedule_tick(id, now + Duration::from_millis(20));
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        let now_ns = ctx.now().saturating_duration_since(self.epoch).as_nanos() as u64;
        match message.message {
            RTCMessage::RtpPacket(_, pkt) if pkt.payload.len() >= 8 => {
                self.srtp_echoed.fetch_add(1, Ordering::Relaxed);
                let sent_ns = u64::from_le_bytes(pkt.payload[0..8].try_into().unwrap());
                if now_ns >= sent_ns {
                    let mut guard = self.rolling_lats.lock().unwrap();
                    if guard.len() < 50_000 {
                        guard.push((now_ns - sent_ns) as f64 / 1_000.0);
                    }
                }
            }
            RTCMessage::DataChannelMessage(_, msg) if msg.data.len() >= 8 => {
                self.dc_echoed.fetch_add(1, Ordering::Relaxed);
                let sent_ns = u64::from_le_bytes(msg.data[0..8].try_into().unwrap());
                if now_ns >= sent_ns {
                    let mut guard = self.rolling_lats.lock().unwrap();
                    if guard.len() < 50_000 {
                        guard.push((now_ns - sent_ns) as f64 / 1_000.0);
                    }
                }
            }
            _ => {}
        }
    }
}

struct SteadyResponderHandler {
    connected: Arc<AtomicBool>,
    other_shard: ShardHandle,
    other_id: Arc<Mutex<Option<ShardPeerId>>>,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    pt: u8,
    seq: u16,
}

impl ShardHandler for SteadyResponderHandler {
    fn on_connection_event(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        match event {
            RTCPeerConnectionEvent::OnIceCandidateEvent(e) => {
                if let Some(c) = e.candidate.filter(|c| !c.end_of_candidates)
                    && let Ok(init) = c.to_json()
                    && let Some(other) = *self.other_id.lock().unwrap()
                {
                    let _ = self.other_shard.post(move |octx| {
                        if let Some(pc) = octx.pc_mut(other) {
                            let _ = pc.add_remote_candidate(init);
                        }
                    });
                }
            }
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) => {
                self.connected.store(true, Ordering::Release);
            }
            _ => {}
        }
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        let now = ctx.now();
        match message.message {
            RTCMessage::RtpPacket(_, mut pkt) => {
                pkt.header.ssrc = self.ssrc;
                pkt.header.payload_type = self.pt;
                pkt.header.sequence_number = self.seq;
                self.seq = self.seq.wrapping_add(1);
                if let Some(pc) = ctx.pc_mut(id)
                    && let Some(mut sender) = pc.rtp_sender(self.sender_id)
                {
                    let _ = sender.write_rtp(now, pkt);
                }
            }
            RTCMessage::DataChannelMessage(dc_id, msg) => {
                if let Some(pc) = ctx.pc_mut(id)
                    && let Some(mut dc) = pc.data_channel(dc_id)
                {
                    let _ = dc.send(now, msg.data);
                }
            }
            _ => {}
        }
    }
}

struct ChurnClientHandler {
    dc_id: Option<RTCDataChannelId>,
    done: Arc<AtomicBool>,
    echoes_needed: usize,
    echoes_seen: usize,
}

impl ShardHandler for ChurnClientHandler {
    fn on_connection_event(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        if let RTCPeerConnectionEvent::OnDataChannel(
            RTCDataChannelEvent::OnOpen(dc) | RTCDataChannelEvent::OnDataChannel(dc),
        ) = event
        {
            self.dc_id = Some(dc);
            let now = ctx.now();
            if let Some(pc) = ctx.pc_mut(id)
                && let Some(mut ch) = pc.data_channel(dc)
            {
                let _ = ch.send(now, BytesMut::from(&b"churn-ping"[..]));
            }
        }
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        if matches!(message.message, RTCMessage::DataChannelMessage(_, _)) {
            self.echoes_seen += 1;
            if self.echoes_seen >= self.echoes_needed {
                self.done.store(true, Ordering::Release);
            } else if let Some(dc) = self.dc_id {
                let now = ctx.now();
                if let Some(pc) = ctx.pc_mut(id)
                    && let Some(mut ch) = pc.data_channel(dc)
                {
                    let _ = ch.send(now, BytesMut::from(&b"churn-ping"[..]));
                }
            }
        }
    }
}

struct ChurnEchoHandler;

impl ShardHandler for ChurnEchoHandler {
    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        if let RTCMessage::DataChannelMessage(dc_id, msg) = message.message {
            let now = ctx.now();
            if let Some(pc) = ctx.pc_mut(id)
                && let Some(mut dc) = pc.data_channel(dc_id)
            {
                let _ = dc.send(now, msg.data);
            }
        }
    }
}

fn run_one_churn_session(pool: &ShardPool, shard_a: usize, shard_b: usize) -> bool {
    let mut a = build_pc();
    let mut b = build_pc();
    let _ = a.create_data_channel("churn", Some(RTCDataChannelInit::default()));
    let now = Instant::now();
    let Ok(offer) = a.create_offer(None) else {
        return false;
    };
    if a.set_local_description(now, offer.clone()).is_err() {
        return false;
    }
    let Ok((sock_a, cand_a)) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)) else {
        return false;
    };
    let _ = a.add_local_candidate(cand_a.clone());

    if b.set_remote_description(now, offer).is_err() {
        return false;
    }
    let Ok(answer) = b.create_answer(None) else {
        return false;
    };
    if b.set_local_description(now, answer.clone()).is_err() {
        return false;
    }
    let Ok((sock_b, cand_b)) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)) else {
        return false;
    };
    let _ = b.add_local_candidate(cand_b.clone());

    let _ = a.set_remote_description(now, answer);
    let _ = a.add_remote_candidate(cand_b);
    let _ = b.add_remote_candidate(cand_a);

    let done = Arc::new(AtomicBool::new(false));
    let Ok(id_a) = pool.shard(shard_a).add_peer(
        a,
        ShardPeerConfig::on(vec![LOOPBACK]),
        vec![sock_a],
        false,
        Box::new(ChurnClientHandler {
            dc_id: None,
            done: Arc::clone(&done),
            echoes_needed: 3,
            echoes_seen: 0,
        }),
    ) else {
        return false;
    };
    let Ok(id_b) = pool.shard(shard_b).add_peer(
        b,
        ShardPeerConfig::on(vec![LOOPBACK]),
        vec![sock_b],
        false,
        Box::new(ChurnEchoHandler),
    ) else {
        let _ = pool.shard(shard_a).remove_peer(id_a);
        return false;
    };

    let deadline = Instant::now() + Duration::from_secs(5);
    while !done.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    let ok = done.load(Ordering::Acquire);
    let _ = pool.shard(shard_a).remove_peer(id_a);
    let _ = pool.shard(shard_b).remove_peer(id_b);
    ok
}

fn perform_ice_restart(
    pool: &ShardPool,
    caller_shard: usize,
    caller_id: ShardPeerId,
    resp_shard: usize,
    resp_id: ShardPeerId,
) -> bool {
    let offer_res = pool.shard(caller_shard).call(caller_id, |ctx, id| {
        let now = ctx.now();
        let pc = ctx.pc_mut(id)?;
        let opts = RTCOfferOptions::new().with_ice_restart(true);
        let offer = pc.create_offer(Some(opts)).ok()?;
        pc.set_local_description(now, offer.clone()).ok()?;
        Some(offer)
    });
    let Ok(Some(offer)) = offer_res else {
        return false;
    };

    let answer_res = pool.shard(resp_shard).call(resp_id, move |ctx, id| {
        let now = ctx.now();
        let pc = ctx.pc_mut(id)?;
        pc.set_remote_description(now, offer).ok()?;
        let answer = pc.create_answer(None).ok()?;
        pc.set_local_description(now, answer.clone()).ok()?;
        Some(answer)
    });
    let Ok(Some(answer)) = answer_res else {
        return false;
    };

    let set_res = pool.shard(caller_shard).call(caller_id, move |ctx, id| {
        let now = ctx.now();
        let Some(pc) = ctx.pc_mut(id) else {
            return false;
        };
        pc.set_remote_description(now, answer).is_ok()
    });
    matches!(set_res, Ok(true))
}

fn main() {
    let args = BenchArgs::parse();
    let duration_secs = args
        .flag_u64("--duration-secs")
        .unwrap_or(if args.quick { 15 } else { 120 })
        .max(5);
    let sample_interval_secs = args
        .flag_u64("--sample-interval-secs")
        .unwrap_or(if args.quick { 3 } else { 10 })
        .clamp(1, duration_secs);
    let steady_rooms = args.flag_usize("--steady-rooms").unwrap_or(2).max(1);
    let ice_restart_interval_secs = args
        .flag_u64("--ice-restart-interval-secs")
        .unwrap_or(if args.quick { 5 } else { 20 })
        .max(3);

    let pool = Arc::new(ShardPool::new(4).expect("create 4-shard pool"));
    let epoch = Instant::now();
    let srtp_echoed = Arc::new(AtomicU64::new(0));
    let dc_echoed = Arc::new(AtomicU64::new(0));
    let rolling_lats = Arc::new(Mutex::new(Vec::<f64>::new()));

    // Establish long-lived steady rooms on shards 0 & 1.
    let mut steady_handles = Vec::with_capacity(steady_rooms);
    let mut steady_flags = Vec::with_capacity(steady_rooms * 2);

    for _ in 0..steady_rooms {
        let mut caller = build_pc();
        let mut resp = build_pc();
        let c_tx = caller
            .add_transceiver_from_kind(
                RtpCodecKind::Video,
                Some(
                    RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendrecv)
                        .with_streams(vec![])
                        .with_send_encodings(vec![RTCRtpEncodingParameters {
                            active: true,
                            ..Default::default()
                        }]),
                ),
            )
            .unwrap();
        let _ = caller.create_data_channel("soak", Some(RTCDataChannelInit::default()));

        let now = Instant::now();
        let offer = caller.create_offer(None).unwrap();
        caller.set_local_description(now, offer.clone()).unwrap();
        let (sock_c, cand_c) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
        caller.add_local_candidate(cand_c.clone()).unwrap();

        resp.set_remote_description(now, offer).unwrap();
        let r_tx = resp.get_transceivers().next().unwrap();
        if let Some(mut tx) = resp.rtp_transceiver(r_tx) {
            let _ = tx.set_direction(RTCRtpTransceiverDirection::Sendrecv);
        }
        let answer = resp.create_answer(None).unwrap();
        resp.set_local_description(now, answer.clone()).unwrap();
        let (sock_r, cand_r) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
        resp.add_local_candidate(cand_r.clone()).unwrap();

        caller.set_remote_description(now, answer).unwrap();
        caller.add_remote_candidate(cand_r).unwrap();
        resp.add_remote_candidate(cand_c).unwrap();

        let c_sender = caller
            .rtp_transceiver(c_tx)
            .and_then(|t| t.sender())
            .unwrap();
        let (c_ssrc, c_pt) = {
            let mut s = caller.rtp_sender(c_sender).unwrap();
            let p = s.get_parameters();
            (
                p.encodings[0].rtp_coding_parameters.ssrc.unwrap(),
                p.rtp_parameters.codecs[0].payload_type,
            )
        };
        let r_sender = resp.rtp_transceiver(r_tx).and_then(|t| t.sender()).unwrap();
        let (r_ssrc, r_pt) = {
            let mut s = resp.rtp_sender(r_sender).unwrap();
            let p = s.get_parameters();
            (
                p.encodings[0]
                    .rtp_coding_parameters
                    .ssrc
                    .unwrap_or(0x7788_1122),
                p.rtp_parameters.codecs[0].payload_type,
            )
        };

        let c_slot = Arc::new(Mutex::new(None));
        let r_slot = Arc::new(Mutex::new(None));
        let c_conn = Arc::new(AtomicBool::new(false));
        let r_conn = Arc::new(AtomicBool::new(false));
        steady_flags.push(Arc::clone(&c_conn));
        steady_flags.push(Arc::clone(&r_conn));

        let c_id = pool
            .shard(0)
            .add_peer(
                caller,
                ShardPeerConfig::on(vec![LOOPBACK]),
                vec![sock_c],
                false,
                Box::new(SteadyCallerHandler {
                    connected: c_conn,
                    epoch,
                    other_shard: pool.shard(1).clone(),
                    other_id: Arc::clone(&r_slot),
                    sender_id: c_sender,
                    ssrc: c_ssrc,
                    pt: c_pt,
                    dc_id: None,
                    rtp_seq: 1,
                    tick_started: false,
                    srtp_echoed: Arc::clone(&srtp_echoed),
                    dc_echoed: Arc::clone(&dc_echoed),
                    rolling_lats: Arc::clone(&rolling_lats),
                }),
            )
            .unwrap();
        *c_slot.lock().unwrap() = Some(c_id);

        let r_id = pool
            .shard(1)
            .add_peer(
                resp,
                ShardPeerConfig::on(vec![LOOPBACK]),
                vec![sock_r],
                false,
                Box::new(SteadyResponderHandler {
                    connected: r_conn,
                    other_shard: pool.shard(0).clone(),
                    other_id: Arc::clone(&c_slot),
                    sender_id: r_sender,
                    ssrc: r_ssrc,
                    pt: r_pt,
                    seq: 1,
                }),
            )
            .unwrap();
        *r_slot.lock().unwrap() = Some(r_id);
        steady_handles.push((c_id, r_id));
    }

    let conn_deadline = Instant::now() + Duration::from_secs(15);
    while steady_flags.iter().any(|f| !f.load(Ordering::Acquire)) {
        assert!(
            Instant::now() < conn_deadline,
            "steady rooms failed to connect"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // Brief warmup before initial baseline snapshot.
    std::thread::sleep(Duration::from_millis(300));
    rolling_lats.lock().unwrap().clear();

    let stop = Arc::new(AtomicBool::new(false));
    let sessions_completed = Arc::new(AtomicU64::new(0));
    let ice_restarts_completed = Arc::new(AtomicU64::new(0));

    // Churn worker thread on shards 2 & 3 (paced lightly so retired sockets & timers reach steady state).
    let churn_pool = Arc::clone(&pool);
    let churn_stop = Arc::clone(&stop);
    let churn_sessions = Arc::clone(&sessions_completed);
    let churn_thread = std::thread::spawn(move || {
        while !churn_stop.load(Ordering::Relaxed) {
            if run_one_churn_session(&churn_pool, 2, 3) {
                churn_sessions.fetch_add(1, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    });

    let soak_start = Instant::now();
    let soak_end = soak_start + Duration::from_secs(duration_secs);
    let sample_interval = Duration::from_secs(sample_interval_secs);
    let ice_interval = Duration::from_secs(ice_restart_interval_secs);
    let mut next_sample = soak_start;
    let mut next_ice_restart = soak_start + ice_interval;

    let mut samples: Vec<SoakSample> = Vec::new();
    let mut rss_points_min: Vec<(f64, f64)> = Vec::new();
    let mut rss_points_sess: Vec<(f64, f64)> = Vec::new();

    loop {
        let now = Instant::now();
        if now >= next_sample {
            let snap = process_snapshot();
            let lats = std::mem::take(&mut *rolling_lats.lock().unwrap());
            let stats = LatencyStats::from_values(lats);
            let elapsed_s = now.saturating_duration_since(soak_start).as_secs_f64();
            let sess = sessions_completed.load(Ordering::Relaxed);
            let restarts = ice_restarts_completed.load(Ordering::Relaxed);
            let rss_mib = snap.rss_bytes as f64 / (1024.0 * 1024.0);
            let pss_mib = snap.pss_bytes.map(|b| b as f64 / (1024.0 * 1024.0));
            samples.push(SoakSample {
                elapsed_s,
                rss_mib,
                pss_mib,
                open_fds: snap.open_fds,
                threads: snap.threads,
                sessions_completed: sess,
                ice_restarts_completed: restarts,
                srtp_echoed: srtp_echoed.load(Ordering::Relaxed),
                dc_echoed: dc_echoed.load(Ordering::Relaxed),
                window_lat_samples: stats.samples,
                window_lat_p50_us: stats.p50,
                window_lat_p99_us: stats.p99,
            });
            rss_points_min.push((elapsed_s / 60.0, snap.rss_bytes as f64 / 1024.0));
            rss_points_sess.push((sess as f64, snap.rss_bytes as f64));
            next_sample += sample_interval;
        }

        if now >= next_ice_restart && !steady_handles.is_empty() {
            let (c_id, r_id) = steady_handles[0];
            if perform_ice_restart(&pool, 0, c_id, 1, r_id) {
                ice_restarts_completed.fetch_add(1, Ordering::Relaxed);
            }
            next_ice_restart += ice_interval;
        }

        if now >= soak_end {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    stop.store(true, Ordering::Release);
    let _ = churn_thread.join();

    // Only append a final tail sample if at least half a sample interval elapsed since the last sample.
    let total_elapsed = soak_start.elapsed().as_secs_f64().max(1e-6);
    let last_elapsed = samples.last().map_or(0.0, |s| s.elapsed_s);
    if samples.is_empty() || (total_elapsed - last_elapsed) >= (sample_interval_secs as f64 * 0.5) {
        let snap = process_snapshot();
        let lats = std::mem::take(&mut *rolling_lats.lock().unwrap());
        let stats = LatencyStats::from_values(lats);
        let sess = sessions_completed.load(Ordering::Relaxed);
        let restarts = ice_restarts_completed.load(Ordering::Relaxed);
        samples.push(SoakSample {
            elapsed_s: total_elapsed,
            rss_mib: snap.rss_bytes as f64 / (1024.0 * 1024.0),
            pss_mib: snap.pss_bytes.map(|b| b as f64 / (1024.0 * 1024.0)),
            open_fds: snap.open_fds,
            threads: snap.threads,
            sessions_completed: sess,
            ice_restarts_completed: restarts,
            srtp_echoed: srtp_echoed.load(Ordering::Relaxed),
            dc_echoed: dc_echoed.load(Ordering::Relaxed),
            window_lat_samples: stats.samples,
            window_lat_p50_us: stats.p50,
            window_lat_p99_us: stats.p99,
        });
        rss_points_min.push((total_elapsed / 60.0, snap.rss_bytes as f64 / 1024.0));
        rss_points_sess.push((sess as f64, snap.rss_bytes as f64));
    }

    for (c_id, r_id) in steady_handles {
        let _ = pool.shard(0).remove_peer(c_id);
        let _ = pool.shard(1).remove_peer(r_id);
    }
    drop(pool);

    // Exclude initial warmup point from linear regression when >= 4 samples are present.
    let reg_start = if rss_points_min.len() >= 4 { 1 } else { 0 };
    let rss_slope_kib_per_min = linear_slope(&rss_points_min[reg_start..]);
    let rss_slope_bytes_per_session = linear_slope(&rss_points_sess[reg_start..]);

    let first = &samples[0];
    let last = samples.last().unwrap();
    let rss_peak_mib = samples.iter().map(|s| s.rss_mib).fold(0.0f64, f64::max);
    let fd_peak = samples.iter().map(|s| s.open_fds).max().unwrap_or(0);

    let first_lat = samples
        .iter()
        .find(|s| s.window_lat_samples >= 10)
        .or_else(|| samples.iter().find(|s| s.window_lat_p50_us > 0.0))
        .unwrap_or(first);
    let last_lat = samples
        .iter()
        .rev()
        .find(|s| s.window_lat_samples >= 10)
        .or_else(|| samples.iter().rev().find(|s| s.window_lat_p50_us > 0.0))
        .unwrap_or(last);

    let drift = |a: f64, b: f64| -> f64 { if a > 1e-6 { ((b - a) / a) * 100.0 } else { 0.0 } };

    let total_sessions = last.sessions_completed;
    let summary = SoakSummary {
        duration_s: total_elapsed,
        sample_interval_s: sample_interval_secs,
        steady_rooms,
        sessions_completed: total_sessions,
        sessions_per_sec: total_sessions as f64 / total_elapsed,
        ice_restarts_completed: last.ice_restarts_completed,
        srtp_packets_echoed: last.srtp_echoed,
        dc_messages_echoed: last.dc_echoed,
        rss_initial_mib: first.rss_mib,
        rss_final_mib: last.rss_mib,
        rss_peak_mib,
        rss_slope_kib_per_min,
        rss_slope_bytes_per_session,
        fd_initial: first.open_fds,
        fd_peak,
        fd_final: last.open_fds,
        fd_delta_final: last.open_fds as i64 - first.open_fds as i64,
        fd_delta_peak: fd_peak as i64 - first.open_fds as i64,
        threads_initial: first.threads,
        threads_final: last.threads,
        latency_p50_first_us: first_lat.window_lat_p50_us,
        latency_p50_last_us: last_lat.window_lat_p50_us,
        latency_p50_drift_pct: drift(first_lat.window_lat_p50_us, last_lat.window_lat_p50_us),
        latency_p99_first_us: first_lat.window_lat_p99_us,
        latency_p99_last_us: last_lat.window_lat_p99_us,
        latency_p99_drift_pct: drift(first_lat.window_lat_p99_us, last_lat.window_lat_p99_us),
    };

    let mut md = String::new();
    let _ = writeln!(md, "## 3. Long-Duration Soak & Churn Stability\n");
    let _ = writeln!(
        md,
        "Duration: **{:.1} s** | Steady media+DC rooms: **{}** | Churn sessions completed: **{}** ({:.2}/s) | ICE restarts: **{}** | Echoed: **{}** SRTP + **{}** DC\n",
        summary.duration_s,
        summary.steady_rooms,
        summary.sessions_completed,
        summary.sessions_per_sec,
        summary.ice_restarts_completed,
        summary.srtp_packets_echoed,
        summary.dc_messages_echoed,
    );
    let _ = writeln!(md, "| Metric | Value |");
    let _ = writeln!(md, "| --- | ---: |");
    let _ = writeln!(
        md,
        "| RSS initial / final / peak (MiB) | {:.2} / {:.2} / {:.2} |",
        summary.rss_initial_mib, summary.rss_final_mib, summary.rss_peak_mib
    );
    let _ = writeln!(
        md,
        "| RSS linear slope (KiB/min) | {:+.2} |",
        summary.rss_slope_kib_per_min
    );
    let _ = writeln!(
        md,
        "| RSS linear slope (bytes/session) | {:+.1} |",
        summary.rss_slope_bytes_per_session
    );
    let _ = writeln!(
        md,
        "| Open FDs initial / peak / final (delta) | {} / {} / {} ({:+}) |",
        summary.fd_initial, summary.fd_peak, summary.fd_final, summary.fd_delta_final
    );
    let _ = writeln!(
        md,
        "| Threads initial / final | {} / {} |",
        summary.threads_initial, summary.threads_final
    );
    let _ = writeln!(
        md,
        "| Rolling latency p50 first / last (drift) | {:.1} µs / {:.1} µs ({:+.1}%) |",
        summary.latency_p50_first_us, summary.latency_p50_last_us, summary.latency_p50_drift_pct
    );
    let _ = writeln!(
        md,
        "| Rolling latency p99 first / last (drift) | {:.1} µs / {:.1} µs ({:+.1}%) |",
        summary.latency_p99_first_us, summary.latency_p99_last_us, summary.latency_p99_drift_pct
    );

    let _ = writeln!(md, "\n### Time-Series Samples\n");
    let _ = writeln!(
        md,
        "| Elapsed (s) | RSS (MiB) | PSS (MiB) | FDs | Threads | Sessions | ICE Restarts | p50 (µs) | p99 (µs) |"
    );
    let _ = writeln!(
        md,
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for s in &samples {
        let pss_str = s
            .pss_mib
            .map_or_else(|| "n/a".to_owned(), |v| format!("{v:.2}"));
        let _ = writeln!(
            md,
            "| {:.1} | {:.2} | {} | {} | {} | {} | {} | {:.1} | {:.1} |",
            s.elapsed_s,
            s.rss_mib,
            pss_str,
            s.open_fds,
            s.threads,
            s.sessions_completed,
            s.ice_restarts_completed,
            s.window_lat_p50_us,
            s.window_lat_p99_us,
        );
    }
    let _ = writeln!(md);

    let report = SoakReport {
        suite: "soak_stability",
        summary,
        samples,
    };
    emit_outputs(&args, &report, &md);
}
