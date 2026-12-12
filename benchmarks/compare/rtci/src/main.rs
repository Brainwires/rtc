//! bench-rtci: the rtci driver of the comparison harness (`benchmarks/compare/README.md`).
//!
//! Every peer connection is an `RTCPeerConnection` driven by `rtci-stream-driver`'s single-threaded
//! `mio` reactor pool (`rtci_stream_driver::shard::ShardPool`, one OS thread per core) on loopback
//! UDP, with `recvmmsg` / `sendmmsg`, optional UDP GSO, and reusable `BytesMut` receive slabs.
//!
//! Configuration: the default media engine and the default interceptor chain
//! (`register_default_interceptors_with_options`), host candidates on 127.0.0.1 UDP only (no mDNS
//! sockets, no ICE-TCP gathering, matching `benchmarks/compare/README.md`). For the media
//! scenarios the congestion controller's start and floor are set to twice the offered rate, so the
//! pacer releases media as it is written and the figures measure the packet path's cost rather
//! than congestion control's ramp.

use bench_common::{
    Args, Counters, Failure, HIGH_WATER, IDLE_CONCURRENCY, LOW_WATER, Outcome, PACING_TICK, Pacer,
    RTT_WARMUP, Scenario, Snapshot, alloc,
};
use bytes::{Bytes, BytesMut};
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, Registry, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{
    RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId, RTCRtpTransceiverInit,
};
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandler, ShardPeerConfig, ShardPeerId, ShardPool,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

bench_common::install_counting_allocator!();

const STACK: &str = "rtci";
/// The tree's revision, given by `run.sh` at build time.
const VERSION: &str = match option_env!("RTCI_BENCH_REV") {
    Some(v) => v,
    None => "tree",
};
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Connection readiness observed by the main thread.
#[derive(Default)]
struct Status {
    connected: AtomicBool,
    failed: AtomicBool,
    open: AtomicBool,
    wake: (Mutex<()>, Condvar),
}

impl Status {
    fn notify(&self) {
        let _guard = self.wake.0.lock().unwrap_or_else(|e| e.into_inner());
        self.wake.1.notify_all();
    }
}

/// Inline round-trip latency pinger running directly on shard 0.
struct Ping {
    size: usize,
    total: u64,
    next: u64,
    sent_at: Instant,
    samples: Vec<Duration>,
    done: Option<mpsc::Sender<Vec<Duration>>>,
}

/// Inline paced RTP sender running directly on its peer's shard thread.
struct MediaSender {
    transceiver: RTCRtpTransceiverId,
    ssrc: u32,
    payload_type: u8,
    pps: u32,
    pacer: Option<Pacer>,
    payload: Bytes,
    seq: u16,
    sent: Arc<AtomicU64>,
    go: Arc<AtomicBool>,
    armed: bool,
}

/// Target of a same-shard SFU fan-out write.
#[derive(Clone, Copy)]
struct ForwardOut {
    peer_id: ShardPeerId,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    payload_type: u8,
}

/// What a peer connection does inline on its shard thread.
enum Role {
    Plain,
    BulkSender(Bytes),
    Sink(Arc<Counters>),
    Echo,
    Pinger(Box<Ping>),
    MediaSender(Box<MediaSender>),
    Forwarder(Vec<ForwardOut>),
}

struct PeerHandler {
    status: Arc<Status>,
    role: Role,
}

impl PeerHandler {
    fn new(status: Arc<Status>, role: Role) -> Self {
        Self { status, role }
    }
}

/// Sends messages until the channel's buffered amount reaches the high watermark.
fn fill(pc: &mut RTCPeerConnection, now: Instant, id: RTCDataChannelId, message: &Bytes) {
    let Some(mut dc) = pc.data_channel(id) else {
        return;
    };
    if dc.buffered_amount_low_threshold() != LOW_WATER as u32 {
        dc.set_buffered_amount_low_threshold(LOW_WATER as u32);
    }
    while (dc.buffered_amount() as usize) < HIGH_WATER {
        if dc.send(now, BytesMut::from(&message[..])).is_err() {
            return;
        }
    }
}

fn send_ping(pc: &mut RTCPeerConnection, now: Instant, id: RTCDataChannelId, ping: &mut Ping) {
    let payload = bench_common::payload(ping.size, ping.next);
    ping.sent_at = Instant::now();
    if let Some(mut dc) = pc.data_channel(id) {
        let _ = dc.send(now, BytesMut::from(&payload[..]));
    }
}

fn write_rtp_packet(
    pc: &mut RTCPeerConnection,
    now: Instant,
    out: ForwardOut,
    sequence_number: u16,
    timestamp: u32,
    marker: bool,
    payload: Bytes,
) {
    let Some(mut sender) = pc.rtp_sender(out.sender_id) else {
        return;
    };
    let _ = sender.write_rtp(
        now,
        rtci::rtp::Packet {
            header: rtci::rtp::header::Header {
                version: 2,
                payload_type: out.payload_type,
                sequence_number,
                timestamp,
                ssrc: out.ssrc,
                marker,
                ..Default::default()
            },
            payload,
        },
    );
}

impl ShardHandler for PeerHandler {
    fn on_connection_event(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        match event {
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => match state {
                RTCPeerConnectionState::Connected => {
                    self.status.connected.store(true, Ordering::Release);
                    self.status.notify();
                    if let Role::MediaSender(m) = &mut self.role
                        && !m.armed
                    {
                        m.armed = true;
                        ctx.schedule_tick(id, ctx.now() + PACING_TICK);
                    }
                }
                RTCPeerConnectionState::Failed => {
                    self.status.failed.store(true, Ordering::Release);
                    self.status.notify();
                }
                _ => {}
            },
            RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnOpen(dc_id) | RTCDataChannelEvent::OnDataChannel(dc_id),
            ) => {
                self.status.open.store(true, Ordering::Release);
                self.status.notify();
                let now = ctx.now();
                match &mut self.role {
                    Role::BulkSender(message) => {
                        if let Some(pc) = ctx.pc_mut(id) {
                            fill(pc, now, dc_id, message);
                        }
                    }
                    Role::Pinger(ping) => {
                        if let Some(pc) = ctx.pc_mut(id) {
                            send_ping(pc, now, dc_id, ping);
                        }
                    }
                    _ => {}
                }
            }
            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnBufferedAmountLow(
                dc_id,
            )) => {
                if let Role::BulkSender(message) = &self.role {
                    let now = ctx.now();
                    if let Some(pc) = ctx.pc_mut(id) {
                        fill(pc, now, dc_id, message);
                    }
                }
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
        match (message.message, &mut self.role) {
            (RTCMessage::DataChannelMessage(_, m), Role::Sink(c)) => c.add(m.data.len()),
            (RTCMessage::DataChannelMessage(dc_id, m), Role::Echo) => {
                let now = ctx.now();
                if let Some(pc) = ctx.pc_mut(id)
                    && let Some(mut dc) = pc.data_channel(dc_id)
                {
                    let _ = dc.send(now, m.data);
                }
            }
            (RTCMessage::DataChannelMessage(dc_id, m), Role::Pinger(ping))
                if bench_common::seq_of(&m.data) == Some(ping.next) =>
            {
                if ping.next >= RTT_WARMUP as u64 {
                    ping.samples.push(ping.sent_at.elapsed());
                }
                ping.next += 1;
                if ping.next < ping.total {
                    let now = ctx.now();
                    if let Some(pc) = ctx.pc_mut(id) {
                        send_ping(pc, now, dc_id, ping);
                    }
                } else if let Some(done) = ping.done.take() {
                    let _ = done.send(std::mem::take(&mut ping.samples));
                }
            }
            (RTCMessage::RtpPacket(_, p), Role::Sink(c)) => c.add(p.payload.len()),
            (RTCMessage::RtpPacket(_, p), Role::Forwarder(outs)) => {
                let now = ctx.now();
                let seq = p.header.sequence_number;
                let ts = p.header.timestamp;
                let marker = p.header.marker;
                let payload = p.payload;
                for &out in outs.iter() {
                    if let Some(pc) = ctx.pc_mut(out.peer_id) {
                        write_rtp_packet(pc, now, out, seq, ts, marker, payload.clone());
                    }
                }
            }
            _ => {}
        }
    }

    fn on_tick(&mut self, ctx: &mut ShardContext<'_>, id: ShardPeerId) {
        let Role::MediaSender(m) = &mut self.role else {
            return;
        };
        let now = ctx.now();
        ctx.schedule_tick(id, now + PACING_TICK);
        if !m.go.load(Ordering::Acquire) {
            return;
        }
        let pacer = m.pacer.get_or_insert_with(|| Pacer::new(m.pps));
        let n = pacer.due(now);
        if n == 0 {
            return;
        }
        let Some(pc) = ctx.pc_mut(id) else {
            return;
        };
        let Some(sender_id) = pc.rtp_transceiver(m.transceiver).and_then(|t| t.sender()) else {
            return;
        };
        let Some(mut sender) = pc.rtp_sender(sender_id) else {
            return;
        };
        for _ in 0..n {
            m.seq = m.seq.wrapping_add(1);
            let _ = sender.write_rtp(
                now,
                rtci::rtp::Packet {
                    header: rtci::rtp::header::Header {
                        version: 2,
                        payload_type: m.payload_type,
                        sequence_number: m.seq,
                        timestamp: u32::from(m.seq).wrapping_mul(3000),
                        ssrc: m.ssrc,
                        marker: true,
                        ..Default::default()
                    },
                    payload: m.payload.clone(),
                },
            );
        }
        m.sent.fetch_add(n, Ordering::Relaxed);
    }
}

/// What the media scenarios need of the interceptor chain: the controller's start and floor
/// at twice the offered rate (RTP and SRTP overhead included), its ceiling at least that.
fn interceptor_options(media_bps: Option<f64>) -> DefaultInterceptorOptions {
    let mut options = DefaultInterceptorOptions::default();
    if let Some(bps) = media_bps {
        let floor = 2.0 * bps;
        options.congestion_min_bitrate = floor;
        options.congestion_start_bitrate = floor;
        options.congestion_max_bitrate = options.congestion_max_bitrate.max(2.0 * floor);
    }
    options
}

fn shared_setting_engine() -> Result<Arc<rtci::peer_connection::configuration::setting_engine::SettingEngine>, BoxError> {
    static SHARED: std::sync::OnceLock<Arc<rtci::peer_connection::configuration::setting_engine::SettingEngine>> =
        std::sync::OnceLock::new();
    if let Some(se) = SHARED.get() {
        return Ok(Arc::clone(se));
    }
    let provider = rtci::crypto::default_provider()?;
    let se = Arc::new(
        SettingEngineBuilder::new()
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .with_crypto_provider(provider)
            .build(),
    );
    Ok(Arc::clone(SHARED.get_or_init(|| se)))
}

fn new_pc(media_bps: Option<f64>) -> Result<RTCPeerConnection, BoxError> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let (registry, _handles) = register_default_interceptors_with_options(
        Registry::new(),
        &mut media_engine,
        &interceptor_options(media_bps),
    )?;
    // Host candidates on 127.0.0.1 UDP only (benchmarks/compare/README.md).
    let setting_engine = shared_setting_engine()?;
    let pc = RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_shared_setting_engine(setting_engine)
        .build(Instant::now())?;
    Ok(pc)
}

#[derive(Clone, Copy, Default)]
struct PairSpec {
    channel: bool,
    ordered: bool,
    video: bool,
    media_bps: Option<f64>,
}

struct BuiltPair {
    pc_a: RTCPeerConnection,
    pc_b: RTCPeerConnection,
    sock_a: PreboundSocket,
    sock_b: PreboundSocket,
    video: Option<(RTCRtpTransceiverId, RTCRtpSenderId, u32, u8)>,
}

fn video_sender_params(
    pc: &mut RTCPeerConnection,
    transceiver: RTCRtpTransceiverId,
) -> Result<(RTCRtpSenderId, u32, u8), BoxError> {
    let sender_id = pc
        .rtp_transceiver(transceiver)
        .and_then(|t| t.sender())
        .ok_or("no sender")?;
    let mut sender = pc.rtp_sender(sender_id).ok_or("no sender")?;
    let parameters = sender.get_parameters();
    let ssrc = parameters
        .encodings
        .first()
        .and_then(|e| e.rtp_coding_parameters.ssrc)
        .ok_or("no SSRC")?;
    let payload_type = parameters
        .rtp_parameters
        .codecs
        .iter()
        .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case("video/vp8"))
        .ok_or("VP8 not negotiated")?
        .payload_type;
    Ok((sender_id, ssrc, payload_type))
}

/// Builds a negotiated offerer/answerer pair with pre-bound loopback UDP host sockets and
/// candidates already exchanged in-process (no trickle round-trips).
fn build_pair(spec: PairSpec) -> Result<BuiltPair, BoxError> {
    let mut pc_a = new_pc(spec.media_bps)?;
    let mut pc_b = new_pc(spec.media_bps)?;
    if spec.channel {
        pc_a.create_data_channel(
            "bench",
            Some(RTCDataChannelInit {
                ordered: spec.ordered,
                ..Default::default()
            }),
        )?;
    }
    let tx_id = if spec.video {
        Some(pc_a.add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(RTCRtpTransceiverInit {
                direction: RTCRtpTransceiverDirection::Sendonly,
                streams: vec![],
                send_encodings: vec![RTCRtpEncodingParameters {
                    active: true,
                    ..Default::default()
                }],
            }),
        )?)
    } else {
        None
    };

    let now = Instant::now();
    let offer = pc_a.create_offer(None)?;
    pc_a.set_local_description(now, offer.clone())?;
    let (sock_a, cand_a) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))?;
    let eoc = rtci::peer_connection::transport::RTCIceCandidateInit {
        candidate: String::new(),
        sdp_mid: Some("0".to_owned()),
        sdp_mline_index: Some(0),
        ..Default::default()
    };
    pc_a.add_local_candidate(cand_a.clone())?;
    pc_a.add_local_candidate(eoc.clone())?;

    pc_b.set_remote_description(now, offer)?;
    let answer = pc_b.create_answer(None)?;
    pc_b.set_local_description(now, answer.clone())?;
    let (sock_b, cand_b) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))?;
    pc_b.add_local_candidate(cand_b.clone())?;
    pc_b.add_local_candidate(eoc.clone())?;

    pc_a.set_remote_description(now, answer)?;
    pc_a.add_remote_candidate(cand_b)?;
    pc_a.add_remote_candidate(eoc.clone())?;
    pc_b.add_remote_candidate(cand_a)?;
    pc_b.add_remote_candidate(eoc)?;

    let video = if let Some(tx) = tx_id {
        let (sender_id, ssrc, pt) = video_sender_params(&mut pc_a, tx)?;
        Some((tx, sender_id, ssrc, pt))
    } else {
        None
    };

    Ok(BuiltPair {
        pc_a,
        pc_b,
        sock_a,
        sock_b,
        video,
    })
}

fn start_pair(
    pool: &ShardPool,
    built: BuiltPair,
    shard_a: usize,
    shard_b: usize,
    role_a: Role,
    role_b: Role,
) -> Result<([ShardPeerId; 2], [Arc<Status>; 2]), BoxError> {
    let status_a = Arc::new(Status::default());
    let status_b = Arc::new(Status::default());
    let cfg = ShardPeerConfig::on(vec![LOOPBACK]).with_gso(true);
    let rx_a = pool.shard(shard_a).start_add_peer(
        built.pc_a,
        cfg.clone(),
        vec![built.sock_a],
        false,
        Box::new(PeerHandler::new(Arc::clone(&status_a), role_a)),
    )?;
    let rx_b = pool.shard(shard_b).start_add_peer(
        built.pc_b,
        cfg,
        vec![built.sock_b],
        false,
        Box::new(PeerHandler::new(Arc::clone(&status_b), role_b)),
    )?;
    let id_a = rx_a.recv().map_err(|_| "shard stopped")??;
    let id_b = rx_b.recv().map_err(|_| "shard stopped")??;
    Ok(([id_a, id_b], [status_a, status_b]))
}

fn wait_up(statuses: &[Arc<Status>], channel: bool, timeout: Duration) -> Result<(), Failure> {
    let deadline = Instant::now() + timeout;
    for s in statuses {
        let mut guard = s.wake.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if statuses.iter().any(|st| st.failed.load(Ordering::Acquire)) {
                return Err(Failure::Error("connection failed".into()));
            }
            if s.connected.load(Ordering::Acquire) && (!channel || s.open.load(Ordering::Acquire)) {
                break;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(Failure::Error("timed out connecting".into()));
            };
            // Cap wait slice so a failure on a sibling status is still observed promptly.
            let (next_guard, _) = s
                .wake
                .1
                .wait_timeout(guard, remaining.min(Duration::from_millis(5)))
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
        }
    }
    Ok(())
}

/// The window: `warmup`, then `seconds` between two snapshots (allocations counted inside it
/// when asked).
fn window(args: &Args, counters: &Counters, sent: &AtomicU64) -> (Snapshot, Snapshot, u64) {
    std::thread::sleep(args.warmup_time());
    alloc::enable(args.count_allocs);
    let (a, s0) = (Snapshot::take(counters), sent.load(Ordering::Relaxed));
    std::thread::sleep(args.window());
    let (b, s1) = (Snapshot::take(counters), sent.load(Ordering::Relaxed));
    alloc::enable(false);
    (a, b, s1 - s0)
}

/// Bits a second of `pps` packets of `size` payload bytes, with RTP and SRTP overhead.
fn media_bps(pps: u32, size: usize) -> f64 {
    f64::from(pps) * (size as f64 + 12.0 + 10.0 + 28.0) * 8.0
}

fn throughput(args: &Args, pool: &ShardPool) -> Outcome {
    let counters = Arc::new(Counters::default());
    let message = Bytes::from(bench_common::payload(args.size, 0));
    let mut statuses = Vec::with_capacity(args.conns * 2);
    for i in 0..args.conns {
        let built = build_pair(PairSpec {
            channel: true,
            ordered: args.ordered,
            ..Default::default()
        })
        .map_err(Failure::from)?;
        let (_, s) = start_pair(
            pool,
            built,
            2 * i,
            2 * i + 1,
            Role::BulkSender(message.clone()),
            Role::Sink(Arc::clone(&counters)),
        )
        .map_err(Failure::from)?;
        statuses.extend(s);
    }
    wait_up(&statuses, true, args.connect_timeout())?;
    let (a, b, _) = window(args, &counters, &AtomicU64::new(0));
    Ok(bench_common::throughput_metrics(&a, &b))
}

fn rtt(args: &Args, pool: &ShardPool) -> Outcome {
    let (tx, rx) = mpsc::channel();
    let ping = Ping {
        size: args.size,
        total: (RTT_WARMUP + args.count) as u64,
        next: 0,
        sent_at: Instant::now(),
        samples: Vec::with_capacity(args.count),
        done: Some(tx),
    };
    let built = build_pair(PairSpec {
        channel: true,
        ordered: true,
        ..Default::default()
    })
    .map_err(Failure::from)?;
    let (_, statuses) =
        start_pair(pool, built, 0, 1, Role::Pinger(Box::new(ping)), Role::Echo)
            .map_err(Failure::from)?;
    wait_up(&statuses, true, args.connect_timeout())?;
    let mut samples = rx
        .recv_timeout(Duration::from_secs(5) + Duration::from_millis(5 * args.count as u64))
        .map_err(|_| Failure::Error("the round trips did not complete".into()))?;
    Ok(bench_common::latency_metrics(&mut samples, "us"))
}

fn media(args: &Args, pool: &ShardPool) -> Outcome {
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let payload = Bytes::from(bench_common::payload(args.size, 0));
    let spec = PairSpec {
        video: true,
        media_bps: Some(media_bps(args.pps, args.size)),
        ..Default::default()
    };
    let mut statuses = Vec::with_capacity(args.conns * 2);
    for i in 0..args.conns {
        let built = build_pair(spec).map_err(Failure::from)?;
        let (transceiver, _sender_id, ssrc, payload_type) =
            built.video.expect("video transceiver");
        let sender = MediaSender {
            transceiver,
            ssrc,
            payload_type,
            pps: args.pps,
            pacer: None,
            payload: payload.clone(),
            seq: 0,
            sent: Arc::clone(&sent),
            go: Arc::clone(&go),
            armed: false,
        };
        let (_, s) = start_pair(
            pool,
            built,
            2 * i,
            2 * i + 1,
            Role::MediaSender(Box::new(sender)),
            Role::Sink(Arc::clone(&counters)),
        )
        .map_err(Failure::from)?;
        statuses.extend(s);
    }
    wait_up(&statuses, false, args.connect_timeout())?;
    go.store(true, Ordering::Release);
    let (a, b, s) = window(args, &counters, &sent);
    Ok(bench_common::packet_metrics(&a, &b, s))
}

fn forward(args: &Args, pool: &ShardPool) -> Outcome {
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let spec = PairSpec {
        video: true,
        media_bps: Some(media_bps(args.pps, args.size)),
        ..Default::default()
    };
    let rest = (pool.len() - 1).max(1);
    let mut statuses = Vec::with_capacity((args.receivers + 1) * 2);
    let mut forward_outs = Vec::with_capacity(args.receivers);
    // All forwarder-side connections sit on shard 0 so forwarding is same-shard and zero-channel.
    for i in 0..args.receivers {
        let built = build_pair(spec).map_err(Failure::from)?;
        let (_transceiver, sender_id, ssrc, payload_type) =
            built.video.expect("video transceiver");
        let sub_shard = 1 + (i % rest);
        let (ids, s) = start_pair(
            pool,
            built,
            0,
            sub_shard,
            Role::Plain,
            Role::Sink(Arc::clone(&counters)),
        )
        .map_err(Failure::from)?;
        forward_outs.push(ForwardOut {
            peer_id: ids[0],
            sender_id,
            ssrc,
            payload_type,
        });
        statuses.extend(s);
    }
    let pub_built = build_pair(spec).map_err(Failure::from)?;
    let (pub_tx, _pub_sender_id, pub_ssrc, pub_pt) = pub_built.video.expect("video transceiver");
    let pub_sender = MediaSender {
        transceiver: pub_tx,
        ssrc: pub_ssrc,
        payload_type: pub_pt,
        pps: args.pps,
        pacer: None,
        payload: Bytes::from(bench_common::payload(args.size, 0)),
        seq: 0,
        sent: Arc::clone(&sent),
        go: Arc::clone(&go),
        armed: false,
    };
    let pub_shard = 1 % pool.len();
    let (_, s) = start_pair(
        pool,
        pub_built,
        pub_shard,
        0,
        Role::MediaSender(Box::new(pub_sender)),
        Role::Forwarder(forward_outs),
    )
    .map_err(Failure::from)?;
    statuses.extend(s);

    wait_up(&statuses, false, args.connect_timeout())?;
    go.store(true, Ordering::Release);
    let (a, b, s) = window(args, &counters, &sent);
    let mut m = bench_common::packet_metrics(&a, &b, s * args.receivers as u64);
    m.insert("receivers".into(), serde_json::json!(args.receivers));
    Ok(m)
}

fn setup(args: &Args, pool: &ShardPool) -> Outcome {
    let mut samples = Vec::with_capacity(args.count);
    let mut failures = 0u64;
    for _ in 0..args.count {
        let start = Instant::now();
        let built = match build_pair(PairSpec {
            channel: true,
            ordered: true,
            ..Default::default()
        }) {
            Ok(b) => b,
            Err(_) => {
                failures += 1;
                continue;
            }
        };
        match start_pair(pool, built, 0, 1, Role::Plain, Role::Plain) {
            Ok((ids, statuses)) => {
                match wait_up(&statuses, true, args.connect_timeout()) {
                    Ok(()) => samples.push(start.elapsed()),
                    Err(_) => failures += 1,
                }
                let _ = pool.shard(0).remove_peer(ids[0]);
                let _ = pool.shard(1).remove_peer(ids[1]);
            }
            Err(_) => failures += 1,
        }
    }
    let mut m = bench_common::latency_metrics(&mut samples, "ms");
    m.insert("failures".into(), serde_json::json!(failures));
    Ok(m)
}

fn idle(args: &Args, pool: &ShardPool) -> Outcome {
    let counters = Counters::default();
    let rss_before = bench_common::proc::rss_kib();
    let pss_before = bench_common::proc::pss_kib();
    let begin = Instant::now();
    let mut connected = 0usize;
    let mut all_ids: Vec<(usize, ShardPeerId)> = Vec::with_capacity(args.conns * 2);
    for batch in (0..args.conns).collect::<Vec<_>>().chunks(IDLE_CONCURRENCY) {
        let mut batch_statuses = Vec::with_capacity(batch.len());
        for &i in batch {
            let built = build_pair(PairSpec {
                channel: true,
                ordered: true,
                ..Default::default()
            })
            .map_err(Failure::from)?;
            let sa = 2 * i;
            let sb = 2 * i + 1;
            let (ids, statuses) =
                start_pair(pool, built, sa, sb, Role::Plain, Role::Plain).map_err(Failure::from)?;
            all_ids.push((sa, ids[0]));
            all_ids.push((sb, ids[1]));
            batch_statuses.push(statuses);
        }
        connected += batch_statuses
            .iter()
            .filter(|s| wait_up(&s[..], true, args.connect_timeout()).is_ok())
            .count();
    }
    let connect_s = begin.elapsed().as_secs_f64();
    std::thread::sleep(args.warmup_time());
    let a = Snapshot::take(&counters);
    std::thread::sleep(args.window());
    let b = Snapshot::take(&counters);
    let m = bench_common::idle_metrics(
        args.conns, connected, rss_before, pss_before, connect_s, &a, &b,
    );
    for (s, id) in all_ids {
        let _ = pool.shard(s).remove_peer(id);
    }
    Ok(m)
}

fn main() {
    alloc::mark_installed();
    let started = Instant::now();
    let args = Args::from_env(STACK, VERSION);
    let shards = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .max(2);
    let outcome = match ShardPool::new(shards) {
        Err(e) => Err(Failure::from(e)),
        Ok(pool) => match args.scenario {
            Scenario::Throughput => throughput(&args, &pool),
            Scenario::Rtt => rtt(&args, &pool),
            Scenario::Media => media(&args, &pool),
            Scenario::Forward => forward(&args, &pool),
            Scenario::Setup => setup(&args, &pool),
            Scenario::Idle => idle(&args, &pool),
        },
    };
    bench_common::emit(STACK, VERSION, &args, started, outcome);
}
