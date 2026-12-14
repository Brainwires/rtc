//! bench-rtci: the rtci driver of the comparison harness (`benchmarks/compare/README.md`).
//!
//! Every peer connection is an `RTCPeerConnection` driven by `rtci-stream-driver`'s single-threaded
//! `mio` reactor pool (`rtci_stream_driver::shard::ShardPool`, one OS thread per core) on loopback
//! UDP, with `recvmmsg` / `sendmmsg`, optional UDP GSO, and reusable `BytesMut` receive slabs.
//!
//! Configuration: the default media engine and the default interceptor chain
//! (`register_default_interceptors_with_options`), host candidates on 127.0.0.1 UDP only (no mDNS
//! sockets, no ICE-TCP gathering, matching `benchmarks/compare/README.md`). For the media
//! scenarios the congestion controller's start and floor are set to twice the offered rate and
//! the RFC 8083 RTP circuit breaker is disabled, so the pacer releases synthetic CBR media as it
//! is written and impaired-WAN cells measure the packet path rather than congestion control or
//! circuit-breaker shutdown (none of the peer stacks — Pion, webrtc-rs, str0m, rustrtc,
//! libdatachannel, or libwebrtc/Chrome — implement an RFC 8083 circuit breaker).
//!
//! Driver-specific flags:
//! - `--profile rfc|performance` (default `rfc`): selects `BehaviourProfile::Rfc` or
//!   `BehaviourProfile::Performance` (1 s RTCP cadence).
//! - `--direct-api`: wires media tracks, SSRCs, payload types, and SCTP directly via `rtci`'s
//!   SDP-less `DirectApi` instead of JSEP offer/answer.

use bench_common::{
    Args, Counters, Failure, HIGH_WATER, IDLE_CONCURRENCY, LOW_WATER, LatencyRecorder, Outcome,
    PACING_TICK, Pacer, RTT_WARMUP, Scenario, Snapshot, alloc,
};
use bytes::{Bytes, BytesMut};
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, Registry, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::{SettingEngine, SettingEngineBuilder};
use rtci::peer_connection::configuration::{BehaviourProfile, RTCConfigurationBuilder};
use rtci::peer_connection::direct::{DirectReceiveStream, DirectSendStream, RTCSctpCapabilities};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    RTCDtlsParameters, RTCDtlsRole, RTCIceCandidateInit, RTCIceParameters, RTCIceRole,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{
    RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverId, RTCRtpTransceiverInit,
};
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandle, ShardHandler, ShardPeerConfig, ShardPeerId,
    ShardPool,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

bench_common::install_counting_allocator!();

/// The tree's revision, given by `run.sh` at build time.
const VERSION: &str = match option_env!("RTCI_BENCH_REV") {
    Some(v) => v,
    None => "tree",
};
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const VP8_PT: u8 = 96;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

static NEXT_DIRECT_SSRC: AtomicU32 = AtomicU32::new(0x1000_0001);

#[derive(Clone, Copy, Debug)]
struct RtciOpts {
    profile: BehaviourProfile,
    direct_api: bool,
}

impl RtciOpts {
    fn stack_name(self) -> &'static str {
        match (self.profile, self.direct_api) {
            (BehaviourProfile::Performance, true) => "rtci-perf-direct",
            (BehaviourProfile::Performance, false) => "rtci-perf",
            (_, true) => "rtci-direct",
            (_, false) => "rtci",
        }
    }
}

/// Parses `--profile rfc|performance` and `--direct-api` from any position in `argv`, returning
/// `(opts, remaining_argv)` for `bench_common::Args::parse`.
fn parse_rtci_opts(argv: Vec<String>) -> Result<(RtciOpts, Vec<String>), String> {
    let mut profile = BehaviourProfile::Rfc;
    let mut direct_api = false;
    let mut rest = Vec::with_capacity(argv.len());
    let mut it = argv.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--direct-api" => direct_api = true,
            "--profile" => {
                let v = it
                    .next()
                    .ok_or("--profile needs a value (rfc|performance)")?;
                profile = match v.as_str() {
                    "rfc" => BehaviourProfile::Rfc,
                    "performance" => BehaviourProfile::Performance,
                    other => {
                        return Err(format!(
                            "--profile: unknown profile {other:?} (expected rfc or performance)"
                        ));
                    }
                };
            }
            _ => rest.push(arg),
        }
    }
    Ok((
        RtciOpts {
            profile,
            direct_api,
        },
        rest,
    ))
}

/// Connection readiness observed by the main thread.
struct Status {
    connected: AtomicBool,
    failed: AtomicBool,
    open: AtomicBool,
    dc_id: AtomicUsize,
    selected_pair_changes: AtomicU64,
    wake: (Mutex<()>, Condvar),
}

impl Default for Status {
    fn default() -> Self {
        Self {
            connected: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            open: AtomicBool::new(false),
            dc_id: AtomicUsize::new(usize::MAX),
            selected_pair_changes: AtomicU64::new(0),
            wake: (Mutex::new(()), Condvar::new()),
        }
    }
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

/// Pre-allocated slab for timestamped RTP payloads with zero heap allocations on the hot path.
///
/// The slab is promoted to `BytesMut`'s shared (`KIND_ARC`) representation at construction time
/// so every subsequent `split_to(size).freeze()` only bumps an atomic refcount until the slab
/// chunk is exhausted.
struct PayloadSlab {
    template: Vec<u8>,
    buf: BytesMut,
    chunk_pkts: usize,
    epoch: Instant,
}

impl PayloadSlab {
    fn new(size: usize, initial_pkts: usize, chunk_pkts: usize, epoch: Instant) -> Self {
        let template = bench_common::payload(size, 0);
        let total_pkts = initial_pkts.max(1) + 1;
        let mut buf = BytesMut::with_capacity(size * total_pkts);
        // Perform one dummy split before the timed window to promote `BytesMut` to KIND_ARC.
        buf.extend_from_slice(&template);
        let _ = buf.split_to(size).freeze();
        Self {
            template,
            buf,
            chunk_pkts: chunk_pkts.max(1),
            epoch,
        }
    }

    fn next_stamped(&mut self) -> Bytes {
        let size = self.template.len();
        if self.buf.capacity() < size {
            self.buf = BytesMut::with_capacity(size * self.chunk_pkts);
        }
        self.buf.extend_from_slice(&self.template);
        bench_common::stamp_payload_ns(&mut self.buf, bench_common::mono_ns(self.epoch));
        self.buf.split_to(size).freeze()
    }
}

enum PayloadSource {
    Static(Bytes),
    Stamped(PayloadSlab),
}

impl PayloadSource {
    fn next(&mut self) -> Bytes {
        match self {
            Self::Static(b) => b.clone(),
            Self::Stamped(slab) => slab.next_stamped(),
        }
    }
}

/// Inline paced RTP sender running directly on its peer's shard thread.
struct MediaSender {
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    payload_type: u8,
    pps: u32,
    pacer: Option<Pacer>,
    payload: PayloadSource,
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

/// Per-receiver RTP sink that records packet counts plus zero-alloc latency & jitter samples.
struct LatencySink {
    counters: Arc<Counters>,
    recorder: LatencyRecorder,
    collect: Arc<AtomicBool>,
    epoch: Instant,
    out: Arc<Mutex<Vec<LatencyRecorder>>>,
}

impl Drop for LatencySink {
    fn drop(&mut self) {
        let rec = std::mem::replace(&mut self.recorder, LatencyRecorder::empty());
        if let Ok(mut guard) = self.out.lock() {
            guard.push(rec);
        }
    }
}

struct ForwardedPacket {
    seq: u16,
    ts: u32,
    marker: bool,
    payload: Bytes,
}

/// Coalesced cross-shard fan-out channel: batches bursts into a single `ShardHandle::post` wake
/// per remote shard so multi-core `1→100` / `1→1000` forwarding scales across all shards without
/// per-packet wakeups.
struct RemoteShardFanout {
    handle: ShardHandle,
    outs: Arc<[ForwardOut]>,
    queue: Arc<Mutex<Vec<ForwardedPacket>>>,
    scheduled: Arc<AtomicBool>,
}

impl RemoteShardFanout {
    fn new(handle: ShardHandle, outs: Vec<ForwardOut>) -> Self {
        Self {
            handle,
            outs: Arc::from(outs),
            queue: Arc::new(Mutex::new(Vec::with_capacity(64))),
            scheduled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn push(&self, pkt: ForwardedPacket) {
        {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.push(pkt);
        }
        if !self.scheduled.swap(true, Ordering::AcqRel) {
            let queue = Arc::clone(&self.queue);
            let scheduled = Arc::clone(&self.scheduled);
            let outs = Arc::clone(&self.outs);
            let _ = self.handle.post(move |ctx| {
                loop {
                    let batch = {
                        let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                        if q.is_empty() {
                            scheduled.store(false, Ordering::Release);
                            break;
                        }
                        std::mem::take(&mut *q)
                    };
                    let now = ctx.now();
                    for pkt in batch {
                        for &out in outs.iter() {
                            if let Some(pc) = ctx.pc_mut(out.peer_id) {
                                write_rtp_packet(
                                    pc,
                                    now,
                                    out,
                                    pkt.seq,
                                    pkt.ts,
                                    pkt.marker,
                                    pkt.payload.clone(),
                                );
                            }
                        }
                    }
                    scheduled.store(false, Ordering::Release);
                    let more = !queue.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                    if !more || scheduled.swap(true, Ordering::AcqRel) {
                        break;
                    }
                }
            });
        }
    }
}

struct MultiShardForwarder {
    local_outs: Vec<ForwardOut>,
    remote_shards: Vec<RemoteShardFanout>,
}

/// What a peer connection does inline on its shard thread.
enum Role {
    Plain,
    BulkSender(Bytes),
    Sink(Arc<Counters>),
    LatencySink(Box<LatencySink>),
    Echo,
    Pinger(Box<Ping>),
    FailoverPinger(mpsc::Sender<u64>),
    MediaSender(Box<MediaSender>),
    Forwarder(Vec<ForwardOut>),
    MultiShardForwarder(Box<MultiShardForwarder>),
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
            RTCPeerConnectionEvent::OnSelectedCandidatePairChange(_) => {
                self.status
                    .selected_pair_changes
                    .fetch_add(1, Ordering::Release);
                self.status.notify();
            }
            RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnOpen(dc_id) | RTCDataChannelEvent::OnDataChannel(dc_id),
            ) => {
                self.status.dc_id.store(dc_id, Ordering::Release);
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
            (RTCMessage::DataChannelMessage(_, m), Role::FailoverPinger(tx)) => {
                if let Some(seq) = bench_common::seq_of(&m.data) {
                    let _ = tx.send(seq);
                }
            }
            (RTCMessage::RtpPacket(_, p), Role::Sink(c)) => c.add(p.payload.len()),
            (RTCMessage::RtpPacket(_, p), Role::LatencySink(sink)) => {
                sink.counters.add(p.payload.len());
                if sink.collect.load(Ordering::Relaxed) {
                    sink.recorder
                        .record_payload(p.header.ssrc, &p.payload, sink.epoch);
                }
            }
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
            (RTCMessage::RtpPacket(_, p), Role::MultiShardForwarder(fwd)) => {
                let now = ctx.now();
                let seq = p.header.sequence_number;
                let ts = p.header.timestamp;
                let marker = p.header.marker;
                let payload = p.payload;
                // Enqueue to remote shards first so they start encrypting in parallel while
                // shard 0 handles its local share.
                for remote in &fwd.remote_shards {
                    remote.push(ForwardedPacket {
                        seq,
                        ts,
                        marker,
                        payload: payload.clone(),
                    });
                }
                for &out in &fwd.local_outs {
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
        let Some(mut sender) = pc.rtp_sender(m.sender_id) else {
            return;
        };
        for _ in 0..n {
            m.seq = m.seq.wrapping_add(1);
            let payload = m.payload.next();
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
                    payload,
                },
            );
        }
        m.sent.fetch_add(n, Ordering::Relaxed);
    }
}

/// What the media scenarios need of the interceptor chain: the controller's start and floor
/// at twice the offered rate (RTP and SRTP overhead included), its ceiling at least that, and
/// the RFC 8083 RTP circuit breaker disabled. Because the synthetic CBR generator has no
/// adaptive encoder and congestion control's floor is pinned above the offered rate, leaving
/// the congestion circuit breaker enabled causes RFC 8083 §4.3 (`10 * R_tfrc`) to trip and
/// cease transmission under 100 ms RTT / 2% loss (~8.4 Mbit/s threshold vs 9.7 Mbit/s offered).
fn interceptor_options(
    media_bps: Option<f64>,
    profile: BehaviourProfile,
) -> DefaultInterceptorOptions {
    let mut options = DefaultInterceptorOptions::for_profile(profile);
    if let Some(bps) = media_bps {
        let floor = 2.0 * bps;
        options.congestion_min_bitrate = floor;
        options.congestion_start_bitrate = floor;
        options.congestion_max_bitrate = options.congestion_max_bitrate.max(2.0 * floor);
        options.circuit_breaker = false;
    }
    options
}

fn shared_setting_engine(profile: BehaviourProfile) -> Result<Arc<SettingEngine>, BoxError> {
    static SHARED: OnceLock<Arc<SettingEngine>> = OnceLock::new();
    if let Some(se) = SHARED.get() {
        return Ok(Arc::clone(se));
    }
    let provider = rtci::crypto::default_provider()?;
    let se = Arc::new(
        SettingEngineBuilder::new()
            .with_behaviour_profile(profile)
            .ice(|s| s.with_tcp_candidate_gathering(false))
            .with_crypto_provider(provider)
            .build(),
    );
    Ok(Arc::clone(SHARED.get_or_init(|| se)))
}

fn new_pc(
    media_bps: Option<f64>,
    profile: BehaviourProfile,
) -> Result<RTCPeerConnection, BoxError> {
    let mut media_engine = MediaEngine::for_profile(profile);
    media_engine.register_default_codecs()?;
    let (registry, _handles) = register_default_interceptors_with_options(
        Registry::new(),
        &mut media_engine,
        &interceptor_options(media_bps, profile),
    )?;
    // Host candidates on 127.0.0.1 UDP only (benchmarks/compare/README.md).
    let setting_engine = shared_setting_engine(profile)?;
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
    video_tracks: usize,
    media_bps: Option<f64>,
}

struct BuiltPair {
    pc_a: RTCPeerConnection,
    pc_b: RTCPeerConnection,
    sock_a: PreboundSocket,
    sock_b: PreboundSocket,
    cand_a: RTCIceCandidateInit,
    cand_b: RTCIceCandidateInit,
    video: Vec<(RTCRtpTransceiverId, RTCRtpSenderId, u32, u8)>,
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

fn eoc_candidate() -> RTCIceCandidateInit {
    RTCIceCandidateInit {
        candidate: String::new(),
        sdp_mid: Some("0".to_owned()),
        sdp_mline_index: Some(0),
        ..Default::default()
    }
}

/// Builds a pair wired via SDP-less `DirectApi`.
fn build_pair_direct(spec: PairSpec, profile: BehaviourProfile) -> Result<BuiltPair, BoxError> {
    let mut pc_a = new_pc(spec.media_bps, profile)?;
    let mut pc_b = new_pc(spec.media_bps, profile)?;
    let now = Instant::now();

    let (a_ufrag, a_pwd) = pc_a.direct_api().local_ice_credentials()?;
    let (b_ufrag, b_pwd) = pc_b.direct_api().local_ice_credentials()?;
    let a_fps = pc_a.direct_api().local_dtls_fingerprints()?;
    let b_fps = pc_b.direct_api().local_dtls_fingerprints()?;

    let vp8 = RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: "video/VP8".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        },
        payload_type: VP8_PT,
    };

    let mut video = Vec::with_capacity(spec.video_tracks);
    for i in 0..spec.video_tracks {
        let ssrc = NEXT_DIRECT_SSRC.fetch_add(1, Ordering::Relaxed);
        let mid = Some(i.to_string());
        let (tx_id, sender_id) = pc_a.direct_api().declare_send_stream(
            now,
            DirectSendStream {
                mid: mid.clone(),
                kind: RtpCodecKind::Video,
                ssrc,
                rtx_ssrc: None,
                fec_ssrc: None,
                rid: None,
                codec: vp8.clone(),
                rtx_payload_type: None,
                header_extensions: vec![],
                rtcp_reduced_size: true,
            },
        )?;
        let _ = pc_b.direct_api().declare_receive_stream(
            now,
            DirectReceiveStream {
                mid,
                kind: RtpCodecKind::Video,
                ssrc,
                rtx_ssrc: None,
                rid: None,
                codec: vp8.clone(),
                rtx_payload_type: None,
                header_extensions: vec![],
                track_id: None,
            },
        )?;
        video.push((tx_id, sender_id, ssrc, VP8_PT));
    }

    if spec.channel {
        let mut dc_init = RTCDataChannelInit::default();
        dc_init.ordered = spec.ordered;
        pc_a.create_data_channel("bench", Some(dc_init))?;
        pc_a.direct_api()
            .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;
        pc_b.direct_api()
            .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;
    }

    let (sock_a, cand_a) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))?;
    let (sock_b, cand_b) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))?;
    pc_a.direct_api().add_local_candidate(cand_a.clone())?;
    pc_b.direct_api().add_local_candidate(cand_b.clone())?;
    pc_a.direct_api().add_remote_candidate(cand_b.clone())?;
    pc_b.direct_api().add_remote_candidate(cand_a.clone())?;
    pc_a.direct_api().end_of_remote_candidates()?;
    pc_b.direct_api().end_of_remote_candidates()?;

    pc_a.direct_api().start_transport(
        now,
        RTCIceRole::Controlling,
        RTCIceParameters {
            username_fragment: b_ufrag,
            password: b_pwd,
            ice_lite: false,
        },
        RTCDtlsParameters {
            role: RTCDtlsRole::Auto,
            fingerprints: b_fps,
        },
        true,
    )?;
    pc_b.direct_api().start_transport(
        now,
        RTCIceRole::Controlled,
        RTCIceParameters {
            username_fragment: a_ufrag,
            password: a_pwd,
            ice_lite: false,
        },
        RTCDtlsParameters {
            role: RTCDtlsRole::Auto,
            fingerprints: a_fps,
        },
        true,
    )?;

    Ok(BuiltPair {
        pc_a,
        pc_b,
        sock_a,
        sock_b,
        cand_a,
        cand_b,
        video,
    })
}

/// Builds a negotiated offerer/answerer pair with pre-bound loopback UDP host sockets and
/// candidates already exchanged in-process (no trickle round-trips).
fn build_pair(spec: PairSpec, opts: RtciOpts) -> Result<BuiltPair, BoxError> {
    if opts.direct_api {
        return build_pair_direct(spec, opts.profile);
    }
    let mut pc_a = new_pc(spec.media_bps, opts.profile)?;
    let mut pc_b = new_pc(spec.media_bps, opts.profile)?;
    if spec.channel {
        let mut dc_init = RTCDataChannelInit::default();
        dc_init.ordered = spec.ordered;
        pc_a.create_data_channel("bench", Some(dc_init))?;
    }
    let mut tx_ids = Vec::with_capacity(spec.video_tracks);
    for _ in 0..spec.video_tracks {
        let mut tx_init = RTCRtpTransceiverInit::default();
        tx_init.direction = RTCRtpTransceiverDirection::Sendonly;
        tx_init.send_encodings = vec![RTCRtpEncodingParameters {
            active: true,
            ..Default::default()
        }];
        tx_ids.push(pc_a.add_transceiver_from_kind(RtpCodecKind::Video, Some(tx_init))?);
    }

    let now = Instant::now();
    let offer = pc_a.create_offer(None)?;
    pc_a.set_local_description(now, offer.clone())?;
    let (sock_a, cand_a) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))?;
    let eoc = eoc_candidate();
    pc_a.add_local_candidate(cand_a.clone())?;
    pc_a.add_local_candidate(eoc.clone())?;

    pc_b.set_remote_description(now, offer)?;
    let answer = pc_b.create_answer(None)?;
    pc_b.set_local_description(now, answer.clone())?;
    let (sock_b, cand_b) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))?;
    pc_b.add_local_candidate(cand_b.clone())?;
    pc_b.add_local_candidate(eoc.clone())?;

    pc_a.set_remote_description(now, answer)?;
    pc_a.add_remote_candidate(cand_b.clone())?;
    pc_a.add_remote_candidate(eoc.clone())?;
    pc_b.add_remote_candidate(cand_a.clone())?;
    pc_b.add_remote_candidate(eoc)?;

    let mut video = Vec::with_capacity(tx_ids.len());
    for tx in tx_ids {
        let (sender_id, ssrc, pt) = video_sender_params(&mut pc_a, tx)?;
        video.push((tx, sender_id, ssrc, pt));
    }

    Ok(BuiltPair {
        pc_a,
        pc_b,
        sock_a,
        sock_b,
        cand_a,
        cand_b,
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

fn wait_selected_changes(
    status: &Status,
    min_changes: u64,
    deadline: Instant,
) -> Result<(), Failure> {
    let mut guard = status.wake.0.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if status.failed.load(Ordering::Acquire) {
            return Err(Failure::Error(
                "connection failed during ICE restart".into(),
            ));
        }
        if status.selected_pair_changes.load(Ordering::Acquire) >= min_changes {
            return Ok(());
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(Failure::Error("timed out waiting for ICE restart".into()));
        };
        let (next_guard, _) = status
            .wake
            .1
            .wait_timeout(guard, remaining.min(Duration::from_millis(5)))
            .unwrap_or_else(|e| e.into_inner());
        guard = next_guard;
    }
}

/// Flushes all previously queued commands (such as `remove_peer`) on every shard.
fn barrier_shards(pool: &ShardPool) {
    for s in 0..pool.len() {
        let (tx, rx) = mpsc::sync_channel(1);
        if pool
            .shard(s)
            .post(move |_| {
                let _ = tx.send(());
            })
            .is_ok()
        {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
    }
}

/// The window: `warmup`, then `seconds` between two snapshots (allocations counted inside it
/// when asked). Optionally toggles `collect` so latency recorders only capture window packets.
fn window(
    args: &Args,
    counters: &Counters,
    sent: &AtomicU64,
    collect: Option<&AtomicBool>,
) -> (Snapshot, Snapshot, u64) {
    std::thread::sleep(args.warmup_time());
    if let Some(flag) = collect {
        flag.store(true, Ordering::Release);
    }
    alloc::enable(args.count_allocs);
    let (a, s0) = (Snapshot::take(counters), sent.load(Ordering::Relaxed));
    std::thread::sleep(args.window());
    let (b, s1) = (Snapshot::take(counters), sent.load(Ordering::Relaxed));
    alloc::enable(false);
    if let Some(flag) = collect {
        flag.store(false, Ordering::Release);
    }
    (a, b, s1 - s0)
}

/// Bits a second of `pps` packets of `size` payload bytes, with RTP and SRTP overhead.
fn media_bps(pps: u32, size: usize) -> f64 {
    f64::from(pps) * (size as f64 + 12.0 + 10.0 + 28.0) * 8.0
}

fn throughput(args: &Args, pool: &ShardPool, opts: RtciOpts) -> Outcome {
    let counters = Arc::new(Counters::default());
    let message = Bytes::from(bench_common::payload(args.size, 0));
    let mut statuses = Vec::with_capacity(args.conns * 2);
    for i in 0..args.conns {
        let built = build_pair(
            PairSpec {
                channel: true,
                ordered: args.ordered,
                ..Default::default()
            },
            opts,
        )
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
    let (a, b, _) = window(args, &counters, &AtomicU64::new(0), None);
    Ok(bench_common::throughput_metrics(&a, &b))
}

fn rtt(args: &Args, pool: &ShardPool, opts: RtciOpts) -> Outcome {
    let (tx, rx) = mpsc::channel();
    let ping = Ping {
        size: args.size,
        total: (RTT_WARMUP + args.count) as u64,
        next: 0,
        sent_at: Instant::now(),
        samples: Vec::with_capacity(args.count),
        done: Some(tx),
    };
    let built = build_pair(
        PairSpec {
            channel: true,
            ordered: true,
            ..Default::default()
        },
        opts,
    )
    .map_err(Failure::from)?;
    let (_, statuses) = start_pair(pool, built, 0, 1, Role::Pinger(Box::new(ping)), Role::Echo)
        .map_err(Failure::from)?;
    wait_up(&statuses, true, args.connect_timeout())?;
    let mut samples = rx
        .recv_timeout(Duration::from_secs(10) + Duration::from_millis(50 * args.count as u64))
        .map_err(|_| Failure::Error("the round trips did not complete".into()))?;
    Ok(bench_common::latency_metrics(&mut samples, "us"))
}

fn media(args: &Args, pool: &ShardPool, opts: RtciOpts, started: Instant) -> Outcome {
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let collect = Arc::new(AtomicBool::new(false));
    // Stamp payloads and measure jitter when connection count is small (keeps scale 1000-conn
    // memory lean and preserves 0 hot-path allocations).
    let measure_jitter = args.conns <= 10 && args.size >= 16;
    let recorders_out = Arc::new(Mutex::new(Vec::with_capacity(args.conns)));
    let static_payload = Bytes::from(bench_common::payload(args.size, 0));
    let spec = PairSpec {
        video_tracks: 1,
        media_bps: Some(media_bps(args.pps, args.size)),
        ..Default::default()
    };
    let expected_pkts = ((args.warmup + args.seconds + 2.0) * f64::from(args.pps)).ceil() as usize;
    let mut statuses = Vec::with_capacity(args.conns * 2);
    let mut all_ids = Vec::with_capacity(args.conns * 2);
    for i in 0..args.conns {
        let built = build_pair(spec, opts).map_err(Failure::from)?;
        let (_tx, sender_id, ssrc, payload_type) = built.video[0];
        let payload = if measure_jitter {
            PayloadSource::Stamped(PayloadSlab::new(
                args.size,
                expected_pkts.min(32_768),
                4096,
                started,
            ))
        } else {
            PayloadSource::Static(static_payload.clone())
        };
        let sender = MediaSender {
            sender_id,
            ssrc,
            payload_type,
            pps: args.pps,
            pacer: None,
            payload,
            seq: 0,
            sent: Arc::clone(&sent),
            go: Arc::clone(&go),
            armed: false,
        };
        let rx_role = if measure_jitter {
            Role::LatencySink(Box::new(LatencySink {
                counters: Arc::clone(&counters),
                recorder: LatencyRecorder::new(
                    (f64::from(args.pps) * args.seconds) as u64,
                    LatencyRecorder::recommended_cap(args.conns),
                    2,
                ),
                collect: Arc::clone(&collect),
                epoch: started,
                out: Arc::clone(&recorders_out),
            }))
        } else {
            Role::Sink(Arc::clone(&counters))
        };
        let sa = 2 * i;
        let sb = 2 * i + 1;
        let (ids, s) = start_pair(
            pool,
            built,
            sa,
            sb,
            Role::MediaSender(Box::new(sender)),
            rx_role,
        )
        .map_err(Failure::from)?;
        all_ids.push((sa, ids[0]));
        all_ids.push((sb, ids[1]));
        statuses.extend(s);
    }
    wait_up(&statuses, false, args.connect_timeout())?;
    go.store(true, Ordering::Release);
    let (a, b, s) = window(
        args,
        &counters,
        &sent,
        measure_jitter.then_some(collect.as_ref()),
    );
    let mut m = bench_common::packet_metrics(&a, &b, s);
    if measure_jitter {
        for (shard, id) in all_ids {
            let _ = pool.shard(shard).remove_peer(id);
        }
        barrier_shards(pool);
        let recs = recorders_out.lock().unwrap_or_else(|e| e.into_inner());
        bench_common::merge_media_jitter_metrics(&recs, &mut m);
    }
    Ok(m)
}

fn forward(args: &Args, pool: &ShardPool, opts: RtciOpts, started: Instant) -> Outcome {
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let collect = Arc::new(AtomicBool::new(false));
    let recorders_out = Arc::new(Mutex::new(Vec::with_capacity(args.receivers)));
    let cap = LatencyRecorder::recommended_cap(args.receivers);
    let expected_per_rx = (f64::from(args.pps) * args.seconds).ceil() as u64;
    let spec = PairSpec {
        video_tracks: 1,
        media_bps: Some(media_bps(args.pps, args.size)),
        ..Default::default()
    };
    let num_shards = pool.len();
    let multi_shard = args.receivers > 16 && num_shards > 1;
    // Scale forwarding shards with fan-out (~25 receivers/shard, capped at 8) so 1->100 on
    // many-core hosts uses 4 shards instead of waking 17 shards for 5 receivers each, while
    // 4-vCPU hosts still utilize every core for both 1->100 and 1->1,000.
    let fwd_shards = if multi_shard {
        (args.receivers / 25).clamp(2, num_shards.min(8))
    } else {
        1
    };
    let rest = (num_shards - 1).max(1);
    let mut statuses = Vec::with_capacity((args.receivers + 1) * 2);
    let mut per_shard_outs: Vec<Vec<ForwardOut>> = (0..num_shards).map(|_| Vec::new()).collect();
    let mut sub_ids = Vec::with_capacity(args.receivers * 2);
    for i in 0..args.receivers {
        let built = build_pair(spec, opts).map_err(Failure::from)?;
        let (_tx, sender_id, ssrc, payload_type) = built.video[0];
        let (fwd_shard, sub_shard) = if multi_shard {
            let fs = i % fwd_shards;
            let ss = if num_shards > fwd_shards {
                fwd_shards + (i % (num_shards - fwd_shards))
            } else {
                (fs + 1) % num_shards
            };
            (fs, ss)
        } else {
            (0, 1 + (i % rest))
        };
        let (ids, s) = start_pair(
            pool,
            built,
            fwd_shard,
            sub_shard,
            Role::Plain,
            Role::LatencySink(Box::new(LatencySink {
                counters: Arc::clone(&counters),
                recorder: LatencyRecorder::new(expected_per_rx, cap, 2),
                collect: Arc::clone(&collect),
                epoch: started,
                out: Arc::clone(&recorders_out),
            })),
        )
        .map_err(Failure::from)?;
        per_shard_outs[fwd_shard].push(ForwardOut {
            peer_id: ids[0],
            sender_id,
            ssrc,
            payload_type,
        });
        sub_ids.push((fwd_shard, ids[0]));
        sub_ids.push((sub_shard, ids[1]));
        statuses.extend(s);
    }
    let pub_built = build_pair(spec, opts).map_err(Failure::from)?;
    let (_pub_tx, pub_sender_id, pub_ssrc, pub_pt) = pub_built.video[0];
    let slab_pkts = ((args.warmup + args.seconds + 2.0) * f64::from(args.pps)).ceil() as usize;
    let pub_sender = MediaSender {
        sender_id: pub_sender_id,
        ssrc: pub_ssrc,
        payload_type: pub_pt,
        pps: args.pps,
        pacer: None,
        payload: PayloadSource::Stamped(PayloadSlab::new(
            args.size,
            slab_pkts.min(32_768),
            4096,
            started,
        )),
        seq: 0,
        sent: Arc::clone(&sent),
        go: Arc::clone(&go),
        armed: false,
    };
    let pub_shard = 1 % num_shards;
    let mut shard_iter = per_shard_outs.into_iter().enumerate();
    let local_outs = shard_iter.next().map(|(_, v)| v).unwrap_or_default();
    let fwd_role = if multi_shard {
        let remote_shards = shard_iter
            .filter(|(_, outs)| !outs.is_empty())
            .map(|(s, outs)| RemoteShardFanout::new(pool.shard(s).clone(), outs))
            .collect();
        Role::MultiShardForwarder(Box::new(MultiShardForwarder {
            local_outs,
            remote_shards,
        }))
    } else {
        Role::Forwarder(local_outs)
    };
    let (pub_ids, s) = start_pair(
        pool,
        pub_built,
        pub_shard,
        0,
        Role::MediaSender(Box::new(pub_sender)),
        fwd_role,
    )
    .map_err(Failure::from)?;
    statuses.extend(s);

    wait_up(&statuses, false, args.connect_timeout())?;
    go.store(true, Ordering::Release);
    let (a, b, s) = window(args, &counters, &sent, Some(&collect));
    let mut m = bench_common::packet_metrics(&a, &b, s * args.receivers as u64);
    m.insert("receivers".into(), serde_json::json!(args.receivers));

    // Remove peers and flush shards to collect every receiver's pre-allocated LatencyRecorder.
    let _ = pool.shard(pub_shard).remove_peer(pub_ids[0]);
    let _ = pool.shard(0).remove_peer(pub_ids[1]);
    for (shard, id) in sub_ids {
        let _ = pool.shard(shard).remove_peer(id);
    }
    barrier_shards(pool);
    let recs = recorders_out.lock().unwrap_or_else(|e| e.into_inner());
    bench_common::merge_fwd_latency_metrics(&recs, &mut m);
    Ok(m)
}

fn room(args: &Args, pool: &ShardPool, opts: RtciOpts, started: Instant) -> Outcome {
    let n = args.participants;
    let rss_before = bench_common::proc::rss_kib();
    let counters = Arc::new(Counters::default());
    let sent = Arc::new(AtomicU64::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let collect = Arc::new(AtomicBool::new(false));
    let recorders_out = Arc::new(Mutex::new(Vec::with_capacity(n)));
    let cap = LatencyRecorder::recommended_cap(n);
    let expected_per_rx = ((n - 1) as f64 * f64::from(args.pps) * args.seconds).ceil() as u64;
    let rest = (pool.len() - 1).max(1);

    let sub_spec = PairSpec {
        video_tracks: n - 1,
        media_bps: Some(media_bps(
            args.pps.saturating_mul((n - 1) as u32),
            args.size,
        )),
        ..Default::default()
    };
    let pub_spec = PairSpec {
        video_tracks: 1,
        media_bps: Some(media_bps(args.pps, args.size)),
        ..Default::default()
    };

    let mut statuses = Vec::with_capacity(n * 4);
    let mut all_ids = Vec::with_capacity(n * 4);
    let mut forward_outs: Vec<Vec<ForwardOut>> =
        (0..n).map(|_| Vec::with_capacity(n - 1)).collect();

    // Subscriber links: SFU (shard 0) -> participant j (N-1 video tracks per participant).
    for j in 0..n {
        let built = build_pair(sub_spec, opts).map_err(Failure::from)?;
        let video_tracks = built.video.clone();
        let sub_shard = 1 + (j % rest);
        let (ids, s) = start_pair(
            pool,
            built,
            0,
            sub_shard,
            Role::Plain,
            Role::LatencySink(Box::new(LatencySink {
                counters: Arc::clone(&counters),
                recorder: LatencyRecorder::new(expected_per_rx, cap, n),
                collect: Arc::clone(&collect),
                epoch: started,
                out: Arc::clone(&recorders_out),
            })),
        )
        .map_err(Failure::from)?;
        let mut track_idx = 0;
        for (i, outs) in forward_outs.iter_mut().enumerate() {
            if i == j {
                continue;
            }
            let (_tx, sender_id, ssrc, payload_type) = video_tracks[track_idx];
            track_idx += 1;
            outs.push(ForwardOut {
                peer_id: ids[0],
                sender_id,
                ssrc,
                payload_type,
            });
        }
        all_ids.push((0, ids[0]));
        all_ids.push((sub_shard, ids[1]));
        statuses.extend(s);
    }

    // Publisher links: participant i -> SFU (shard 0), which fans out to the other N-1 participants.
    let slab_pkts = ((args.warmup + args.seconds + 2.0) * f64::from(args.pps)).ceil() as usize;
    for (i, outs) in forward_outs.into_iter().enumerate() {
        let built = build_pair(pub_spec, opts).map_err(Failure::from)?;
        let (_tx, sender_id, ssrc, payload_type) = built.video[0];
        let pub_sender = MediaSender {
            sender_id,
            ssrc,
            payload_type,
            pps: args.pps,
            pacer: None,
            payload: PayloadSource::Stamped(PayloadSlab::new(
                args.size,
                slab_pkts.min(256),
                256,
                started,
            )),
            seq: 0,
            sent: Arc::clone(&sent),
            go: Arc::clone(&go),
            armed: false,
        };
        let pub_shard = 1 + (i % rest);
        let (ids, s) = start_pair(
            pool,
            built,
            pub_shard,
            0,
            Role::MediaSender(Box::new(pub_sender)),
            Role::Forwarder(outs),
        )
        .map_err(Failure::from)?;
        all_ids.push((pub_shard, ids[0]));
        all_ids.push((0, ids[1]));
        statuses.extend(s);
    }

    wait_up(&statuses, false, args.connect_timeout())?;
    go.store(true, Ordering::Release);
    let (a, b, s) = window(args, &counters, &sent, Some(&collect));

    // Read RSS before tearing down connections, then collect latency recorders.
    let rss_after = bench_common::proc::rss_kib();
    for (shard, id) in all_ids {
        let _ = pool.shard(shard).remove_peer(id);
    }
    barrier_shards(pool);
    let recs = recorders_out.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = bench_common::room_metrics(n, rss_before, &a, &b, s * (n - 1) as u64, &recs);
    if let (Some(before), Some(after)) = (rss_before, rss_after) {
        m.insert("rss_after_kib".into(), serde_json::json!(after));
        m.insert(
            "rss_per_participant_bytes".into(),
            serde_json::json!(((after as f64 - before as f64) * 1024.0 / n as f64).round()),
        );
    }
    Ok(m)
}

fn setup(args: &Args, pool: &ShardPool, opts: RtciOpts) -> Outcome {
    let mut samples = Vec::with_capacity(args.count);
    let mut failures = 0u64;
    for _ in 0..args.count {
        let start = Instant::now();
        let built = match build_pair(
            PairSpec {
                channel: true,
                ordered: true,
                ..Default::default()
            },
            opts,
        ) {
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

fn send_dc_probe(
    pool: &ShardPool,
    shard: usize,
    peer_id: ShardPeerId,
    dc_id: RTCDataChannelId,
    seq: u64,
) -> Result<(), Failure> {
    let msg = bench_common::payload(64, seq);
    pool.shard(shard)
        .call(peer_id, move |ctx, id| {
            let now = ctx.now();
            let pc = ctx.pc_mut(id).ok_or_else(|| "peer gone".to_string())?;
            let mut dc = pc
                .data_channel(dc_id)
                .ok_or_else(|| "no data channel".to_string())?;
            dc.send(now, BytesMut::from(&msg[..]))
                .map_err(|e| e.to_string())
        })
        .map_err(|e| Failure::Error(e.to_string()))?
        .map_err(Failure::Error)
}

fn wait_echo(rx: &mpsc::Receiver<u64>, expected: u64, timeout: Duration) -> Result<(), Failure> {
    let deadline = Instant::now() + timeout;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(Failure::Error(format!("no echo for seq {expected}")));
        };
        match rx.recv_timeout(rem) {
            Ok(seq) if seq == expected => return Ok(()),
            Ok(_) => continue,
            Err(_) => return Err(Failure::Error(format!("no echo for seq {expected}"))),
        }
    }
}

fn failover(args: &Args, pool: &ShardPool, opts: RtciOpts) -> Outcome {
    if opts.direct_api {
        return Err(Failure::NotApplicable(
            "failover requires SDP ICE restart (not applicable to DirectApi)".into(),
        ));
    }
    let mut samples = Vec::with_capacity(args.count);
    let mut failures = 0u64;
    let eoc = eoc_candidate();

    for _ in 0..args.count {
        let (echo_tx, echo_rx) = mpsc::channel();
        let built = match build_pair(
            PairSpec {
                channel: true,
                ordered: true,
                ..Default::default()
            },
            opts,
        ) {
            Ok(b) => b,
            Err(_) => {
                failures += 1;
                continue;
            }
        };
        let cand_a = built.cand_a.clone();
        let cand_b = built.cand_b.clone();
        let Ok((ids, statuses)) =
            start_pair(pool, built, 0, 1, Role::FailoverPinger(echo_tx), Role::Echo)
        else {
            failures += 1;
            continue;
        };

        let result: Result<Duration, Failure> = (|| {
            wait_up(&statuses, true, args.connect_timeout())?;
            let dc_id = statuses[0].dc_id.load(Ordering::Acquire);
            if dc_id == usize::MAX {
                return Err(Failure::Error("data channel id unavailable".into()));
            }
            // Warmup probe before timing to ensure the DataChannel is live.
            send_dc_probe(pool, 0, ids[0], dc_id, 1)?;
            wait_echo(&echo_rx, 1, Duration::from_secs(5))?;

            let base_a = statuses[0].selected_pair_changes.load(Ordering::Acquire);
            let base_b = statuses[1].selected_pair_changes.load(Ordering::Acquire);
            let deadline = Instant::now() + args.connect_timeout();
            let start = Instant::now();

            // 1. Offerer initiates ICE restart and re-adds local host candidate.
            let cand_a_offer = cand_a.clone();
            let eoc_offer = eoc.clone();
            let offer = pool
                .shard(0)
                .call(ids[0], move |ctx, id| -> Result<_, String> {
                    let now = ctx.now();
                    let pc = ctx.pc_mut(id).ok_or_else(|| "peer gone".to_string())?;
                    pc.restart_ice();
                    let offer = pc.create_offer(None).map_err(|e| e.to_string())?;
                    pc.set_local_description(now, offer.clone())
                        .map_err(|e| e.to_string())?;
                    pc.add_local_candidate(cand_a_offer)
                        .map_err(|e| e.to_string())?;
                    pc.add_local_candidate(eoc_offer)
                        .map_err(|e| e.to_string())?;
                    Ok(offer)
                })
                .map_err(|e| Failure::Error(e.to_string()))?
                .map_err(Failure::Error)?;

            // 2. Answerer accepts restart offer, creates answer, and supplies candidates.
            let cand_a_ans = cand_a.clone();
            let cand_b_ans = cand_b.clone();
            let eoc_ans = eoc.clone();
            let answer = pool
                .shard(1)
                .call(ids[1], move |ctx, id| -> Result<_, String> {
                    let now = ctx.now();
                    let pc = ctx.pc_mut(id).ok_or_else(|| "peer gone".to_string())?;
                    pc.set_remote_description(now, offer)
                        .map_err(|e| e.to_string())?;
                    let answer = pc.create_answer(None).map_err(|e| e.to_string())?;
                    pc.set_local_description(now, answer.clone())
                        .map_err(|e| e.to_string())?;
                    pc.add_local_candidate(cand_b_ans)
                        .map_err(|e| e.to_string())?;
                    pc.add_local_candidate(eoc_ans.clone())
                        .map_err(|e| e.to_string())?;
                    pc.add_remote_candidate(cand_a_ans)
                        .map_err(|e| e.to_string())?;
                    pc.add_remote_candidate(eoc_ans)
                        .map_err(|e| e.to_string())?;
                    Ok(answer)
                })
                .map_err(|e| Failure::Error(e.to_string()))?
                .map_err(Failure::Error)?;

            // 3. Offerer accepts restart answer and remote candidate.
            let cand_b_fin = cand_b.clone();
            let eoc_fin = eoc.clone();
            pool.shard(0)
                .call(ids[0], move |ctx, id| -> Result<(), String> {
                    let now = ctx.now();
                    let pc = ctx.pc_mut(id).ok_or_else(|| "peer gone".to_string())?;
                    pc.set_remote_description(now, answer)
                        .map_err(|e| e.to_string())?;
                    pc.add_remote_candidate(cand_b_fin)
                        .map_err(|e| e.to_string())?;
                    pc.add_remote_candidate(eoc_fin)
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })
                .map_err(|e| Failure::Error(e.to_string()))?
                .map_err(Failure::Error)?;

            // 4. Wait until both sides have selected the new ICE generation's pair.
            wait_selected_changes(&statuses[0], base_a + 1, deadline)?;
            wait_selected_changes(&statuses[1], base_b + 1, deadline)?;

            // 5. Measure DataChannel echo round trip after restart completes.
            send_dc_probe(pool, 0, ids[0], dc_id, 2)?;
            wait_echo(&echo_rx, 2, Duration::from_secs(5))?;
            Ok(start.elapsed())
        })();

        match result {
            Ok(d) => samples.push(d),
            Err(_) => failures += 1,
        }
        let _ = pool.shard(0).remove_peer(ids[0]);
        let _ = pool.shard(1).remove_peer(ids[1]);
        barrier_shards(pool);
    }

    Ok(bench_common::failover_metrics(&mut samples, failures))
}

fn idle(args: &Args, pool: &ShardPool, opts: RtciOpts) -> Outcome {
    let counters = Counters::default();
    let rss_before = bench_common::proc::rss_kib();
    let pss_before = bench_common::proc::pss_kib();
    let begin = Instant::now();
    let mut connected = 0usize;
    let mut all_ids: Vec<(usize, ShardPeerId)> = Vec::with_capacity(args.conns * 2);
    for batch in (0..args.conns).collect::<Vec<_>>().chunks(IDLE_CONCURRENCY) {
        let mut batch_statuses = Vec::with_capacity(batch.len());
        for &i in batch {
            let built = build_pair(
                PairSpec {
                    channel: true,
                    ordered: true,
                    ..Default::default()
                },
                opts,
            )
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
    let raw_argv: Vec<String> = std::env::args().skip(1).collect();
    let (opts, rest) = match parse_rtci_opts(raw_argv) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({"stack": "rtci", "version": VERSION, "status": "error", "reason": e})
            );
            std::process::exit(2);
        }
    };
    let stack = opts.stack_name();
    let args = match Args::parse(&rest) {
        Ok(a) => a,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({"stack": stack, "version": VERSION, "status": "error", "reason": e})
            );
            std::process::exit(2);
        }
    };
    let shards = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .max(2);
    let outcome = match ShardPool::new(shards) {
        Err(e) => Err(Failure::from(e)),
        Ok(pool) => match args.scenario {
            Scenario::Throughput => throughput(&args, &pool, opts),
            Scenario::Rtt => rtt(&args, &pool, opts),
            Scenario::Media => media(&args, &pool, opts, started),
            Scenario::Forward => forward(&args, &pool, opts, started),
            Scenario::Room => room(&args, &pool, opts, started),
            Scenario::Setup => setup(&args, &pool, opts),
            Scenario::Failover => failover(&args, &pool, opts),
            Scenario::Idle => idle(&args, &pool, opts),
        },
    };
    bench_common::emit(stack, VERSION, &args, started, outcome);
}

#[cfg(test)]
mod tests {
    use super::*;

    static ALLOC_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn parse_rtci_opts_accepts_flags_in_any_position() {
        let _guard = ALLOC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (opts, rest) = parse_rtci_opts(
            ["--profile", "performance", "forward", "--receivers", "10"]
                .into_iter()
                .map(String::from)
                .collect(),
        )
        .unwrap();
        assert_eq!(opts.profile, BehaviourProfile::Performance);
        assert!(!opts.direct_api);
        assert_eq!(opts.stack_name(), "rtci-perf");
        let parsed = Args::parse(&rest).unwrap();
        assert_eq!(parsed.scenario, Scenario::Forward);
        assert_eq!(parsed.receivers, 10);

        let (opts, rest) = parse_rtci_opts(
            ["room", "--participants", "10", "--direct-api"]
                .into_iter()
                .map(String::from)
                .collect(),
        )
        .unwrap();
        assert_eq!(opts.profile, BehaviourProfile::Rfc);
        assert!(opts.direct_api);
        assert_eq!(opts.stack_name(), "rtci-direct");
        let parsed = Args::parse(&rest).unwrap();
        assert_eq!(parsed.scenario, Scenario::Room);
        assert_eq!(parsed.participants, 10);

        assert!(
            parse_rtci_opts(
                ["--profile", "bogus", "media"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
            .is_err()
        );
    }

    #[test]
    fn payload_slab_and_latency_recorder_zero_hot_path_allocs() {
        let _guard = ALLOC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        alloc::mark_installed();
        let epoch = Instant::now();
        let mut slab = PayloadSlab::new(1200, 512, 512, epoch);
        let mut rec = LatencyRecorder::new(500, 500, 2);
        // Keep slices alive in a pre-allocated ring (simulating NACK history) to prove 0 allocs.
        let mut retained: Vec<Bytes> = Vec::with_capacity(500);

        alloc::enable(true);
        let (a0, _) = alloc::counts();
        for _ in 0..500 {
            let p = slab.next_stamped();
            rec.record_payload(0x1122_3344, &p, epoch);
            retained.push(p);
        }
        let (a1, _) = alloc::counts();
        alloc::enable(false);

        assert_eq!(a1 - a0, 0, "expected zero hot-path allocations");
        assert_eq!(retained.len(), 500);
        let mut m = serde_json::Map::new();
        bench_common::merge_fwd_latency_metrics(&[rec], &mut m);
        assert!(m.contains_key("fwd_p50_us"));
        assert!(m.contains_key("fwd_p999_us"));
        assert!(m.contains_key("fwd_jitter_us"));
    }

    #[test]
    fn interceptor_options_disables_circuit_breaker_for_synthetic_cbr_media() {
        let _guard = ALLOC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let bps = media_bps(1000, 1200);
        for profile in [BehaviourProfile::Rfc, BehaviourProfile::Performance] {
            let media_opts = interceptor_options(Some(bps), profile);
            assert!(
                !media_opts.circuit_breaker,
                "synthetic CBR media must disable RFC 8083 circuit breaker for {profile:?}"
            );
            assert!(media_opts.congestion_min_bitrate >= 2.0 * bps);
            assert!(media_opts.congestion_start_bitrate >= 2.0 * bps);

            let dc_opts = interceptor_options(None, profile);
            assert!(
                dc_opts.circuit_breaker,
                "non-media scenarios keep the profile's circuit breaker default for {profile:?}"
            );
        }
    }
}
