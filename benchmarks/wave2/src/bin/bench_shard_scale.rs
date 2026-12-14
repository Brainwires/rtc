//! Multi-core `ShardPool` (`UfragMux`, `mio`, `recvmmsg`/`sendmmsg`/GSO) SRTP forwarding scaling
//! and batched-vs-single-packet UDP I/O benchmark.

use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, Registry, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::{SettingEngine, SettingEngineBuilder};
use rtci::peer_connection::configuration::{BehaviourProfile, RTCConfigurationBuilder};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_bench_wave2::{
    BenchArgs, LOOPBACK, LatencyStats, current_rss_bytes, emit_outputs, host_candidate,
    process_usage, sdp_ufrag,
};
use rtci_srtp::context::Context as SrtpContext;
use rtci_srtp::protection_profile::ProtectionProfile;
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandler, ShardPeerConfig, ShardPeerId, ShardPool,
};
use rtci_stream_driver::udp_batch::{
    BatchIoState, QueuedDatagram, RecvSlab, recv_batch, send_batch,
};
use serde::Serialize;
use socket2::{Domain, Protocol as SockProto, SockRef, Socket, Type};

#[derive(Debug, Serialize)]
struct ShardScaleRow {
    shards: usize,
    flows: usize,
    peers_total: usize,
    duration_s: f64,
    packets_sent: u64,
    packets_forwarded: u64,
    delivery_pct: f64,
    kpps: f64,
    aggregate_mbit_s: f64,
    scaling_efficiency_pct: f64,
    cpu_pct: f64,
    rss_mib: f64,
    latency_us: LatencyStats,
}

#[derive(Debug, Serialize)]
struct UdpBatchRow {
    mode: String,
    batch_size: usize,
    duration_s: f64,
    packets_forwarded: u64,
    kpps: f64,
    mbit_s: f64,
    cpu_pct: f64,
    speedup_vs_single: f64,
    latency_us: LatencyStats,
}

#[derive(Debug, Serialize)]
struct ShardScaleReport {
    suite: &'static str,
    available_cores: usize,
    payload_bytes: usize,
    shard_scaling: Vec<ShardScaleRow>,
    udp_batch_comparison: Vec<UdpBatchRow>,
}

fn parse_shard_counts(args: &BenchArgs, avail: usize) -> Vec<usize> {
    if let Some(raw) = args.flag_value("--shards") {
        let mut out: Vec<usize> = raw
            .split(',')
            .filter_map(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .collect();
        out.sort_unstable();
        out.dedup();
        if !out.is_empty() {
            return out;
        }
    }
    let mut counts = vec![1];
    for &c in &[2, 4, 8] {
        if c <= avail && (!args.quick || c <= 4) {
            counts.push(c);
        }
    }
    counts
}

/// Builds a high-throughput SFU-configured `RTCPeerConnection` (performance profile +
/// high congestion floor/start bitrate so GCC/pacer does not throttle multi-core scaling).
fn build_sfu_pc() -> RTCPeerConnection {
    static SHARED_SE: OnceLock<Arc<SettingEngine>> = OnceLock::new();
    let profile = BehaviourProfile::Performance;
    let setting_engine = Arc::clone(SHARED_SE.get_or_init(|| {
        let provider = rtci::crypto::default_provider().expect("default crypto provider");
        Arc::new(
            SettingEngineBuilder::new()
                .with_behaviour_profile(profile)
                .ice(|s| s.with_tcp_candidate_gathering(false))
                .with_crypto_provider(provider)
                .build(),
        )
    }));
    let mut media_engine = MediaEngine::for_profile(profile);
    media_engine
        .register_default_codecs()
        .expect("register default codecs");
    let mut opts = DefaultInterceptorOptions::for_profile(profile);
    opts.congestion_min_bitrate = 500_000_000.0;
    opts.congestion_start_bitrate = 500_000_000.0;
    opts.congestion_max_bitrate = 1_000_000_000.0;
    opts.bandwidth_probing = false;
    let (registry, _handles) =
        register_default_interceptors_with_options(Registry::new(), &mut media_engine, &opts)
            .expect("register interceptors");
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_shared_setting_engine(setting_engine)
        .build(Instant::now())
        .expect("build sfu peer connection")
}

/// Pre-allocated slab for timestamped RTP payloads (zero per-packet Vec heap allocations).
struct PayloadSlab {
    template: Vec<u8>,
    buf: BytesMut,
    chunk_pkts: usize,
}

impl PayloadSlab {
    fn new(size: usize, chunk_pkts: usize) -> Self {
        let len = size.max(16);
        let template = vec![0xA5u8; len];
        let mut buf = BytesMut::with_capacity(len * (chunk_pkts + 1));
        // Promote `BytesMut` to KIND_ARC once up front so splits only bump a refcount.
        buf.extend_from_slice(&template);
        let _ = buf.split_to(len).freeze();
        Self {
            template,
            buf,
            chunk_pkts: chunk_pkts.max(64),
        }
    }

    #[inline]
    fn next(&mut self, ts_ns: u64, seq: u16) -> Bytes {
        let len = self.template.len();
        if self.buf.capacity() < len {
            self.buf = BytesMut::with_capacity(len * self.chunk_pkts);
        }
        let start = self.buf.len();
        self.buf.extend_from_slice(&self.template);
        let slot = &mut self.buf[start..start + len];
        slot[0..8].copy_from_slice(&ts_ns.to_le_bytes());
        slot[8..10].copy_from_slice(&seq.to_le_bytes());
        self.buf.split_to(len).freeze()
    }
}

struct PubHandler {
    connected: Arc<AtomicBool>,
    sending: Arc<AtomicBool>,
    epoch: Instant,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    payload_type: u8,
    slab: PayloadSlab,
    burst_per_tick: usize,
    max_in_flight: u64,
    tick_interval: Duration,
    seq: u16,
    flow_sent: u64,
    flow_recv: Arc<AtomicU64>,
    local_sent: u64,
    sent_counter: Arc<AtomicU64>,
    measuring: Arc<AtomicBool>,
    tick_started: bool,
}

impl ShardHandler for PubHandler {
    fn on_connection_event(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        if matches!(
            event,
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(RTCPeerConnectionState::Connected)
        ) {
            self.connected.store(true, Ordering::Release);
            if !self.tick_started {
                self.tick_started = true;
                let next = ctx.now() + Duration::from_millis(1);
                ctx.schedule_tick(id, next);
            }
        }
    }

    fn on_tick(&mut self, ctx: &mut ShardContext<'_>, id: ShardPeerId) {
        let now = ctx.now();
        if self.sending.load(Ordering::Relaxed)
            && let Some(pc) = ctx.pc_mut(id)
            && let Some(mut sender) = pc.rtp_sender(self.sender_id)
        {
            let in_flight = self
                .flow_sent
                .saturating_sub(self.flow_recv.load(Ordering::Relaxed));
            let allowance = self
                .max_in_flight
                .saturating_sub(in_flight)
                .min(self.burst_per_tick as u64) as usize;
            let ts_ns = now.saturating_duration_since(self.epoch).as_nanos() as u64;
            let mut sent = 0u64;
            for _ in 0..allowance {
                let payload = self.slab.next(ts_ns, self.seq);
                let pkt = rtci::rtp::Packet {
                    header: rtci::rtp::header::Header {
                        version: 2,
                        payload_type: self.payload_type,
                        sequence_number: self.seq,
                        timestamp: u32::from(self.seq).wrapping_mul(3000),
                        ssrc: self.ssrc,
                        marker: true,
                        ..Default::default()
                    },
                    payload,
                };
                self.seq = self.seq.wrapping_add(1);
                if sender.write_rtp(now, pkt).is_ok() {
                    sent += 1;
                }
            }
            if sent > 0 {
                self.flow_sent += sent;
                if self.measuring.load(Ordering::Relaxed) {
                    self.local_sent += sent;
                }
            }
        }
        ctx.schedule_tick(id, now + self.tick_interval);
    }

    fn on_removed(&mut self, _id: ShardPeerId) {
        if self.local_sent > 0 {
            self.sent_counter
                .fetch_add(self.local_sent, Ordering::Relaxed);
        }
    }
}

struct ServerInHandler {
    connected: Arc<AtomicBool>,
    egress_id: ShardPeerId,
    egress_sender: RTCRtpSenderId,
    egress_ssrc: u32,
    egress_pt: u8,
    out_seq: u16,
}

impl ShardHandler for ServerInHandler {
    fn on_connection_event(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        if matches!(
            event,
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(RTCPeerConnectionState::Connected)
        ) {
            self.connected.store(true, Ordering::Release);
        }
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        if let RTCMessage::RtpPacket(_, mut pkt) = message.message {
            let now = ctx.now();
            pkt.header.ssrc = self.egress_ssrc;
            pkt.header.payload_type = self.egress_pt;
            pkt.header.sequence_number = self.out_seq;
            self.out_seq = self.out_seq.wrapping_add(1);
            if let Some(pc) = ctx.pc_mut(self.egress_id)
                && let Some(mut sender) = pc.rtp_sender(self.egress_sender)
            {
                let _ = sender.write_rtp(now, pkt);
            }
        }
    }
}

struct ConnectedOnlyHandler {
    connected: Arc<AtomicBool>,
}

impl ShardHandler for ConnectedOnlyHandler {
    fn on_connection_event(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        if matches!(
            event,
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(RTCPeerConnectionState::Connected)
        ) {
            self.connected.store(true, Ordering::Release);
        }
    }
}

struct SubHandler {
    connected: Arc<AtomicBool>,
    measuring: Arc<AtomicBool>,
    epoch: Instant,
    total_recv: u64,
    flow_recv: Arc<AtomicU64>,
    local_recv_packets: u64,
    local_recv_bytes: u64,
    recv_packets: Arc<AtomicU64>,
    recv_bytes: Arc<AtomicU64>,
    latencies: Arc<Mutex<Vec<f64>>>,
    local_latencies: Vec<f64>,
    seen: u64,
}

impl ShardHandler for SubHandler {
    fn on_connection_event(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        if matches!(
            event,
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(RTCPeerConnectionState::Connected)
        ) {
            self.connected.store(true, Ordering::Release);
        }
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        if let RTCMessage::RtpPacket(_, pkt) = message.message {
            self.total_recv += 1;
            self.flow_recv.store(self.total_recv, Ordering::Relaxed);
            if !self.measuring.load(Ordering::Relaxed) {
                return;
            }
            self.local_recv_packets += 1;
            self.local_recv_bytes += (12 + pkt.payload.len()) as u64;
            self.seen += 1;
            if self.seen.is_multiple_of(4)
                && pkt.payload.len() >= 8
                && self.local_latencies.len() < 20_000
            {
                let sent_ns = u64::from_le_bytes(pkt.payload[0..8].try_into().unwrap());
                let now_ns = ctx.now().saturating_duration_since(self.epoch).as_nanos() as u64;
                if now_ns >= sent_ns {
                    self.local_latencies
                        .push((now_ns - sent_ns) as f64 / 1_000.0);
                }
            }
        }
    }

    fn on_removed(&mut self, _id: ShardPeerId) {
        if self.local_recv_packets > 0 {
            self.recv_packets
                .fetch_add(self.local_recv_packets, Ordering::Relaxed);
            self.recv_bytes
                .fetch_add(self.local_recv_bytes, Ordering::Relaxed);
        }
        if !self.local_latencies.is_empty() {
            let mut guard = self.latencies.lock().unwrap();
            guard.extend_from_slice(&self.local_latencies);
        }
    }
}

fn run_shard_scale_point(
    num_shards: usize,
    num_flows: usize,
    payload_bytes: usize,
    duration: Duration,
    burst_per_tick: usize,
) -> ShardScaleRow {
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let server_pool = ShardPool::new(num_shards).expect("create server ShardPool");
    let client_shards = num_shards.max(2).min(avail);
    let client_pool = ShardPool::new(client_shards).expect("create client ShardPool");

    let mut shared_sockets = Vec::with_capacity(num_shards);
    for s in 0..num_shards {
        let (sid, addr) = server_pool
            .shard(s)
            .bind_shared_socket(SocketAddr::new(LOOPBACK, 0), false, false, true)
            .expect("bind server shared UfragMux socket");
        shared_sockets.push((sid, addr));
    }

    let epoch = Instant::now();
    let sending = Arc::new(AtomicBool::new(false));
    let measuring = Arc::new(AtomicBool::new(false));
    let sent_counter = Arc::new(AtomicU64::new(0));
    let recv_packets = Arc::new(AtomicU64::new(0));
    let recv_bytes = Arc::new(AtomicU64::new(0));
    let latencies = Arc::new(Mutex::new(Vec::<f64>::new()));

    let mut conn_flags = Vec::with_capacity(num_flows * 4);
    let mut server_peers = Vec::with_capacity(num_flows * 2);
    let mut client_peers = Vec::with_capacity(num_flows * 2);

    for flow_idx in 0..num_flows {
        let srv_shard = flow_idx % num_shards;
        let cli_shard = flow_idx % client_shards;
        let (shared_id, shared_addr) = shared_sockets[srv_shard];
        let now = Instant::now();
        let flow_recv = Arc::new(AtomicU64::new(0));

        // --- Leg 2 first (ServerOut -> ClientSub) so ServerIn knows egress_id ---
        let mut srv_out = build_sfu_pc();
        let mut cli_sub = build_sfu_pc();
        let out_tx = srv_out
            .add_transceiver_from_kind(
                RtpCodecKind::Video,
                Some(
                    RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                        .with_streams(vec![])
                        .with_send_encodings(vec![RTCRtpEncodingParameters {
                            active: true,
                            ..Default::default()
                        }]),
                ),
            )
            .expect("add egress video transceiver");
        let offer_out = srv_out.create_offer(None).expect("create egress offer");
        let srv_out_ufrag = sdp_ufrag(&offer_out.sdp);
        srv_out
            .set_local_description(now, offer_out.clone())
            .expect("srv_out set_local");
        let srv_out_cand = host_candidate(shared_addr, "0", 0);
        srv_out
            .add_local_candidate(srv_out_cand.clone())
            .expect("srv_out add_local_cand");

        cli_sub
            .set_remote_description(now, offer_out)
            .expect("cli_sub set_remote");
        let answer_sub = cli_sub.create_answer(None).expect("cli_sub answer");
        cli_sub
            .set_local_description(now, answer_sub.clone())
            .expect("cli_sub set_local");
        let (sub_sock, sub_cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
        cli_sub
            .add_local_candidate(sub_cand.clone())
            .expect("cli_sub local cand");

        srv_out
            .set_remote_description(now, answer_sub)
            .expect("srv_out set_remote");
        srv_out
            .add_remote_candidate(sub_cand)
            .expect("srv_out remote cand");
        cli_sub
            .add_remote_candidate(srv_out_cand)
            .expect("cli_sub remote cand");

        let egress_sender = srv_out
            .rtp_transceiver(out_tx)
            .and_then(|tx| tx.sender())
            .expect("egress sender id");
        let (egress_ssrc, egress_pt) = {
            let mut sender = srv_out.rtp_sender(egress_sender).unwrap();
            let params = sender.get_parameters();
            (
                params.encodings[0].rtp_coding_parameters.ssrc.unwrap(),
                params.rtp_parameters.codecs[0].payload_type,
            )
        };

        let c_srv_out = Arc::new(AtomicBool::new(false));
        let c_cli_sub = Arc::new(AtomicBool::new(false));
        conn_flags.push(Arc::clone(&c_srv_out));
        conn_flags.push(Arc::clone(&c_cli_sub));

        let srv_out_id = server_pool
            .shard(srv_shard)
            .add_peer_on_shared_socket(
                shared_id,
                Some(srv_out_ufrag),
                srv_out,
                ShardPeerConfig::on(vec![LOOPBACK]),
                false,
                Box::new(ConnectedOnlyHandler {
                    connected: c_srv_out,
                }),
            )
            .expect("add srv_out peer");
        server_peers.push((srv_shard, srv_out_id));

        let cli_sub_id = client_pool
            .shard(cli_shard)
            .add_peer(
                cli_sub,
                ShardPeerConfig::on(vec![LOOPBACK]),
                vec![sub_sock],
                false,
                Box::new(SubHandler {
                    connected: c_cli_sub,
                    measuring: Arc::clone(&measuring),
                    epoch,
                    total_recv: 0,
                    flow_recv: Arc::clone(&flow_recv),
                    local_recv_packets: 0,
                    local_recv_bytes: 0,
                    recv_packets: Arc::clone(&recv_packets),
                    recv_bytes: Arc::clone(&recv_bytes),
                    latencies: Arc::clone(&latencies),
                    local_latencies: Vec::with_capacity(8192),
                    seen: 0,
                }),
            )
            .expect("add cli_sub peer");
        client_peers.push((cli_shard, cli_sub_id));

        // --- Leg 1 (ClientPub -> ServerIn) ---
        let mut cli_pub = build_sfu_pc();
        let mut srv_in = build_sfu_pc();
        let pub_tx = cli_pub
            .add_transceiver_from_kind(
                RtpCodecKind::Video,
                Some(
                    RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                        .with_streams(vec![])
                        .with_send_encodings(vec![RTCRtpEncodingParameters {
                            active: true,
                            ..Default::default()
                        }]),
                ),
            )
            .expect("add pub video transceiver");
        let offer_pub = cli_pub.create_offer(None).expect("create pub offer");
        cli_pub
            .set_local_description(now, offer_pub.clone())
            .expect("cli_pub set_local");
        let (pub_sock, pub_cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
        cli_pub
            .add_local_candidate(pub_cand.clone())
            .expect("cli_pub local cand");

        srv_in
            .set_remote_description(now, offer_pub)
            .expect("srv_in set_remote");
        let answer_in = srv_in.create_answer(None).expect("srv_in answer");
        let srv_in_ufrag = sdp_ufrag(&answer_in.sdp);
        srv_in
            .set_local_description(now, answer_in.clone())
            .expect("srv_in set_local");
        let srv_in_cand = host_candidate(shared_addr, "0", 0);
        srv_in
            .add_local_candidate(srv_in_cand.clone())
            .expect("srv_in local cand");

        cli_pub
            .set_remote_description(now, answer_in)
            .expect("cli_pub set_remote");
        cli_pub
            .add_remote_candidate(srv_in_cand)
            .expect("cli_pub remote cand");
        srv_in
            .add_remote_candidate(pub_cand)
            .expect("srv_in remote cand");

        let pub_sender = cli_pub
            .rtp_transceiver(pub_tx)
            .and_then(|tx| tx.sender())
            .expect("pub sender id");
        let (pub_ssrc, pub_pt) = {
            let mut sender = cli_pub.rtp_sender(pub_sender).unwrap();
            let params = sender.get_parameters();
            (
                params.encodings[0].rtp_coding_parameters.ssrc.unwrap(),
                params.rtp_parameters.codecs[0].payload_type,
            )
        };

        let c_srv_in = Arc::new(AtomicBool::new(false));
        let c_cli_pub = Arc::new(AtomicBool::new(false));
        conn_flags.push(Arc::clone(&c_srv_in));
        conn_flags.push(Arc::clone(&c_cli_pub));

        let srv_in_id = server_pool
            .shard(srv_shard)
            .add_peer_on_shared_socket(
                shared_id,
                Some(srv_in_ufrag),
                srv_in,
                ShardPeerConfig::on(vec![LOOPBACK]),
                false,
                Box::new(ServerInHandler {
                    connected: c_srv_in,
                    egress_id: srv_out_id,
                    egress_sender,
                    egress_ssrc,
                    egress_pt,
                    out_seq: 0,
                }),
            )
            .expect("add srv_in peer");
        server_peers.push((srv_shard, srv_in_id));

        let cli_pub_id = client_pool
            .shard(cli_shard)
            .add_peer(
                cli_pub,
                ShardPeerConfig::on(vec![LOOPBACK]),
                vec![pub_sock],
                false,
                Box::new(PubHandler {
                    connected: c_cli_pub,
                    sending: Arc::clone(&sending),
                    epoch,
                    sender_id: pub_sender,
                    ssrc: pub_ssrc,
                    payload_type: pub_pt,
                    slab: PayloadSlab::new(payload_bytes, 1024),
                    burst_per_tick,
                    max_in_flight: 16,
                    tick_interval: Duration::from_micros(250),
                    seq: 0,
                    flow_sent: 0,
                    flow_recv,
                    local_sent: 0,
                    sent_counter: Arc::clone(&sent_counter),
                    measuring: Arc::clone(&measuring),
                    tick_started: false,
                }),
            )
            .expect("add cli_pub peer");
        client_peers.push((cli_shard, cli_pub_id));
    }

    // Wait for all peers to finish ICE + DTLS-SRTP handshakes.
    let deadline = Instant::now() + Duration::from_secs(20);
    while conn_flags.iter().any(|f| !f.load(Ordering::Acquire)) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {} peers on {num_shards} shards to connect",
            conn_flags.len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Warmup
    sending.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_millis(250));
    sent_counter.store(0, Ordering::Relaxed);
    recv_packets.store(0, Ordering::Relaxed);
    recv_bytes.store(0, Ordering::Relaxed);

    let usage0 = process_usage();
    let t0 = Instant::now();
    measuring.store(true, Ordering::Release);
    std::thread::sleep(duration);
    measuring.store(false, Ordering::Release);
    let wall = t0.elapsed();
    let usage1 = process_usage();
    sending.store(false, Ordering::Release);

    let rss_mib = current_rss_bytes() as f64 / (1024.0 * 1024.0);

    // Tear down cleanly so SubHandlers flush their latency vectors on_removed.
    for (s, id) in client_peers {
        let _ = client_pool.shard(s).remove_peer(id);
    }
    for (s, id) in server_peers {
        let _ = server_pool.shard(s).remove_peer(id);
    }
    drop(client_pool);
    drop(server_pool);

    let dur_s = wall.as_secs_f64().max(1e-6);
    let sent = sent_counter.load(Ordering::Relaxed);
    let fwd_pkts = recv_packets.load(Ordering::Relaxed);
    let fwd_bytes = recv_bytes.load(Ordering::Relaxed);
    let kpps = (fwd_pkts as f64 / dur_s) / 1_000.0;
    let mbit_s = (fwd_bytes as f64 * 8.0) / (dur_s * 1_000_000.0);
    let cpu_s = usage1.cpu.saturating_sub(usage0.cpu).as_secs_f64();
    let cpu_pct = (cpu_s / dur_s) * 100.0;
    let delivery_pct = if sent > 0 {
        ((fwd_pkts as f64 / sent as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    let lat_vec = std::mem::take(&mut *latencies.lock().unwrap());
    let latency_us = LatencyStats::from_values(lat_vec);

    ShardScaleRow {
        shards: num_shards,
        flows: num_flows,
        peers_total: num_flows * 4,
        duration_s: dur_s,
        packets_sent: sent,
        packets_forwarded: fwd_pkts,
        delivery_pct,
        kpps,
        aggregate_mbit_s: mbit_s,
        scaling_efficiency_pct: 100.0,
        cpu_pct,
        rss_mib,
        latency_us,
    }
}

fn bind_sized_udp() -> UdpSocket {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProto::UDP)).expect("create udp");
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true).expect("set nonblocking");
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    sock.bind(&addr.into()).expect("bind udp");
    sock.into()
}

fn run_udp_batch_mode(batched: bool, payload_bytes: usize, duration: Duration) -> UdpBatchRow {
    let key_in = [0x11u8; 16];
    let salt_in = [0x22u8; 12];
    let key_out = [0x33u8; 16];
    let salt_out = [0x44u8; 12];

    let provider = rtci_crypto::providers::RingProvider::new();
    let crypto = rtci_crypto::RTCCryptoProvider::crypto(&provider);
    let mut enc_client = SrtpContext::new(
        &key_in,
        &salt_in,
        ProtectionProfile::AeadAes128Gcm,
        None,
        None,
        crypto,
    )
    .expect("client srtp");
    let mut dec_fwd = SrtpContext::new(
        &key_in,
        &salt_in,
        ProtectionProfile::AeadAes128Gcm,
        None,
        None,
        crypto,
    )
    .expect("fwd dec srtp");
    let mut enc_fwd = SrtpContext::new(
        &key_out,
        &salt_out,
        ProtectionProfile::AeadAes128Gcm,
        None,
        None,
        crypto,
    )
    .expect("fwd enc srtp");
    let mut dec_sink = SrtpContext::new(
        &key_out,
        &salt_out,
        ProtectionProfile::AeadAes128Gcm,
        None,
        None,
        crypto,
    )
    .expect("sink dec srtp");

    let sock_cli = bind_sized_udp();
    let sock_fwd_in = bind_sized_udp();
    let sock_fwd_out = bind_sized_udp();
    let sock_sink = bind_sized_udp();

    let fwd_in_addr = sock_fwd_in.local_addr().unwrap();
    let sink_addr = sock_sink.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let epoch = Instant::now();
    let batch_size = if batched { 32usize } else { 1usize };

    // Forwarder thread: receives encrypted SRTP -> decrypts -> re-encrypts -> transmits to sink.
    let stop_fwd = Arc::clone(&stop);
    let fwd_handle = std::thread::spawn(move || {
        let mut slab = RecvSlab::standard();
        let mut rx_state = BatchIoState::new();
        let mut tx_state = BatchIoState::new();
        let mut gso = true;
        let mut single_buf = vec![0u8; 2048];
        let mut queued: Vec<QueuedDatagram> = Vec::with_capacity(64);
        let mut out_seq: u16 = 0;

        while !stop_fwd.load(Ordering::Relaxed) {
            if batched {
                queued.clear();
                let n = recv_batch(
                    SockRef::from(&sock_fwd_in),
                    &mut slab,
                    &mut rx_state,
                    batch_size,
                    |data, _from, _ecn| {
                        if let Ok(mut plain) = dec_fwd.decrypt_rtp(&data) {
                            // Rewrite sequence number in place for egress stream.
                            if plain.len() >= 12 {
                                plain[2..4].copy_from_slice(&out_seq.to_be_bytes());
                                out_seq = out_seq.wrapping_add(1);
                                if let Ok(ct) = enc_fwd.encrypt_rtp(&plain) {
                                    queued.push(QueuedDatagram {
                                        data: BytesMut::from(ct.as_ref()),
                                        destination: sink_addr,
                                        traffic_class: None,
                                        dont_fragment: false,
                                    });
                                }
                            }
                        }
                    },
                )
                .unwrap_or(0);
                if !queued.is_empty() {
                    let _ = send_batch(
                        SockRef::from(&sock_fwd_out),
                        &queued,
                        &mut tx_state,
                        &mut gso,
                        |_, _| {},
                        |_| {},
                        |_, _| {},
                    );
                }
                if n == 0 {
                    std::thread::yield_now();
                }
            } else {
                match sock_fwd_in.recv_from(&mut single_buf) {
                    Ok((len, _)) => {
                        if let Ok(mut plain) = dec_fwd.decrypt_rtp(&single_buf[..len])
                            && plain.len() >= 12
                        {
                            plain[2..4].copy_from_slice(&out_seq.to_be_bytes());
                            out_seq = out_seq.wrapping_add(1);
                            if let Ok(ct) = enc_fwd.encrypt_rtp(&plain) {
                                let _ = sock_fwd_out.send_to(&ct, sink_addr);
                            }
                        }
                    }
                    Err(_) => std::thread::yield_now(),
                }
            }
        }
    });

    // Sink thread: receives forwarded SRTP, decrypts, records latency & counts.
    let stop_sink = Arc::clone(&stop);
    let sink_pkts = Arc::new(AtomicU64::new(0));
    let sink_bytes = Arc::new(AtomicU64::new(0));
    let sink_pkts_c = Arc::clone(&sink_pkts);
    let sink_bytes_c = Arc::clone(&sink_bytes);
    let sink_handle = std::thread::spawn(move || {
        let mut buf = vec![0u8; 2048];
        let mut lats = Vec::with_capacity(16_384);
        let mut seen = 0u64;
        while !stop_sink.load(Ordering::Relaxed) {
            match sock_sink.recv_from(&mut buf) {
                Ok((len, _)) => {
                    if let Ok(plain) = dec_sink.decrypt_rtp(&buf[..len]) {
                        sink_pkts_c.fetch_add(1, Ordering::Relaxed);
                        sink_bytes_c.fetch_add(plain.len() as u64, Ordering::Relaxed);
                        seen += 1;
                        if seen.is_multiple_of(16) && plain.len() >= 20 && lats.len() < 16_384 {
                            let sent_ns = u64::from_le_bytes(plain[12..20].try_into().unwrap());
                            let now_ns = epoch.elapsed().as_nanos() as u64;
                            if now_ns >= sent_ns {
                                lats.push((now_ns - sent_ns) as f64 / 1_000.0);
                            }
                        }
                    }
                }
                Err(_) => std::thread::yield_now(),
            }
        }
        lats
    });

    // Producer loop on main thread: sends bursts of encrypted SRTP packets.
    let mut rtp_buf = vec![0x5Au8; 12 + payload_bytes.max(16)];
    rtp_buf[0] = 0x80; // V=2
    rtp_buf[1] = 96; // PT=96
    rtp_buf[8..12].copy_from_slice(&0x1234_5678u32.to_be_bytes());

    let usage0 = process_usage();
    let t0 = Instant::now();
    let mut seq: u16 = 0;
    let mut tx_state = BatchIoState::new();
    let mut gso = true;
    let mut batch_q: Vec<QueuedDatagram> = Vec::with_capacity(32);

    let sent_total = Arc::new(AtomicU64::new(0));
    while t0.elapsed() < duration {
        // Bounded in-flight window (256 packets) so the forwarder runs at full speed without kernel drops.
        let in_flight = sent_total
            .load(Ordering::Relaxed)
            .saturating_sub(sink_pkts.load(Ordering::Relaxed));
        if in_flight > 256 {
            std::thread::yield_now();
            continue;
        }
        let ts_ns = epoch.elapsed().as_nanos() as u64;
        if batched {
            batch_q.clear();
            for _ in 0..32 {
                rtp_buf[2..4].copy_from_slice(&seq.to_be_bytes());
                rtp_buf[4..8].copy_from_slice(&(u32::from(seq).wrapping_mul(3000)).to_be_bytes());
                rtp_buf[12..20].copy_from_slice(&ts_ns.to_le_bytes());
                seq = seq.wrapping_add(1);
                if let Ok(ct) = enc_client.encrypt_rtp(&rtp_buf) {
                    batch_q.push(QueuedDatagram {
                        data: BytesMut::from(ct.as_ref()),
                        destination: fwd_in_addr,
                        traffic_class: None,
                        dont_fragment: false,
                    });
                }
            }
            let _ = send_batch(
                SockRef::from(&sock_cli),
                &batch_q,
                &mut tx_state,
                &mut gso,
                |_, _| {},
                |_| {
                    sent_total.fetch_add(1, Ordering::Relaxed);
                },
                |_, _| {},
            );
        } else {
            for _ in 0..32 {
                rtp_buf[2..4].copy_from_slice(&seq.to_be_bytes());
                rtp_buf[4..8].copy_from_slice(&(u32::from(seq).wrapping_mul(3000)).to_be_bytes());
                rtp_buf[12..20].copy_from_slice(&ts_ns.to_le_bytes());
                seq = seq.wrapping_add(1);
                if let Ok(ct) = enc_client.encrypt_rtp(&rtp_buf)
                    && sock_cli.send_to(&ct, fwd_in_addr).is_ok()
                {
                    sent_total.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    let wall = t0.elapsed();
    let usage1 = process_usage();
    stop.store(true, Ordering::Release);
    let _ = fwd_handle.join();
    let lats = sink_handle.join().unwrap_or_default();

    let dur_s = wall.as_secs_f64().max(1e-6);
    let pkts = sink_pkts.load(Ordering::Relaxed);
    let bytes = sink_bytes.load(Ordering::Relaxed);
    let kpps = (pkts as f64 / dur_s) / 1_000.0;
    let mbit_s = (bytes as f64 * 8.0) / (dur_s * 1_000_000.0);
    let cpu_s = usage1.cpu.saturating_sub(usage0.cpu).as_secs_f64();
    let cpu_pct = (cpu_s / dur_s) * 100.0;

    UdpBatchRow {
        mode: if batched {
            "batched (recvmmsg/sendmmsg + RecvSlab)".to_owned()
        } else {
            "single-packet (recv_from/send_to)".to_owned()
        },
        batch_size,
        duration_s: dur_s,
        packets_forwarded: pkts,
        kpps,
        mbit_s,
        cpu_pct,
        speedup_vs_single: 1.0,
        latency_us: LatencyStats::from_values(lats),
    }
}

fn main() {
    let args = BenchArgs::parse();
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let shard_counts = parse_shard_counts(&args, avail);
    let payload_bytes = args.flag_usize("--payload-bytes").unwrap_or(1200);
    let duration_s = args
        .flag_f64("--duration-secs")
        .unwrap_or(if args.quick { 1.2 } else { 2.5 });
    let duration = Duration::from_secs_f64(duration_s.max(0.5));
    let max_shards = *shard_counts.iter().max().unwrap_or(&1);
    let num_flows = args
        .flag_usize("--flows")
        .unwrap_or((max_shards * 4).max(16));
    let burst_per_tick = if args.quick { 8 } else { 12 };

    let mut shard_scaling: Vec<ShardScaleRow> = Vec::with_capacity(shard_counts.len());
    for &shards in &shard_counts {
        let mut row =
            run_shard_scale_point(shards, num_flows, payload_bytes, duration, burst_per_tick);
        if let Some(base) = shard_scaling.first() {
            let base_mbit = base.aggregate_mbit_s.max(1e-6);
            let scale_ratio = shards as f64 / base.shards as f64;
            row.scaling_efficiency_pct = (row.aggregate_mbit_s / (base_mbit * scale_ratio)) * 100.0;
        }
        shard_scaling.push(row);
    }

    let batch_dur = Duration::from_secs_f64(if args.quick { 1.0 } else { 2.0 });
    let single = run_udp_batch_mode(false, payload_bytes, batch_dur);
    let mut batched = run_udp_batch_mode(true, payload_bytes, batch_dur);
    batched.speedup_vs_single = batched.kpps / single.kpps.max(1e-6);
    let udp_batch_comparison = vec![single, batched];

    let report = ShardScaleReport {
        suite: "shard_scale",
        available_cores: avail,
        payload_bytes,
        shard_scaling,
        udp_batch_comparison,
    };

    let mut md = String::new();
    let _ = writeln!(md, "## 1. Multi-Core `ShardPool` & UDP Batching Scaling\n");
    let _ = writeln!(
        md,
        "Live encrypted DTLS-SRTP forwarding (`ClientPub -> ShardPool[UfragMux] -> ClientSub`, {payload_bytes} B RTP payload, host cores = {avail}).\n"
    );
    let _ = writeln!(
        md,
        "| Shards | Flows (Peers) | Aggregate Mbit/s | kpps | Scaling Eff. | Delivery % | CPU % | RSS (MiB) | Lat p50 (µs) | p95 (µs) | p99 (µs) | p99.9 (µs) |"
    );
    let _ = writeln!(
        md,
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for r in &report.shard_scaling {
        let _ = writeln!(
            md,
            "| {} | {} ({}) | {:.1} | {:.1} | {:.1}% | {:.2}% | {:.1}% | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |",
            r.shards,
            r.flows,
            r.peers_total,
            r.aggregate_mbit_s,
            r.kpps,
            r.scaling_efficiency_pct,
            r.delivery_pct,
            r.cpu_pct,
            r.rss_mib,
            r.latency_us.p50,
            r.latency_us.p95,
            r.latency_us.p99,
            r.latency_us.p999,
        );
    }

    let _ = writeln!(
        md,
        "\n### Batched UDP (`recvmmsg`/`sendmmsg` + `RecvSlab`) vs Single-Packet SRTP Forwarding\n"
    );
    let _ = writeln!(
        md,
        "| I/O Mode | Batch | Mbit/s | kpps | Speedup | CPU % | Lat p50 (µs) | p95 (µs) | p99 (µs) | p99.9 (µs) |"
    );
    let _ = writeln!(
        md,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for r in &report.udp_batch_comparison {
        let _ = writeln!(
            md,
            "| {} | {} | {:.1} | {:.1} | {:.2}x | {:.1}% | {:.1} | {:.1} | {:.1} | {:.1} |",
            r.mode,
            r.batch_size,
            r.mbit_s,
            r.kpps,
            r.speedup_vs_single,
            r.cpu_pct,
            r.latency_us.p50,
            r.latency_us.p95,
            r.latency_us.p99,
            r.latency_us.p999,
        );
    }
    let _ = writeln!(md);

    emit_outputs(&args, &report, &md);
}
