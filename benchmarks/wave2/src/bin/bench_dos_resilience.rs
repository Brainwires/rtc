//! Adversarial / DoS Resilience Benchmark under live UDP packet floods.
//!
//! Runs a live active WebRTC call (SRTP video echo + DataChannel echo) while blasting the
//! victim's UDP socket across 4 distinct attack vectors:
//!   (a) Malformed / unauthenticated STUN Binding flood
//!   (b) DTLS 1.2 ClientHello flood (unauthenticated handshake / cookie rejection)
//!   (c) Corrupted SRTP auth-tag flood (AES-GCM authentication tag rejection)
//!   (d) SRTP replay-window duplicate flood
//!
//! Measures both live victim-call impact (baseline vs under-flood p50/p99 latency & delivery %,
//! live flood rate, RSS delta) and pure sans-I/O engine rejection cost (ns/rejected packet,
//! kpps, Mbit/s).

use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_bench_wave2::{
    BenchArgs, LOOPBACK, LatencyStats, Rng64, build_pc, current_rss_bytes, emit_outputs,
    host_candidate,
};
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandler, ShardPeerConfig, ShardPeerId, ShardPool,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
struct CallWindowMetrics {
    srtp_sent: u64,
    srtp_received: u64,
    srtp_delivery_pct: f64,
    srtp_rtt_us: LatencyStats,
    dc_sent: u64,
    dc_received: u64,
    dc_delivery_pct: f64,
    dc_rtt_us: LatencyStats,
}

#[derive(Debug, Serialize)]
struct VectorResult {
    vector: String,
    attack_duration_s: f64,
    live_flood_packets: u64,
    live_flood_kpps: f64,
    live_flood_mbit_s: f64,
    engine_reject_kpps: f64,
    engine_reject_mbit_s: f64,
    engine_ns_per_rejected_pkt: f64,
    rss_before_mib: f64,
    rss_after_mib: f64,
    rss_delta_kib: i64,
    victim_call: CallWindowMetrics,
}

#[derive(Debug, Serialize)]
struct DosReport {
    suite: &'static str,
    baseline: CallWindowMetrics,
    vectors: Vec<VectorResult>,
}

/// Generates a malformed / unauthenticated STUN Binding Request (48 bytes).
fn make_malformed_stun(rng: &mut Rng64) -> Vec<u8> {
    let mut pkt = vec![0u8; 48];
    // STUN Binding Request: type 0x0001, length 28, magic cookie 0x2112A442.
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
    // Random 12-byte transaction ID + garbage attributes (invalid USERNAME / MESSAGE-INTEGRITY).
    rng.fill_bytes(&mut pkt[8..]);
    // Set bogus USERNAME attribute header (0x0006, len 8) + bogus MESSAGE-INTEGRITY (0x0008, len 20, truncated).
    pkt[20..22].copy_from_slice(&0x0006u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&8u16.to_be_bytes());
    pkt[32..34].copy_from_slice(&0x0008u16.to_be_bytes());
    pkt[34..36].copy_from_slice(&20u16.to_be_bytes());
    pkt
}

/// Generates an unauthenticated DTLS 1.2 ClientHello record (96 bytes).
fn make_dtls_client_hello(rng: &mut Rng64, seq: u64) -> Vec<u8> {
    // 13-byte DTLS record header + 83-byte handshake body (ClientHello, cookie len = 0).
    let mut pkt = vec![0u8; 96];
    let body_len: u16 = 83;
    pkt[0] = 22; // ContentType::Handshake
    pkt[1] = 0xFE;
    pkt[2] = 0xFD; // DTLS 1.2
    pkt[3..5].copy_from_slice(&0u16.to_be_bytes()); // epoch 0
    pkt[5..11].copy_from_slice(&seq.to_be_bytes()[2..8]); // 48-bit record seq
    pkt[11..13].copy_from_slice(&body_len.to_be_bytes());

    // Handshake header (12 bytes): msg_type=1 (ClientHello), length=71, msg_seq=0, frag_off=0, frag_len=71.
    let hs_payload: u32 = 71;
    pkt[13] = 1; // ClientHello
    pkt[14..17].copy_from_slice(&hs_payload.to_be_bytes()[1..4]);
    pkt[17..19].copy_from_slice(&0u16.to_be_bytes()); // message_seq
    pkt[19..22].copy_from_slice(&[0, 0, 0]); // fragment_offset
    pkt[22..25].copy_from_slice(&hs_payload.to_be_bytes()[1..4]); // fragment_length

    // ClientHello body: client_version (2) + random (32) + session_id_len (1=0) + cookie_len (1=0)
    // + cipher_suites_len (2=4) + 2 suites (4) + comp_len (1=1) + comp (1=0) + ext_len (2=25) + padding.
    pkt[25] = 0xFE;
    pkt[26] = 0xFD;
    rng.fill_bytes(&mut pkt[27..59]); // 32-byte random
    pkt[59] = 0; // session_id_len
    pkt[60] = 0; // cookie_len = 0 (triggers cookie rejection / stateless verification)
    pkt[61..63].copy_from_slice(&4u16.to_be_bytes()); // cipher suites len
    pkt[63..65].copy_from_slice(&0xC02Bu16.to_be_bytes()); // ECDHE-ECDSA-AES128-GCM-SHA256
    pkt[65..67].copy_from_slice(&0xC02Fu16.to_be_bytes()); // ECDHE-RSA-AES128-GCM-SHA256
    pkt[67] = 1; // compression methods len
    pkt[68] = 0; // null compression
    pkt[69..71].copy_from_slice(&0u16.to_be_bytes()); // extensions len 0
    pkt
}

/// Mutates a captured legitimate SRTP wire packet to carry a fresh sequence number and corrupted auth tag.
fn make_corrupted_srtp(template: &[u8], seq_offset: u16) -> Vec<u8> {
    let mut pkt = template.to_vec();
    if pkt.len() >= 20 {
        let base_seq = u16::from_be_bytes([pkt[2], pkt[3]]);
        let new_seq = base_seq.wrapping_add(1000).wrapping_add(seq_offset);
        pkt[2..4].copy_from_slice(&new_seq.to_be_bytes());
        // Flip the final 16 bytes (AES-GCM authentication tag).
        let n = pkt.len();
        for b in &mut pkt[n - 16..n] {
            *b ^= 0xFF;
        }
    }
    pkt
}

struct ProbeState {
    active: AtomicBool,
    epoch: Instant,
    srtp_sent: AtomicU64,
    srtp_recv: AtomicU64,
    dc_sent: AtomicU64,
    dc_recv: AtomicU64,
    srtp_lats: Mutex<Vec<f64>>,
    dc_lats: Mutex<Vec<f64>>,
}

impl ProbeState {
    fn new(epoch: Instant) -> Self {
        Self {
            active: AtomicBool::new(false),
            epoch,
            srtp_sent: AtomicU64::new(0),
            srtp_recv: AtomicU64::new(0),
            dc_sent: AtomicU64::new(0),
            dc_recv: AtomicU64::new(0),
            srtp_lats: Mutex::new(Vec::new()),
            dc_lats: Mutex::new(Vec::new()),
        }
    }

    fn reset_and_start(&self) {
        self.srtp_sent.store(0, Ordering::Relaxed);
        self.srtp_recv.store(0, Ordering::Relaxed);
        self.dc_sent.store(0, Ordering::Relaxed);
        self.dc_recv.store(0, Ordering::Relaxed);
        self.srtp_lats.lock().unwrap().clear();
        self.dc_lats.lock().unwrap().clear();
        self.active.store(true, Ordering::Release);
    }

    fn stop_and_collect(&self) -> CallWindowMetrics {
        self.active.store(false, Ordering::Release);
        std::thread::sleep(Duration::from_millis(40));
        let srtp_sent = self.srtp_sent.load(Ordering::Relaxed);
        let srtp_recv = self.srtp_recv.load(Ordering::Relaxed);
        let dc_sent = self.dc_sent.load(Ordering::Relaxed);
        let dc_recv = self.dc_recv.load(Ordering::Relaxed);
        let srtp_lats = std::mem::take(&mut *self.srtp_lats.lock().unwrap());
        let dc_lats = std::mem::take(&mut *self.dc_lats.lock().unwrap());
        CallWindowMetrics {
            srtp_sent,
            srtp_received: srtp_recv,
            srtp_delivery_pct: if srtp_sent > 0 {
                ((srtp_recv as f64 / srtp_sent as f64) * 100.0).min(100.0)
            } else {
                0.0
            },
            srtp_rtt_us: LatencyStats::from_values(srtp_lats),
            dc_sent,
            dc_received: dc_recv,
            dc_delivery_pct: if dc_sent > 0 {
                ((dc_recv as f64 / dc_sent as f64) * 100.0).min(100.0)
            } else {
                0.0
            },
            dc_rtt_us: LatencyStats::from_values(dc_lats),
        }
    }
}

struct CallerHandler {
    connected: Arc<AtomicBool>,
    probe: Arc<ProbeState>,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    pt: u8,
    dc_id: Option<RTCDataChannelId>,
    dc_open: Arc<AtomicBool>,
    rtp_seq: u16,
    tick_count: u64,
    tick_started: bool,
}

impl ShardHandler for CallerHandler {
    fn on_connection_event(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        match event {
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) => {
                self.connected.store(true, Ordering::Release);
                if !self.tick_started {
                    self.tick_started = true;
                    ctx.schedule_tick(id, ctx.now() + Duration::from_millis(10));
                }
            }
            RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnOpen(dc) | RTCDataChannelEvent::OnDataChannel(dc),
            ) => {
                self.dc_id = Some(dc);
                self.dc_open.store(true, Ordering::Release);
            }
            _ => {}
        }
    }

    fn on_tick(&mut self, ctx: &mut ShardContext<'_>, id: ShardPeerId) {
        let now = ctx.now();
        let ts_ns = now.saturating_duration_since(self.probe.epoch).as_nanos() as u64;
        let measuring = self.probe.active.load(Ordering::Relaxed);
        self.tick_count += 1;

        if let Some(pc) = ctx.pc_mut(id) {
            // Send 1 SRTP probe packet every 10 ms (100 pps).
            if let Some(mut sender) = pc.rtp_sender(self.sender_id) {
                let mut payload = vec![0x42u8; 200];
                payload[0..8].copy_from_slice(&ts_ns.to_le_bytes());
                payload[8] = u8::from(measuring);
                let pkt = rtci::rtp::Packet {
                    header: rtci::rtp::header::Header {
                        version: 2,
                        payload_type: self.pt,
                        sequence_number: self.rtp_seq,
                        timestamp: u32::from(self.rtp_seq).wrapping_mul(900),
                        ssrc: self.ssrc,
                        marker: true,
                        ..Default::default()
                    },
                    payload: Bytes::from(payload),
                };
                self.rtp_seq = self.rtp_seq.wrapping_add(1);
                if sender.write_rtp(now, pkt).is_ok() && measuring {
                    self.probe.srtp_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            // Send 1 DataChannel echo probe every 20 ms (50 Hz).
            if self.tick_count % 2 == 0
                && measuring
                && let Some(dc_id) = self.dc_id
                && let Some(mut dc) = pc.data_channel(dc_id)
            {
                let mut msg = BytesMut::with_capacity(16);
                msg.extend_from_slice(&ts_ns.to_le_bytes());
                msg.extend_from_slice(&self.tick_count.to_le_bytes());
                if dc.send(now, msg).is_ok() {
                    self.probe.dc_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        ctx.schedule_tick(id, now + Duration::from_millis(10));
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        if !self.probe.active.load(Ordering::Relaxed) {
            return;
        }
        let now_ns = ctx
            .now()
            .saturating_duration_since(self.probe.epoch)
            .as_nanos() as u64;
        match message.message {
            RTCMessage::RtpPacket(_, pkt) if pkt.payload.len() >= 9 && pkt.payload[8] == 1 => {
                let sent_ns = u64::from_le_bytes(pkt.payload[0..8].try_into().unwrap());
                self.probe.srtp_recv.fetch_add(1, Ordering::Relaxed);
                if now_ns >= sent_ns {
                    self.probe
                        .srtp_lats
                        .lock()
                        .unwrap()
                        .push((now_ns - sent_ns) as f64 / 1_000.0);
                }
            }
            RTCMessage::DataChannelMessage(_, msg) if msg.data.len() >= 8 => {
                let sent_ns = u64::from_le_bytes(msg.data[0..8].try_into().unwrap());
                self.probe.dc_recv.fetch_add(1, Ordering::Relaxed);
                if now_ns >= sent_ns {
                    self.probe
                        .dc_lats
                        .lock()
                        .unwrap()
                        .push((now_ns - sent_ns) as f64 / 1_000.0);
                }
            }
            _ => {}
        }
    }
}

struct VictimEchoHandler {
    connected: Arc<AtomicBool>,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    pt: u8,
    seq: u16,
}

impl ShardHandler for VictimEchoHandler {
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

/// Measures pure sans-I/O `RTCPeerConnection::handle_read` rejection speed (ns/pkt, kpps, Mbit/s)
/// on a real connected victim peer connection.
fn measure_engine_rejection(quick: bool) -> [(f64, f64, f64); 4] {
    let mut a = build_pc();
    let mut b = build_pc();
    let tx_a = a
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
    let mut now = Instant::now();
    let offer = a.create_offer(None).unwrap();
    a.set_local_description(now, offer.clone()).unwrap();
    let addr_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();
    let cand_a = host_candidate(addr_a, "0", 0);
    let cand_b = host_candidate(addr_b, "0", 0);
    a.add_local_candidate(cand_a.clone()).unwrap();
    b.set_remote_description(now, offer).unwrap();
    let answer = b.create_answer(None).unwrap();
    b.set_local_description(now, answer.clone()).unwrap();
    b.add_local_candidate(cand_b.clone()).unwrap();
    a.set_remote_description(now, answer).unwrap();
    a.add_remote_candidate(cand_b).unwrap();
    b.add_remote_candidate(cand_a).unwrap();

    // Drive sans-I/O ICE + DTLS-SRTP handshake in-memory.
    for _ in 0..400 {
        let mut progressed = false;
        while let Some(msg) = a.poll_write() {
            let _ = b.handle_read(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: addr_b,
                    peer_addr: addr_a,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: msg.message,
            });
            progressed = true;
        }
        while let Some(msg) = b.poll_write() {
            let _ = a.handle_read(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: addr_a,
                    peer_addr: addr_b,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: msg.message,
            });
            progressed = true;
        }
        while a.poll_event().is_some() {}
        while b.poll_event().is_some() {}
        if a.connection_state() == RTCPeerConnectionState::Connected
            && b.connection_state() == RTCPeerConnectionState::Connected
        {
            break;
        }
        if !progressed {
            now += Duration::from_millis(5);
            let _ = a.handle_timeout(now);
            let _ = b.handle_timeout(now);
        }
    }

    // Produce one legitimate SRTP packet from `a`, deliver it to `b` so it enters `b`'s replay window.
    let sender_id = a.rtp_transceiver(tx_a).and_then(|t| t.sender()).unwrap();
    let (ssrc, pt) = {
        let mut s = a.rtp_sender(sender_id).unwrap();
        let p = s.get_parameters();
        (
            p.encodings[0].rtp_coding_parameters.ssrc.unwrap(),
            p.rtp_parameters.codecs[0].payload_type,
        )
    };
    {
        let mut s = a.rtp_sender(sender_id).unwrap();
        let pkt = rtci::rtp::Packet {
            header: rtci::rtp::header::Header {
                version: 2,
                payload_type: pt,
                sequence_number: 1,
                timestamp: 3000,
                ssrc,
                marker: true,
                ..Default::default()
            },
            payload: Bytes::from(vec![0x55u8; 200]),
        };
        s.write_rtp(now, pkt).unwrap();
    }
    let mut real_srtp: Option<Vec<u8>> = None;
    while let Some(msg) = a.poll_write() {
        let bytes = msg.message.to_vec();
        if bytes.len() > 100 && (128..=191).contains(&bytes[0]) {
            real_srtp = Some(bytes.clone());
        }
        let _ = b.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
                local_addr: addr_b,
                peer_addr: addr_a,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(bytes.as_slice()),
        });
    }
    while b.poll_read().is_some() {}
    while b.poll_write().is_some() {}

    let real_srtp = real_srtp.expect("captured real SRTP wire packet");
    let count: usize = if quick { 20_000 } else { 60_000 };
    let mut rng = Rng64::new(0xD05_2026);
    let attacker_addr: SocketAddr = "127.0.0.1:49999".parse().unwrap();

    // Pre-build pools of 256 packets per vector so packet construction does not skew rejection cost.
    let stun_pool: Vec<Vec<u8>> = (0..256).map(|_| make_malformed_stun(&mut rng)).collect();
    let dtls_pool: Vec<Vec<u8>> = (0..256)
        .map(|i| make_dtls_client_hello(&mut rng, i as u64 + 100))
        .collect();
    let bad_tag_pool: Vec<Vec<u8>> = (0..256)
        .map(|i| make_corrupted_srtp(&real_srtp, i as u16))
        .collect();
    let replay_pool: Vec<Vec<u8>> = vec![real_srtp; 16];

    let pools: [(&[Vec<u8>], SocketAddr); 4] = [
        (&stun_pool, attacker_addr),
        (&dtls_pool, attacker_addr),
        (&bad_tag_pool, addr_a),
        (&replay_pool, addr_a),
    ];

    let mut results = [(0.0, 0.0, 0.0); 4];
    for (idx, (pool, src_addr)) in pools.iter().enumerate() {
        let avg_len = pool[0].len();
        let t0 = Instant::now();
        for i in 0..count {
            let raw = &pool[i % pool.len()];
            let _ = b.handle_read(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: addr_b,
                    peer_addr: *src_addr,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: BytesMut::from(raw.as_slice()),
            });
            // Drain any stateless responses (e.g. DTLS HelloVerifyRequest or none) to avoid queue growth.
            while b.poll_write().is_some() {}
        }
        let elapsed = t0.elapsed();
        let secs = elapsed.as_secs_f64().max(1e-9);
        let ns_per_pkt = elapsed.as_nanos() as f64 / count as f64;
        let kpps = (count as f64 / secs) / 1_000.0;
        let mbit_s = (count as f64 * avg_len as f64 * 8.0) / (secs * 1_000_000.0);
        results[idx] = (kpps, mbit_s, ns_per_pkt);
    }
    results
}

fn main() {
    let args = BenchArgs::parse();
    let phase_s = args
        .flag_f64("--attack-secs")
        .unwrap_or(if args.quick { 1.5 } else { 3.0 });
    let phase_dur = Duration::from_secs_f64(phase_s.max(0.5));

    // Measure pure engine rejection throughput per attack vector first.
    let engine_metrics = measure_engine_rejection(args.quick);

    // Build live active WebRTC call routed through a transparent loopback UDP tap so we can
    // capture a real encrypted SRTP packet and inject Vectors (c) & (d) from the learned peer addr.
    let pool = ShardPool::new(2).expect("create 2-shard pool");
    let mut caller = build_pc();
    let mut victim = build_pc();

    let caller_tx = caller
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
        .expect("caller video transceiver");
    let _dc = caller
        .create_data_channel("probe", Some(RTCDataChannelInit::default()))
        .expect("create data channel");

    let now = Instant::now();
    let offer = caller.create_offer(None).expect("create offer");
    caller.set_local_description(now, offer.clone()).unwrap();
    let (caller_sock, _caller_cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
    let caller_addr = caller_sock.local;

    victim.set_remote_description(now, offer).unwrap();
    // Ensure victim's video transceiver is SendRecv so it echoes SRTP back to caller.
    let victim_tx = victim
        .get_transceivers()
        .next()
        .expect("victim transceiver");
    if let Some(mut tx) = victim.rtp_transceiver(victim_tx) {
        let _ = tx.set_direction(RTCRtpTransceiverDirection::Sendrecv);
    }
    let answer = victim.create_answer(None).expect("create answer");
    victim.set_local_description(now, answer.clone()).unwrap();
    let (victim_sock, _victim_cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
    let victim_addr = victim_sock.local;
    caller.set_remote_description(now, answer).unwrap();

    // Transparent UDP tap sockets:
    //   Caller <-> tap_a  [relay thread]  tap_b <-> Victim
    let tap_a = UdpSocket::bind("127.0.0.1:0").expect("bind tap_a");
    let tap_b = UdpSocket::bind("127.0.0.1:0").expect("bind tap_b");
    tap_a.set_nonblocking(true).unwrap();
    tap_b.set_nonblocking(true).unwrap();
    let tap_a_addr = tap_a.local_addr().unwrap();
    let tap_b_addr = tap_b.local_addr().unwrap();

    // Give each peer its real local candidate and the tap as its remote candidate.
    caller
        .add_local_candidate(host_candidate(caller_addr, "0", 0))
        .unwrap();
    victim
        .add_local_candidate(host_candidate(victim_addr, "0", 0))
        .unwrap();
    caller
        .add_remote_candidate(host_candidate(tap_a_addr, "0", 0))
        .unwrap();
    victim
        .add_remote_candidate(host_candidate(tap_b_addr, "0", 0))
        .unwrap();

    let captured_srtp: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let tap_stop = Arc::new(AtomicBool::new(false));
    let tap_b_inject = tap_b.try_clone().expect("clone tap_b for injector");

    let cap_clone = Arc::clone(&captured_srtp);
    let stop_clone = Arc::clone(&tap_stop);
    let tap_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_clone.load(Ordering::Relaxed) {
            let mut active = false;
            while let Ok((n, _)) = tap_a.recv_from(&mut buf) {
                active = true;
                // Capture first legitimate SRTP data packet (version=2, payload > 100B, not RTCP).
                if n > 100
                    && (128..=191).contains(&buf[0])
                    && !(192..=223).contains(&buf[1])
                    && cap_clone.lock().unwrap().is_none()
                {
                    *cap_clone.lock().unwrap() = Some(buf[..n].to_vec());
                }
                let _ = tap_b.send_to(&buf[..n], victim_addr);
            }
            while let Ok((n, _)) = tap_b.recv_from(&mut buf) {
                active = true;
                let _ = tap_a.send_to(&buf[..n], caller_addr);
            }
            if !active {
                std::thread::sleep(Duration::from_micros(50));
            }
        }
    });

    let caller_sender = caller
        .rtp_transceiver(caller_tx)
        .and_then(|t| t.sender())
        .expect("caller sender");
    let (caller_ssrc, caller_pt) = {
        let mut s = caller.rtp_sender(caller_sender).unwrap();
        let p = s.get_parameters();
        (
            p.encodings[0].rtp_coding_parameters.ssrc.unwrap(),
            p.rtp_parameters.codecs[0].payload_type,
        )
    };

    let victim_sender = victim
        .rtp_transceiver(victim_tx)
        .and_then(|t| t.sender())
        .expect("victim sender");
    let (victim_ssrc, victim_pt) = {
        let mut s = victim.rtp_sender(victim_sender).unwrap();
        let p = s.get_parameters();
        (
            p.encodings[0]
                .rtp_coding_parameters
                .ssrc
                .unwrap_or(0x5678_1234),
            p.rtp_parameters.codecs[0].payload_type,
        )
    };

    let epoch = Instant::now();
    let probe = Arc::new(ProbeState::new(epoch));
    let caller_conn = Arc::new(AtomicBool::new(false));
    let victim_conn = Arc::new(AtomicBool::new(false));
    let dc_open = Arc::new(AtomicBool::new(false));

    let caller_id = pool
        .shard(0)
        .add_peer(
            caller,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![caller_sock],
            false,
            Box::new(CallerHandler {
                connected: Arc::clone(&caller_conn),
                probe: Arc::clone(&probe),
                sender_id: caller_sender,
                ssrc: caller_ssrc,
                pt: caller_pt,
                dc_id: None,
                dc_open: Arc::clone(&dc_open),
                rtp_seq: 1,
                tick_count: 0,
                tick_started: false,
            }),
        )
        .expect("add caller");

    let victim_id = pool
        .shard(1)
        .add_peer(
            victim,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![victim_sock],
            false,
            Box::new(VictimEchoHandler {
                connected: Arc::clone(&victim_conn),
                sender_id: victim_sender,
                ssrc: victim_ssrc,
                pt: victim_pt,
                seq: 1,
            }),
        )
        .expect("add victim");

    let deadline = Instant::now() + Duration::from_secs(15);
    while !(caller_conn.load(Ordering::Acquire)
        && victim_conn.load(Ordering::Acquire)
        && dc_open.load(Ordering::Acquire)
        && captured_srtp.lock().unwrap().is_some())
    {
        assert!(
            Instant::now() < deadline,
            "timed out establishing live call"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let real_srtp_pkt = captured_srtp.lock().unwrap().clone().unwrap();

    // --- Baseline (no flood) ---
    probe.reset_and_start();
    std::thread::sleep(phase_dur);
    let baseline = probe.stop_and_collect();

    // --- 4 Adversarial Attack Vectors ---
    let mut rng = Rng64::new(0xA77A_C401);
    let stun_pool: Vec<Vec<u8>> = (0..256).map(|_| make_malformed_stun(&mut rng)).collect();
    let dtls_pool: Vec<Vec<u8>> = (0..256)
        .map(|i| make_dtls_client_hello(&mut rng, i as u64 + 1))
        .collect();
    let bad_tag_pool: Vec<Vec<u8>> = (0..256)
        .map(|i| make_corrupted_srtp(&real_srtp_pkt, i as u16))
        .collect();
    let replay_pool: Vec<Vec<u8>> = vec![real_srtp_pkt; 16];

    let attacker_sock = UdpSocket::bind("127.0.0.1:0").expect("bind attacker socket");
    let _ = attacker_sock.set_nonblocking(true);

    let vector_specs: [(&str, &[Vec<u8>], bool, usize); 4] = [
        ("STUN malformed/unauth flood", &stun_pool, false, 0),
        ("DTLS ClientHello flood", &dtls_pool, false, 1),
        ("SRTP corrupted auth-tag flood", &bad_tag_pool, true, 2),
        ("SRTP replay-window duplicate flood", &replay_pool, true, 3),
    ];

    let mut vectors = Vec::with_capacity(4);
    for (name, pkt_pool, use_peer_src, eng_idx) in vector_specs {
        let rss_before = current_rss_bytes();
        let flood_stop = Arc::new(AtomicBool::new(false));
        let flood_pkts = Arc::new(AtomicU64::new(0));
        let flood_bytes = Arc::new(AtomicU64::new(0));

        let send_sock = if use_peer_src {
            tap_b_inject.try_clone().expect("clone tap_b")
        } else {
            attacker_sock.try_clone().expect("clone attacker")
        };
        let owned_pool: Vec<Vec<u8>> = pkt_pool.to_vec();
        let fs_c = Arc::clone(&flood_stop);
        let fp_c = Arc::clone(&flood_pkts);
        let fb_c = Arc::clone(&flood_bytes);

        probe.reset_and_start();
        let t0 = Instant::now();
        let flood_thread = std::thread::spawn(move || {
            let mut idx = 0usize;
            while !fs_c.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    let pkt = &owned_pool[idx % owned_pool.len()];
                    idx = idx.wrapping_add(1);
                    if send_sock.send_to(pkt, victim_addr).is_ok() {
                        fp_c.fetch_add(1, Ordering::Relaxed);
                        fb_c.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    }
                }
                // Brief 200 us yield per 64-packet burst (~200-300 kpps target without kernel starvation).
                std::thread::sleep(Duration::from_micros(200));
            }
        });

        std::thread::sleep(phase_dur);
        flood_stop.store(true, Ordering::Release);
        let _ = flood_thread.join();
        let attack_dur = t0.elapsed().as_secs_f64().max(1e-6);
        let victim_call = probe.stop_and_collect();
        let rss_after = current_rss_bytes();

        let sent_pkts = flood_pkts.load(Ordering::Relaxed);
        let sent_bytes = flood_bytes.load(Ordering::Relaxed);
        let live_kpps = (sent_pkts as f64 / attack_dur) / 1_000.0;
        let live_mbit_s = (sent_bytes as f64 * 8.0) / (attack_dur * 1_000_000.0);
        let (eng_kpps, eng_mbit_s, eng_ns) = engine_metrics[eng_idx];

        vectors.push(VectorResult {
            vector: name.to_owned(),
            attack_duration_s: attack_dur,
            live_flood_packets: sent_pkts,
            live_flood_kpps: live_kpps,
            live_flood_mbit_s: live_mbit_s,
            engine_reject_kpps: eng_kpps,
            engine_reject_mbit_s: eng_mbit_s,
            engine_ns_per_rejected_pkt: eng_ns,
            rss_before_mib: rss_before as f64 / (1024.0 * 1024.0),
            rss_after_mib: rss_after as f64 / (1024.0 * 1024.0),
            rss_delta_kib: (rss_after as i64 - rss_before as i64) / 1024,
            victim_call,
        });
    }

    let _ = pool.shard(0).remove_peer(caller_id);
    let _ = pool.shard(1).remove_peer(victim_id);
    drop(pool);
    tap_stop.store(true, Ordering::Release);
    let _ = tap_thread.join();

    let report = DosReport {
        suite: "dos_resilience",
        baseline,
        vectors,
    };

    let mut md = String::new();
    let _ = writeln!(
        md,
        "## 2. Adversarial / DoS Resilience under Packet Flood\n"
    );
    let _ = writeln!(
        md,
        "Live victim WebRTC call (100 pps SRTP echo + 50 Hz DataChannel echo) under sustained adversarial UDP flood.\n"
    );
    let _ = writeln!(
        md,
        "| Scenario | SRTP Deliv % | SRTP p50/p99 (µs) | DC Deliv % | DC p50/p99 (µs) | Live Flood (kpps / Mbit/s) | Engine Reject (kpps / ns/pkt) | RSS Delta (KiB) |"
    );
    let _ = writeln!(
        md,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    let _ = writeln!(
        md,
        "| **Baseline (no flood)** | {:.1}% | {:.0} / {:.0} | {:.1}% | {:.0} / {:.0} | — | — | 0 |",
        report.baseline.srtp_delivery_pct,
        report.baseline.srtp_rtt_us.p50,
        report.baseline.srtp_rtt_us.p99,
        report.baseline.dc_delivery_pct,
        report.baseline.dc_rtt_us.p50,
        report.baseline.dc_rtt_us.p99,
    );
    for v in &report.vectors {
        let _ = writeln!(
            md,
            "| {} | {:.1}% | {:.0} / {:.0} | {:.1}% | {:.0} / {:.0} | {:.1} / {:.1} | {:.1} / {:.0} ns | {:+} |",
            v.vector,
            v.victim_call.srtp_delivery_pct,
            v.victim_call.srtp_rtt_us.p50,
            v.victim_call.srtp_rtt_us.p99,
            v.victim_call.dc_delivery_pct,
            v.victim_call.dc_rtt_us.p50,
            v.victim_call.dc_rtt_us.p99,
            v.live_flood_kpps,
            v.live_flood_mbit_s,
            v.engine_reject_kpps,
            v.engine_ns_per_rejected_pkt,
            v.rss_delta_kib,
        );
    }
    let _ = writeln!(md);

    emit_outputs(&args, &report, &md);
}
