//! `rtci`-based WebRTC SFU load generator speaking standard HTTP JSON SDP Offer/Answer
//! against `rtci-sfu`, `mediasoup`, and `livekit` (`livekit-adapter`).

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rtci::peer_connection::configuration::interceptor_registry::Registry;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::configuration::{BehaviourProfile, RTCConfigurationBuilder};
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::RTCIceCandidateInit;
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandler, ShardPeerConfig, ShardPeerId, ShardPool,
};
use serde::{Deserialize, Serialize};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const MAGIC: &[u8; 8] = b"RTCIBNCH";

#[derive(Debug, Serialize)]
struct LatSummaryMs {
    samples: usize,
    mean: f64,
    p50: f64,
    p95: f64,
    p99: f64,
}

impl LatSummaryMs {
    fn from_values(mut vals: Vec<f64>) -> Self {
        if vals.is_empty() {
            return Self {
                samples: 0,
                mean: 0.0,
                p50: 0.0,
                p95: 0.0,
                p99: 0.0,
            };
        }
        vals.sort_by(f64::total_cmp);
        let n = vals.len();
        let mean = vals.iter().sum::<f64>() / n as f64;
        let pct = |p: f64| vals[(((n - 1) as f64 * p).round() as usize).min(n - 1)];
        Self {
            samples: n,
            mean,
            p50: pct(0.50),
            p95: pct(0.95),
            p99: pct(0.99),
        }
    }
}

#[derive(Debug, Serialize)]
struct LoadgenResult {
    topology: String,
    publishers: usize,
    subscribers: usize,
    forwarded_streams: usize,
    pps_per_publisher: u64,
    payload_bytes: usize,
    duration_s: f64,
    packets_sent: u64,
    expected_received: u64,
    packets_received: u64,
    delivery_ratio_pct: f64,
    total_mbps_forwarded: f64,
    latency_ms: LatSummaryMs,
}

fn build_vp8_pc(now: Instant) -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    // Register VP8 explicitly as payload type 96 so all three SFUs agree deterministically.
    media_engine
        .register_codec(
            rtci::rtp_transceiver::rtp_sender::RTCRtpCodecParameters {
                rtp_codec: RTCRtpCodec {
                    mime_type: "video/VP8".to_owned(),
                    clock_rate: 90_000,
                    channels: 0,
                    sdp_fmtp_line: String::new(),
                    rtcp_feedback: vec![],
                },
                payload_type: 96,
            },
            RtpCodecKind::Video,
        )
        .expect("register VP8 codec");
    // Use Chrome behaviour profile so incoming RTCP from SFUs like LiveKit v1.14.0 (which stamp
    // the publisher's media SSRC as SenderSSRC on upstream RR/PLI) does not trigger RFC 3550 §8.2
    // SSRC collision rotation, and a bare interceptor registry (no GCC sender pacer / RTX) so the
    // synthetic load generator transmits at the exact configured `--pps`.
    let registry = Registry::new();
    let setting_engine = SettingEngineBuilder::new()
        .with_behaviour_profile(BehaviourProfile::Chrome)
        .ice(|s| s.with_tcp_candidate_gathering(false))
        .build();
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(setting_engine)
        .build(now)
        .expect("build peer connection")
}

fn http_json(
    host_port: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect(host_port).map_err(|e| format!("connect {host_port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write http: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read http: {e}"))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
        return Err(format!("malformed HTTP response: {text}"));
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, resp_body.to_owned()))
}

#[derive(Deserialize)]
struct PublishResp {
    session_id: String,
    track_id: String,
    sdp: String,
}

#[derive(Deserialize)]
struct SubscribeResp {
    #[serde(rename = "type")]
    kind: String,
    session_id: String,
    sdp: String,
}

#[derive(Deserialize)]
struct SubscribeAnswerResp {
    #[serde(default)]
    renegotiate_sdp: Option<String>,
}

/// Builds a spec-valid RFC 7741 VP8 payload with extended control bits (`X=1, I=1(M=1), L=1, T=1`,
/// matching Chrome/libwebrtc so `mediasoup`, `LiveKit`, and `rtci-sfu` all recognize keyframes and
/// rewrite PictureIDs cleanly), carrying `MAGIC + sent_ns + seq` starting at byte 16.
fn build_vp8_payload(payload_bytes: usize, keyframe: bool, sent_ns: u64, seq: u64) -> Bytes {
    let len = payload_bytes.max(48);
    let mut buf = vec![0x5Au8; len];
    let pic_id = (seq & 0x7FFF) as u16;
    let tl0 = (seq & 0xFF) as u8;
    // RFC 7741 §4.2 VP8 payload descriptor (6 bytes):
    //   Byte 0: X=1, R=0, N=0, S=1, R=0, PID=0  -> 0x90
    //   Byte 1: I=1, L=1, T=1, K=0, RSV=0       -> 0xE0
    //   Byte 2..4: M=1 | 15-bit PictureID
    //   Byte 4: TL0PICIDX
    //   Byte 5: TID=0, Y=1 (layer sync), KEYIDX=0 -> 0x20
    buf[0] = 0x90;
    buf[1] = 0xE0;
    buf[2] = 0x80 | ((pic_id >> 8) as u8 & 0x7F);
    buf[3] = (pic_id & 0xFF) as u8;
    buf[4] = tl0;
    buf[5] = 0x20;
    if keyframe {
        // RFC 6386 §9.1 VP8 keyframe uncompressed chunk (10 bytes):
        //   Frame tag (3 bytes LE): P=0 (keyframe), version=0, show_frame=1, first_part_size=10
        let tag: u32 = (10u32 << 5) | (1u32 << 4);
        buf[6] = (tag & 0xFF) as u8;
        buf[7] = ((tag >> 8) & 0xFF) as u8;
        buf[8] = ((tag >> 16) & 0xFF) as u8;
        // VP8 keyframe sync code 0x9D 0x01 0x2A + 1280x720 LE
        buf[9] = 0x9D;
        buf[10] = 0x01;
        buf[11] = 0x2A;
        buf[12] = 0x00; // width 1280 LE
        buf[13] = 0x05;
        buf[14] = 0xD0; // height 720 LE
        buf[15] = 0x02;
    } else {
        // Interframe (P=1, version=0, show_frame=1, first_part_size=10)
        let tag: u32 = (10u32 << 5) | (1u32 << 4) | 1u32;
        buf[6] = (tag & 0xFF) as u8;
        buf[7] = ((tag >> 8) & 0xFF) as u8;
        buf[8] = ((tag >> 16) & 0xFF) as u8;
        buf[9..16].fill(0x00);
    }
    buf[16..24].copy_from_slice(MAGIC);
    buf[24..32].copy_from_slice(&sent_ns.to_le_bytes());
    buf[32..40].copy_from_slice(&seq.to_le_bytes());
    Bytes::from(buf)
}

fn extract_sent_ns(payload: &[u8]) -> Option<u64> {
    let search_len = payload.len().min(64);
    let pos = payload[..search_len]
        .windows(MAGIC.len())
        .position(|w| w == MAGIC)?;
    let start = pos + MAGIC.len();
    if payload.len() >= start + 8 {
        Some(u64::from_le_bytes(
            payload[start..start + 8].try_into().ok()?,
        ))
    } else {
        None
    }
}

struct PubHandler {
    connected: Arc<AtomicBool>,
    sending: Arc<AtomicBool>,
    measuring: Arc<AtomicBool>,
    epoch: Instant,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    pt: u8,
    payload_bytes: usize,
    interval: Duration,
    seq: u64,
    sent_measured: Arc<AtomicU64>,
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
                ctx.schedule_tick(id, ctx.now() + Duration::from_millis(5));
            }
        }
    }

    fn on_tick(&mut self, ctx: &mut ShardContext<'_>, id: ShardPeerId) {
        let now = ctx.now();
        if self.sending.load(Ordering::Relaxed)
            && let Some(pc) = ctx.pc_mut(id)
            && let Some(mut sender) = pc.rtp_sender(self.sender_id)
        {
            let sent_ns = now.saturating_duration_since(self.epoch).as_nanos() as u64;
            let keyframe = self.seq < 10 || self.seq.is_multiple_of(25);
            let payload = build_vp8_payload(self.payload_bytes, keyframe, sent_ns, self.seq);
            let pkt = rtci::rtp::Packet {
                header: rtci::rtp::header::Header {
                    version: 2,
                    payload_type: self.pt,
                    sequence_number: self.seq as u16,
                    timestamp: (self.seq as u32).wrapping_mul(900),
                    ssrc: self.ssrc,
                    marker: true,
                    ..Default::default()
                },
                payload,
            };
            self.seq = self.seq.wrapping_add(1);
            if sender.write_rtp(now, pkt).is_ok() && self.measuring.load(Ordering::Relaxed) {
                self.sent_measured.fetch_add(1, Ordering::Relaxed);
            }
        }
        ctx.schedule_tick(id, now + self.interval);
    }
}

struct SubHandler {
    connected: Arc<AtomicBool>,
    measuring: Arc<AtomicBool>,
    epoch: Instant,
    recv_pkts: Arc<AtomicU64>,
    recv_bytes: Arc<AtomicU64>,
    latencies: Arc<Mutex<Vec<f64>>>,
    local_lats: Vec<f64>,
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
            if !self.measuring.load(Ordering::Relaxed) {
                return;
            }
            self.recv_pkts.fetch_add(1, Ordering::Relaxed);
            self.recv_bytes
                .fetch_add((12 + pkt.payload.len()) as u64, Ordering::Relaxed);
            self.seen += 1;
            if self.seen.is_multiple_of(2)
                && self.local_lats.len() < 4096
                && let Some(sent_ns) = extract_sent_ns(&pkt.payload)
            {
                let now_ns = ctx.now().saturating_duration_since(self.epoch).as_nanos() as u64;
                if now_ns >= sent_ns {
                    self.local_lats
                        .push((now_ns - sent_ns) as f64 / 1_000_000.0);
                }
            }
        }
    }

    fn on_removed(&mut self, _id: ShardPeerId) {
        if !self.local_lats.is_empty() {
            self.latencies
                .lock()
                .unwrap()
                .extend_from_slice(&self.local_lats);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_publisher(
    host_port: &str,
    room: &str,
    peer_id: &str,
    pool: &ShardPool,
    shard_idx: usize,
    epoch: Instant,
    sending: Arc<AtomicBool>,
    measuring: Arc<AtomicBool>,
    sent_measured: Arc<AtomicU64>,
    payload_bytes: usize,
    interval: Duration,
) -> Result<(String, String, ShardPeerId, Arc<AtomicBool>), String> {
    let now = Instant::now();
    let mut pc = build_vp8_pc(now);
    let tx_id = pc
        .add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                    .with_streams(vec![format!("stream-{peer_id}")])
                    .with_send_encodings(vec![RTCRtpEncodingParameters {
                        active: true,
                        ..Default::default()
                    }]),
            ),
        )
        .map_err(|e| format!("add pub transceiver: {e}"))?;
    let (sock, cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))
        .map_err(|e| format!("bind pub udp: {e}"))?;
    pc.add_local_candidate(cand)
        .map_err(|e| format!("add_local_candidate: {e}"))?;
    pc.add_local_candidate(RTCIceCandidateInit::default())
        .map_err(|e| format!("end-of-cand: {e}"))?;
    let offer = pc.create_offer(None).map_err(|e| format!("offer: {e}"))?;
    pc.set_local_description(now, offer)
        .map_err(|e| format!("set_local: {e}"))?;
    let offer_sdp = pc
        .local_description()
        .map(|d| d.sdp.clone())
        .ok_or("missing offer sdp")?;

    let req_body = serde_json::json!({
        "room": room,
        "peer_id": peer_id,
        "sdp": offer_sdp,
    })
    .to_string();
    let (status, resp_body) = http_json(host_port, "POST", "/publish", Some(&req_body))?;
    if status != 200 {
        return Err(format!("POST /publish returned {status}: {resp_body}"));
    }
    let resp: PublishResp = serde_json::from_str(&resp_body)
        .map_err(|e| format!("parse publish resp: {e}: {resp_body}"))?;
    let answer =
        RTCSessionDescription::answer(resp.sdp).map_err(|e| format!("invalid answer sdp: {e}"))?;
    pc.set_remote_description(Instant::now(), answer)
        .map_err(|e| format!("set_remote answer: {e}"))?;

    let sender_id = pc
        .rtp_transceiver(tx_id)
        .and_then(|t| t.sender())
        .ok_or("missing pub sender")?;
    let (ssrc, pt) = {
        let mut s = pc.rtp_sender(sender_id).ok_or("missing rtp_sender")?;
        let p = s.get_parameters();
        (
            p.encodings[0]
                .rtp_coding_parameters
                .ssrc
                .unwrap_or(0x1122_3344),
            p.rtp_parameters.codecs[0].payload_type,
        )
    };

    let connected = Arc::new(AtomicBool::new(false));
    let pid = pool
        .shard(shard_idx)
        .add_peer(
            pc,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![sock],
            false,
            Box::new(PubHandler {
                connected: Arc::clone(&connected),
                sending,
                measuring,
                epoch,
                sender_id,
                ssrc,
                pt,
                payload_bytes,
                interval,
                seq: 0,
                sent_measured,
                tick_started: false,
            }),
        )
        .map_err(|e| format!("add pub peer to shard: {e}"))?;

    Ok((resp.session_id, resp.track_id, pid, connected))
}

#[allow(clippy::too_many_arguments)]
fn spawn_subscriber(
    host_port: &str,
    room: &str,
    peer_id: &str,
    track_id: &str,
    pool: &ShardPool,
    shard_idx: usize,
    epoch: Instant,
    measuring: Arc<AtomicBool>,
    recv_pkts: Arc<AtomicU64>,
    recv_bytes: Arc<AtomicU64>,
    latencies: Arc<Mutex<Vec<f64>>>,
) -> Result<(String, ShardPeerId, Arc<AtomicBool>), String> {
    let now = Instant::now();
    let mut pc = build_vp8_pc(now);
    pc.add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(RTCRtpTransceiverInit::with_direction(
            RTCRtpTransceiverDirection::Recvonly,
        )),
    )
    .map_err(|e| format!("add sub transceiver: {e}"))?;
    let (sock, cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0))
        .map_err(|e| format!("bind sub udp: {e}"))?;
    pc.add_local_candidate(cand.clone())
        .map_err(|e| format!("add_local_candidate: {e}"))?;
    pc.add_local_candidate(RTCIceCandidateInit::default())
        .map_err(|e| format!("end-of-cand: {e}"))?;
    let offer = pc
        .create_offer(None)
        .map_err(|e| format!("sub offer: {e}"))?;
    pc.set_local_description(now, offer)
        .map_err(|e| format!("sub set_local: {e}"))?;
    let offer_sdp = pc
        .local_description()
        .map(|d| d.sdp.clone())
        .ok_or("missing sub offer sdp")?;

    let req_body = serde_json::json!({
        "room": room,
        "peer_id": peer_id,
        "track_id": track_id,
        "sdp": offer_sdp,
    })
    .to_string();
    let (status, resp_body) = http_json(host_port, "POST", "/subscribe", Some(&req_body))?;
    if status != 200 {
        return Err(format!("POST /subscribe returned {status}: {resp_body}"));
    }
    let resp: SubscribeResp = serde_json::from_str(&resp_body)
        .map_err(|e| format!("parse subscribe resp: {e}: {resp_body}"))?;

    let final_pc = if resp.kind == "offer" {
        // Server-initiated offer mode (e.g. LiveKit subscriber PeerConnection):
        // build a fresh PC, accept server's offer, generate answer with our prebound socket candidate.
        let now2 = Instant::now();
        let mut sub_pc = build_vp8_pc(now2);
        let srv_offer = RTCSessionDescription::offer(resp.sdp)
            .map_err(|e| format!("invalid server offer: {e}"))?;
        sub_pc
            .set_remote_description(now2, srv_offer)
            .map_err(|e| format!("set_remote server offer: {e}"))?;
        sub_pc
            .add_local_candidate(cand)
            .map_err(|e| format!("sub_pc add_local_cand: {e}"))?;
        sub_pc
            .add_local_candidate(RTCIceCandidateInit::default())
            .map_err(|e| format!("sub_pc eoc: {e}"))?;
        let ans = sub_pc
            .create_answer(None)
            .map_err(|e| format!("sub_pc create_answer: {e}"))?;
        sub_pc
            .set_local_description(Instant::now(), ans)
            .map_err(|e| format!("sub_pc set_local: {e}"))?;
        let ans_sdp = sub_pc
            .local_description()
            .map(|d| d.sdp.clone())
            .ok_or("missing sub answer sdp")?;
        let ans_body = serde_json::json!({ "sdp": ans_sdp }).to_string();
        let path = format!("/subscribe/{}/answer", resp.session_id);
        let (st2, b2) = http_json(host_port, "POST", &path, Some(&ans_body))?;
        if st2 != 200 {
            return Err(format!("POST {path} returned {st2}: {b2}"));
        }
        // If the server sent an initial datachannel-only offer (e.g. LiveKit with
        // auto_subscribe=0), complete the renegotiation offer that adds the video track.
        if let Ok(ans_resp) = serde_json::from_str::<SubscribeAnswerResp>(&b2)
            && let Some(reneg_sdp) = ans_resp.renegotiate_sdp
        {
            let now3 = Instant::now();
            let reneg_offer = RTCSessionDescription::offer(reneg_sdp)
                .map_err(|e| format!("invalid renegotiate offer: {e}"))?;
            sub_pc
                .set_remote_description(now3, reneg_offer)
                .map_err(|e| format!("set_remote renegotiate offer: {e}"))?;
            let ans2 = sub_pc
                .create_answer(None)
                .map_err(|e| format!("sub_pc create_answer #2: {e}"))?;
            sub_pc
                .set_local_description(Instant::now(), ans2)
                .map_err(|e| format!("sub_pc set_local #2: {e}"))?;
            let ans2_sdp = sub_pc
                .local_description()
                .map(|d| d.sdp.clone())
                .ok_or("missing sub answer #2 sdp")?;
            let ans2_body = serde_json::json!({ "sdp": ans2_sdp }).to_string();
            let (st3, b3) = http_json(host_port, "POST", &path, Some(&ans2_body))?;
            if st3 != 200 {
                return Err(format!("POST {path} (renegotiate) returned {st3}: {b3}"));
            }
        }
        sub_pc
    } else {
        let answer = RTCSessionDescription::answer(resp.sdp)
            .map_err(|e| format!("invalid sub answer: {e}"))?;
        pc.set_remote_description(Instant::now(), answer)
            .map_err(|e| format!("sub set_remote: {e}"))?;
        pc
    };

    let connected = Arc::new(AtomicBool::new(false));
    let pid = pool
        .shard(shard_idx)
        .add_peer(
            final_pc,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![sock],
            false,
            Box::new(SubHandler {
                connected: Arc::clone(&connected),
                measuring,
                epoch,
                recv_pkts,
                recv_bytes,
                latencies,
                local_lats: Vec::with_capacity(2048),
                seen: 0,
            }),
        )
        .map_err(|e| format!("add sub peer: {e}"))?;

    Ok((resp.session_id, pid, connected))
}

fn main() {
    let mut server = "127.0.0.1:18080".to_owned();
    let mut topology = "broadcast".to_owned();
    let mut room = "bench-room".to_owned();
    let mut subscribers: usize = 10;
    let mut participants: usize = 10;
    let mut pps: u64 = 100;
    let mut payload_bytes: usize = 1200;
    let mut duration_s: f64 = 3.0;
    let mut warmup_s: f64 = 0.8;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--server" => {
                if let Some(v) = it.next() {
                    server = v
                        .trim_start_matches("http://")
                        .trim_end_matches('/')
                        .to_owned();
                }
            }
            "--topology" => {
                if let Some(v) = it.next() {
                    topology = v;
                }
            }
            "--room" => {
                if let Some(v) = it.next() {
                    room = v;
                }
            }
            "--subscribers" => {
                if let Some(v) = it.next() {
                    subscribers = v.parse().unwrap_or(10);
                }
            }
            "--participants" => {
                if let Some(v) = it.next() {
                    participants = v.parse().unwrap_or(10);
                }
            }
            "--pps" => {
                if let Some(v) = it.next() {
                    pps = v.parse().unwrap_or(100).max(1);
                }
            }
            "--payload-bytes" => {
                if let Some(v) = it.next() {
                    payload_bytes = v.parse().unwrap_or(1200);
                }
            }
            "--duration-secs" => {
                if let Some(v) = it.next() {
                    duration_s = v.parse().unwrap_or(3.0);
                }
            }
            "--warmup-secs" => {
                if let Some(v) = it.next() {
                    warmup_s = v.parse().unwrap_or(0.8);
                }
            }
            _ => {}
        }
    }

    let client_shards = std::thread::available_parallelism()
        .map(|n| n.get().min(6))
        .unwrap_or(4);
    let pool = ShardPool::new(client_shards).expect("create loadgen ShardPool");
    let epoch = Instant::now();
    let sending = Arc::new(AtomicBool::new(false));
    let measuring = Arc::new(AtomicBool::new(false));
    let sent_measured = Arc::new(AtomicU64::new(0));
    let recv_pkts = Arc::new(AtomicU64::new(0));
    let recv_bytes = Arc::new(AtomicU64::new(0));
    let latencies = Arc::new(Mutex::new(Vec::<f64>::new()));

    let interval = Duration::from_secs_f64(1.0 / pps as f64);

    let mut session_ids: Vec<String> = Vec::new();
    let mut peer_handles: Vec<(usize, ShardPeerId)> = Vec::new();
    let mut conn_flags: Vec<Arc<AtomicBool>> = Vec::new();
    let mut next_shard = 0usize;

    let (num_pubs, num_subs, subs_per_pub) = if topology == "room" {
        let m = participants.max(2);
        let mut tracks: Vec<(String, String)> = Vec::with_capacity(m);
        let mut pub_flags: Vec<Arc<AtomicBool>> = Vec::with_capacity(m);
        for i in 0..m {
            let pid_name = format!("p{i}");
            let sidx = next_shard % client_shards;
            next_shard += 1;
            let (sid, tid, shard_pid, cflag) = spawn_publisher(
                &server,
                &room,
                &pid_name,
                &pool,
                sidx,
                epoch,
                Arc::clone(&sending),
                Arc::clone(&measuring),
                Arc::clone(&sent_measured),
                payload_bytes,
                interval,
            )
            .expect("spawn room publisher");
            session_ids.push(sid);
            peer_handles.push((sidx, shard_pid));
            pub_flags.push(Arc::clone(&cflag));
            conn_flags.push(cflag);
            tracks.push((pid_name, tid));
        }
        // Start publishing and wait for publishers to connect & send initial VP8 keyframes so
        // SFUs (especially LiveKit OnTrack / mediasoup Producer) register live tracks before
        // subscribers join.
        sending.store(true, Ordering::Release);
        let pub_deadline = Instant::now() + Duration::from_secs(15);
        while pub_flags.iter().any(|f| !f.load(Ordering::Acquire)) {
            if Instant::now() >= pub_deadline {
                panic!("timed out connecting room publishers");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(80));
        for i in 0..m {
            let sub_name = format!("p{i}");
            for (j, (_, tid)) in tracks.iter().enumerate() {
                if i == j {
                    continue;
                }
                let sidx = next_shard % client_shards;
                next_shard += 1;
                let (sid, shard_pid, cflag) = spawn_subscriber(
                    &server,
                    &room,
                    &format!("{sub_name}-sub-{j}"),
                    tid,
                    &pool,
                    sidx,
                    epoch,
                    Arc::clone(&measuring),
                    Arc::clone(&recv_pkts),
                    Arc::clone(&recv_bytes),
                    Arc::clone(&latencies),
                )
                .expect("spawn room subscriber");
                session_ids.push(sid);
                peer_handles.push((sidx, shard_pid));
                conn_flags.push(cflag);
            }
        }
        (m, m * (m - 1), m - 1)
    } else {
        let sidx = next_shard % client_shards;
        next_shard += 1;
        let (sid, tid, shard_pid, cflag) = spawn_publisher(
            &server,
            &room,
            "pub-0",
            &pool,
            sidx,
            epoch,
            Arc::clone(&sending),
            Arc::clone(&measuring),
            Arc::clone(&sent_measured),
            payload_bytes,
            interval,
        )
        .expect("spawn broadcast publisher");
        session_ids.push(sid);
        peer_handles.push((sidx, shard_pid));
        let pub_flag = Arc::clone(&cflag);
        conn_flags.push(cflag);
        sending.store(true, Ordering::Release);
        let pub_deadline = Instant::now() + Duration::from_secs(15);
        while !pub_flag.load(Ordering::Acquire) {
            if Instant::now() >= pub_deadline {
                panic!("timed out connecting broadcast publisher");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(80));

        for i in 0..subscribers {
            let sidx = next_shard % client_shards;
            next_shard += 1;
            let (sid, shard_pid, cflag) = spawn_subscriber(
                &server,
                &room,
                &format!("sub-{i}"),
                &tid,
                &pool,
                sidx,
                epoch,
                Arc::clone(&measuring),
                Arc::clone(&recv_pkts),
                Arc::clone(&recv_bytes),
                Arc::clone(&latencies),
            )
            .expect("spawn broadcast subscriber");
            session_ids.push(sid);
            peer_handles.push((sidx, shard_pid));
            conn_flags.push(cflag);
        }
        (1, subscribers, subscribers)
    };

    // Wait for all publisher & subscriber PeerConnections to finish ICE + DTLS-SRTP.
    let deadline = Instant::now() + Duration::from_secs(30);
    while conn_flags.iter().any(|f| !f.load(Ordering::Acquire)) {
        if Instant::now() >= deadline {
            let connected_cnt = conn_flags
                .iter()
                .filter(|f| f.load(Ordering::Acquire))
                .count();
            panic!(
                "timed out connecting peers ({connected_cnt}/{} connected)",
                conn_flags.len()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // Warmup so keyframes open all SFU consumer gates before measurement begins.
    std::thread::sleep(Duration::from_secs_f64(warmup_s.max(0.2)));
    sent_measured.store(0, Ordering::Relaxed);
    recv_pkts.store(0, Ordering::Relaxed);
    recv_bytes.store(0, Ordering::Relaxed);

    let t0 = Instant::now();
    measuring.store(true, Ordering::Release);
    std::thread::sleep(Duration::from_secs_f64(duration_s.max(0.5)));
    measuring.store(false, Ordering::Release);
    let wall = t0.elapsed().as_secs_f64().max(1e-6);
    sending.store(false, Ordering::Release);

    // Tear down cleanly so SubHandlers flush their latency vectors on_removed.
    for (sidx, pid) in peer_handles {
        let _ = pool.shard(sidx).remove_peer(pid);
    }
    drop(pool);
    for sid in session_ids {
        let _ = http_json(&server, "DELETE", &format!("/session/{sid}"), None);
    }

    let sent = sent_measured.load(Ordering::Relaxed);
    let expected = sent.saturating_mul(subs_per_pub as u64);
    let received = recv_pkts.load(Ordering::Relaxed);
    let bytes = recv_bytes.load(Ordering::Relaxed);
    let delivery_ratio_pct = if expected > 0 {
        ((received as f64 / expected as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    let total_mbps_forwarded = (bytes as f64 * 8.0) / (wall * 1_000_000.0);
    let lats = std::mem::take(&mut *latencies.lock().unwrap());

    let result = LoadgenResult {
        topology,
        publishers: num_pubs,
        subscribers: num_subs,
        forwarded_streams: num_subs,
        pps_per_publisher: pps,
        payload_bytes,
        duration_s: wall,
        packets_sent: sent,
        expected_received: expected,
        packets_received: received,
        delivery_ratio_pct,
        total_mbps_forwarded,
        latency_ms: LatSummaryMs::from_values(lats),
    };
    println!("{}", serde_json::to_string(&result).unwrap());
}
