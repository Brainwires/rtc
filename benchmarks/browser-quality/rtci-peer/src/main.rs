//! Standalone `rtci` peer / SFU echo server for browser-in-the-loop W3C `getStats()` media
//! quality benchmarks (`benchmarks/browser-quality`).
//!
//! Serves a lightweight HTTP/1.1 JSON signaling API:
//! - `GET  /health`                -> `{"ok": true}`
//! - `GET  /bench.html`            -> minimal secure-context host page for headless Chromium
//! - `POST /session`               -> `{"mode": "send"|"echo", "sdp": "<offer>"}`
//!                                    returns `{"id": "<id>", "sdp": "<answer>", "local_addr": "..."}`
//! - `POST /session/<id>/candidate` -> trickle browser ICE candidate
//! - `GET  /session/<id>/stats`    -> `rtci`-side session counters & GCC target bitrate
//! - `DELETE /session/<id>`        -> close session cleanly
//!
//! Two media modes:
//! - `send`: `rtci -> browser` live video (`rtci-video` `VideoSender` with `libvpx` VP8 if
//!   installed, falling back to pure-Rust `Vp8Encoder`) + synthetic G.711 PCMU audio (`rtci-audio`
//!   `ToneSource`), driven by `rtci`'s GCC/BWE pacer and PLI/FIR key-frame handling.
//! - `echo`: `browser -> rtci -> browser` SFU loopback echo reflecting both video and audio RTP
//!   back to Chromium with SSRC/PT rewriting, header-extension stripping, and 200 ms rate-limited
//!   PLI/FIR forwarding back to the browser sender.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use rtci::interceptor::Registry;
use rtci::media_stream::{MediaStreamTrack, MediaStreamTrackId};
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_PCMU, MIME_TYPE_VP8, MediaEngine,
};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpReceiverId, RTCRtpSenderId};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_audio::AudioSource;
use rtci_audio::g711::encode_ulaw;
use rtci_audio::source::ToneSource;
use rtci_video::encoder::{EncodeError, EncoderFactory, VideoEncoder};
use rtci_video::engine::{RtpStart, VideoSender};
use rtci_video::picture::TestSource;
use rtci_video::send::SendConfig;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc, oneshot};

#[derive(Debug, Clone)]
struct Config {
    listen: SocketAddr,
    ice_ip: IpAddr,
    video_width: u32,
    video_height: u32,
    video_fps: u32,
}

impl Config {
    fn parse() -> Result<Self> {
        let mut listen: SocketAddr = "127.0.0.1:18910".parse()?;
        let mut ice_ip: IpAddr = "127.0.0.1".parse()?;
        let mut video_width = 640u32;
        let mut video_height = 360u32;
        let mut video_fps = 30u32;

        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--listen" => {
                    listen = it
                        .next()
                        .ok_or_else(|| anyhow!("--listen requires a value"))?
                        .parse()?;
                }
                "--ice-ip" => {
                    ice_ip = it
                        .next()
                        .ok_or_else(|| anyhow!("--ice-ip requires a value"))?
                        .parse()?;
                }
                "--video-width" => {
                    video_width = it
                        .next()
                        .ok_or_else(|| anyhow!("--video-width requires a value"))?
                        .parse()?;
                }
                "--video-height" => {
                    video_height = it
                        .next()
                        .ok_or_else(|| anyhow!("--video-height requires a value"))?
                        .parse()?;
                }
                "--video-fps" => {
                    video_fps = it
                        .next()
                        .ok_or_else(|| anyhow!("--video-fps requires a value"))?
                        .parse()?;
                }
                "--help" | "-h" => {
                    eprintln!(
                        "Usage: rtci-bench-browser-peer [--listen 127.0.0.1:18910] \
                         [--ice-ip 127.0.0.1] [--video-width 640] [--video-height 360] [--video-fps 30]"
                    );
                    std::process::exit(0);
                }
                other => return Err(anyhow!("unknown argument '{other}'")),
            }
        }
        Ok(Self {
            listen,
            ice_ip,
            video_width,
            video_height,
            video_fps,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Send,
    Echo,
}

#[derive(Debug, Deserialize)]
struct CreateSessionReq {
    mode: String,
    sdp: String,
}

#[derive(Debug, Deserialize)]
struct CandidateReq {
    candidate: RTCIceCandidateInit,
}

#[derive(Debug, Clone, Serialize)]
struct PeerStatsSnapshot {
    mode: String,
    connection_state: String,
    connected: bool,
    rtp_packets_sent: u64,
    rtp_packets_received: u64,
    video_frames_sent: u64,
    audio_packets_sent: u64,
    plis_received: u64,
    plis_forwarded: u64,
    target_bitrate_bps: Option<f64>,
}

enum SessionCmd {
    AddCandidate(RTCIceCandidateInit),
    GetStats(oneshot::Sender<PeerStatsSnapshot>),
    Close,
}

struct AppState {
    cfg: Config,
    next_id: AtomicU64,
    sessions: Mutex<HashMap<String, mpsc::UnboundedSender<SessionCmd>>>,
}

fn make_vp8_encoder_factory() -> Box<dyn EncoderFactory> {
    Box::new(
        |w: u32, h: u32, fps: f64, bps: u32| -> Result<Box<dyn VideoEncoder>, EncodeError> {
            let fps_u = fps.round().clamp(1.0, 60.0) as u32;
            if let Ok(enc) = rtci_video::codec::libvpx::VpxEncoder::new(
                rtci_video::codec::libvpx::VpxCodec::Vp8,
                w,
                h,
                fps_u,
                bps,
            ) {
                return Ok(Box::new(enc));
            }
            let enc = rtci_video::codec::vp8::Vp8Encoder::new(w, h, fps_u, bps)?;
            Ok(Box::new(enc))
        },
    )
}

async fn spawn_session(
    cfg: Config,
    id: u64,
    mode: Mode,
    offer_sdp: String,
) -> Result<(String, SocketAddr, mpsc::UnboundedSender<SessionCmd>)> {
    let socket = UdpSocket::bind(SocketAddr::new(cfg.ice_ip, 0)).await?;
    let local_addr = socket.local_addr()?;

    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    let interceptor_options = DefaultInterceptorOptions::default();
    let (registry, handles) =
        register_default_interceptors_with_options(Registry::new(), &mut me, &interceptor_options)?;
    handles.congestion_control.set_min_bitrate(Some(80_000.0));
    handles
        .congestion_control
        .set_session_bitrate_limit(Some(4_000_000.0));

    let setting_engine = SettingEngineBuilder::new()
        .ice(|s| s.with_failed_without_end_of_candidates(true))
        .build();

    let rtc_cfg = RTCConfigurationBuilder::new().build();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_configuration(rtc_cfg)
        .with_setting_engine(setting_engine)
        .with_media_engine(me)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;

    let video_ssrc = 0x1000_0000u32.wrapping_add((id as u32).wrapping_mul(17) + 1);
    let audio_ssrc = 0x2000_0000u32.wrapping_add((id as u32).wrapping_mul(17) + 2);

    let video_codec = RTCRtpCodec {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: vec![],
    };
    let audio_codec = match mode {
        Mode::Send => RTCRtpCodec {
            mime_type: MIME_TYPE_PCMU.to_owned(),
            clock_rate: 8_000,
            channels: 1,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        },
        Mode::Echo => RTCRtpCodec {
            mime_type: MIME_TYPE_OPUS.to_owned(),
            clock_rate: 48_000,
            channels: 2,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        },
    };

    let video_track = MediaStreamTrack::new(
        format!("rtci-bench-stream-{id}"),
        format!("rtci-bench-video-{id}"),
        "video".to_owned(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(video_ssrc),
                ..Default::default()
            },
            codec: video_codec,
            ..Default::default()
        }],
    );
    let audio_track = MediaStreamTrack::new(
        format!("rtci-bench-stream-{id}"),
        format!("rtci-bench-audio-{id}"),
        "audio".to_owned(),
        RtpCodecKind::Audio,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(audio_ssrc),
                ..Default::default()
            },
            codec: audio_codec,
            ..Default::default()
        }],
    );

    let video_sender_id = pc.add_track(video_track)?;
    let audio_sender_id = pc.add_track(audio_track)?;

    let offer = RTCSessionDescription::offer(offer_sdp)?;
    pc.set_remote_description(Instant::now(), offer)?;

    let candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: local_addr.ip().to_string(),
            port: local_addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    let local_cand = RTCIceCandidate::from(&candidate).to_json()?;
    pc.add_local_candidate(local_cand)?;
    pc.add_local_candidate(RTCIceCandidateInit::default())?;

    let answer = pc.create_answer(None)?;
    pc.set_local_description(Instant::now(), answer)?;
    let answer_sdp = pc
        .local_description()
        .ok_or_else(|| anyhow!("missing local description after create_answer"))?
        .sdp
        .clone();

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        if let Err(e) = run_session_loop(
            cfg,
            mode,
            socket,
            local_addr,
            pc,
            video_sender_id,
            audio_sender_id,
            video_ssrc,
            audio_ssrc,
            cmd_rx,
        )
        .await
        {
            eprintln!("[session {id}] ended with error: {e}");
        }
    });

    Ok((answer_sdp, local_addr, cmd_tx))
}

#[allow(clippy::too_many_arguments)]
async fn run_session_loop(
    cfg: Config,
    mode: Mode,
    socket: UdpSocket,
    local_addr: SocketAddr,
    mut pc: RTCPeerConnection,
    video_sender_id: RTCRtpSenderId,
    audio_sender_id: RTCRtpSenderId,
    video_ssrc: u32,
    audio_ssrc: u32,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCmd>,
) -> Result<()> {
    let mut video_sender: Option<VideoSender> = if mode == Mode::Send {
        let mut send_cfg = SendConfig::default();
        send_cfg.initial_bitrate_bps = 1_500_000;
        send_cfg.max_framerate = f64::from(cfg.video_fps);
        Some(VideoSender::new(
            &mut pc,
            video_sender_id,
            make_vp8_encoder_factory(),
            RtpStart {
                first_sequence_number: 1000,
                first_timestamp: 90_000,
            },
            send_cfg,
        )?)
    } else {
        None
    };

    let mut video_src = TestSource::new(cfg.video_width, cfg.video_height);
    let mut audio_src = ToneSource::with(8_000, 440.0, 0.2);
    let mut audio_pcm = Vec::with_capacity(160);
    let mut audio_seq: u16 = 500;
    let mut audio_ts: u32 = 0;

    let mut track_to_receiver: HashMap<MediaStreamTrackId, RTCRtpReceiverId> = HashMap::new();
    let mut reflected_from: HashMap<u32, (RTCRtpReceiverId, u32)> = HashMap::new();
    let mut last_forwarded_pli: HashMap<u32, Instant> = HashMap::new();

    let mut connection_state = "new".to_owned();
    let mut connected = false;
    let mut rtp_packets_sent = 0u64;
    let mut rtp_packets_received = 0u64;
    let mut video_frames_sent = 0u64;
    let mut audio_packets_sent = 0u64;
    let mut plis_received = 0u64;
    let mut plis_forwarded = 0u64;
    let mut last_target_bps: Option<f64> = None;

    let frame_period = Duration::from_secs_f64(1.0 / f64::from(cfg.video_fps.max(1)));
    let audio_period = Duration::from_millis(20);
    let mut next_video = Instant::now() + frame_period;
    let mut next_audio = Instant::now() + audio_period;
    let mut last_stats_sync = Instant::now();

    let mut buf = vec![0u8; 4096];

    loop {
        while let Some(msg) = pc.poll_write() {
            let _ = socket.send_to(&msg.message, msg.transport.peer_addr).await;
        }

        while let Some(ev) = pc.poll_event() {
            let now = Instant::now();
            if let Some(ref mut vs) = video_sender
                && vs.handle_event(now, &ev).is_some()
            {
                plis_received += 1;
            }
            match ev {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(st) => {
                    connection_state = format!("{st}").to_ascii_lowercase();
                    if st == RTCPeerConnectionState::Connected {
                        connected = true;
                        next_video = Instant::now();
                        next_audio = Instant::now();
                    } else if matches!(
                        st,
                        RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                    ) {
                        let _ = pc.close();
                        return Ok(());
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    track_to_receiver.insert(init.track_id, init.receiver_id);
                }
                _ => {}
            }
        }

        while let Some(tagged) = pc.poll_read() {
            match tagged.message {
                RTCMessage::RtpPacket(track_id, mut pkt) => {
                    rtp_packets_received += 1;
                    if mode == Mode::Echo
                        && let Some(&receiver_id) = track_to_receiver.get(&track_id)
                    {
                        let inbound_pt = pkt.header.payload_type;
                        let info = pc.rtp_receiver(receiver_id).and_then(|mut rx| {
                            let mime = rx
                                .get_parameters()
                                .rtp_parameters
                                .codecs
                                .iter()
                                .find(|c| c.payload_type == inbound_pt)
                                .map(|c| c.rtp_codec.mime_type.clone())?;
                            let kind = rx.track().kind();
                            Some((kind, mime))
                        });
                        if let Some((kind, mime)) = info {
                            let (sender_id, out_ssrc) = match kind {
                                RtpCodecKind::Video => (video_sender_id, video_ssrc),
                                RtpCodecKind::Audio => (audio_sender_id, audio_ssrc),
                                _ => continue,
                            };
                            if let Some(mut tx) = pc.rtp_sender(sender_id) {
                                let out_pt = tx
                                    .get_parameters()
                                    .rtp_parameters
                                    .codecs
                                    .iter()
                                    .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(&mime))
                                    .map(|c| c.payload_type);
                                if let Some(pt) = out_pt {
                                    let source_ssrc = pkt.header.ssrc;
                                    reflected_from.insert(out_ssrc, (receiver_id, source_ssrc));
                                    pkt.header.payload_type = pt;
                                    pkt.header.ssrc = out_ssrc;
                                    pkt.header.extensions.clear();
                                    pkt.header.extension = false;
                                    if tx.write_rtp(Instant::now(), pkt).is_ok() {
                                        rtp_packets_sent += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                RTCMessage::RtcpPacket(_, packets) => {
                    let mut asked_ssrcs = Vec::new();
                    for p in &packets {
                        let any = p.as_any();
                        if let Some(pli) = any.downcast_ref::<PictureLossIndication>() {
                            plis_received += 1;
                            asked_ssrcs.push(pli.media_ssrc);
                        } else if let Some(fir) = any.downcast_ref::<FullIntraRequest>() {
                            plis_received += 1;
                            asked_ssrcs.extend(fir.fir.iter().map(|e| e.ssrc));
                        }
                    }
                    if mode == Mode::Echo && !asked_ssrcs.is_empty() {
                        let now = Instant::now();
                        for out_ssrc in asked_ssrcs {
                            let Some(&(receiver_id, source_ssrc)) = reflected_from.get(&out_ssrc)
                            else {
                                continue;
                            };
                            if last_forwarded_pli.get(&source_ssrc).is_some_and(|at| {
                                now.saturating_duration_since(*at) < Duration::from_millis(200)
                            }) {
                                continue;
                            }
                            if let Some(mut rx) = pc.rtp_receiver(receiver_id)
                                && rx
                                    .write_rtcp(
                                        now,
                                        vec![Box::new(PictureLossIndication {
                                            sender_ssrc: 0,
                                            media_ssrc: source_ssrc,
                                        })],
                                    )
                                    .is_ok()
                            {
                                last_forwarded_pli.insert(source_ssrc, now);
                                plis_forwarded += 1;
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // Send synthetic video & audio frames when connected in `send` mode.
        let now = Instant::now();
        if connected && mode == Mode::Send {
            if let Some(ref mut vs) = video_sender {
                vs.poll(&mut pc, now);
                if let Some(tx) = pc.rtp_sender(video_sender_id)
                    && let Some((_, bps)) = tx.target_bitrates().into_iter().next()
                {
                    last_target_bps = Some(bps);
                }
                if now >= next_video {
                    let pic = video_src.next_picture();
                    if let Ok(outcome) = vs.send_frame(&mut pc, now, now, &pic.view()) {
                        let _ = outcome;
                        video_frames_sent += 1;
                        rtp_packets_sent += 1;
                    }
                    next_video = now + frame_period;
                }
                if now.saturating_duration_since(last_stats_sync) >= Duration::from_millis(250) {
                    vs.update_stats(&mut pc, now);
                    last_stats_sync = now;
                }
            }
            if now >= next_audio {
                audio_pcm.clear();
                let _ = audio_src.read(&mut audio_pcm);
                // 20 ms @ 8 kHz = 160 samples; ToneSource produces 10 ms chunks (80 samples)
                if audio_pcm.len() < 160 {
                    let _ = audio_src.read(&mut audio_pcm);
                }
                let encoded: Vec<u8> = audio_pcm
                    .iter()
                    .take(160)
                    .map(|&s| encode_ulaw((s.clamp(-1.0, 1.0) * i16::MAX as f32) as i16))
                    .collect();
                if let Some(mut tx) = pc.rtp_sender(audio_sender_id) {
                    let pt = tx
                        .get_parameters()
                        .rtp_parameters
                        .codecs
                        .iter()
                        .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(MIME_TYPE_PCMU))
                        .map(|c| c.payload_type)
                        .unwrap_or(0);
                    let pkt = rtp::Packet {
                        header: rtp::Header {
                            version: 2,
                            payload_type: pt,
                            sequence_number: audio_seq,
                            timestamp: audio_ts,
                            ssrc: audio_ssrc,
                            ..Default::default()
                        },
                        payload: Bytes::from(encoded),
                    };
                    audio_seq = audio_seq.wrapping_add(1);
                    audio_ts = audio_ts.wrapping_add(160);
                    if tx.write_rtp(now, pkt).is_ok() {
                        audio_packets_sent += 1;
                        rtp_packets_sent += 1;
                    }
                }
                next_audio = now + audio_period;
            }
        }

        // Flush any newly generated packets immediately before sleeping.
        while let Some(msg) = pc.poll_write() {
            let _ = socket.send_to(&msg.message, msg.transport.peer_addr).await;
        }

        let mut next_wake = pc
            .poll_timeout()
            .unwrap_or_else(|| Instant::now() + Duration::from_millis(50));
        if connected && mode == Mode::Send {
            next_wake = next_wake.min(next_video).min(next_audio);
        }
        let delay = next_wake.saturating_duration_since(Instant::now());
        if delay.is_zero() {
            let _ = pc.handle_timeout(Instant::now());
            continue;
        }

        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);

        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCmd::AddCandidate(cand)) => {
                        let _ = pc.add_remote_candidate(cand);
                    }
                    Some(SessionCmd::GetStats(reply)) => {
                        let _ = reply.send(PeerStatsSnapshot {
                            mode: match mode { Mode::Send => "send", Mode::Echo => "echo" }.to_owned(),
                            connection_state: connection_state.clone(),
                            connected,
                            rtp_packets_sent,
                            rtp_packets_received,
                            video_frames_sent,
                            audio_packets_sent,
                            plis_received,
                            plis_forwarded,
                            target_bitrate_bps: last_target_bps,
                        });
                    }
                    Some(SessionCmd::Close) | None => {
                        let _ = pc.close();
                        return Ok(());
                    }
                }
            }
            res = socket.recv_from(&mut buf) => {
                if let Ok((n, peer_addr)) = res {
                    let _ = pc.handle_read(TaggedBytesMut {
                        now: Instant::now(),
                        transport: TransportContext {
                            local_addr,
                            peer_addr,
                            ecn: None,
                            transport_protocol: TransportProtocol::UDP,
                        },
                        message: BytesMut::from(&buf[..n]),
                    });
                }
            }
            _ = sleep.as_mut() => {
                let _ = pc.handle_timeout(Instant::now());
            }
        }
    }
}

async fn handle_http(mut stream: TcpStream, state: Arc<AppState>) {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&tmp[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 1024 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let (method, path, content_len) = {
        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = header_str.lines();
        let Some(req_line) = lines.next() else {
            return;
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let raw_path = parts.next().unwrap_or("/");
        let path = raw_path.split('?').next().unwrap_or("/").to_owned();

        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
                && let Ok(n) = v.trim().parse::<usize>()
            {
                content_len = n;
            }
        }
        (method, path, content_len)
    };

    while raw.len() < header_end + content_len {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&tmp[..n]),
        }
    }
    let body = &raw[header_end..(header_end + content_len).min(raw.len())];

    if method == "OPTIONS" {
        write_http(&mut stream, 204, "text/plain", b"").await;
        return;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            write_json(&mut stream, 200, &serde_json::json!({ "ok": true })).await;
        }
        ("GET", "/" | "/bench.html") => {
            let html = b"<!doctype html><html><head><meta charset=\"utf-8\"><title>rtci browser quality bench</title></head><body></body></html>";
            write_http(&mut stream, 200, "text/html; charset=utf-8", html).await;
        }
        ("POST", "/session") => match serde_json::from_slice::<CreateSessionReq>(body) {
            Ok(req) => {
                let mode = match req.mode.trim().to_ascii_lowercase().as_str() {
                    "send" => Mode::Send,
                    "echo" | "sfu-echo" | "reflect" => Mode::Echo,
                    other => {
                        write_json(
                            &mut stream,
                            400,
                            &serde_json::json!({ "error": format!("unknown mode '{other}'") }),
                        )
                        .await;
                        return;
                    }
                };
                let id_num = state.next_id.fetch_add(1, Ordering::Relaxed) + 1;
                let id_str = format!("s{id_num}");
                match spawn_session(state.cfg.clone(), id_num, mode, req.sdp).await {
                    Ok((answer_sdp, local_addr, cmd_tx)) => {
                        state.sessions.lock().await.insert(id_str.clone(), cmd_tx);
                        write_json(
                            &mut stream,
                            200,
                            &serde_json::json!({
                                "id": id_str,
                                "sdp": answer_sdp,
                                "local_addr": local_addr.to_string(),
                            }),
                        )
                        .await;
                    }
                    Err(e) => {
                        write_json(
                            &mut stream,
                            500,
                            &serde_json::json!({ "error": e.to_string() }),
                        )
                        .await;
                    }
                }
            }
            Err(e) => {
                write_json(
                    &mut stream,
                    400,
                    &serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                )
                .await;
            }
        },
        _ if path.starts_with("/session/") => {
            let rest = &path["/session/".len()..];
            let (id, suffix) = match rest.split_once('/') {
                Some((i, s)) => (i, Some(s)),
                None => (rest, None),
            };
            match (method.as_str(), suffix) {
                ("POST", Some("candidate")) => {
                    let tx = state.sessions.lock().await.get(id).cloned();
                    match (tx, serde_json::from_slice::<CandidateReq>(body)) {
                        (Some(tx), Ok(req)) => {
                            let _ = tx.send(SessionCmd::AddCandidate(req.candidate));
                            write_json(&mut stream, 200, &serde_json::json!({ "ok": true })).await;
                        }
                        (None, _) => {
                            write_json(
                                &mut stream,
                                404,
                                &serde_json::json!({ "error": "session not found" }),
                            )
                            .await;
                        }
                        (_, Err(e)) => {
                            write_json(
                                &mut stream,
                                400,
                                &serde_json::json!({ "error": format!("invalid candidate: {e}") }),
                            )
                            .await;
                        }
                    }
                }
                ("GET", Some("stats")) => {
                    let tx = state.sessions.lock().await.get(id).cloned();
                    if let Some(tx) = tx {
                        let (rtx, rrx) = oneshot::channel();
                        if tx.send(SessionCmd::GetStats(rtx)).is_ok()
                            && let Ok(snap) =
                                tokio::time::timeout(Duration::from_secs(2), rrx).await
                            && let Ok(snap) = snap
                        {
                            write_json(&mut stream, 200, &snap).await;
                            return;
                        }
                    }
                    write_json(
                        &mut stream,
                        404,
                        &serde_json::json!({ "error": "session not found" }),
                    )
                    .await;
                }
                ("DELETE", None) => {
                    if let Some(tx) = state.sessions.lock().await.remove(id) {
                        let _ = tx.send(SessionCmd::Close);
                    }
                    write_json(&mut stream, 200, &serde_json::json!({ "ok": true })).await;
                }
                _ => {
                    write_json(
                        &mut stream,
                        404,
                        &serde_json::json!({ "error": "not found" }),
                    )
                    .await;
                }
            }
        }
        _ => {
            write_json(
                &mut stream,
                404,
                &serde_json::json!({ "error": "not found" }),
            )
            .await;
        }
    }
}

async fn write_json<T: Serialize>(stream: &mut TcpStream, status: u16, value: &T) {
    let payload = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_http(stream, status, "application/json", &payload).await;
}

async fn write_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    if !body.is_empty() {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.flush().await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = Config::parse()?;
    let listener = TcpListener::bind(cfg.listen).await?;
    let actual_addr = listener.local_addr()?;
    println!("rtci-peer listening on http://{actual_addr}");

    let state = Arc::new(AppState {
        cfg,
        next_id: AtomicU64::new(0),
        sessions: Mutex::new(HashMap::new()),
    });

    loop {
        let (stream, _) = listener.accept().await?;
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            handle_http(stream, st).await;
        });
    }
}
