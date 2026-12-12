//! sfu-interop-client: a thin JSON-lines driver around `rtci::peer_connection::RTCPeerConnection`
//! used by `scripts/test-env/interop/sfu-servers.spec.mjs` to publish and subscribe real Opus
//! audio, VP8 video, and SCTP DataChannels through external SFUs (mediasoup, Janus VideoRoom,
//! and LiveKit server).

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::{Bytes, BytesMut};
use clap::Parser;
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::interceptor::Registry;
use rtci::media::io::ivf_reader::IVFReader;
use rtci::media::io::ogg_reader::OggReader;
use rtci::media_stream::{MediaStreamTrack, MediaStreamTrackId};
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, configure_simulcast_extension_headers,
    register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_VP8, MediaEngine,
};
use rtci::peer_connection::configuration::setting_engine::{
    SctpMaxMessageSize, SettingEngineBuilder,
};
use rtci::peer_connection::configuration::{
    BehaviourProfile, RTCBundlePolicy, RTCConfigurationBuilder,
};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp::packetizer::Packetizer;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtci::rtp_transceiver::{
    RTCRtpReceiverId, RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit,
};
use rtci::sansio::Protocol;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::statistics::StatsSelector;
use rtci::statistics::report::RTCStatsReportEntry;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufReader, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader as AsyncBufReader};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(
    name = "sfu-interop-client",
    about = "rtci JSON-lines client for external SFU interop tests"
)]
struct Cli {
    /// Local IP to bind and advertise as host ICE candidate.
    #[arg(long, default_value = "127.0.0.1")]
    ice_ip: IpAddr,
    /// Directory containing vp8.ivf and opus.ogg fixtures.
    #[arg(long, default_value = "/run/rtc-env/media")]
    media_dir: String,
    /// Behaviour profile (default, chrome, rfc).
    #[arg(long, default_value = "default")]
    profile: String,
}

struct VideoFrame {
    data: Bytes,
    keyframe: bool,
}

struct AudioPacket {
    data: Bytes,
    samples: u32,
    duration: Duration,
}

struct VideoStreamer {
    sender_id: RTCRtpSenderId,
    frames: Vec<VideoFrame>,
    frame_duration: Duration,
    cursor: usize,
    force_keyframe: bool,
    next_send: Instant,
    packetizer: Box<dyn Packetizer + Send>,
    ssrc: u32,
    payload_type: u8,
    packets_sent: u64,
    bytes_sent: u64,
}

struct AudioStreamer {
    sender_id: RTCRtpSenderId,
    packets: Vec<AudioPacket>,
    cursor: usize,
    next_send: Instant,
    packetizer: Box<dyn Packetizer + Send>,
    ssrc: u32,
    payload_type: u8,
    packets_sent: u64,
    bytes_sent: u64,
}

fn load_ivf(path: &Path) -> Result<(Vec<VideoFrame>, Duration)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (mut ivf, header) = IVFReader::new(BufReader::new(file))?;
    let frame_duration = if header.timebase_numerator > 0 && header.timebase_denominator > 0 {
        Duration::from_secs_f64(
            f64::from(header.timebase_numerator) / f64::from(header.timebase_denominator),
        )
        .clamp(Duration::from_millis(5), Duration::from_millis(200))
    } else {
        Duration::from_millis(33)
    };
    let mut frames = Vec::new();
    while let Ok((data, _)) = ivf.parse_next_frame() {
        let keyframe = data.first().is_some_and(|b| b & 1 == 0);
        frames.push(VideoFrame {
            data: data.freeze(),
            keyframe,
        });
    }
    if frames.is_empty() {
        return Err(anyhow!("{} contains no VP8 frames", path.display()));
    }
    Ok((frames, frame_duration))
}

fn opus_packet_samples(pkt: &[u8]) -> u32 {
    if pkt.is_empty() {
        return 0;
    }
    let toc = pkt[0];
    let cfg = toc >> 3;
    let frame_samples: u32 = match cfg {
        0 | 4 | 8 | 12 | 14 | 16 | 20 | 24 | 28 => 480,
        1 | 5 | 9 | 13 | 15 | 17 | 21 | 25 | 29 => 960,
        2 | 6 | 10 => 1920,
        3 | 7 | 11 => 2880,
        18 | 22 | 26 | 30 => 120,
        19 | 23 | 27 | 31 => 240,
        _ => 960,
    };
    let frame_count: u32 = match toc & 0x03 {
        0 => 1,
        1 | 2 => 2,
        3 => pkt.get(1).map_or(1, |b| u32::from(b & 0x3f).max(1)),
        _ => 1,
    };
    frame_samples * frame_count
}

fn load_ogg_opus(path: &Path) -> Result<Vec<AudioPacket>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (mut ogg, _) = OggReader::new(BufReader::new(file), true)?;
    let mut packets = Vec::new();
    while let Ok((data, _)) = ogg.next_packet() {
        if data.starts_with(b"OpusHead") || data.starts_with(b"OpusTags") {
            continue;
        }
        let samples = opus_packet_samples(&data);
        if samples == 0 {
            continue;
        }
        let duration = Duration::from_micros(u64::from(samples) * 1_000_000 / 48_000);
        packets.push(AudioPacket {
            data: data.freeze(),
            samples,
            duration,
        });
    }
    if packets.is_empty() {
        return Err(anyhow!("{} contains no Opus packets", path.display()));
    }
    Ok(packets)
}

fn emit(v: Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

struct Client {
    pc: RTCPeerConnection,
    sock: UdpSocket,
    local_addr: SocketAddr,
    media_dir: String,
    candidate_added: bool,
    state: String,
    connected: bool,
    video_streamer: Option<VideoStreamer>,
    audio_streamer: Option<AudioStreamer>,
    recv_tracks: HashMap<MediaStreamTrackId, (RtpCodecKind, RTCRtpReceiverId)>,
    rtp_received: BTreeMap<String, (u64, u64, String)>, // kind -> (packets, bytes, codec)
    dc_by_id: HashMap<RTCDataChannelId, String>,
    dc_by_label: HashMap<String, RTCDataChannelId>,
    dc_open: Vec<String>,
    dc_received: Vec<Value>,
    errors: Vec<String>,
}

impl Client {
    async fn new(ice_ip: IpAddr, media_dir: String, profile_str: &str) -> Result<Self> {
        let profile = match profile_str {
            "chrome" => BehaviourProfile::Chrome,
            "rfc" => BehaviourProfile::Rfc,
            _ => BehaviourProfile::default(),
        };
        let mut me = MediaEngine::for_profile(profile);
        me.register_default_codecs()?;
        configure_simulcast_extension_headers(&mut me)?;
        let interceptor_options = DefaultInterceptorOptions::for_profile(profile);
        let (registry, _handles) = register_default_interceptors_with_options(
            Registry::new(),
            &mut me,
            &interceptor_options,
        )?;
        let setting_engine = SettingEngineBuilder::new()
            .with_behaviour_profile(profile)
            .with_sctp_max_message_size(SctpMaxMessageSize::Bounded(
                SctpMaxMessageSize::MAX_MESSAGE_SIZE,
            ))
            .with_sctp_message_size_limit_without_interleaving(false)
            .build();
        let config = RTCConfigurationBuilder::new()
            .with_bundle_policy(RTCBundlePolicy::MaxBundle)
            .build();
        let pc = RTCPeerConnectionBuilder::new()
            .with_configuration(config)
            .with_media_engine(me)
            .with_setting_engine(setting_engine)
            .with_interceptor_registry(registry)
            .build(Instant::now())?;

        let sock = UdpSocket::bind(SocketAddr::new(ice_ip, 0)).await?;
        let local_addr = sock.local_addr()?;

        Ok(Self {
            pc,
            sock,
            local_addr,
            media_dir,
            candidate_added: false,
            state: "new".to_string(),
            connected: false,
            video_streamer: None,
            audio_streamer: None,
            recv_tracks: HashMap::new(),
            rtp_received: BTreeMap::new(),
            dc_by_id: HashMap::new(),
            dc_by_label: HashMap::new(),
            dc_open: Vec::new(),
            dc_received: Vec::new(),
            errors: Vec::new(),
        })
    }

    fn ensure_local_candidate(&mut self) -> Result<()> {
        if self.candidate_added {
            return Ok(());
        }
        let cand = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: self.local_addr.ip().to_string(),
                port: self.local_addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        let init = RTCIceCandidate::from(&cand).to_json()?;
        self.pc.add_local_candidate(init.clone())?;
        self.candidate_added = true;
        emit(json!({
            "event": "candidate",
            "candidate": init.candidate,
            "sdpMid": init.sdp_mid,
            "sdpMLineIndex": init.sdp_mline_index,
        }));
        Ok(())
    }

    fn add_audio_sender(&mut self) -> Result<String> {
        let ssrc: u32 = rand::random();
        let track_id = format!("rtci-audio-{ssrc:08x}");
        let codec = RTCRtpCodec {
            mime_type: MIME_TYPE_OPUS.to_owned(),
            clock_rate: 48_000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: vec![],
        };
        let track = MediaStreamTrack::new(
            "rtci-stream".to_owned(),
            track_id.clone(),
            track_id.clone(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: codec.clone(),
                ..Default::default()
            }],
        );
        let sender_id = self.pc.add_track(track)?;
        let packets = load_ogg_opus(&Path::new(&self.media_dir).join("opus.ogg"))?;
        let codec_params = RTCRtpCodecParameters {
            rtp_codec: codec,
            payload_type: 111,
        };
        let payloader = codec_params.rtp_codec.payloader()?;
        let packetizer = Box::new(rtci::rtp::packetizer::new_packetizer(
            Instant::now(),
            1200,
            111,
            ssrc,
            payloader,
            Box::new(rtci::rtp::sequence::new_random_sequencer()),
            48_000,
        ));
        self.audio_streamer = Some(AudioStreamer {
            sender_id,
            packets,
            cursor: 0,
            next_send: Instant::now(),
            packetizer,
            ssrc,
            payload_type: 111,
            packets_sent: 0,
            bytes_sent: 0,
        });
        Ok(track_id)
    }

    fn add_video_sender(&mut self) -> Result<String> {
        let ssrc: u32 = rand::random();
        let track_id = format!("rtci-video-{ssrc:08x}");
        let codec = RTCRtpCodec {
            mime_type: MIME_TYPE_VP8.to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        };
        let track = MediaStreamTrack::new(
            "rtci-stream".to_owned(),
            track_id.clone(),
            track_id.clone(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: codec.clone(),
                ..Default::default()
            }],
        );
        let sender_id = self.pc.add_track(track)?;
        let (frames, frame_duration) = load_ivf(&Path::new(&self.media_dir).join("vp8.ivf"))?;
        let codec_params = RTCRtpCodecParameters {
            rtp_codec: codec,
            payload_type: 96,
        };
        let payloader = codec_params.rtp_codec.payloader()?;
        let packetizer = Box::new(rtci::rtp::packetizer::new_packetizer(
            Instant::now(),
            1200,
            96,
            ssrc,
            payloader,
            Box::new(rtci::rtp::sequence::new_random_sequencer()),
            90_000,
        ));
        self.video_streamer = Some(VideoStreamer {
            sender_id,
            frames,
            frame_duration,
            cursor: 0,
            force_keyframe: true,
            next_send: Instant::now(),
            packetizer,
            ssrc,
            payload_type: 96,
            packets_sent: 0,
            bytes_sent: 0,
        });
        Ok(track_id)
    }

    fn sync_sender_payload_types(&mut self) {
        if let Some(ref mut a) = self.audio_streamer
            && let Some(mut sender) = self.pc.rtp_sender(a.sender_id)
            && let Some(c) = sender
                .get_parameters()
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(MIME_TYPE_OPUS))
            && c.payload_type != a.payload_type
            && let Ok(payloader) = c.rtp_codec.payloader()
        {
            a.payload_type = c.payload_type;
            a.packetizer = Box::new(rtci::rtp::packetizer::new_packetizer(
                Instant::now(),
                1200,
                a.payload_type,
                a.ssrc,
                payloader,
                Box::new(rtci::rtp::sequence::new_random_sequencer()),
                c.rtp_codec.clock_rate,
            ));
        }
        if let Some(ref mut v) = self.video_streamer
            && let Some(mut sender) = self.pc.rtp_sender(v.sender_id)
            && let Some(c) = sender
                .get_parameters()
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(MIME_TYPE_VP8))
            && c.payload_type != v.payload_type
            && let Ok(payloader) = c.rtp_codec.payloader()
        {
            v.payload_type = c.payload_type;
            v.packetizer = Box::new(rtci::rtp::packetizer::new_packetizer(
                Instant::now(),
                1200,
                v.payload_type,
                v.ssrc,
                payloader,
                Box::new(rtci::rtp::sequence::new_random_sequencer()),
                c.rtp_codec.clock_rate,
            ));
        }
    }

    fn create_dc_from_spec(&mut self, spec: &Value) -> Result<()> {
        let label = spec["label"].as_str().unwrap_or("data").to_owned();
        let ordered = spec["ordered"].as_bool().unwrap_or(true);
        let init = if let Some(id) = spec["id"].as_u64() {
            RTCDataChannelInit {
                ordered,
                negotiated: Some(id as u16),
                ..Default::default()
            }
        } else {
            RTCDataChannelInit {
                ordered,
                ..Default::default()
            }
        };
        let dc = self.pc.create_data_channel(&label, Some(init))?;
        let id = dc.id();
        self.dc_by_id.insert(id, label.clone());
        self.dc_by_label.insert(label, id);
        Ok(())
    }

    fn handle_cmd(&mut self, cmd: Value) -> Result<bool> {
        let op = cmd["cmd"].as_str().unwrap_or("");
        match op {
            "create_offer" => {
                let mut tracks = json!({});
                if cmd["audio"].as_bool().unwrap_or(false) {
                    let id = self.add_audio_sender()?;
                    tracks["audio"] = json!(id);
                } else if cmd["recv_audio"].as_bool().unwrap_or(false) {
                    self.pc.add_transceiver_from_kind(
                        RtpCodecKind::Audio,
                        Some(RTCRtpTransceiverInit {
                            direction: RTCRtpTransceiverDirection::Recvonly,
                            streams: vec![],
                            send_encodings: vec![],
                        }),
                    )?;
                }
                if cmd["video"].as_bool().unwrap_or(false) {
                    let id = self.add_video_sender()?;
                    tracks["video"] = json!(id);
                } else if cmd["recv_video"].as_bool().unwrap_or(false) {
                    self.pc.add_transceiver_from_kind(
                        RtpCodecKind::Video,
                        Some(RTCRtpTransceiverInit {
                            direction: RTCRtpTransceiverDirection::Recvonly,
                            streams: vec![],
                            send_encodings: vec![],
                        }),
                    )?;
                }
                if cmd["datachannel"].is_object() {
                    self.create_dc_from_spec(&cmd["datachannel"])?;
                }
                let offer = self.pc.create_offer(None)?;
                self.pc.set_local_description(Instant::now(), offer)?;
                self.ensure_local_candidate()?;
                let sdp = self
                    .pc
                    .local_description()
                    .ok_or_else(|| anyhow!("missing local description"))?
                    .sdp;
                emit(json!({"event": "offer", "sdp": sdp, "tracks": tracks}));
            }
            "set_remote_offer" => {
                let sdp = cmd["sdp"].as_str().ok_or_else(|| anyhow!("missing sdp"))?;
                let remote = RTCSessionDescription::offer(sdp.to_owned())?;
                self.pc.set_remote_description(Instant::now(), remote)?;
                if cmd["datachannel"].is_object() {
                    self.create_dc_from_spec(&cmd["datachannel"])?;
                }
                let answer = self.pc.create_answer(None)?;
                self.pc.set_local_description(Instant::now(), answer)?;
                self.ensure_local_candidate()?;
                self.sync_sender_payload_types();
                let ans_sdp = self
                    .pc
                    .local_description()
                    .ok_or_else(|| anyhow!("missing local answer"))?
                    .sdp;
                emit(json!({"event": "answer", "sdp": ans_sdp}));
            }
            "set_remote_answer" => {
                let sdp = cmd["sdp"].as_str().ok_or_else(|| anyhow!("missing sdp"))?;
                let remote = RTCSessionDescription::answer(sdp.to_owned())?;
                self.pc.set_remote_description(Instant::now(), remote)?;
                self.sync_sender_payload_types();
                emit(json!({"event": "ok"}));
            }
            "add_candidate" => {
                let cand = cmd["candidate"].as_str().unwrap_or("").to_owned();
                if !cand.is_empty() {
                    let init = RTCIceCandidateInit {
                        candidate: cand,
                        sdp_mid: cmd["sdpMid"].as_str().map(str::to_owned),
                        sdp_mline_index: cmd["sdpMLineIndex"].as_u64().map(|n| n as u16),
                        username_fragment: None,
                        url: None,
                        relay_protocol: None,
                    };
                    if let Err(e) = self.pc.add_remote_candidate(init) {
                        self.errors.push(format!("add_remote_candidate: {e:#}"));
                    }
                }
            }
            "send_dc" => {
                let label = cmd["label"].as_str().unwrap_or("");
                let id = self
                    .dc_by_label
                    .get(label)
                    .copied()
                    .or_else(|| self.dc_by_id.keys().next().copied())
                    .ok_or_else(|| anyhow!("data channel not found: {label}"))?;
                let mut dc = self
                    .pc
                    .data_channel(id)
                    .ok_or_else(|| anyhow!("data channel id {id} missing"))?;
                if let Some(b64) = cmd["base64"].as_str() {
                    let raw = B64.decode(b64)?;
                    dc.send(Instant::now(), BytesMut::from(raw.as_slice()))?;
                } else {
                    let text = cmd["text"].as_str().unwrap_or("").to_owned();
                    dc.send_text(Instant::now(), text)?;
                }
                emit(json!({"event": "sent_dc", "label": label}));
            }
            "report" => {
                let rep = self.build_report();
                emit(rep);
            }
            "close" => {
                let _ = self.pc.close();
                return Ok(true);
            }
            other => {
                self.errors.push(format!("unknown cmd: {other}"));
            }
        }
        Ok(false)
    }

    fn build_report(&mut self) -> Value {
        let mut rtp = json!({});
        for (kind, (pkts, bytes, codec)) in &self.rtp_received {
            rtp[kind] = json!({"packets": pkts, "bytes": bytes, "codec": codec});
        }
        let mut rtp_sent = json!({});
        if let Some(ref a) = self.audio_streamer {
            rtp_sent["audio"] = json!({"packets": a.packets_sent, "bytes": a.bytes_sent});
        }
        if let Some(ref v) = self.video_streamer {
            rtp_sent["video"] = json!({"packets": v.packets_sent, "bytes": v.bytes_sent});
        }

        let stats = self.pc.get_stats(Instant::now(), StatsSelector::None);
        let mut dtls = Value::Null;
        let mut selected_pair = Value::Null;
        for entry in stats.iter() {
            if let RTCStatsReportEntry::Transport(t) = entry {
                dtls = json!({
                    "state": t.dtls_state.to_string(),
                    "version": t.tls_version,
                    "cipher": t.dtls_cipher,
                    "tlsGroup": stats.tls_group(&t.stats.id),
                    "srtpProfile": t.srtp_cipher,
                    "role": serde_json::to_value(t).ok().and_then(|v| v.get("dtlsRole").cloned()),
                });
            }
            if let RTCStatsReportEntry::IceCandidatePair(p) = entry
                && p.nominated
            {
                selected_pair = json!({
                    "state": format!("{:?}", p.state),
                    "packetsSent": p.packets_sent,
                    "packetsReceived": p.packets_received,
                    "bytesSent": p.bytes_sent,
                    "bytesReceived": p.bytes_received,
                });
            }
        }

        json!({
            "event": "report",
            "state": self.state,
            "connected": self.connected,
            "rtp": rtp,
            "rtpSent": rtp_sent,
            "dcOpen": self.dc_open,
            "dcReceived": self.dc_received,
            "dtls": dtls,
            "selectedPair": selected_pair,
            "errors": self.errors,
        })
    }

    fn pump_media(&mut self, now: Instant) {
        if !self.connected {
            return;
        }
        if let Some(ref mut a) = self.audio_streamer {
            while now >= a.next_send {
                let pkt = &a.packets[a.cursor];
                a.cursor = (a.cursor + 1) % a.packets.len();
                let dur = pkt.duration;
                let samples = pkt.samples;
                let data = pkt.data.clone();
                a.next_send += dur;
                if let Ok(rtps) = a.packetizer.packetize(now, &data, samples)
                    && let Some(mut sender) = self.pc.rtp_sender(a.sender_id)
                {
                    for rtp in rtps {
                        let sz = rtp.payload.len() as u64;
                        if sender.write_rtp(now, rtp).is_ok() {
                            a.packets_sent += 1;
                            a.bytes_sent += sz;
                        }
                    }
                }
            }
        }
        if let Some(ref mut v) = self.video_streamer {
            while now >= v.next_send {
                if v.force_keyframe {
                    v.force_keyframe = false;
                    if let Some(pos) = v.frames[v.cursor..]
                        .iter()
                        .position(|f| f.keyframe)
                        .map(|off| v.cursor + off)
                        .or_else(|| v.frames.iter().position(|f| f.keyframe))
                    {
                        v.cursor = pos;
                    }
                }
                let frame = &v.frames[v.cursor];
                v.cursor = (v.cursor + 1) % v.frames.len();
                let data = frame.data.clone();
                let samples = ((v.frame_duration.as_secs_f64() * 90_000.0).round() as u32).max(1);
                v.next_send += v.frame_duration;
                if let Ok(rtps) = v.packetizer.packetize(now, &data, samples)
                    && let Some(mut sender) = self.pc.rtp_sender(v.sender_id)
                {
                    for rtp in rtps {
                        let sz = rtp.payload.len() as u64;
                        if sender.write_rtp(now, rtp).is_ok() {
                            v.packets_sent += 1;
                            v.bytes_sent += sz;
                        }
                    }
                }
            }
        }
    }

    fn drain(&mut self) -> Result<()> {
        while let Some(m) = self.pc.poll_write() {
            let _ = self.sock.try_send_to(&m.message, m.transport.peer_addr);
        }
        while let Some(ev) = self.pc.poll_event() {
            match ev {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(st) => {
                    self.state = st.to_string();
                    self.connected = st == RTCPeerConnectionState::Connected;
                    if self.connected {
                        let now = Instant::now();
                        if let Some(ref mut a) = self.audio_streamer {
                            a.next_send = now;
                        }
                        if let Some(ref mut v) = self.video_streamer {
                            v.next_send = now;
                            v.force_keyframe = true;
                        }
                    }
                    emit(json!({"event": "state", "state": self.state}));
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    let kind = self
                        .pc
                        .rtp_receiver(init.receiver_id)
                        .map(|r| r.track().kind())
                        .unwrap_or(RtpCodecKind::Video);
                    self.recv_tracks
                        .insert(init.track_id, (kind, init.receiver_id));
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let label = self
                        .pc
                        .data_channel(id)
                        .map(|dc| dc.label().to_owned())
                        .or_else(|| self.dc_by_id.get(&id).cloned())
                        .unwrap_or_else(|| format!("dc-{id}"));
                    self.dc_by_id.insert(id, label.clone());
                    self.dc_by_label.insert(label.clone(), id);
                    if !self.dc_open.contains(&label) {
                        self.dc_open.push(label.clone());
                    }
                    emit(json!({"event": "dc_open", "label": label, "id": id}));
                }
                _ => {}
            }
        }
        while let Some(TaggedRTCMessage { message, .. }) = self.pc.poll_read() {
            match message {
                RTCMessage::RtpPacket(track_id, pkt) => {
                    let (kind_str, codec_str) =
                        if let Some((kind, rx_id)) = self.recv_tracks.get(&track_id) {
                            let k = match kind {
                                RtpCodecKind::Audio => "audio",
                                RtpCodecKind::Video => "video",
                                _ => "unknown",
                            };
                            let mime = self
                                .pc
                                .rtp_receiver(*rx_id)
                                .and_then(|mut r| {
                                    r.get_parameters()
                                        .rtp_parameters
                                        .codecs
                                        .iter()
                                        .find(|c| c.payload_type == pkt.header.payload_type)
                                        .map(|c| c.rtp_codec.mime_type.clone())
                                })
                                .unwrap_or_default();
                            (k.to_owned(), mime)
                        } else {
                            ("unknown".to_owned(), String::new())
                        };
                    let entry = self
                        .rtp_received
                        .entry(kind_str)
                        .or_insert_with(|| (0, 0, String::new()));
                    entry.0 += 1;
                    entry.1 += pkt.payload.len() as u64;
                    if entry.2.is_empty() && !codec_str.is_empty() {
                        entry.2 = codec_str;
                    }
                }
                RTCMessage::RtcpPacket(_, packets) => {
                    for p in &packets {
                        if (p.as_any().is::<PictureLossIndication>()
                            || p.as_any().is::<FullIntraRequest>())
                            && let Some(ref mut v) = self.video_streamer
                        {
                            v.force_keyframe = true;
                        }
                    }
                }
                RTCMessage::DataChannelMessage(id, msg) => {
                    let label = self
                        .dc_by_id
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| format!("dc-{id}"));
                    let rec = if msg.is_string {
                        let text = String::from_utf8_lossy(&msg.data).into_owned();
                        json!({"label": label, "binary": false, "text": text})
                    } else {
                        json!({"label": label, "binary": true, "base64": B64.encode(&msg.data)})
                    };
                    self.dc_received.push(rec.clone());
                    emit(json!({
                        "event": "dc_message",
                        "label": rec["label"],
                        "binary": rec["binary"],
                        "text": rec["text"],
                        "base64": rec["base64"],
                    }));
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn run(mut self) -> Result<()> {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            let mut lines = AsyncBufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if cmd_tx.send(line).is_err() {
                    break;
                }
            }
        });

        let mut buf = vec![0u8; 65536];
        loop {
            self.pump_media(Instant::now());
            self.drain()?;

            let mut wake = Instant::now() + Duration::from_millis(20);
            if let Some(t) = self.pc.poll_timeout() {
                wake = wake.min(t);
            }
            if self.connected {
                if let Some(ref a) = self.audio_streamer {
                    wake = wake.min(a.next_send);
                }
                if let Some(ref v) = self.video_streamer {
                    wake = wake.min(v.next_send);
                }
            }
            let sleep_dur = wake.saturating_duration_since(Instant::now());

            tokio::select! {
                _ = tokio::time::sleep(sleep_dur) => {
                    let _ = self.pc.handle_timeout(Instant::now());
                }
                res = self.sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        let _ = self.pc.handle_read(TaggedBytesMut {
                            now: Instant::now(),
                            transport: TransportContext {
                                local_addr: self.local_addr,
                                peer_addr: peer,
                                ecn: None,
                                transport_protocol: TransportProtocol::UDP,
                            },
                            message: Bytes::copy_from_slice(&buf[..n]).into(),
                        });
                    }
                }
                maybe_line = cmd_rx.recv() => {
                    match maybe_line {
                        Some(line) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            match serde_json::from_str::<Value>(trimmed) {
                                Ok(v) => {
                                    match self.handle_cmd(v) {
                                        Ok(true) => break,
                                        Ok(false) => {}
                                        Err(e) => {
                                            let msg = format!("{e:#}");
                                            self.errors.push(msg.clone());
                                            emit(json!({"event": "error", "error": msg}));
                                        }
                                    }
                                }
                                Err(e) => {
                                    emit(json!({"event": "error", "error": format!("bad json: {e}")}));
                                }
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();
    let client = Client::new(cli.ice_ip, cli.media_dir, &cli.profile).await?;
    client.run().await
}
