#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]

//! WebRTC Voice & Multimodal AI Agent Gateway example on `rtci` and `rtci-audio::gateway`.
//!
//! Demonstrates an end-to-end bidirectional WebRTC session between a simulated browser/user
//! peer and a Voice AI Agent Gateway peer over real ICE + DTLS-SRTP + Opus RTP + SCTP
//! DataChannel (`"agent-control"`):
//!
//! 1. **Inbound (User → AI)**: 48 kHz Opus RTP packets arrive over SRTP, are decoded by
//!    [`VoiceAgentPipeline::push_inbound_rtp`], endpointed via RFC 6464 energy VAD, and
//!    resampled to 16 kHz or 24 kHz mono PCM16 [`AgentAudioEvent`]s.
//! 2. **Pluggable AI Backend ([`VoiceAiBackend`])**: handles `SpeechStart`, `AudioChunk`,
//!    `SpeechEnd`, and `BargeIn` events, emitting multimodal [`AgentControlMessage`] JSON
//!    frames (`Transcript`, `AgentState`, `ToolCall`, `ToolResult`, `BargeIn`) and outbound
//!    TTS PCM16 audio.
//! 3. **Outbound (AI TTS → User)**: [`VoiceAgentPipeline::push_tts_pcm`] resamples 24 kHz TTS
//!    to 48 kHz and packetizes exact 20 ms Opus RTP frames via
//!    [`VoiceAgentPipeline::poll_outbound_rtp`].
//! 4. **Barge-In**: when the user interrupts mid-TTS, [`VoiceAgentPipeline`] atomically
//!    flushes all queued TTS audio so zero stale frames are sent, emits
//!    [`AgentAudioEvent::BargeIn`], and relays [`AgentControlMessage::BargeIn`] on the
//!    DataChannel.
//!
//! Run offline with zero external API keys:
//! ```text
//! cargo run -p voice-ai-gateway -- --demo
//! cargo run -p voice-ai-gateway -- --demo --ai-rate 24000
//! ```

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use bytes::BytesMut;
use clap::{Parser, ValueEnum};
use log::info;
use rtci::data_channel::RTCDataChannelId;
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, Registry, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::{MIME_TYPE_OPUS, MediaEngine};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp;
use rtci::rtp_transceiver::RTCRtpSenderId;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtci::sansio::Protocol as _;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_audio::gateway::{
    AgentAudioEvent, AgentControlMessage, AgentTurnState, DEFAULT_GATEWAY_SSRC,
    DEFAULT_OPUS_PAYLOAD_TYPE, TranscriptRole, VoiceAgentConfig, VoiceAgentPipeline,
};
use rtci_audio::opus::{OpusDecoder, OpusEncoder};
use rtci_audio::{FRAME_20MS, SAMPLE_RATE};

const USER_AUDIO_SSRC: u32 = 0x5553_4552; // "USER"
const CONTROL_CHANNEL_LABEL: &str = "agent-control";
const MEDIA_FLOOR_BPS: f64 = 2_000_000.0;

/// Target AI provider profile determining sample rate and integration hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProviderProfile {
    /// Offline simulated AI agent (no API keys or network required).
    Simulated,
    /// OpenAI Realtime API profile (24 kHz mono PCM16 input & output).
    OpenaiRealtime,
    /// Gemini Live API profile (16 kHz mono PCM16 input, 24 kHz output).
    GeminiLive,
    /// Cascaded Whisper STT + LLM + TTS profile (16 kHz input, 24 kHz output).
    WhisperTts,
}

/// Command-line flags for the WebRTC Voice/Multimodal AI Agent Gateway example.
#[derive(Debug, Parser)]
#[command(
    name = "voice-ai-gateway",
    about = "WebRTC Voice & Multimodal AI Agent Gateway on rtci + rtci-audio::gateway"
)]
struct Cli {
    /// Run the self-contained offline WebRTC loopback demo (simulated user ↔ AI gateway).
    #[arg(long, default_value_t = true)]
    demo: bool,

    /// AI backend profile (`simulated`, `openai-realtime`, `gemini-live`, `whisper-tts`).
    #[arg(long, value_enum, default_value_t = ProviderProfile::Simulated)]
    provider: ProviderProfile,

    /// Override the AI backend input PCM16 sample rate in Hz (`16000` or `24000`).
    #[arg(long)]
    ai_rate: Option<u32>,
}

/// Action produced by a [`VoiceAiBackend`] for the gateway to send over WebRTC.
#[derive(Debug, Clone)]
enum AgentAction {
    /// JSON control message sent over the `"agent-control"` WebRTC DataChannel.
    Control(AgentControlMessage),
    /// Synthesized mono PCM16 TTS audio to resample to 48 kHz and transmit as Opus RTP.
    TtsPcm { sample_rate: u32, pcm: Vec<i16> },
}

/// Pluggable interface for bridging [`VoiceAgentPipeline`] events to any Voice AI provider.
///
/// To connect a live cloud or local model, implement this trait:
/// - **OpenAI Realtime**: stream `on_audio_chunk` (24 kHz PCM16) to `input_audio_buffer.append`,
///   send `response.cancel` in `on_barge_in`, and feed `response.audio.delta` into
///   [`AgentAction::TtsPcm`] at `24_000` Hz.
/// - **Gemini Live**: stream `on_audio_chunk` (16 kHz PCM16) as `realtimeInput.mediaChunks`,
///   handle `serverContent.interrupted` on barge-in, and emit 24 kHz PCM16 model audio.
/// - **Cascaded Whisper + LLM + TTS**: buffer 16 kHz chunks between `on_speech_start` and
///   `on_speech_end`, transcribe with Whisper, run tool-calling LLM, and stream TTS PCM.
trait VoiceAiBackend {
    fn on_speech_start(&mut self, timestamp_ms: u64) -> Vec<AgentAction>;
    fn on_audio_chunk(
        &mut self,
        sample_rate: u32,
        pcm: &[i16],
        timestamp_ms: u64,
    ) -> Vec<AgentAction>;
    fn on_speech_end(&mut self, timestamp_ms: u64, duration_ms: u64) -> Vec<AgentAction>;
    fn on_barge_in(&mut self, timestamp_ms: u64, flushed_tts_ms: u64) -> Vec<AgentAction>;
}

/// Offline, deterministic Voice/Multimodal AI agent used by `--demo`.
struct SimulatedVoiceAgent {
    turn_index: u32,
    utterance_samples: usize,
    utterance_sample_rate: u32,
    barge_in_count: u32,
}

impl SimulatedVoiceAgent {
    fn new() -> Self {
        Self {
            turn_index: 0,
            utterance_samples: 0,
            utterance_sample_rate: 16_000,
            barge_in_count: 0,
        }
    }
}

impl VoiceAiBackend for SimulatedVoiceAgent {
    fn on_speech_start(&mut self, timestamp_ms: u64) -> Vec<AgentAction> {
        self.utterance_samples = 0;
        vec![
            AgentAction::Control(AgentControlMessage::AgentState {
                state: AgentTurnState::Listening,
            }),
            AgentAction::Control(AgentControlMessage::Transcript {
                role: TranscriptRole::User,
                text: "...".to_owned(),
                is_final: false,
                timestamp_ms,
            }),
        ]
    }

    fn on_audio_chunk(
        &mut self,
        sample_rate: u32,
        pcm: &[i16],
        _timestamp_ms: u64,
    ) -> Vec<AgentAction> {
        self.utterance_sample_rate = sample_rate;
        self.utterance_samples += pcm.len();
        Vec::new()
    }

    fn on_speech_end(&mut self, timestamp_ms: u64, duration_ms: u64) -> Vec<AgentAction> {
        self.turn_index += 1;
        let mut actions = Vec::new();

        if self.turn_index == 1 {
            // Turn 1: user asks for weather -> agent runs a tool call and streams 600 ms of 24 kHz TTS.
            actions.push(AgentAction::Control(AgentControlMessage::Transcript {
                role: TranscriptRole::User,
                text: format!(
                    "What is the weather in Austin? ({duration_ms} ms, {} samples @ {} Hz)",
                    self.utterance_samples, self.utterance_sample_rate
                ),
                is_final: true,
                timestamp_ms,
            }));
            actions.push(AgentAction::Control(AgentControlMessage::AgentState {
                state: AgentTurnState::Thinking,
            }));
            actions.push(AgentAction::Control(AgentControlMessage::ToolCall {
                id: "call_weather_1".to_owned(),
                name: "get_weather".to_owned(),
                arguments_json: "{\"city\":\"Austin\",\"units\":\"metric\"}".to_owned(),
            }));
            actions.push(AgentAction::Control(AgentControlMessage::ToolResult {
                id: "call_weather_1".to_owned(),
                output_json: "{\"temp_c\":24,\"conditions\":\"clear\"}".to_owned(),
                is_error: false,
            }));
            actions.push(AgentAction::Control(AgentControlMessage::AgentState {
                state: AgentTurnState::Speaking,
            }));
            actions.push(AgentAction::Control(AgentControlMessage::Transcript {
                role: TranscriptRole::Assistant,
                text: "It is 24 degrees Celsius and clear in Austin.".to_owned(),
                is_final: true,
                timestamp_ms: timestamp_ms + 20,
            }));
            // 600 ms of 24 kHz synthesized TTS audio (long enough to demonstrate mid-turn barge-in).
            let tts_pcm = synthesize_tone_pcm16(24_000, 523.25, 0.30, 14_400);
            actions.push(AgentAction::TtsPcm {
                sample_rate: 24_000,
                pcm: tts_pcm,
            });
        } else {
            // Turn 2+: user barged in with a follow-up -> short 200 ms acknowledgment.
            actions.push(AgentAction::Control(AgentControlMessage::Transcript {
                role: TranscriptRole::User,
                text: format!(
                    "Actually switch to Fahrenheit! ({duration_ms} ms, {} samples @ {} Hz)",
                    self.utterance_samples, self.utterance_sample_rate
                ),
                is_final: true,
                timestamp_ms,
            }));
            actions.push(AgentAction::Control(AgentControlMessage::AgentState {
                state: AgentTurnState::Speaking,
            }));
            actions.push(AgentAction::Control(AgentControlMessage::Transcript {
                role: TranscriptRole::Assistant,
                text: "Sure — that is 75 degrees Fahrenheit.".to_owned(),
                is_final: true,
                timestamp_ms: timestamp_ms + 20,
            }));
            let tts_pcm = synthesize_tone_pcm16(24_000, 659.25, 0.30, 4_800);
            actions.push(AgentAction::TtsPcm {
                sample_rate: 24_000,
                pcm: tts_pcm,
            });
        }

        actions
    }

    fn on_barge_in(&mut self, timestamp_ms: u64, _flushed_tts_ms: u64) -> Vec<AgentAction> {
        self.barge_in_count += 1;
        vec![AgentAction::Control(AgentControlMessage::BargeIn {
            timestamp_ms,
        })]
    }
}

/// One WebRTC peer endpoint in the in-memory loopback harness.
struct PeerEnd {
    pc: RTCPeerConnection,
    audio_sender_id: RTCRtpSenderId,
    inbox: Vec<TaggedBytesMut>,
    connected: bool,
    control_dc: Option<RTCDataChannelId>,
    rx_rtp: Vec<rtp::Packet>,
    rx_dc: Vec<Vec<u8>>,
}

impl PeerEnd {
    fn new(
        addr: &str,
        role: RTCDtlsRole,
        local_ssrc: u32,
        track_label: &str,
        now: Instant,
    ) -> Result<Self> {
        let mut media_engine = MediaEngine::default();
        let opus_codec = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_OPUS.to_owned(),
                clock_rate: SAMPLE_RATE,
                channels: 2,
                sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type: DEFAULT_OPUS_PAYLOAD_TYPE,
        };
        media_engine.register_codec(opus_codec.clone(), RtpCodecKind::Audio)?;

        let mut options = DefaultInterceptorOptions::default();
        options.congestion_min_bitrate = MEDIA_FLOOR_BPS;
        options.congestion_start_bitrate = MEDIA_FLOOR_BPS;
        options.congestion_max_bitrate = options.congestion_max_bitrate.max(2.0 * MEDIA_FLOOR_BPS);
        let (registry, _handles) = register_default_interceptors_with_options(
            Registry::new(),
            &mut media_engine,
            &options,
        )?;

        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .dtls(|s| s.with_answering_role(role))
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(now)?;

        let track = MediaStreamTrack::new(
            format!("stream-{track_label}"),
            format!("track-{track_label}"),
            track_label.to_owned(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                active: true,
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(local_ssrc),
                    ..Default::default()
                },
                codec: opus_codec.rtp_codec,
                ..Default::default()
            }],
        );
        let audio_sender_id = pc.add_track(track)?;

        let addr: SocketAddr = addr.parse()?;
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        let candidate = RTCIceCandidate::from(&host).to_json()?;
        pc.add_local_candidate(candidate)?;

        Ok(Self {
            pc,
            audio_sender_id,
            inbox: Vec::new(),
            connected: false,
            control_dc: None,
            rx_rtp: Vec::new(),
            rx_dc: Vec::new(),
        })
    }

    fn turn(&mut self, now: Instant) -> Vec<TaggedBytesMut> {
        for datagram in self.inbox.drain(..) {
            let _ = self.pc.handle_read(datagram);
        }
        if self.pc.poll_timeout().is_some_and(|at| at <= now) {
            let _ = self.pc.handle_timeout(now);
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected,
                ) => self.connected = true,
                RTCPeerConnectionEvent::OnDataChannel(
                    RTCDataChannelEvent::OnOpen(id) | RTCDataChannelEvent::OnDataChannel(id),
                ) => self.control_dc = Some(id),
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            match read.message {
                RTCMessage::RtpPacket(_, pkt) => self.rx_rtp.push(pkt),
                RTCMessage::DataChannelMessage(_, msg) => self.rx_dc.push(msg.data.to_vec()),
                _ => {}
            }
        }
        let mut out = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            out.push(datagram);
        }
        out
    }

    fn deliver(&mut self, written: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in written {
            self.inbox.push(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: datagram.transport.peer_addr,
                    peer_addr: datagram.transport.local_addr,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: datagram.message,
            });
        }
    }

    fn send_rtp(&mut self, now: Instant, pkt: rtp::Packet) -> Result<()> {
        if let Some(mut sender) = self.pc.rtp_sender(self.audio_sender_id) {
            sender.write_rtp(now, pkt)?;
        }
        Ok(())
    }

    fn send_control(&mut self, now: Instant, msg: &AgentControlMessage) -> Result<()> {
        if let Some(dc_id) = self.control_dc
            && let Some(mut dc) = self.pc.data_channel(dc_id)
        {
            dc.send(now, BytesMut::from(msg.to_json_bytes().as_slice()))?;
        }
        Ok(())
    }
}

/// Pumps datagrams between `user` and `gateway` until both sides are quiescent or `rounds` pass.
fn pump_pair(user: &mut PeerEnd, gateway: &mut PeerEnd, now: &mut Instant, rounds: usize) {
    for _ in 0..rounds {
        let from_user = user.turn(*now);
        gateway.deliver(from_user, *now);
        let from_gw = gateway.turn(*now);
        user.deliver(from_gw, *now);
        if user.inbox.is_empty() && gateway.inbox.is_empty() {
            break;
        }
        *now += Duration::from_micros(500);
    }
}

/// Generates a mono PCM16 sine wave of `samples` frames at `sample_rate` Hz.
fn synthesize_tone_pcm16(
    sample_rate: u32,
    freq_hz: f64,
    amplitude: f64,
    samples: usize,
) -> Vec<i16> {
    (0..samples)
        .map(|i| {
            let phase = std::f64::consts::TAU * freq_hz * (i as f64) / f64::from(sample_rate);
            (phase.sin() * amplitude * 32_767.0).round() as i16
        })
        .collect()
}

/// Runs the self-contained offline WebRTC Voice/Multimodal AI Gateway demonstration.
fn run_demo(ai_sample_rate: u32) -> Result<()> {
    let mut now = Instant::now();
    let mut user = PeerEnd::new(
        "127.0.0.1:52010",
        RTCDtlsRole::Server,
        USER_AUDIO_SSRC,
        "user-mic",
        now,
    )?;
    let mut gateway = PeerEnd::new(
        "127.0.0.1:52011",
        RTCDtlsRole::Client,
        DEFAULT_GATEWAY_SSRC,
        "ai-tts",
        now,
    )?;

    // Negotiate bidirectional Opus audio + reliable JSON control DataChannel.
    let _dc_id = user
        .pc
        .create_data_channel(CONTROL_CHANNEL_LABEL, None)
        .context("create agent-control data channel")?
        .id();
    let offer = user.pc.create_offer(None)?;
    user.pc.set_local_description(now, offer.clone())?;
    gateway.pc.set_remote_description(now, offer)?;
    let answer = gateway.pc.create_answer(None)?;
    gateway.pc.set_local_description(now, answer.clone())?;
    user.pc.set_remote_description(now, answer)?;

    // Drive ICE + DTLS-SRTP + SCTP handshake to Connected + open DataChannel.
    let handshake_deadline = now + Duration::from_secs(30);
    while !(user.connected
        && gateway.connected
        && user.control_dc.is_some()
        && gateway.control_dc.is_some())
    {
        if now >= handshake_deadline {
            bail!("loopback WebRTC handshake timed out");
        }
        pump_pair(&mut user, &mut gateway, &mut now, 8);
        let next = [user.pc.poll_timeout(), gateway.pc.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now + Duration::from_millis(10));
        now = now.max(next);
    }

    println!(
        "WebRTC loopback connected (ICE + DTLS-SRTP + Opus 48 kHz + DataChannel '{CONTROL_CHANNEL_LABEL}')"
    );

    let gateway_config = VoiceAgentConfig {
        ai_sample_rate,
        barge_in_enabled: true,
        min_speech_frames: 2,
        silence_hangover_frames: 5,
        opus_payload_type: DEFAULT_OPUS_PAYLOAD_TYPE,
        ssrc: DEFAULT_GATEWAY_SSRC,
        ..VoiceAgentConfig::default()
    };
    let mut pipeline = VoiceAgentPipeline::new(gateway_config)?;
    let mut agent = SimulatedVoiceAgent::new();

    // User-side Opus encoder/decoder to simulate a browser microphone and speaker.
    let mut user_opus_enc = OpusEncoder::new()?;
    let mut user_opus_dec = OpusDecoder::new()?;
    let mut user_seq: u16 = 0;
    let mut user_rtp_ts: u32 = 0;

    // 400 Hz = exact 8 cycles per 20 ms frame (phase-continuous across consecutive frames).
    let speech_f32: Vec<f32> = synthesize_tone_pcm16(SAMPLE_RATE, 400.0, 0.40, FRAME_20MS)
        .into_iter()
        .map(|s| f32::from(s) / 32_768.0)
        .collect();
    let silence_f32 = vec![0.0f32; FRAME_20MS];

    // Scripted 20 ms user microphone schedule:
    // - Frames 0..2:    40 ms silence
    // - Frames 2..12:  200 ms Turn 1 speech ("What is the weather in Austin?")
    // - Frames 12..20: 160 ms silence -> SpeechEnd triggers at frame 16 (5 hangover frames)
    //                  -> AI queues 600 ms (30 frames) of 24 kHz TTS!
    //                  -> Frames 17..20 play 4 TTS frames (80 ms), leaving 520 ms queued.
    // - Frames 20..26: 120 ms Turn 2 speech -> BARGE-IN at frame 21 flushes remaining TTS!
    // - Frames 26..45: 380 ms silence -> Turn 2 SpeechEnd + 200 ms TTS reply drains cleanly.
    let mut total_user_rtp_sent = 0usize;
    let mut total_tts_rtp_received = 0usize;
    let mut total_tts_decoded_samples = 0usize;
    let mut observed_barge_in: Option<(u64, u64)> = None;
    let mut user_received_controls = Vec::new();

    for tick in 0u64..50 {
        let timestamp_ms = tick * 20;
        let is_user_talking = (2..12).contains(&tick) || (20..26).contains(&tick);
        let mic_frame = if is_user_talking {
            &speech_f32
        } else {
            &silence_f32
        };

        // 1. User encodes 20 ms 48 kHz Opus RTP and transmits over WebRTC SRTP.
        let encoded = user_opus_enc.encode(mic_frame)?.to_vec();
        let pkt = rtp::Packet {
            header: rtp::header::Header {
                version: 2,
                payload_type: DEFAULT_OPUS_PAYLOAD_TYPE,
                sequence_number: user_seq,
                timestamp: user_rtp_ts,
                ssrc: USER_AUDIO_SSRC,
                ..Default::default()
            },
            payload: encoded.into(),
        };
        user_seq = user_seq.wrapping_add(1);
        user_rtp_ts = user_rtp_ts.wrapping_add(FRAME_20MS as u32);
        user.send_rtp(now, pkt)?;
        total_user_rtp_sent += 1;

        pump_pair(&mut user, &mut gateway, &mut now, 8);

        // 2. Gateway processes decrypted inbound Opus RTP packets through VoiceAgentPipeline.
        let inbound_pkts = std::mem::take(&mut gateway.rx_rtp);
        for in_pkt in &inbound_pkts {
            let events = pipeline.push_inbound_rtp(in_pkt, timestamp_ms)?;
            for event in events {
                let actions = match event {
                    AgentAudioEvent::BargeIn {
                        timestamp_ms: ts,
                        flushed_tts_ms,
                    } => {
                        info!("[gateway] BARGE-IN at {ts} ms: flushed {flushed_tts_ms} ms of TTS");
                        observed_barge_in = Some((ts, flushed_tts_ms));
                        agent.on_barge_in(ts, flushed_tts_ms)
                    }
                    AgentAudioEvent::SpeechStart { timestamp_ms: ts } => {
                        info!("[gateway] SpeechStart at {ts} ms");
                        agent.on_speech_start(ts)
                    }
                    AgentAudioEvent::AudioChunk {
                        sample_rate,
                        pcm,
                        timestamp_ms: ts,
                    } => agent.on_audio_chunk(sample_rate, &pcm, ts),
                    AgentAudioEvent::SpeechEnd {
                        timestamp_ms: ts,
                        duration_ms,
                    } => {
                        info!("[gateway] SpeechEnd at {ts} ms (duration {duration_ms} ms)");
                        agent.on_speech_end(ts, duration_ms)
                    }
                };
                for action in actions {
                    match action {
                        AgentAction::Control(msg) => gateway.send_control(now, &msg)?,
                        AgentAction::TtsPcm { sample_rate, pcm } => {
                            pipeline.push_tts_pcm(sample_rate, &pcm)?;
                        }
                    }
                }
            }
        }

        // 3. Gateway paces one 20 ms outbound Opus RTP TTS frame per tick if queued.
        if let Some(tts_pkt) = pipeline.poll_outbound_rtp()? {
            gateway.send_rtp(now, tts_pkt)?;
        }

        pump_pair(&mut user, &mut gateway, &mut now, 8);

        // 4. User decodes inbound TTS Opus RTP and JSON control messages from the DataChannel.
        for tts_pkt in user.rx_rtp.drain(..) {
            let decoded = user_opus_dec.decode(&tts_pkt.payload)?;
            total_tts_decoded_samples += decoded.len();
            total_tts_rtp_received += 1;
        }
        for raw_dc in user.rx_dc.drain(..) {
            let ctrl = AgentControlMessage::from_json_bytes(&raw_dc)?;
            println!("  [DataChannel ← gateway] {}", ctrl.to_json());
            user_received_controls.push(ctrl);
        }

        now += Duration::from_millis(20);
    }

    let (barge_ts, flushed_ms) = observed_barge_in
        .context("expected mid-TTS barge-in to trigger during Turn 2 user speech")?;
    println!("\nVoice AI Gateway demo summary:");
    println!("  AI input PCM sample rate : {ai_sample_rate} Hz");
    println!("  User Opus RTP sent       : {total_user_rtp_sent} frames (20 ms each)");
    println!(
        "  AI TTS Opus RTP received : {total_tts_rtp_received} frames ({total_tts_decoded_samples} decoded samples @ 48 kHz)"
    );
    println!(
        "  Barge-in triggered       : at {barge_ts} ms (flushed {flushed_ms} ms of queued TTS)"
    );
    println!(
        "  DataChannel JSON events  : {} control messages verified",
        user_received_controls.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let cli = Cli::parse();

    let default_rate = match cli.provider {
        ProviderProfile::OpenaiRealtime => 24_000,
        ProviderProfile::Simulated | ProviderProfile::GeminiLive | ProviderProfile::WhisperTts => {
            16_000
        }
    };
    let ai_sample_rate = cli.ai_rate.unwrap_or(default_rate);

    if cli.provider != ProviderProfile::Simulated {
        println!(
            "Provider profile `{:?}` selected ({ai_sample_rate} Hz PCM16 input).\n\
             Running offline simulated loopback demo; implement `VoiceAiBackend` in \
             examples/voice-ai-gateway/src/main.rs to bridge live provider WebSockets.\n",
            cli.provider
        );
    }

    if cli.demo {
        run_demo(ai_sample_rate)?;
    }
    Ok(())
}
