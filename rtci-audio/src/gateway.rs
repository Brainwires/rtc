//! Sans-I/O Voice & Multimodal AI Agent Gateway pipeline.
//!
//! Bridges WebRTC 48 kHz mono audio (PCM16 or Opus RTP) and DataChannel JSON control messages
//! to conversational AI backends such as OpenAI Realtime (24 kHz PCM16), Gemini Live
//! (16 kHz input / 24 kHz output PCM16), or cascaded Whisper + LLM + TTS stacks.
//!
//! # Architecture
//!
//! - **Inbound (User → AI)**: accepts 48 kHz mono PCM16 (or Opus RTP payloads when the `opus`
//!   feature is enabled), runs RFC 6464 energy-based VAD endpointing ([`AudioLevelMeter`]),
//!   resamples active speech via the polyphase Kaiser-windowed sinc [`Resampler`] to
//!   [`VoiceAgentConfig::ai_sample_rate`] (`16_000` Hz or `24_000` Hz), and emits
//!   [`AgentAudioEvent`]s (`SpeechStart`, `AudioChunk`, `SpeechEnd`, and `BargeIn`).
//! - **Barge-In**: when [`VoiceAgentConfig::barge_in_enabled`] is `true` and user speech begins
//!   while outbound TTS audio is queued, the pipeline immediately flushes the outbound TTS
//!   queue, resets the outbound resampler filter state, and emits [`AgentAudioEvent::BargeIn`]
//!   so zero stale TTS frames are sent afterwards.
//! - **Outbound (AI TTS → User)**: [`VoiceAgentPipeline::push_tts_pcm`] accepts arbitrary
//!   AI TTS sample rates (`16_000`, `24_000`, `48_000` Hz, etc.), resamples to 48 kHz, and
//!   frames exact 20 ms (`960`-sample) chunks via [`VoiceAgentPipeline::poll_outbound_frame`],
//!   [`VoiceAgentPipeline::poll_outbound_audio_frame`], or (with feature `opus`)
//!   [`VoiceAgentPipeline::poll_outbound_rtp`].
//! - **Multimodal Control Protocol**: [`AgentControlMessage`] encodes and decodes RFC 8259 JSON
//!   messages for WebRTC DataChannels (`transcript`, `barge_in`, `tool_call`, `tool_result`,
//!   and `agent_state`) with zero extra dependencies.

use std::collections::VecDeque;

use rtci_rtp::extension::audio_level_extension::AudioLevelExtension;

#[cfg(feature = "opus")]
use crate::opus::{OpusDecoder, OpusEncoder};
use crate::resample::Resampler;
use crate::vad::AudioLevelMeter;
use crate::{AudioFrame, FRAME_20MS, SAMPLE_RATE};

/// Frame duration in milliseconds corresponding to [`FRAME_20MS`] at [`SAMPLE_RATE`].
const FRAME_DURATION_MS: u64 = 20;

/// Default RTP payload type for Opus (RFC 7587 dynamic range).
pub const DEFAULT_OPUS_PAYLOAD_TYPE: u8 = 111;

/// Default outbound RTP SSRC (`"VOIC"` in ASCII).
pub const DEFAULT_GATEWAY_SSRC: u32 = 0x564F_4943;

/// Default RFC 6464 VAD threshold in `dBov` (`50` corresponds to `-50 dBov`).
pub const DEFAULT_VAD_THRESHOLD_DBOV: u8 = 50;

/// Default consecutive active-speech 20 ms frames before [`AgentAudioEvent::SpeechStart`].
pub const DEFAULT_MIN_SPEECH_FRAMES: u32 = 2;

/// Default consecutive silent 20 ms frames before [`AgentAudioEvent::SpeechEnd`] (300 ms).
pub const DEFAULT_SILENCE_HANGOVER_FRAMES: u32 = 15;

/// Default maximum outbound TTS buffer duration in milliseconds (10 seconds).
pub const DEFAULT_MAX_TTS_QUEUE_MS: u64 = 10_000;

/// Maximum JSON nesting depth accepted by [`AgentControlMessage::from_json`].
const MAX_JSON_DEPTH: usize = 32;

/// Errors returned by [`VoiceAgentPipeline`] and [`AgentControlMessage`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GatewayError {
    /// An unsupported or zero sample rate was supplied.
    #[error("invalid sample rate: {0} Hz")]
    InvalidSampleRate(u32),
    /// A configuration field fell outside its valid range.
    #[error("invalid gateway configuration: {field} ({reason})")]
    InvalidConfig {
        /// Name of the invalid configuration field.
        field: &'static str,
        /// Explanation of why the value was rejected.
        reason: &'static str,
    },
    /// An inbound [`AudioFrame`] did not match the pipeline's configured clock rate.
    #[error("unexpected audio sample rate: expected {expected} Hz, got {actual} Hz")]
    SampleRateMismatch {
        /// Expected sample rate in Hz.
        expected: u32,
        /// Sample rate found on the frame in Hz.
        actual: u32,
    },
    /// Pushing TTS audio would exceed [`VoiceAgentConfig::max_tts_queue_ms`].
    #[error("outbound TTS queue full: {queued_ms} ms queued, max {max_ms} ms")]
    TtsQueueFull {
        /// Total milliseconds that would be buffered if the push were accepted.
        queued_ms: u64,
        /// Configured queue limit in milliseconds.
        max_ms: u64,
    },
    /// Opus encoding or decoding failed.
    #[error("codec error: {0}")]
    Codec(String),
    /// A control-channel payload was not valid UTF-8.
    #[error("control message is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    /// A control-channel JSON payload had a syntax error.
    #[error("malformed JSON at byte {position}: {reason}")]
    MalformedJson {
        /// Byte offset where parsing failed.
        position: usize,
        /// Description of the syntax violation.
        reason: &'static str,
    },
    /// A control-channel JSON object was missing a required field.
    #[error("missing required field `{0}`")]
    MissingField(&'static str),
    /// A control-channel JSON field had an unexpected type or value.
    #[error("invalid field `{field}`: {reason}")]
    InvalidField {
        /// Name of the invalid JSON field.
        field: &'static str,
        /// Explanation of why the field value was rejected.
        reason: &'static str,
    },
    /// A control-channel JSON object carried an unrecognized `"type"` discriminator.
    #[error("unknown control message type `{0}`")]
    UnknownMessageType(String),
}

/// Configuration for [`VoiceAgentPipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceAgentConfig {
    /// Target mono PCM16 sample rate emitted to the AI backend (`16_000` Hz for Whisper /
    /// Gemini Live input, `24_000` Hz for OpenAI Realtime; `8_000` and `48_000` Hz are also
    /// supported).
    pub ai_sample_rate: u32,
    /// When `true`, detected user speech while outbound TTS audio is queued immediately
    /// flushes the outbound TTS queue and emits [`AgentAudioEvent::BargeIn`].
    pub barge_in_enabled: bool,
    /// Maximum RFC 6464 audio level in `dBov` (`0..=127`) treated as active speech (lower is
    /// louder; default [`DEFAULT_VAD_THRESHOLD_DBOV`], i.e., `-50 dBov`).
    pub vad_threshold_dbov: u8,
    /// Consecutive active-speech 20 ms frames required before emitting
    /// [`AgentAudioEvent::SpeechStart`] (minimum `1`; default [`DEFAULT_MIN_SPEECH_FRAMES`]).
    pub min_speech_frames: u32,
    /// Consecutive silent 20 ms frames required after active speech before emitting
    /// [`AgentAudioEvent::SpeechEnd`] (minimum `1`; default [`DEFAULT_SILENCE_HANGOVER_FRAMES`]).
    pub silence_hangover_frames: u32,
    /// Maximum buffered outbound TTS audio in milliseconds (default [`DEFAULT_MAX_TTS_QUEUE_MS`]).
    pub max_tts_queue_ms: u64,
    /// WebRTC RTP payload type for Opus (`0..=127`; default [`DEFAULT_OPUS_PAYLOAD_TYPE`]).
    pub opus_payload_type: u8,
    /// WebRTC RTP SSRC stamped on outbound audio packets (default [`DEFAULT_GATEWAY_SSRC`]).
    pub ssrc: u32,
    /// WebRTC RTP audio clock rate in Hz (must be `48_000`, i.e., [`SAMPLE_RATE`]).
    pub clock_rate: u32,
}

impl Default for VoiceAgentConfig {
    fn default() -> Self {
        Self {
            ai_sample_rate: 16_000,
            barge_in_enabled: true,
            vad_threshold_dbov: DEFAULT_VAD_THRESHOLD_DBOV,
            min_speech_frames: DEFAULT_MIN_SPEECH_FRAMES,
            silence_hangover_frames: DEFAULT_SILENCE_HANGOVER_FRAMES,
            max_tts_queue_ms: DEFAULT_MAX_TTS_QUEUE_MS,
            opus_payload_type: DEFAULT_OPUS_PAYLOAD_TYPE,
            ssrc: DEFAULT_GATEWAY_SSRC,
            clock_rate: SAMPLE_RATE,
        }
    }
}

impl VoiceAgentConfig {
    /// Returns a configuration preset targeting 16 kHz mono PCM16 input (Whisper, Deepgram,
    /// Gemini Live).
    #[must_use]
    pub fn wideband_16khz() -> Self {
        Self {
            ai_sample_rate: 16_000,
            ..Self::default()
        }
    }

    /// Returns a configuration preset targeting 24 kHz mono PCM16 input (OpenAI Realtime).
    #[must_use]
    pub fn superwideband_24khz() -> Self {
        Self {
            ai_sample_rate: 24_000,
            ..Self::default()
        }
    }

    fn validate(&self) -> Result<(), GatewayError> {
        if self.clock_rate != SAMPLE_RATE {
            return Err(GatewayError::InvalidConfig {
                field: "clock_rate",
                reason: "must be 48000 Hz",
            });
        }
        if !matches!(self.ai_sample_rate, 8_000 | 16_000 | 24_000 | 48_000) {
            return Err(GatewayError::InvalidSampleRate(self.ai_sample_rate));
        }
        if self.vad_threshold_dbov > 127 {
            return Err(GatewayError::InvalidConfig {
                field: "vad_threshold_dbov",
                reason: "must be in 0..=127",
            });
        }
        if self.min_speech_frames == 0 {
            return Err(GatewayError::InvalidConfig {
                field: "min_speech_frames",
                reason: "must be at least 1",
            });
        }
        if self.silence_hangover_frames == 0 {
            return Err(GatewayError::InvalidConfig {
                field: "silence_hangover_frames",
                reason: "must be at least 1",
            });
        }
        if self.max_tts_queue_ms < FRAME_DURATION_MS {
            return Err(GatewayError::InvalidConfig {
                field: "max_tts_queue_ms",
                reason: "must be at least 20 ms",
            });
        }
        if self.opus_payload_type > 127 {
            return Err(GatewayError::InvalidConfig {
                field: "opus_payload_type",
                reason: "RTP payload type must be in 0..=127",
            });
        }
        Ok(())
    }
}

/// Events emitted by [`VoiceAgentPipeline`] when processing inbound user audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentAudioEvent {
    /// User speech onset confirmed after [`VoiceAgentConfig::min_speech_frames`] consecutive
    /// active-speech frames.
    SpeechStart {
        /// Media-clock timestamp in milliseconds at the beginning of the utterance.
        timestamp_ms: u64,
    },
    /// A resampled mono PCM16 chunk belonging to an active user utterance.
    AudioChunk {
        /// Sample rate of `pcm` in Hz (equals [`VoiceAgentConfig::ai_sample_rate`]).
        sample_rate: u32,
        /// Mono signed 16-bit PCM samples.
        pcm: Vec<i16>,
        /// Media-clock timestamp in milliseconds for the start of this chunk.
        timestamp_ms: u64,
    },
    /// User speech ended after [`VoiceAgentConfig::silence_hangover_frames`] consecutive silent
    /// frames elapsed.
    SpeechEnd {
        /// Media-clock timestamp in milliseconds at the end of the utterance.
        timestamp_ms: u64,
        /// Total utterance duration in milliseconds (from `SpeechStart` through handover).
        duration_ms: u64,
    },
    /// User speech began while outbound TTS audio was queued; the outbound TTS queue has
    /// already been atomically flushed.
    BargeIn {
        /// Media-clock timestamp in milliseconds when barge-in triggered.
        timestamp_ms: u64,
        /// Duration of queued outbound TTS audio discarded in milliseconds.
        flushed_tts_ms: u64,
    },
}

/// Internal endpointing state of [`VoiceAgentPipeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointState {
    Idle,
    Active {
        start_timestamp_ms: u64,
        silence_frames: u32,
    },
}

/// Buffered pre-roll chunk collected while debouncing speech onset (`min_speech_frames > 1`).
struct PendingChunk {
    timestamp_ms: u64,
    pcm: Vec<i16>,
}

/// Sans-I/O bidirectional audio pipeline for a WebRTC Voice/Multimodal AI Agent Gateway.
///
/// Handles 48 kHz inbound user audio → VAD speech endpointing → resampled 16/24 kHz PCM16
/// events, atomic barge-in detection and TTS queue flushing, and outbound AI TTS PCM16 →
/// 48 kHz 20 ms WebRTC framing (with optional Opus RTP encode/decode under feature `opus`).
pub struct VoiceAgentPipeline {
    config: VoiceAgentConfig,
    vad: AudioLevelMeter,
    last_audio_level: Option<AudioLevelExtension>,
    endpoint_state: EndpointState,
    onset_buffer: Vec<PendingChunk>,
    inbound_resampler: Resampler,
    inbound_48k_buf: VecDeque<i16>,
    inbound_next_ts_ms: Option<u64>,
    inbound_f32_scratch: Vec<f32>,
    inbound_resampled_scratch: Vec<f32>,
    tts_resampler: Option<Resampler>,
    tts_f32_scratch: Vec<f32>,
    tts_resampled_scratch: Vec<f32>,
    tts_outbound_samples: VecDeque<i16>,
    outbound_seq: u16,
    outbound_rtp_ts: u32,
    #[cfg(feature = "opus")]
    opus_decoder: OpusDecoder,
    #[cfg(feature = "opus")]
    opus_encoder: OpusEncoder,
}

impl VoiceAgentPipeline {
    /// Creates a new sans-I/O [`VoiceAgentPipeline`] from `config`.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::InvalidConfig`] or [`GatewayError::InvalidSampleRate`] if any
    /// field in `config` is invalid, or [`GatewayError::Codec`] if Opus initialization fails
    /// when the `opus` feature is enabled.
    pub fn new(config: VoiceAgentConfig) -> Result<Self, GatewayError> {
        config.validate()?;
        #[cfg(feature = "opus")]
        let opus_decoder = OpusDecoder::new().map_err(|e| GatewayError::Codec(e.to_string()))?;
        #[cfg(feature = "opus")]
        let opus_encoder = OpusEncoder::new().map_err(|e| GatewayError::Codec(e.to_string()))?;

        let inbound_resampler = Resampler::new(config.clock_rate, config.ai_sample_rate);
        // Use hangover_frames = 0 on AudioLevelMeter so we control onset debouncing and
        // trailing silence hangover explicitly in EndpointState.
        let vad = AudioLevelMeter::new(config.vad_threshold_dbov, 0);

        Ok(Self {
            config,
            vad,
            last_audio_level: None,
            endpoint_state: EndpointState::Idle,
            onset_buffer: Vec::new(),
            inbound_resampler,
            inbound_48k_buf: VecDeque::with_capacity(FRAME_20MS * 2),
            inbound_next_ts_ms: None,
            inbound_f32_scratch: Vec::with_capacity(FRAME_20MS),
            inbound_resampled_scratch: Vec::with_capacity(FRAME_20MS),
            tts_resampler: None,
            tts_f32_scratch: Vec::new(),
            tts_resampled_scratch: Vec::new(),
            tts_outbound_samples: VecDeque::new(),
            outbound_seq: 0,
            outbound_rtp_ts: 0,
            #[cfg(feature = "opus")]
            opus_decoder,
            #[cfg(feature = "opus")]
            opus_encoder,
        })
    }

    /// Borrows the pipeline's [`VoiceAgentConfig`].
    #[must_use]
    pub fn config(&self) -> &VoiceAgentConfig {
        &self.config
    }

    /// Returns `true` if the VAD endpointing state machine is currently inside an active user
    /// speech segment.
    #[must_use]
    pub fn is_user_speaking(&self) -> bool {
        matches!(self.endpoint_state, EndpointState::Active { .. })
    }

    /// Returns the most recent RFC 6464 [`AudioLevelExtension`] measured on inbound audio.
    #[must_use]
    pub fn last_audio_level(&self) -> Option<AudioLevelExtension> {
        self.last_audio_level
    }

    /// Returns the number of 48 kHz mono outbound TTS samples currently queued.
    #[must_use]
    pub fn queued_tts_samples(&self) -> usize {
        self.tts_outbound_samples.len()
    }

    /// Returns the duration of queued outbound TTS audio in milliseconds.
    #[must_use]
    pub fn queued_tts_ms(&self) -> u64 {
        samples_to_ms(self.tts_outbound_samples.len(), self.config.clock_rate)
    }

    /// Returns `true` if any outbound TTS samples are currently queued.
    #[must_use]
    pub fn is_tts_queued(&self) -> bool {
        !self.tts_outbound_samples.is_empty()
    }

    /// Resets VAD state, resampler histories, inbound buffering, and the outbound TTS queue.
    pub fn reset(&mut self) {
        self.vad = AudioLevelMeter::new(self.config.vad_threshold_dbov, 0);
        self.last_audio_level = None;
        self.endpoint_state = EndpointState::Idle;
        self.onset_buffer.clear();
        self.inbound_resampler.reset();
        self.inbound_48k_buf.clear();
        self.inbound_next_ts_ms = None;
        let _ = self.interrupt_tts();
    }

    /// Feeds inbound 48 kHz mono signed 16-bit PCM samples starting at `timestamp_ms`.
    ///
    /// Samples are framed internally into 20 ms (`960`-sample) VAD windows. Any resulting
    /// [`AgentAudioEvent`]s (`BargeIn`, `SpeechStart`, `AudioChunk`, `SpeechEnd`) are returned
    /// in chronological order.
    pub fn push_inbound_pcm(
        &mut self,
        pcm_48khz: &[i16],
        timestamp_ms: u64,
    ) -> Vec<AgentAudioEvent> {
        if pcm_48khz.is_empty() {
            return Vec::new();
        }
        if self.inbound_48k_buf.is_empty() || self.inbound_next_ts_ms.is_none() {
            self.inbound_next_ts_ms = Some(timestamp_ms);
        }
        self.inbound_48k_buf.extend(pcm_48khz.iter().copied());

        let mut events = Vec::new();
        let mut frame = [0i16; FRAME_20MS];
        while self.inbound_48k_buf.len() >= FRAME_20MS {
            for slot in &mut frame {
                if let Some(sample) = self.inbound_48k_buf.pop_front() {
                    *slot = sample;
                }
            }
            let frame_ts = self.inbound_next_ts_ms.unwrap_or(timestamp_ms);
            self.inbound_next_ts_ms = Some(frame_ts.saturating_add(FRAME_DURATION_MS));
            self.process_inbound_20ms_frame(&frame, frame_ts, &mut events);
        }
        if self.inbound_48k_buf.is_empty() {
            self.inbound_next_ts_ms = None;
        }
        events
    }

    /// Feeds an inbound 48 kHz [`AudioFrame`] (mono or multi-channel, automatically downmixed
    /// to mono) starting at `timestamp_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::SampleRateMismatch`] if `frame.sample_rate != self.config.clock_rate`.
    pub fn push_inbound_frame(
        &mut self,
        frame: &AudioFrame,
        timestamp_ms: u64,
    ) -> Result<Vec<AgentAudioEvent>, GatewayError> {
        if frame.sample_rate != self.config.clock_rate {
            return Err(GatewayError::SampleRateMismatch {
                expected: self.config.clock_rate,
                actual: frame.sample_rate,
            });
        }
        let mut mono = Vec::with_capacity(frame.frames());
        frame.downmix_into(&mut mono);
        let pcm: Vec<i16> = mono.iter().map(|&s| f32_to_i16(s)).collect();
        Ok(self.push_inbound_pcm(&pcm, timestamp_ms))
    }

    /// Decodes an inbound Opus payload (48 kHz mono) and feeds it into the voice pipeline.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::Codec`] if Opus decoding fails.
    #[cfg(feature = "opus")]
    pub fn push_inbound_opus(
        &mut self,
        opus_payload: &[u8],
        timestamp_ms: u64,
    ) -> Result<Vec<AgentAudioEvent>, GatewayError> {
        let decoded = self
            .opus_decoder
            .decode(opus_payload)
            .map_err(|e| GatewayError::Codec(e.to_string()))?;
        let pcm: Vec<i16> = decoded.iter().map(|&s| f32_to_i16(s)).collect();
        Ok(self.push_inbound_pcm(&pcm, timestamp_ms))
    }

    /// Decodes an inbound WebRTC Opus [`rtci_rtp::Packet`] and feeds it into the voice
    /// pipeline.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::Codec`] if Opus decoding fails.
    #[cfg(feature = "opus")]
    pub fn push_inbound_rtp(
        &mut self,
        packet: &rtci_rtp::Packet,
        timestamp_ms: u64,
    ) -> Result<Vec<AgentAudioEvent>, GatewayError> {
        self.push_inbound_opus(&packet.payload, timestamp_ms)
    }

    fn process_inbound_20ms_frame(
        &mut self,
        frame_48k: &[i16; FRAME_20MS],
        timestamp_ms: u64,
        events: &mut Vec<AgentAudioEvent>,
    ) {
        self.inbound_f32_scratch.clear();
        self.inbound_f32_scratch
            .extend(frame_48k.iter().map(|&s| i16_to_f32(s)));

        let level_ext = self.vad.measure(&self.inbound_f32_scratch);
        self.last_audio_level = Some(level_ext);
        let is_speech = level_ext.voice;

        match self.endpoint_state {
            EndpointState::Idle => {
                if is_speech {
                    let resampled = self.resample_inbound_scratch();
                    self.onset_buffer.push(PendingChunk {
                        timestamp_ms,
                        pcm: resampled,
                    });
                    if self.onset_buffer.len() as u32 >= self.config.min_speech_frames {
                        let start_timestamp_ms = self.onset_buffer[0].timestamp_ms;
                        self.endpoint_state = EndpointState::Active {
                            start_timestamp_ms,
                            silence_frames: 0,
                        };
                        if self.config.barge_in_enabled && !self.tts_outbound_samples.is_empty() {
                            let flushed_tts_ms = self.interrupt_tts();
                            events.push(AgentAudioEvent::BargeIn {
                                timestamp_ms,
                                flushed_tts_ms,
                            });
                        }
                        events.push(AgentAudioEvent::SpeechStart {
                            timestamp_ms: start_timestamp_ms,
                        });
                        let ai_rate = self.config.ai_sample_rate;
                        for chunk in self.onset_buffer.drain(..) {
                            events.push(AgentAudioEvent::AudioChunk {
                                sample_rate: ai_rate,
                                pcm: chunk.pcm,
                                timestamp_ms: chunk.timestamp_ms,
                            });
                        }
                    }
                } else if !self.onset_buffer.is_empty() {
                    // False onset (transient click shorter than min_speech_frames).
                    self.onset_buffer.clear();
                    self.inbound_resampler.reset();
                }
            }
            EndpointState::Active {
                start_timestamp_ms,
                mut silence_frames,
            } => {
                let resampled = self.resample_inbound_scratch();
                events.push(AgentAudioEvent::AudioChunk {
                    sample_rate: self.config.ai_sample_rate,
                    pcm: resampled,
                    timestamp_ms,
                });
                if is_speech {
                    self.endpoint_state = EndpointState::Active {
                        start_timestamp_ms,
                        silence_frames: 0,
                    };
                } else {
                    silence_frames += 1;
                    if silence_frames >= self.config.silence_hangover_frames {
                        let end_ts = timestamp_ms.saturating_add(FRAME_DURATION_MS);
                        let duration_ms = end_ts.saturating_sub(start_timestamp_ms);
                        events.push(AgentAudioEvent::SpeechEnd {
                            timestamp_ms: end_ts,
                            duration_ms,
                        });
                        self.endpoint_state = EndpointState::Idle;
                        self.inbound_resampler.reset();
                    } else {
                        self.endpoint_state = EndpointState::Active {
                            start_timestamp_ms,
                            silence_frames,
                        };
                    }
                }
            }
        }
    }

    fn resample_inbound_scratch(&mut self) -> Vec<i16> {
        self.inbound_resampled_scratch.clear();
        self.inbound_resampler.process(
            &self.inbound_f32_scratch,
            &mut self.inbound_resampled_scratch,
        );
        self.inbound_resampled_scratch
            .iter()
            .map(|&s| f32_to_i16(s))
            .collect()
    }

    /// Queues outbound AI TTS mono signed 16-bit PCM audio at `sample_rate` Hz (e.g., `16_000`,
    /// `24_000`, or `48_000` Hz), resampling to 48 kHz for 20 ms WebRTC playout.
    ///
    /// # Errors
    ///
    /// - [`GatewayError::InvalidSampleRate`] if `sample_rate == 0`.
    /// - [`GatewayError::TtsQueueFull`] if accepting `pcm` would exceed
    ///   [`VoiceAgentConfig::max_tts_queue_ms`].
    pub fn push_tts_pcm(&mut self, sample_rate: u32, pcm: &[i16]) -> Result<(), GatewayError> {
        if sample_rate == 0 {
            return Err(GatewayError::InvalidSampleRate(0));
        }
        if pcm.is_empty() {
            return Ok(());
        }

        let target_rate = self.config.clock_rate;
        let estimated_out_samples = ((pcm.len() as u128 * u128::from(target_rate))
            .div_ceil(u128::from(sample_rate))) as usize;
        let prospective_samples = self
            .tts_outbound_samples
            .len()
            .saturating_add(estimated_out_samples);
        let prospective_ms = samples_to_ms(prospective_samples, target_rate);
        if prospective_ms > self.config.max_tts_queue_ms {
            return Err(GatewayError::TtsQueueFull {
                queued_ms: prospective_ms,
                max_ms: self.config.max_tts_queue_ms,
            });
        }

        let needs_new_resampler = self
            .tts_resampler
            .as_ref()
            .is_none_or(|r| r.from_rate() != sample_rate || r.to_rate() != target_rate);
        if needs_new_resampler {
            self.tts_resampler = Some(Resampler::new(sample_rate, target_rate));
        }

        self.tts_f32_scratch.clear();
        self.tts_f32_scratch
            .extend(pcm.iter().map(|&s| i16_to_f32(s)));
        self.tts_resampled_scratch.clear();
        if let Some(resampler) = self.tts_resampler.as_mut() {
            resampler.process(&self.tts_f32_scratch, &mut self.tts_resampled_scratch);
        }
        self.tts_outbound_samples
            .extend(self.tts_resampled_scratch.iter().map(|&s| f32_to_i16(s)));
        Ok(())
    }

    /// Polls the next complete 20 ms (`960`-sample) 48 kHz mono PCM16 outbound TTS frame.
    ///
    /// Returns `None` when fewer than [`FRAME_20MS`] samples are queued.
    pub fn poll_outbound_frame(&mut self) -> Option<Vec<i16>> {
        if self.tts_outbound_samples.len() < FRAME_20MS {
            return None;
        }
        let mut frame = Vec::with_capacity(FRAME_20MS);
        for _ in 0..FRAME_20MS {
            if let Some(s) = self.tts_outbound_samples.pop_front() {
                frame.push(s);
            }
        }
        Some(frame)
    }

    /// Polls the next 20 ms outbound frame as a 48 kHz mono [`AudioFrame`].
    pub fn poll_outbound_audio_frame(&mut self) -> Option<AudioFrame> {
        let pcm = self.poll_outbound_frame()?;
        Some(AudioFrame::from_i16_mono(self.config.clock_rate, &pcm))
    }

    /// Pads any trailing partial (`< 20 ms`) outbound TTS samples with silence to a full
    /// [`FRAME_20MS`] frame so the end of a TTS utterance can be flushed cleanly.
    ///
    /// Does nothing if the outbound queue is empty or already holds a full multiple of
    /// [`FRAME_20MS`] samples.
    pub fn flush_tts_tail(&mut self) {
        let rem = self.tts_outbound_samples.len() % FRAME_20MS;
        if rem != 0 {
            let pad = FRAME_20MS - rem;
            self.tts_outbound_samples
                .extend(std::iter::repeat_n(0i16, pad));
        }
    }

    /// Polls the next 20 ms outbound TTS frame encoded as a mono 48 kHz Opus packet.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::Codec`] if Opus encoding fails.
    #[cfg(feature = "opus")]
    pub fn poll_outbound_opus(&mut self) -> Result<Option<Vec<u8>>, GatewayError> {
        let Some(pcm) = self.poll_outbound_frame() else {
            return Ok(None);
        };
        let f32_frame: Vec<f32> = pcm.iter().map(|&s| i16_to_f32(s)).collect();
        let encoded = self
            .opus_encoder
            .encode(&f32_frame)
            .map_err(|e| GatewayError::Codec(e.to_string()))?;
        Ok(Some(encoded.to_vec()))
    }

    /// Polls the next 20 ms outbound TTS frame encoded as an Opus [`rtci_rtp::Packet`] with
    /// configured payload type, SSRC, and monotonically advancing sequence number and 48 kHz RTP
    /// timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::Codec`] if Opus encoding fails.
    #[cfg(feature = "opus")]
    pub fn poll_outbound_rtp(&mut self) -> Result<Option<rtci_rtp::Packet>, GatewayError> {
        let Some(payload) = self.poll_outbound_opus()? else {
            return Ok(None);
        };
        Ok(Some(self.wrap_outbound_rtp(payload)))
    }

    /// Wraps an already-encoded 20 ms audio payload into an [`rtci_rtp::Packet`] using the
    /// pipeline's configured payload type, SSRC, sequence number, and 48 kHz RTP timestamp.
    pub fn wrap_outbound_rtp(&mut self, payload: Vec<u8>) -> rtci_rtp::Packet {
        let header = rtci_rtp::header::Header {
            version: 2,
            payload_type: self.config.opus_payload_type,
            sequence_number: self.outbound_seq,
            timestamp: self.outbound_rtp_ts,
            ssrc: self.config.ssrc,
            ..Default::default()
        };
        self.outbound_seq = self.outbound_seq.wrapping_add(1);
        self.outbound_rtp_ts = self.outbound_rtp_ts.wrapping_add(FRAME_20MS as u32);
        rtci_rtp::Packet {
            header,
            payload: payload.into(),
        }
    }

    /// Atomically flushes all queued outbound TTS audio and resets the outbound resampler state,
    /// returning the duration of discarded audio in milliseconds.
    pub fn interrupt_tts(&mut self) -> u64 {
        let flushed_ms = self.queued_tts_ms();
        self.tts_outbound_samples.clear();
        if let Some(resampler) = self.tts_resampler.as_mut() {
            resampler.reset();
        }
        flushed_ms
    }
}

/// Speaker role for [`AgentControlMessage::Transcript`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptRole {
    /// Human caller / user.
    User,
    /// AI assistant / agent.
    Assistant,
    /// System event or prompt notice.
    System,
}

impl TranscriptRole {
    /// Canonical lowercase JSON string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::System => "system",
        }
    }

    /// Parses a [`TranscriptRole`] from its JSON string representation.
    fn parse(value: &str) -> Result<Self, GatewayError> {
        match value {
            "user" => Ok(Self::User),
            "assistant" => Ok(Self::Assistant),
            "system" => Ok(Self::System),
            _ => Err(GatewayError::InvalidField {
                field: "role",
                reason: "expected \"user\", \"assistant\", or \"system\"",
            }),
        }
    }
}

/// High-level conversational turn state for [`AgentControlMessage::AgentState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTurnState {
    /// Listening for or receiving user speech.
    Listening,
    /// Running model inference or executing tools.
    Thinking,
    /// Streaming synthesized TTS speech to the user.
    Speaking,
}

impl AgentTurnState {
    /// Canonical lowercase JSON string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listening => "listening",
            Self::Thinking => "thinking",
            Self::Speaking => "speaking",
        }
    }

    /// Parses an [`AgentTurnState`] from its JSON string representation.
    fn parse(value: &str) -> Result<Self, GatewayError> {
        match value {
            "listening" => Ok(Self::Listening),
            "thinking" => Ok(Self::Thinking),
            "speaking" => Ok(Self::Speaking),
            _ => Err(GatewayError::InvalidField {
                field: "state",
                reason: "expected \"listening\", \"thinking\", or \"speaking\"",
            }),
        }
    }
}

/// Multimodal control-plane message exchanged over a WebRTC DataChannel as JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentControlMessage {
    /// Interim or final speech transcript for a participant.
    Transcript {
        /// Speaker role (`user`, `assistant`, or `system`).
        role: TranscriptRole,
        /// Transcribed text content.
        text: String,
        /// `true` if this segment is finalized; `false` for streaming partial hypotheses.
        is_final: bool,
        /// Media-clock timestamp in milliseconds.
        timestamp_ms: u64,
    },
    /// Notification that user speech interrupted outbound assistant playback.
    BargeIn {
        /// Media-clock timestamp in milliseconds when barge-in occurred.
        timestamp_ms: u64,
    },
    /// Tool/function invocation requested by the AI agent.
    ToolCall {
        /// Unique correlation identifier matched by [`Self::ToolResult::id`].
        id: String,
        /// Tool or function name.
        name: String,
        /// JSON-encoded argument payload (e.g., `"{\"city\":\"Austin\"}"`).
        arguments_json: String,
    },
    /// Result of executing a [`Self::ToolCall`].
    ToolResult {
        /// Correlation identifier matching the originating [`Self::ToolCall::id`].
        id: String,
        /// JSON-encoded tool output payload.
        output_json: String,
        /// `true` if the tool call failed and `output_json` describes the error.
        is_error: bool,
    },
    /// Conversational turn-state transition emitted by the gateway.
    AgentState {
        /// Current agent turn state.
        state: AgentTurnState,
    },
}

impl AgentControlMessage {
    /// Serializes this control message to compact RFC 8259 JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push('{');
        match self {
            Self::Transcript {
                role,
                text,
                is_final,
                timestamp_ms,
            } => {
                out.push_str("\"type\":\"transcript\",\"role\":\"");
                out.push_str(role.as_str());
                out.push_str("\",\"text\":");
                write_json_string(text, &mut out);
                out.push_str(",\"is_final\":");
                out.push_str(if *is_final { "true" } else { "false" });
                out.push_str(",\"timestamp_ms\":");
                out.push_str(&timestamp_ms.to_string());
            }
            Self::BargeIn { timestamp_ms } => {
                out.push_str("\"type\":\"barge_in\",\"timestamp_ms\":");
                out.push_str(&timestamp_ms.to_string());
            }
            Self::ToolCall {
                id,
                name,
                arguments_json,
            } => {
                out.push_str("\"type\":\"tool_call\",\"id\":");
                write_json_string(id, &mut out);
                out.push_str(",\"name\":");
                write_json_string(name, &mut out);
                out.push_str(",\"arguments_json\":");
                write_json_string(arguments_json, &mut out);
            }
            Self::ToolResult {
                id,
                output_json,
                is_error,
            } => {
                out.push_str("\"type\":\"tool_result\",\"id\":");
                write_json_string(id, &mut out);
                out.push_str(",\"output_json\":");
                write_json_string(output_json, &mut out);
                out.push_str(",\"is_error\":");
                out.push_str(if *is_error { "true" } else { "false" });
            }
            Self::AgentState { state } => {
                out.push_str("\"type\":\"agent_state\",\"state\":\"");
                out.push_str(state.as_str());
                out.push('"');
            }
        }
        out.push('}');
        out
    }

    /// Serializes this control message to UTF-8 JSON bytes suitable for a WebRTC DataChannel.
    #[must_use]
    pub fn to_json_bytes(&self) -> Vec<u8> {
        self.to_json().into_bytes()
    }

    /// Parses an [`AgentControlMessage`] from a UTF-8 JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::MalformedJson`], [`GatewayError::MissingField`],
    /// [`GatewayError::InvalidField`], or [`GatewayError::UnknownMessageType`] on invalid input.
    pub fn from_json(input: &str) -> Result<Self, GatewayError> {
        let mut parser = JsonParser::new(input);
        let root = parser.parse_value(0)?;
        parser.skip_whitespace();
        if !parser.is_eof() {
            return Err(GatewayError::MalformedJson {
                position: parser.pos,
                reason: "trailing characters after JSON value",
            });
        }
        let JsonValue::Object(entries) = root else {
            return Err(GatewayError::MalformedJson {
                position: 0,
                reason: "expected top-level JSON object",
            });
        };

        let msg_type = required_string(&entries, "type")?;
        match msg_type.as_str() {
            "transcript" => {
                let role_str = required_string(&entries, "role")?;
                let role = TranscriptRole::parse(&role_str)?;
                let text = required_string(&entries, "text")?;
                let is_final = required_bool(&entries, "is_final")?;
                let timestamp_ms = required_u64(&entries, "timestamp_ms")?;
                Ok(Self::Transcript {
                    role,
                    text,
                    is_final,
                    timestamp_ms,
                })
            }
            "barge_in" => {
                let timestamp_ms = required_u64(&entries, "timestamp_ms")?;
                Ok(Self::BargeIn { timestamp_ms })
            }
            "tool_call" => {
                let id = required_string(&entries, "id")?;
                let name = required_string(&entries, "name")?;
                let arguments_json = required_string(&entries, "arguments_json")?;
                Ok(Self::ToolCall {
                    id,
                    name,
                    arguments_json,
                })
            }
            "tool_result" => {
                let id = required_string(&entries, "id")?;
                let output_json = required_string(&entries, "output_json")?;
                let is_error = required_bool(&entries, "is_error")?;
                Ok(Self::ToolResult {
                    id,
                    output_json,
                    is_error,
                })
            }
            "agent_state" => {
                let state_str = required_string(&entries, "state")?;
                let state = AgentTurnState::parse(&state_str)?;
                Ok(Self::AgentState { state })
            }
            other => Err(GatewayError::UnknownMessageType(other.to_owned())),
        }
    }

    /// Parses an [`AgentControlMessage`] from UTF-8 JSON bytes received on a WebRTC DataChannel.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::InvalidUtf8`] if `input` is not valid UTF-8, or any parsing error
    /// returned by [`Self::from_json`].
    pub fn from_json_bytes(input: &[u8]) -> Result<Self, GatewayError> {
        let s = std::str::from_utf8(input)?;
        Self::from_json(s)
    }
}

#[inline]
fn i16_to_f32(sample: i16) -> f32 {
    f32::from(sample) / 32_768.0
}

#[inline]
fn f32_to_i16(sample: f32) -> i16 {
    (sample.clamp(-1.0, 1.0) * 32_767.0).round() as i16
}

#[inline]
fn samples_to_ms(samples: usize, sample_rate: u32) -> u64 {
    ((samples as u128 * 1_000) / u128::from(sample_rate.max(1))) as u64
}

fn write_json_string(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let hex = b"0123456789abcdef";
                let code = c as usize;
                out.push_str("\\u00");
                out.push(hex[(code >> 4) & 0xF] as char);
                out.push(hex[code & 0xF] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Minimal RFC 8259 JSON parser (zero external dependencies)
// ---------------------------------------------------------------------------

enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    OtherNumber,
    String(String),
    Array,
    Object(Vec<(String, JsonValue)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn err(&self, reason: &'static str) -> GatewayError {
        GatewayError::MalformedJson {
            position: self.pos,
            reason,
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, GatewayError> {
        if depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(self.err("unexpected token")),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], value: JsonValue) -> Result<JsonValue, GatewayError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, GatewayError> {
        self.pos += 1; // '{'
        self.skip_whitespace();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in object"));
            }
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, GatewayError> {
        self.pos += 1; // '['
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array);
        }
        loop {
            let _ = self.parse_value(depth + 1)?;
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array);
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, GatewayError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed by `\u` + low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err("unpaired high UTF-16 surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid low UTF-16 surrogate"));
                                }
                                let scalar = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| self.err("invalid Unicode scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unpaired low UTF-16 surrogate"));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid Unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid escape sequence")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in string")),
                _ => {
                    // Safe because `self.bytes` came from `&str` and `self.pos` is on a char
                    // boundary whenever we are outside ASCII escapes.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 boundary"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unterminated string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, GatewayError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
        let mut val = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err("invalid hex digit in \\uXXXX escape")),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, GatewayError> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if !negative && !is_float {
            let digits = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| self.err("invalid number UTF-8"))?;
            if let Ok(n) = digits.parse::<u64>() {
                return Ok(JsonValue::Uint(n));
            }
        }
        Ok(JsonValue::OtherNumber)
    }
}

fn find_field<'a>(entries: &'a [(String, JsonValue)], name: &str) -> Option<&'a JsonValue> {
    entries
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

fn required_string(
    entries: &[(String, JsonValue)],
    name: &'static str,
) -> Result<String, GatewayError> {
    match find_field(entries, name) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(GatewayError::InvalidField {
            field: name,
            reason: "expected JSON string",
        }),
        None => Err(GatewayError::MissingField(name)),
    }
}

fn required_bool(
    entries: &[(String, JsonValue)],
    name: &'static str,
) -> Result<bool, GatewayError> {
    match find_field(entries, name) {
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(GatewayError::InvalidField {
            field: name,
            reason: "expected JSON boolean",
        }),
        None => Err(GatewayError::MissingField(name)),
    }
}

fn required_u64(entries: &[(String, JsonValue)], name: &'static str) -> Result<u64, GatewayError> {
    match find_field(entries, name) {
        Some(JsonValue::Uint(n)) => Ok(*n),
        Some(_) => Err(GatewayError::InvalidField {
            field: name,
            reason: "expected non-negative integer",
        }),
        None => Err(GatewayError::MissingField(name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generates a mono PCM16 sine wave of `frames` samples at `sample_rate` Hz.
    fn sine_pcm16(sample_rate: u32, freq_hz: f64, amplitude: f64, frames: usize) -> Vec<i16> {
        (0..frames)
            .map(|i| {
                let phase = std::f64::consts::TAU * freq_hz * (i as f64) / f64::from(sample_rate);
                (phase.sin() * amplitude * 32_767.0).round() as i16
            })
            .collect()
    }

    fn silence_pcm16(frames: usize) -> Vec<i16> {
        vec![0i16; frames]
    }

    /// Computes normalized Goertzel tone power and total mean-square power on PCM16 samples.
    fn tone_snr_db(pcm: &[i16], sample_rate: u32, freq_hz: f64) -> (f64, f64) {
        let n = pcm.len() as f64;
        let coeff = 2.0 * (std::f64::consts::TAU * freq_hz / f64::from(sample_rate)).cos();
        let (mut s1, mut s2) = (0.0f64, 0.0f64);
        let mut total_sq = 0.0f64;
        for &sample in pcm {
            let v = f64::from(sample) / 32_768.0;
            total_sq += v * v;
            let s0 = v + coeff * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        let tone_power = 2.0 * (s1 * s1 + s2 * s2 - coeff * s1 * s2) / (n * n);
        let total_power = total_sq / n;
        let noise = (total_power - tone_power).max(1e-12);
        let snr_db = 10.0 * (tone_power / noise).log10();
        (tone_power, snr_db)
    }

    #[test]
    fn endpointing_48khz_to_16khz_and_24khz() {
        for (ai_rate, expected_chunk_len) in [(16_000u32, 320usize), (24_000u32, 480usize)] {
            let config = VoiceAgentConfig {
                ai_sample_rate: ai_rate,
                min_speech_frames: 2,
                silence_hangover_frames: 3,
                ..VoiceAgentConfig::default()
            };
            let mut pipeline = VoiceAgentPipeline::new(config).expect("valid config");
            // Continuous-phase 500 Hz speech signal across 20 frames (400 ms; 10 cycles/frame).
            let continuous_speech = sine_pcm16(SAMPLE_RATE, 500.0, 0.4, 20 * FRAME_20MS);
            let (speech_frames, remainder) = continuous_speech.as_chunks::<FRAME_20MS>();
            assert!(remainder.is_empty());
            let mut speech_chunks = speech_frames.iter();
            let silent_frame = silence_pcm16(FRAME_20MS);

            // Leading silence emits nothing.
            for idx in 0..3u64 {
                let events = pipeline.push_inbound_pcm(&silent_frame, idx * 20);
                assert!(events.is_empty(), "leading silence emitted events");
                assert!(!pipeline.is_user_speaking());
            }

            // Frame 3 (60 ms): first speech frame is buffered during onset debounce.
            let events = pipeline.push_inbound_pcm(speech_chunks.next().unwrap(), 60);
            assert!(events.is_empty(), "single frame should await debounce");
            assert!(!pipeline.is_user_speaking());

            // Frame 4 (80 ms): second consecutive speech frame confirms SpeechStart + 2 chunks.
            let events = pipeline.push_inbound_pcm(speech_chunks.next().unwrap(), 80);
            assert!(pipeline.is_user_speaking());
            assert_eq!(events.len(), 3);
            assert_eq!(events[0], AgentAudioEvent::SpeechStart { timestamp_ms: 60 });
            let mut collected_pcm = Vec::new();
            for (ev, expected_ts) in [(&events[1], 60u64), (&events[2], 80u64)] {
                match ev {
                    AgentAudioEvent::AudioChunk {
                        sample_rate,
                        pcm,
                        timestamp_ms,
                    } => {
                        assert_eq!(*sample_rate, ai_rate);
                        assert_eq!(pcm.len(), expected_chunk_len);
                        assert_eq!(*timestamp_ms, expected_ts);
                        collected_pcm.extend_from_slice(pcm);
                    }
                    other => panic!("expected AudioChunk, got {other:?}"),
                }
            }

            // Continue active speech for 18 more frames (total 20 speech frames = 400 ms).
            for idx in 5..23u64 {
                let events = pipeline.push_inbound_pcm(speech_chunks.next().unwrap(), idx * 20);
                assert_eq!(events.len(), 1);
                match &events[0] {
                    AgentAudioEvent::AudioChunk {
                        sample_rate,
                        pcm,
                        timestamp_ms,
                    } => {
                        assert_eq!(*sample_rate, ai_rate);
                        assert_eq!(pcm.len(), expected_chunk_len);
                        assert_eq!(*timestamp_ms, idx * 20);
                        collected_pcm.extend_from_slice(pcm);
                    }
                    other => panic!("expected AudioChunk, got {other:?}"),
                }
            }

            // Verify resampled speech preserves the 500 Hz tone cleanly.
            let settled = &collected_pcm[expected_chunk_len * 2..];
            let (power, snr_db) = tone_snr_db(settled, ai_rate, 500.0);
            assert!(
                power > 0.05,
                "expected preserved 500 Hz tone power at {ai_rate} Hz, got {power}"
            );
            assert!(
                snr_db > 40.0,
                "expected >40 dB SNR at {ai_rate} Hz, got {snr_db:.1} dB"
            );

            // Hangover silence: 2 frames stay active, 3rd emits AudioChunk + SpeechEnd.
            for (offset, idx) in (23..25u64).enumerate() {
                let events = pipeline.push_inbound_pcm(&silent_frame, idx * 20);
                assert_eq!(events.len(), 1, "hangover frame {offset}");
                assert!(matches!(events[0], AgentAudioEvent::AudioChunk { .. }));
                assert!(pipeline.is_user_speaking());
            }
            let end_events = pipeline.push_inbound_pcm(&silent_frame, 25 * 20);
            assert_eq!(end_events.len(), 2);
            assert!(matches!(end_events[0], AgentAudioEvent::AudioChunk { .. }));
            assert_eq!(
                end_events[1],
                AgentAudioEvent::SpeechEnd {
                    timestamp_ms: 520,
                    duration_ms: 460,
                }
            );
            assert!(!pipeline.is_user_speaking());
        }
    }

    #[test]
    fn single_frame_click_is_debounced_without_speech_start() {
        let config = VoiceAgentConfig {
            min_speech_frames: 2,
            ..VoiceAgentConfig::default()
        };
        let mut pipeline = VoiceAgentPipeline::new(config).unwrap();
        let click = sine_pcm16(SAMPLE_RATE, 1_000.0, 0.5, FRAME_20MS);
        let silence = silence_pcm16(FRAME_20MS);

        assert!(pipeline.push_inbound_pcm(&click, 0).is_empty());
        assert!(pipeline.push_inbound_pcm(&silence, 20).is_empty());
        assert!(!pipeline.is_user_speaking());
    }

    #[test]
    fn barge_in_immediately_flushes_tts_queue_with_zero_stale_frames() {
        // Test immediate 1-frame (20 ms) barge-in latency.
        let config = VoiceAgentConfig {
            ai_sample_rate: 24_000,
            barge_in_enabled: true,
            min_speech_frames: 1,
            silence_hangover_frames: 2,
            ..VoiceAgentConfig::default()
        };
        let mut pipeline = VoiceAgentPipeline::new(config).unwrap();

        // Queue 300 ms of 24 kHz TTS audio (7,200 samples -> 14,400 samples @ 48 kHz = 15 frames).
        let tts = sine_pcm16(24_000, 660.0, 0.35, 7_200);
        pipeline.push_tts_pcm(24_000, &tts).unwrap();
        assert_eq!(pipeline.queued_tts_ms(), 300);

        // Play out 2 frames (40 ms), leaving 260 ms queued.
        assert!(pipeline.poll_outbound_frame().is_some());
        assert!(pipeline.poll_outbound_frame().is_some());
        assert_eq!(pipeline.queued_tts_ms(), 260);

        // User starts speaking on the very next 20 ms frame -> immediate BargeIn + atomic flush!
        let user_speech = sine_pcm16(SAMPLE_RATE, 350.0, 0.45, FRAME_20MS);
        let events = pipeline.push_inbound_pcm(&user_speech, 1_000);
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0],
            AgentAudioEvent::BargeIn {
                timestamp_ms: 1_000,
                flushed_tts_ms: 260,
            }
        );
        assert_eq!(
            events[1],
            AgentAudioEvent::SpeechStart {
                timestamp_ms: 1_000
            }
        );
        assert!(matches!(
            events[2],
            AgentAudioEvent::AudioChunk {
                sample_rate: 24_000,
                timestamp_ms: 1_000,
                ..
            }
        ));

        // Zero stale TTS frames may be emitted after barge-in!
        assert_eq!(pipeline.queued_tts_samples(), 0);
        assert_eq!(pipeline.queued_tts_ms(), 0);
        assert!(!pipeline.is_tts_queued());
        assert!(pipeline.poll_outbound_frame().is_none());
        assert!(pipeline.poll_outbound_audio_frame().is_none());
    }

    #[test]
    fn barge_in_disabled_preserves_outbound_tts_queue() {
        let config = VoiceAgentConfig {
            barge_in_enabled: false,
            min_speech_frames: 1,
            ..VoiceAgentConfig::default()
        };
        let mut pipeline = VoiceAgentPipeline::new(config).unwrap();
        let tts = sine_pcm16(16_000, 500.0, 0.3, 1_600); // 100 ms
        pipeline.push_tts_pcm(16_000, &tts).unwrap();
        assert_eq!(pipeline.queued_tts_ms(), 100);

        let user_speech = sine_pcm16(SAMPLE_RATE, 440.0, 0.4, FRAME_20MS);
        let events = pipeline.push_inbound_pcm(&user_speech, 200);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AgentAudioEvent::BargeIn { .. })),
            "BargeIn must not fire when barge_in_enabled is false"
        );
        assert_eq!(pipeline.queued_tts_ms(), 100);
        assert!(pipeline.poll_outbound_frame().is_some());
    }

    #[test]
    fn tts_24khz_and_16khz_to_48khz_20ms_framing_round_trip() {
        for tts_rate in [16_000u32, 24_000u32, 48_000u32] {
            let mut pipeline = VoiceAgentPipeline::new(VoiceAgentConfig::default()).unwrap();
            // 500 ms of 500 Hz tone at `tts_rate` Hz -> 25 exact 20 ms frames @ 48 kHz.
            let samples = (tts_rate / 2) as usize;
            let tone = sine_pcm16(tts_rate, 500.0, 0.35, samples);
            pipeline.push_tts_pcm(tts_rate, &tone).unwrap();
            assert_eq!(pipeline.queued_tts_ms(), 500);

            let mut out_48k = Vec::new();
            let mut frame_count = 0usize;
            while let Some(frame) = pipeline.poll_outbound_frame() {
                assert_eq!(frame.len(), FRAME_20MS);
                out_48k.extend_from_slice(&frame);
                frame_count += 1;
            }
            assert_eq!(frame_count, 25, "rate {tts_rate} Hz");
            assert_eq!(out_48k.len(), 25 * FRAME_20MS);
            assert_eq!(pipeline.queued_tts_samples(), 0);

            // Verify 500 Hz tone survives upsampling cleanly.
            let settled = &out_48k[FRAME_20MS * 3..];
            let (power, snr_db) = tone_snr_db(settled, SAMPLE_RATE, 500.0);
            assert!(power > 0.04, "rate {tts_rate} Hz power={power}");
            assert!(
                snr_db > 45.0,
                "rate {tts_rate} Hz expected >45 dB SNR, got {snr_db:.1} dB"
            );
        }
    }

    #[test]
    fn tts_queue_capacity_and_manual_interrupt() {
        let config = VoiceAgentConfig {
            max_tts_queue_ms: 100,
            ..VoiceAgentConfig::default()
        };
        let mut pipeline = VoiceAgentPipeline::new(config).unwrap();
        let chunk_60ms = sine_pcm16(16_000, 440.0, 0.2, 960);
        pipeline.push_tts_pcm(16_000, &chunk_60ms).unwrap();
        assert_eq!(pipeline.queued_tts_ms(), 60);

        let err = pipeline.push_tts_pcm(16_000, &chunk_60ms).unwrap_err();
        assert!(matches!(
            err,
            GatewayError::TtsQueueFull {
                queued_ms: 120,
                max_ms: 100
            }
        ));

        let flushed = pipeline.interrupt_tts();
        assert_eq!(flushed, 60);
        assert_eq!(pipeline.queued_tts_samples(), 0);
        assert!(pipeline.poll_outbound_frame().is_none());
    }

    #[test]
    fn control_message_json_round_trip_all_variants() {
        let messages = vec![
            AgentControlMessage::Transcript {
                role: TranscriptRole::User,
                text: "Hello \"agent\"!\nLine 2 \\ \t café 🎙️".to_owned(),
                is_final: true,
                timestamp_ms: 1_234,
            },
            AgentControlMessage::Transcript {
                role: TranscriptRole::Assistant,
                text: "Checking the weather...".to_owned(),
                is_final: false,
                timestamp_ms: 1_500,
            },
            AgentControlMessage::Transcript {
                role: TranscriptRole::System,
                text: "Session started".to_owned(),
                is_final: true,
                timestamp_ms: 0,
            },
            AgentControlMessage::BargeIn {
                timestamp_ms: 9_876_543_210,
            },
            AgentControlMessage::ToolCall {
                id: "call_abc_123".to_owned(),
                name: "get_weather".to_owned(),
                arguments_json: "{\"city\":\"Austin\",\"units\":\"metric\"}".to_owned(),
            },
            AgentControlMessage::ToolResult {
                id: "call_abc_123".to_owned(),
                output_json: "{\"temp_c\":24,\"sky\":\"clear\"}".to_owned(),
                is_error: false,
            },
            AgentControlMessage::ToolResult {
                id: "call_err".to_owned(),
                output_json: "{\"error\":\"timeout\"}".to_owned(),
                is_error: true,
            },
            AgentControlMessage::AgentState {
                state: AgentTurnState::Listening,
            },
            AgentControlMessage::AgentState {
                state: AgentTurnState::Thinking,
            },
            AgentControlMessage::AgentState {
                state: AgentTurnState::Speaking,
            },
        ];

        for msg in messages {
            let json = msg.to_json();
            let decoded = AgentControlMessage::from_json(&json)
                .unwrap_or_else(|e| panic!("failed to decode {json}: {e}"));
            assert_eq!(decoded, msg);

            let bytes = msg.to_json_bytes();
            let decoded_bytes = AgentControlMessage::from_json_bytes(&bytes).unwrap();
            assert_eq!(decoded_bytes, msg);
        }
    }

    #[test]
    fn control_message_handles_unicode_escapes_and_whitespace() {
        let raw = r#"
        {
            "timestamp_ms" : 42,
            "text" : "Hi \u0041 \uD83D\uDE00",
            "is_final" : true,
            "role" : "user",
            "type" : "transcript",
            "ignored_extra" : [1, 2, {"nested": true}]
        }
        "#;
        let msg = AgentControlMessage::from_json(raw).unwrap();
        assert_eq!(
            msg,
            AgentControlMessage::Transcript {
                role: TranscriptRole::User,
                text: "Hi A 😀".to_owned(),
                is_final: true,
                timestamp_ms: 42,
            }
        );
    }

    #[test]
    fn control_message_rejects_malformed_inputs() {
        assert!(matches!(
            AgentControlMessage::from_json(""),
            Err(GatewayError::MalformedJson { .. })
        ));
        assert!(matches!(
            AgentControlMessage::from_json("[]"),
            Err(GatewayError::MalformedJson { .. })
        ));
        assert!(matches!(
            AgentControlMessage::from_json("{\"type\":\"barge_in\",\"timestamp_ms\":1} trailing"),
            Err(GatewayError::MalformedJson { .. })
        ));
        assert!(matches!(
            AgentControlMessage::from_json("{\"type\":\"unknown_kind\"}"),
            Err(GatewayError::UnknownMessageType(ref t)) if t == "unknown_kind"
        ));
        assert!(matches!(
            AgentControlMessage::from_json("{\"type\":\"barge_in\"}"),
            Err(GatewayError::MissingField("timestamp_ms"))
        ));
        assert!(matches!(
            AgentControlMessage::from_json("{\"type\":\"barge_in\",\"timestamp_ms\":-5}"),
            Err(GatewayError::InvalidField {
                field: "timestamp_ms",
                ..
            })
        ));
        assert!(matches!(
            AgentControlMessage::from_json("{\"type\":\"agent_state\",\"state\":\"sleeping\"}"),
            Err(GatewayError::InvalidField { field: "state", .. })
        ));
        assert!(matches!(
            AgentControlMessage::from_json(
                "{\"type\":\"transcript\",\"role\":\"bot\",\"text\":\"x\",\"is_final\":true,\"timestamp_ms\":0}"
            ),
            Err(GatewayError::InvalidField { field: "role", .. })
        ));
        assert!(matches!(
            AgentControlMessage::from_json_bytes(&[0xFF, 0xFE]),
            Err(GatewayError::InvalidUtf8(_))
        ));
        assert!(matches!(
            AgentControlMessage::from_json(
                "{\"type\":\"barge_in\",\"timestamp_ms\":1,\"bad\":\"\x01\"}"
            ),
            Err(GatewayError::MalformedJson { .. })
        ));
    }

    #[cfg(feature = "opus")]
    #[test]
    fn opus_rtp_inbound_and_outbound_round_trip() {
        let config = VoiceAgentConfig {
            ai_sample_rate: 16_000,
            min_speech_frames: 1,
            silence_hangover_frames: 2,
            opus_payload_type: 111,
            ssrc: 0x1122_3344,
            ..VoiceAgentConfig::default()
        };
        let mut gateway = VoiceAgentPipeline::new(config).unwrap();

        // Outbound: push 100 ms of 24 kHz TTS -> poll 5 Opus RTP packets.
        let tts = sine_pcm16(24_000, 440.0, 0.35, 2_400);
        gateway.push_tts_pcm(24_000, &tts).unwrap();
        let mut rtp_packets = Vec::new();
        while let Some(pkt) = gateway.poll_outbound_rtp().unwrap() {
            rtp_packets.push(pkt);
        }
        assert_eq!(rtp_packets.len(), 5);
        for (i, pkt) in rtp_packets.iter().enumerate() {
            assert_eq!(pkt.header.payload_type, 111);
            assert_eq!(pkt.header.ssrc, 0x1122_3344);
            assert_eq!(pkt.header.sequence_number, i as u16);
            assert_eq!(pkt.header.timestamp, (i * FRAME_20MS) as u32);
            assert!(!pkt.payload.is_empty());
        }

        // Inbound: feed those encoded Opus RTP packets back into the gateway and verify VAD
        // detects speech and emits 16 kHz AudioChunks.
        let mut saw_start = false;
        let mut chunks = 0usize;
        for (i, pkt) in rtp_packets.iter().enumerate() {
            let events = gateway.push_inbound_rtp(pkt, (i as u64) * 20).unwrap();
            for ev in events {
                match ev {
                    AgentAudioEvent::SpeechStart { .. } => saw_start = true,
                    AgentAudioEvent::AudioChunk {
                        sample_rate, pcm, ..
                    } => {
                        assert_eq!(sample_rate, 16_000);
                        assert_eq!(pcm.len(), 320);
                        chunks += 1;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_start, "expected SpeechStart from decoded Opus RTP");
        assert!(chunks >= 3, "expected 16 kHz chunks, got {chunks}");
    }
}
