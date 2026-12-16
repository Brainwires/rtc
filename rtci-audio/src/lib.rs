#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Device-independent, sans-I/O WebRTC audio pipeline for `rtci`.
//!
//! All default modules are pure Rust with zero C dependencies and zero ambient wall-clock
//! reads. Hardware audio devices (`audio-io`), pure-Rust Opus (`opus`), pure-Rust WebRTC
//! AEC3/NS/AGC2 (`aec3`), and `rtci` peer-connection glue (`engine`) are opt-in Cargo
//! features.

#[cfg(feature = "audio-io")]
pub mod audio_io;
pub mod dtmf;
pub mod duplex;
#[cfg(feature = "engine")]
pub mod engine;
mod error;
pub mod frame;
pub mod g711;
pub mod gateway;
pub mod jitter;
pub mod neteq;
#[cfg(feature = "opus")]
pub mod opus;
pub mod processing;
pub mod resample;
pub mod selftest;
pub mod source;
pub mod vad;

pub use error::MediaError;
pub use frame::AudioFrame;
pub use gateway::{
    AgentAudioEvent, AgentControlMessage, AgentTurnState, GatewayError, TranscriptRole,
    VoiceAgentConfig, VoiceAgentPipeline,
};
pub use jitter::AudioJitterBuffer;
pub use neteq::{NetEq, NetEqConfig, NetEqStats, PlayoutDecision};
pub use processing::{AudioProcessor, Passthrough, ProcessingConfig};
pub use source::{AudioSink, AudioSource, DeviceInfo};

/// Standard WebRTC / Opus audio sample rate (48 kHz).
pub const SAMPLE_RATE: u32 = 48_000;
/// Samples per 10 ms frame at [`SAMPLE_RATE`] (what AEC3 / audio processing expects).
pub const FRAME_10MS: usize = 480;
/// Samples per 20 ms frame at [`SAMPLE_RATE`] (standard Opus packetization duration).
pub const FRAME_20MS: usize = 960;
