//! Pluggable audio decoders for [`NetEq`](super::NetEq), including PCM16, G.711, and Opus.

use crate::MediaError;
use crate::g711::{decode_alaw, decode_ulaw};

#[cfg(feature = "opus")]
use crate::opus::{OpusDecoder, opus_packet_has_fec};

/// Decoder interface consumed by [`NetEq`](super::NetEq).
///
/// Decoders operate on encoded RTP payloads and produce interleaved `f32` PCM samples in
/// `-1.0..=1.0`. All methods are synchronous and sans-I/O.
pub trait AudioDecoder {
    /// Output PCM sample rate in Hz (e.g., `48_000` for Opus, `8_000` for G.711).
    fn sample_rate(&self) -> u32;

    /// Number of interleaved output channels (`1` for mono, `2` for stereo).
    fn channels(&self) -> u16;

    /// Nominal number of samples per channel in one encoded packet (e.g., `960` for 20 ms at
    /// 48 kHz, `160` for 20 ms at 8 kHz).
    fn frame_samples(&self) -> usize;

    /// Decodes one encoded RTP `payload` into `out` (interleaved `f32` samples).
    ///
    /// Implementations should clear `out` before writing and return the number of samples per
    /// channel produced.
    fn decode(&mut self, payload: &[u8], out: &mut Vec<f32>) -> Result<usize, MediaError>;

    /// Attempts to recover a lost frame of `frame_samples` per channel using in-band Forward
    /// Error Correction carried inside `next_payload`.
    ///
    /// Returns `Ok(None)` when the codec does not support in-band FEC or `next_payload` carries
    /// no FEC data. When `Ok(Some(n))` is returned, `out` contains `n * channels()` recovered
    /// interleaved samples and `next_payload` remains intact for normal decoding later.
    fn decode_fec(
        &mut self,
        _next_payload: &[u8],
        _frame_samples: usize,
        _out: &mut Vec<f32>,
    ) -> Result<Option<usize>, MediaError> {
        Ok(None)
    }

    /// Generates `frame_samples` per channel of Packet Loss Concealment (PLC) audio into `out`.
    ///
    /// Implementations should clear `out` before writing and return the number of samples per
    /// channel produced.
    fn decode_plc(&mut self, frame_samples: usize, out: &mut Vec<f32>)
    -> Result<usize, MediaError>;

    /// Returns `true` if `payload` carries in-band FEC redundancy that can be passed to
    /// [`Self::decode_fec`].
    fn packet_has_fec(&self, _payload: &[u8]) -> bool {
        false
    }

    /// Returns `true` if `payload` is a codec-native DTX silence/placeholder packet (such as a
    /// 1-byte Opus ToC-only packet).
    fn is_dtx_packet(&self, _payload: &[u8]) -> bool {
        false
    }
}

/// Shared pitch-repeating, exponentially decaying PLC state for waveform codecs without built-in
/// PLC (`Pcm16Decoder`, `G711Decoder`).
#[derive(Debug, Clone)]
struct WaveformPlc {
    sample_rate: u32,
    channels: usize,
    /// Rolling history of recent decoded interleaved samples (~40 ms).
    history: Vec<f32>,
    max_history_frames: usize,
    /// Estimated pitch lag in frames for the current loss burst.
    pitch_lag: usize,
    /// Read cursor inside the last pitch period during consecutive PLC calls.
    phase: usize,
    /// Consecutive concealed samples generated since the last normal decode.
    concealed_frames: usize,
}

impl WaveformPlc {
    fn new(sample_rate: u32, channels: u16) -> Self {
        let ch = usize::from(channels.max(1));
        let max_history_frames = ((sample_rate as usize) * 40 / 1000).max(64);
        Self {
            sample_rate: sample_rate.max(1),
            channels: ch,
            history: Vec::with_capacity(max_history_frames * ch),
            max_history_frames,
            pitch_lag: ((sample_rate as usize) / 200).max(16),
            phase: 0,
            concealed_frames: 0,
        }
    }

    fn observe(&mut self, interleaved: &[f32]) {
        self.concealed_frames = 0;
        self.phase = 0;
        let max_samples = self.max_history_frames * self.channels;
        if interleaved.len() >= max_samples {
            self.history.clear();
            self.history
                .extend_from_slice(&interleaved[interleaved.len() - max_samples..]);
        } else {
            let overflow = (self.history.len() + interleaved.len()).saturating_sub(max_samples);
            if overflow > 0 {
                self.history.drain(..overflow);
            }
            self.history.extend_from_slice(interleaved);
        }
    }

    fn estimate_pitch_lag(&self) -> usize {
        let ch = self.channels;
        let frames = self.history.len() / ch;
        let min_lag = ((self.sample_rate as usize) / 500).clamp(8, frames.max(8));
        let max_lag = ((self.sample_rate as usize) / 50).min(frames / 2);
        if max_lag <= min_lag || frames < min_lag * 2 {
            return min_lag.min(frames.max(1));
        }
        let window = min_lag.min(frames - max_lag);
        let step = if self.sample_rate >= 32_000 { 2 } else { 1 };
        let tail_start = frames - window;

        let mut best_lag = min_lag;
        let mut best_corr = f64::NEG_INFINITY;

        let mut lag = min_lag;
        while lag <= max_lag {
            let ref_start = tail_start - lag;
            let mut num = 0.0f64;
            let mut e1 = 0.0f64;
            let mut e2 = 0.0f64;
            for i in 0..window {
                let a = f64::from(self.history[(tail_start + i) * ch]);
                let b = f64::from(self.history[(ref_start + i) * ch]);
                num += a * b;
                e1 += a * a;
                e2 += b * b;
            }
            let denom = (e1 * e2).sqrt();
            let corr = if denom > 1e-9 { num / denom } else { 0.0 };
            if corr > best_corr {
                best_corr = corr;
                best_lag = lag;
            }
            lag += step;
        }

        // Fine search around coarse peak when step > 1.
        if step > 1 {
            let lo = best_lag.saturating_sub(step).max(min_lag);
            let hi = (best_lag + step).min(max_lag);
            for cand in lo..=hi {
                let ref_start = tail_start - cand;
                let mut num = 0.0f64;
                let mut e1 = 0.0f64;
                let mut e2 = 0.0f64;
                for i in 0..window {
                    let a = f64::from(self.history[(tail_start + i) * ch]);
                    let b = f64::from(self.history[(ref_start + i) * ch]);
                    num += a * b;
                    e1 += a * a;
                    e2 += b * b;
                }
                let denom = (e1 * e2).sqrt();
                let corr = if denom > 1e-9 { num / denom } else { 0.0 };
                if corr > best_corr {
                    best_corr = corr;
                    best_lag = cand;
                }
            }
        }
        best_lag.max(1)
    }

    fn generate_plc(&mut self, frame_samples: usize, out: &mut Vec<f32>) -> usize {
        out.clear();
        let ch = self.channels;
        out.resize(frame_samples * ch, 0.0);
        let hist_frames = self.history.len() / ch;
        if hist_frames == 0 || frame_samples == 0 {
            self.concealed_frames += frame_samples;
            return frame_samples;
        }

        if self.concealed_frames == 0 {
            self.pitch_lag = self.estimate_pitch_lag().min(hist_frames).max(1);
            self.phase = 0;
        }

        let period = self.pitch_lag.min(hist_frames).max(1);
        let period_start = hist_frames - period;
        // Exponential decay with ~60 ms time constant so prolonged outages fade smoothly to
        // silence without buzzing (matches G.711 Appendix I / NetEQ Expand attenuation).
        let decay_tau_frames = ((self.sample_rate as f64) * 0.060).max(1.0);

        for i in 0..frame_samples {
            let total_concealed = (self.concealed_frames + i) as f64;
            let gain = if total_concealed > (self.sample_rate as f64) * 0.35 {
                0.0
            } else {
                (-total_concealed / decay_tau_frames).exp() as f32
            };
            let src_frame = period_start + (self.phase % period);
            for c in 0..ch {
                out[i * ch + c] = self.history[src_frame * ch + c] * gain;
            }
            self.phase = (self.phase + 1) % period;
        }
        self.concealed_frames += frame_samples;
        frame_samples
    }
}

/// Linear 16-bit little-endian PCM decoder with pitch-repeating, decaying PLC.
///
/// Useful for uncompressed RTP streams (L16) and deterministic testing of [`NetEq`](super::NetEq)
/// without external codec dependencies.
#[derive(Debug, Clone)]
pub struct Pcm16Decoder {
    sample_rate: u32,
    channels: u16,
    frame_samples: usize,
    plc: WaveformPlc,
}

impl Pcm16Decoder {
    /// Creates a linear PCM16 decoder with the given `sample_rate` (Hz), `channels`, and nominal
    /// packet duration `frame_samples` (samples per channel).
    #[must_use]
    pub fn new(sample_rate: u32, channels: u16, frame_samples: usize) -> Self {
        let sr = sample_rate.max(1);
        let ch = channels.max(1);
        Self {
            sample_rate: sr,
            channels: ch,
            frame_samples: frame_samples.max(1),
            plc: WaveformPlc::new(sr, ch),
        }
    }

    /// Creates a 48 kHz mono PCM16 decoder with 20 ms (`960` samples) nominal frames.
    #[must_use]
    pub fn mono_48khz() -> Self {
        Self::new(crate::SAMPLE_RATE, 1, crate::FRAME_20MS)
    }

    /// Encodes `f32` PCM samples (`-1.0..=1.0`) into little-endian 16-bit PCM bytes for
    /// [`Pcm16Decoder::decode`].
    #[must_use]
    pub fn encode_f32(samples: &[f32]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(samples.len() * 2);
        for &s in samples {
            let i = (s.clamp(-1.0, 1.0) * 32_767.0).round() as i16;
            bytes.extend_from_slice(&i.to_le_bytes());
        }
        bytes
    }
}

impl AudioDecoder for Pcm16Decoder {
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn channels(&self) -> u16 {
        self.channels
    }

    fn frame_samples(&self) -> usize {
        self.frame_samples
    }

    fn decode(&mut self, payload: &[u8], out: &mut Vec<f32>) -> Result<usize, MediaError> {
        let ch = usize::from(self.channels);
        let frame_bytes = 2 * ch;
        if payload.is_empty() || !payload.len().is_multiple_of(frame_bytes) {
            return Err(MediaError::Format(format!(
                "PCM16 payload length {} is not a non-zero multiple of {frame_bytes}",
                payload.len()
            )));
        }
        out.clear();
        out.reserve(payload.len() / 2);
        for &chunk in payload.as_chunks::<2>().0 {
            let sample = i16::from_le_bytes(chunk);
            out.push(f32::from(sample) / 32_768.0);
        }
        self.plc.observe(out);
        Ok(out.len() / ch)
    }

    fn decode_plc(
        &mut self,
        frame_samples: usize,
        out: &mut Vec<f32>,
    ) -> Result<usize, MediaError> {
        Ok(self.plc.generate_plc(frame_samples, out))
    }
}

/// ITU-T G.711 companding variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum G711Codec {
    /// G.711 μ-law (PCMU, RTP payload type 0).
    Pcmu,
    /// G.711 A-law (PCMA, RTP payload type 8).
    Pcma,
}

/// ITU-T G.711 (PCMU / PCMA) 8 kHz mono decoder with pitch-repeating, decaying PLC.
#[derive(Debug, Clone)]
pub struct G711Decoder {
    codec: G711Codec,
    frame_samples: usize,
    plc: WaveformPlc,
}

impl G711Decoder {
    /// Creates an 8 kHz mono G.711 decoder with 20 ms (`160` samples) nominal frames.
    #[must_use]
    pub fn new(codec: G711Codec) -> Self {
        Self {
            codec,
            frame_samples: 160,
            plc: WaveformPlc::new(8_000, 1),
        }
    }

    /// Creates a PCMU (μ-law) 8 kHz mono decoder.
    #[must_use]
    pub fn pcmu() -> Self {
        Self::new(G711Codec::Pcmu)
    }

    /// Creates a PCMA (A-law) 8 kHz mono decoder.
    #[must_use]
    pub fn pcma() -> Self {
        Self::new(G711Codec::Pcma)
    }
}

impl AudioDecoder for G711Decoder {
    fn sample_rate(&self) -> u32 {
        8_000
    }

    fn channels(&self) -> u16 {
        1
    }

    fn frame_samples(&self) -> usize {
        self.frame_samples
    }

    fn decode(&mut self, payload: &[u8], out: &mut Vec<f32>) -> Result<usize, MediaError> {
        if payload.is_empty() {
            return Err(MediaError::Format("empty G.711 payload".into()));
        }
        out.clear();
        out.reserve(payload.len());
        for &b in payload {
            let s = match self.codec {
                G711Codec::Pcmu => decode_ulaw(b),
                G711Codec::Pcma => decode_alaw(b),
            };
            out.push(f32::from(s) / 32_768.0);
        }
        self.plc.observe(out);
        Ok(out.len())
    }

    fn decode_plc(
        &mut self,
        frame_samples: usize,
        out: &mut Vec<f32>,
    ) -> Result<usize, MediaError> {
        Ok(self.plc.generate_plc(frame_samples, out))
    }
}

/// Pure-Rust Opus decoder adapter for [`NetEq`](super::NetEq) supporting native decode, in-band
/// FEC (LBRR), PLC, and 1-byte DTX detection (requires feature `opus`).
#[cfg(feature = "opus")]
pub struct OpusNetEqDecoder {
    decoder: OpusDecoder,
    frame_samples: usize,
}

#[cfg(feature = "opus")]
impl OpusNetEqDecoder {
    /// Creates a 48 kHz mono Opus decoder with 20 ms (`960` samples) nominal packet duration.
    pub fn new() -> Result<Self, MediaError> {
        Ok(Self {
            decoder: OpusDecoder::new()?,
            frame_samples: crate::FRAME_20MS,
        })
    }

    /// Overrides the nominal packet duration in samples per channel (default `960` = 20 ms).
    #[must_use]
    pub fn with_frame_samples(mut self, frame_samples: usize) -> Self {
        self.frame_samples = frame_samples.max(120);
        self
    }

    /// Borrows the underlying [`OpusDecoder`].
    #[must_use]
    pub fn inner(&self) -> &OpusDecoder {
        &self.decoder
    }

    /// Mutably borrows the underlying [`OpusDecoder`].
    pub fn inner_mut(&mut self) -> &mut OpusDecoder {
        &mut self.decoder
    }
}

#[cfg(feature = "opus")]
impl AudioDecoder for OpusNetEqDecoder {
    fn sample_rate(&self) -> u32 {
        crate::SAMPLE_RATE
    }

    fn channels(&self) -> u16 {
        1
    }

    fn frame_samples(&self) -> usize {
        self.frame_samples
    }

    fn decode(&mut self, payload: &[u8], out: &mut Vec<f32>) -> Result<usize, MediaError> {
        let pcm = self.decoder.decode(payload)?;
        out.clear();
        out.extend_from_slice(pcm);
        Ok(out.len())
    }

    fn decode_fec(
        &mut self,
        next_payload: &[u8],
        frame_samples: usize,
        out: &mut Vec<f32>,
    ) -> Result<Option<usize>, MediaError> {
        if !opus_packet_has_fec(next_payload) {
            return Ok(None);
        }
        let pcm = self.decoder.decode_fec_f32(next_payload, frame_samples)?;
        out.clear();
        out.extend_from_slice(pcm);
        Ok(Some(out.len()))
    }

    fn decode_plc(
        &mut self,
        frame_samples: usize,
        out: &mut Vec<f32>,
    ) -> Result<usize, MediaError> {
        let pcm = self.decoder.decode_plc_f32(frame_samples)?;
        out.clear();
        out.extend_from_slice(pcm);
        Ok(out.len())
    }

    fn packet_has_fec(&self, payload: &[u8]) -> bool {
        opus_packet_has_fec(payload)
    }

    fn is_dtx_packet(&self, payload: &[u8]) -> bool {
        payload.len() == 1
    }
}
