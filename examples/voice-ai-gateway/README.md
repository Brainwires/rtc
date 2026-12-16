# WebRTC Voice & Multimodal AI Agent Gateway (`voice-ai-gateway`)

This example demonstrates a pure-Rust, sans-I/O **Voice & Multimodal AI Agent Gateway** built on
`rtci` (WebRTC ICE, DTLS-SRTP, RTP, SCTP DataChannel) and `rtci-audio::gateway`
(`VoiceAgentPipeline` + `AgentControlMessage`).

## Architecture

```text
  Browser / User Peer (48 kHz Opus + DataChannel)
        │  ▲
        │  │  WebRTC SRTP (48 kHz Opus RTP, 20 ms frames)
        │  │  WebRTC DataChannel ("agent-control", JSON)
        ▼  │
  ┌──────────────────────────────────────────────────────────┐
  │                 rtci::RTCPeerConnection                  │
  └──────────────────────────┬───────────────────────────────┘
                             │
  ┌──────────────────────────▼───────────────────────────────┐
  │            rtci_audio::VoiceAgentPipeline                │
  │                                                          │
  │  Inbound:  Opus 48 kHz ─▶ RFC 6464 VAD ─▶ Sinc Resampler │
  │            ─▶ AgentAudioEvent (16/24 kHz mono PCM16)     │
  │                                                          │
  │  Barge-In: Speech onset while TTS queued ─▶ atomic flush │
  │            + AgentAudioEvent::BargeIn (zero stale TTS)   │
  │                                                          │
  │  Outbound: AI TTS (16/24/48 kHz PCM16) ─▶ Sinc Resampler │
  │            ─▶ 20 ms 48 kHz Opus RTP packets              │
  └──────────────────────────┬───────────────────────────────┘
                             │
  ┌──────────────────────────▼───────────────────────────────┐
  │                  VoiceAiBackend Trait                    │
  │  • SimulatedVoiceAgent (offline --demo, zero API keys)   │
  │  • OpenAI Realtime (24 kHz PCM16 bidirectional WS hook)  │
  │  • Gemini Live (16 kHz in / 24 kHz out WS hook)          │
  │  • Cascaded Whisper STT + LLM + streaming TTS hook       │
  └──────────────────────────────────────────────────────────┘
```

## Running the Offline Demo

The `--demo` mode runs two real `rtci::RTCPeerConnection` instances in-process over ICE +
DTLS-SRTP + pure-Rust Opus + SCTP DataChannel with zero external API keys or network access:

```bash
# Default 16 kHz AI input (Whisper / Gemini Live profile)
cargo run -p voice-ai-gateway -- --demo

# 24 kHz AI input (OpenAI Realtime profile)
cargo run -p voice-ai-gateway -- --demo --ai-rate 24000
```

During the demo, you will observe:
1. Full WebRTC handshake (SDP offer/answer, ICE, DTLS-SRTP, Opus 48 kHz transceiver, `"agent-control"` DataChannel).
2. **Turn 1**: User speaks → VAD endpointing emits `SpeechStart`, resampled PCM16 `AudioChunk`s, and `SpeechEnd` → simulated agent runs a multimodal `ToolCall`/`ToolResult` (`get_weather`) over the DataChannel and streams 24 kHz TTS audio back as 48 kHz Opus RTP.
3. **Turn 2 (Barge-In)**: User interrupts mid-TTS → `VoiceAgentPipeline` atomically flushes all queued TTS audio, emits `AgentAudioEvent::BargeIn`, relays `AgentControlMessage::BargeIn` on the DataChannel, and processes the interrupting utterance.

## Plugging In a Live AI Provider

Implement the `VoiceAiBackend` trait in `src/main.rs`:
- **OpenAI Realtime**: configure `VoiceAgentConfig::superwideband_24khz()`, forward `AudioChunk` PCM16 to `input_audio_buffer.append`, send `response.cancel` on `BargeIn`, and pass `response.audio.delta` into `VoiceAgentPipeline::push_tts_pcm(24_000, &pcm)`.
- **Gemini Live**: configure `VoiceAgentConfig::wideband_16khz()`, stream 16 kHz PCM16 chunks in `realtimeInput`, cancel on `BargeIn`, and feed 24 kHz model PCM16 to `push_tts_pcm(24_000, &pcm)`.
- **Whisper + LLM + TTS**: buffer 16 kHz chunks between `SpeechStart` and `SpeechEnd`, transcribe with Whisper, run tool-calling LLM inference, and stream synthesized TTS audio via `push_tts_pcm`.
