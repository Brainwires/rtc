//! interop-peer: the Rust side of the browser interop tests (`scripts/test-env/interop`).
//!
//! It serves WebSocket signaling; each connection is one peer connection on its own UDP socket
//! (plus, when asked, a TCP listener for ICE-TCP and an mDNS socket). The browser drives it
//! with JSON messages:
//!
//! - `{"type":"offer","sdp":..., "scenario":{...}}` / `{"type":"answer","sdp":...}`
//! - `{"type":"candidate","candidate":{RTCIceCandidateInit}}`
//! - `{"type":"request-offer"}`: the Rust side opens a data channel `from-rust` and offers
//!   (renegotiation started from this side); it sends `hello-from-rust` once that opens. With
//!   `"tracks":["VP8","OPUS",...]` it adds those send tracks (streaming the fixtures) instead,
//!   so the browser answers for media.
//!   `"ice_restart":true` restarts ICE in that offer (W3C restartIce).
//!   `"data_channel":"before"|"after"` with `"tracks"` opens the `from-rust` channel as well,
//!   before or after the tracks are added (an offer with media and data).
//! - `{"type":"report"}`: replies `{"type":"report", ...}` with what it received, its
//!   connection state, its W3C stats counters (with the remote-inbound / remote-outbound
//!   stats the peer's RTCP reports made) and per-stream sequence coverage, the RTCP that
//!   reached the application by type (feedback; SR and RR are the engine's own), what DTLS and SRTP negotiated, the selected candidate pair and the SCTP
//!   transport's limits (what the non-browser peers' cells compare with their own view).
//!   `wireRtp` counts the RTP packets and octets by payload type as they crossed the wire in
//!   each direction (`received`, `sent`), read from the SRTP header, which is in the clear:
//!   what the browser actually sent (Opus or RED, RFC 2198) before the engine took RED apart.
//!   `wireTimeline` counts the datagrams each way by second of the session and kind (STUN,
//!   DTLS, RTP, RTCP; RFC 7983 section 7), `wireTimelineNow` the session's age at the report.
//!   `unnegotiatedPayloadTypeRtp` counts the packets the engine ignored for a payload type
//!   their m= section did not negotiate (`RTCPeerConnection::unnegotiated_payload_type_rtp_packets`,
//!   RFC 3550 section 5.1).
//!   `dcReceived` counts the data channel messages received on every channel (`from-rust`'s
//!   too, which are not echoed).
//! - `{"type":"switch-codec","codec":"PCMU"|"PCMA"|"OPUS"}`: the streamed audio track goes on
//!   with a 440 Hz tone in G.711 (8 kHz) or back to the Opus fixture (48 kHz), on the payload
//!   type the answer gave that format: a codec of another clock rate mid-stream (RFC 7160).
//!   Each SSRC's sequence numbers run on across the switches (RFC 3550 5.1), and the tone's
//!   timestamps across a switch between the two G.711 laws.
//! - `{"type":"replace-track","kind":"video"|"audio","track":false|true}`: W3C `replaceTrack`
//!   on the streamed track of that kind: `false` replaces it with null (the fixture stops),
//!   `true` gives the track back (the fixture goes on, its timestamps skipping the time it was
//!   not sent). The report's `sent[].suspended` says which tracks have none.
//!
//! The WebSocket URL's query `?ssrc_per_clock_rate=1` builds the peer connection with
//! `MediaSettings::with_ssrc_per_clock_rate(true)` (RFC 7160 section 4.1: a new SSRC
//! per clock rate), and `?profile=chrome` (or `rfc`, `strict-rfc`, `performance`) under that
//! behaviour profile (`docs/behaviour-profiles.md`): `SettingEngineBuilder::with_behaviour_profile`
//! and `MediaEngine::for_profile`, the settings below applied after it. Without them the peer
//! takes the build's default profile and its value. `?video_red_ulpfec=1` (or `=0`) sets
//! `DefaultInterceptorOptions::video_red_ulpfec` whatever the profile: video `red` + `ulpfec`
//! offered and answered, ULPFEC in RED sent and recovered (the report's `fec` has the engine's
//! FEC counts, `RTCPeerConnection::fec_stats`). `?drop_video_every=N` discards every N-th video
//! media packet this peer sends in RED, at the wire, after the FEC encoder protected it: a loss
//! only FEC can bring back, the same packets every run (the report's `videoDropped` counts
//! them). `?previous_addresses=1` builds it with
//! `DtlsSettings::with_new_association_on_previous_addresses(true)`: a new DTLS
//! association keeps the transport's candidates and addresses. Without it (the RFC 8842
//! section 5.1 default), when the engine says a transport needs new local candidates
//! (`OnLocalCandidatesNeeded`: the transport set up after every m= section was rejected, or
//! an ICE restart for a new association), the peer binds a new UDP socket, adds its host
//! candidate for the event's section and trickles it to the browser; the previous socket
//! keeps being read and written until the session ends. `?bundle_policy=max-bundle` (or
//! `balanced`, `max-compat`, `must-bundle`: the W3C / RFC 9429 4.1.1 names) builds the peer
//! connection with `RTCConfigurationBuilder::with_bundle_policy`; without it the default
//! (`balanced`) applies. `?sctp_receive_buffer=N` sets
//! `SctpSettings::with_max_receive_buffer_size(N)` and `?zero_window_renege=1`
//! `with_sctp_zero_window_renege(true)` (RFC 9260 6.2: a DATA chunk that fills a gap through a
//! closed receive window takes the place of the largest TSN held for reordering).
//! `?drop_inbound_data=K` loses, at the wire, the K-th large (over 600 bytes) DTLS
//! application-data datagram from the browser after its first data channel message, and the next datagram of exactly its size: a
//! DATA chunk's first transmission and its first retransmission, when every message the
//! browser sends has a length of its own (the report's `inboundDropped`). The report's
//! `sctpStats` has the association's counters (`RTCSctpTransport::association_stats`).
//!
//! The scenario (sent with the first offer or `request-offer`, whichever comes first) chooses
//! what the peer does with media:
//! `{"media":"reflect","video":"VP8|VP9|H264|H265|AV1","audio":true}` sends back what it
//! receives, and passes a key-frame request (PLI / FIR) for what it sends back on to the browser
//! as a PLI for the source stream (at most one per 200 ms per source; `plisForwarded` in the
//! report); `{"media":"send","video":...,"audio":...}` streams the GStreamer fixtures from
//! `--media-dir` (vp8.ivf, vp9.ivf, h264.h264, h265.h265, av1.ivf, opus.ogg; `"fixture":
//! {"video":"h264-slices.h264","audio":"opus-multi.ogg"}` picks others); `{"media":"count"}`
//! only counts (simulcast: packets per RID); `{"media":"pipeline","video":"VP8|AV1"}` takes the
//! browser's video through `rtci-video`'s receive pipeline and its pure-Rust decoder (frame
//! assembly, jitter buffer, PLI, decode) and reports what it decoded under `pipeline` in the
//! `report` reply (frames decoded and dropped, freezes, size, decoder errors); `{"media":"audio-neteq"}`
//! takes the browser's Opus audio through `rtci-audio`'s NetEQ jitter buffer (`NetEq<OpusNetEqDecoder>`),
//! pulls 10 ms PCM frames, feeds `RTCPeerConnection::update_audio_receiver_stats`, and reports
//! concealment, jitter buffer delay, WSOLA stretch, FEC, and RMS under `audioNetEq`; both scenarios need
//! the peer built from the `rtci-video-interop` package with its `pipeline` feature (the `rtci`
//! crate itself does not depend on `rtci-video`): `cargo build -p rtci-video-interop --features
//! pipeline`, binary `interop-peer-video`; built as `rtci`'s example it answers with an error.
//! `"negotiated":[{"label":..,"id":..,"ordered":..}]`
//! creates pre-negotiated data channels. `"ice_tcp":true` adds a passive TCP candidate (RFC
//! 6544) and `"udp":false` leaves out the UDP one. `"engine_tcp":true` has the engine gather
//! its own TCP candidates and drive their connections through the stream interface and the
//! tokio reference driver (`examples/stream-driver`), trickled to the browser; with
//! `"udp_blocked":true` this peer neither sends nor takes ICE UDP. `"cryptex":"negotiate"|"require"` sets the
//! RTCRtpHeaderEncryptionPolicy (RFC 9335). `"audio_codecs":["OPUS","PCMU","PCMA"]` sets the
//! codec preferences (W3C `setCodecPreferences`, in that order) of every audio track this peer
//! sends: an audio track names Opus as its encoding's codec, which alone would narrow its
//! section to Opus. Every data channel message is echoed on its channel, unless `"echo":false`.
//!
//! An offer that arrives while this side has an offer outstanding (glare) is handled as the
//! polite peer of perfect negotiation: it rolls its own offer back, answers, then offers again.

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use rtci::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtci::ice::mdns::MulticastDnsMode;
use rtci::ice::tcp_type::TcpType;
use rtci::interceptor::Registry;
use rtci::media::io::h26x_reader::H26xSampleReader;
use rtci::media::io::ivf_reader::IVFReader;
use rtci::media::io::ogg_reader::OggReader;
use rtci::media_stream::{MediaStreamTrack, MediaStreamTrackId};
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorHandles, DefaultInterceptorOptions, configure_simulcast_extension_headers,
    register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_AV1, MIME_TYPE_H264, MIME_TYPE_HEVC, MIME_TYPE_OPUS, MIME_TYPE_VP8, MIME_TYPE_VP9,
    MediaEngine,
};
use rtci::peer_connection::configuration::setting_engine::{
    SctpMaxMessageSize, SettingEngineBuilder,
};
use rtci::peer_connection::configuration::{
    BehaviourProfile, RTCBundlePolicy, RTCConfigurationBuilder,
};
use rtci::peer_connection::cryptex::RTCRtpHeaderEncryptionPolicy;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp::packetizer::Packetizer;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverId};
use rtci::sansio::Protocol;
use rtci::shared::tcp_framing::{TcpFrameDecoder, frame_packet};
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::statistics::StatsSelector;
use rtci::statistics::report::RTCStatsReportEntry;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(feature = "pipeline")]
use rtci::frame::{EncodedFrame, FrameSender};
#[cfg(feature = "pipeline")]
use rtci::rtp::codec::svc::{ScalabilityMode, ScalabilityPattern};
#[cfg(feature = "pipeline")]
use rtci_audio::neteq::{NetEq, NetEqConfig, OpusNetEqDecoder};
#[cfg(feature = "pipeline")]
use rtci_video::codec::libvpx::VpxSvcEncoder;
#[cfg(feature = "pipeline")]
use rtci_video::decoder::VideoDecoder;
#[cfg(feature = "pipeline")]
use rtci_video::engine::VideoReceiver;
#[cfg(feature = "pipeline")]
use rtci_video::picture::I420;
#[cfg(feature = "pipeline")]
use rtci_video::{DecodeOutcome, ReceiveConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

#[derive(Parser)]
#[command(
    name = "interop-peer",
    about = "Rust peer for the browser interop tests"
)]
struct Cli {
    /// WebSocket signaling address.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// The address ICE binds and advertises (its host candidate).
    #[arg(long, default_value = "127.0.0.1")]
    ice_ip: IpAddr,
    /// Directory with the media fixtures for the "send" scenario.
    #[arg(long, default_value = ".")]
    media_dir: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();
    let listener = TcpListener::bind(cli.listen).await?;
    println!("interop-peer listening on ws://{}", cli.listen);
    loop {
        let (stream, from) = listener.accept().await?;
        let (ip, dir) = (cli.ice_ip, cli.media_dir.clone());
        tokio::spawn(async move {
            let mut ssrc_per_clock_rate = None;
            let mut previous_addresses = false;
            let mut video_red_ulpfec = None;
            let mut drop_video_every = None;
            let mut profile = BehaviourProfile::default();
            let mut unknown_profile = None;
            let mut bundle_policy = None;
            let mut unknown_bundle_policy = None;
            let mut sctp_receive_buffer = None;
            let mut zero_window_renege = false;
            let mut drop_inbound_data = None;
            // The handshake callback's error type is tungstenite's, not ours to shrink.
            #[allow(clippy::result_large_err)]
            let options = |request: &Request, response: Response| {
                for pair in request.uri().query().unwrap_or_default().split('&') {
                    if pair == "ssrc_per_clock_rate=1" {
                        ssrc_per_clock_rate = Some(true);
                    } else if pair == "previous_addresses=1" {
                        previous_addresses = true;
                    } else if let Some(value) = pair.strip_prefix("video_red_ulpfec=") {
                        video_red_ulpfec = Some(value == "1");
                    } else if let Some(value) = pair.strip_prefix("drop_video_every=") {
                        drop_video_every = value.parse().ok().filter(|n: &u64| *n > 0);
                    } else if let Some(value) = pair.strip_prefix("sctp_receive_buffer=") {
                        sctp_receive_buffer = value.parse().ok();
                    } else if pair == "zero_window_renege=1" {
                        zero_window_renege = true;
                    } else if let Some(value) = pair.strip_prefix("drop_inbound_data=") {
                        drop_inbound_data = value.parse().ok().filter(|n: &u64| *n > 0);
                    } else if let Some(name) = pair.strip_prefix("bundle_policy=") {
                        match RTCBundlePolicy::from(name) {
                            RTCBundlePolicy::Unspecified => {
                                unknown_bundle_policy = Some(name.to_owned())
                            }
                            named => bundle_policy = Some(named),
                        }
                    } else if let Some(name) = pair.strip_prefix("profile=") {
                        match BehaviourProfile::from_name(name) {
                            Some(named) => profile = named,
                            None => unknown_profile = Some(name.to_owned()),
                        }
                    }
                }
                Ok::<_, ErrorResponse>(response)
            };
            match tokio_tungstenite::accept_hdr_async(stream, options).await {
                Ok(ws) => {
                    if let Some(name) = unknown_profile {
                        eprintln!("session {from}: unknown profile {name:?}");
                        return;
                    }
                    if let Some(name) = unknown_bundle_policy {
                        eprintln!("session {from}: unknown bundle policy {name:?}");
                        return;
                    }
                    let options = SessionOptions {
                        ssrc_per_clock_rate,
                        previous_addresses,
                        video_red_ulpfec,
                        drop_video_every,
                        profile,
                        bundle_policy,
                        sctp_receive_buffer,
                        zero_window_renege,
                        drop_inbound_data,
                    };
                    if let Err(e) = Session::run(ws, ip, dir, options).await {
                        eprintln!("session {from}: {e:#}");
                    }
                }
                Err(e) => eprintln!("handshake {from}: {e}"),
            }
        });
    }
}

fn codec(name: &str) -> Option<(RTCRtpCodec, RtpCodecKind)> {
    let video = |mime: &str, fmtp: &str| RTCRtpCodec {
        mime_type: mime.to_owned(),
        clock_rate: 90000,
        channels: 0,
        sdp_fmtp_line: fmtp.to_owned(),
        rtcp_feedback: vec![],
    };
    Some(match name.to_ascii_uppercase().as_str() {
        "VP8" => (video(MIME_TYPE_VP8, ""), RtpCodecKind::Video),
        "VP9" => (video(MIME_TYPE_VP9, "profile-id=0"), RtpCodecKind::Video),
        "H264" => (
            video(
                MIME_TYPE_H264,
                "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
            ),
            RtpCodecKind::Video,
        ),
        "H265" => (video(MIME_TYPE_HEVC, ""), RtpCodecKind::Video),
        "AV1" => (video(MIME_TYPE_AV1, "profile=0"), RtpCodecKind::Video),
        "OPUS" => (
            RTCRtpCodec {
                mime_type: MIME_TYPE_OPUS.to_owned(),
                clock_rate: 48000,
                channels: 2,
                sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
                rtcp_feedback: vec![],
            },
            RtpCodecKind::Audio,
        ),
        _ => return None,
    })
}

/// The fixture a codec streams by default (`--media-dir`).
fn default_fixture(name: &str) -> &'static str {
    match name {
        "VP8" => "vp8.ivf",
        "VP9" => "vp9.ivf",
        "H264" => "h264.h264",
        "H265" => "h265.h265",
        "AV1" => "av1.ivf",
        _ => "opus.ogg",
    }
}

/// A G.711 tone (`switch-codec`): 20 ms frames of a 440 Hz sine at 8 kHz, on its own
/// packetizer (its payload type and clock rate are not the track's first codec's).
struct ToneSource {
    alaw: bool,
    mime: String,
    packetizer: Option<Box<dyn Packetizer + Send>>,
    sample: u64,
}

impl ToneSource {
    /// The next 20 ms frame (160 samples).
    fn frame(&mut self) -> Bytes {
        let mut out = Vec::with_capacity(160);
        for _ in 0..160 {
            let t = self.sample as f64 / 8000.0;
            let v = (8000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()) as i16;
            out.push(if self.alaw {
                linear_to_alaw(v)
            } else {
                linear_to_ulaw(v)
            });
            self.sample += 1;
        }
        Bytes::from(out)
    }
}

/// ITU-T G.711 mu-law of a 16-bit sample.
fn linear_to_ulaw(sample: i16) -> u8 {
    const BIAS: i32 = 0x84;
    let mut v = i32::from(sample);
    let sign = if v < 0 {
        v = -v;
        0x80
    } else {
        0
    };
    v = (v + BIAS).min(0x7fff);
    let exponent = (7 - (v.leading_zeros() as i32 - 17)).clamp(0, 7);
    let mantissa = (v >> (exponent + 3)) & 0x0f;
    !(sign | (exponent << 4) as u8 | mantissa as u8)
}

/// ITU-T G.711 A-law of a 16-bit sample.
fn linear_to_alaw(sample: i16) -> u8 {
    let mut v = i32::from(sample) >> 3;
    let sign = if v >= 0 {
        0xd5
    } else {
        v = -v - 1;
        0x55
    };
    let v = v.min(0x0fff);
    let byte = if v < 32 {
        (v >> 1) as u8
    } else {
        let exponent = (31 - v.leading_zeros() as i32 - 4).clamp(1, 7);
        ((exponent << 4) as u8) | ((v >> exponent) & 0x0f) as u8
    };
    byte ^ sign
}

/// Paced synthetic video generator matching GCC's `target_bitrate()` (`cc-send` scenario).
struct SyntheticVideo {
    fps: u32,
    initial_bps: f64,
    min_bps: f64,
    max_bps: f64,
    frame_index: u64,
}

impl SyntheticVideo {
    fn next_frame(&mut self, target_bps: f64) -> Bytes {
        let bps = target_bps.clamp(self.min_bps, self.max_bps);
        let bytes = ((bps / 8.0) / f64::from(self.fps))
            .round()
            .clamp(64.0, 250_000.0) as usize;
        let is_key = self.frame_index.is_multiple_of(u64::from(self.fps) * 2);
        self.frame_index += 1;
        let mut buf = vec![0x5au8; bytes];
        if is_key {
            // Minimal VP8 keyframe uncompressed data chunk (640x480, show_frame=1).
            let hdr: [u8; 10] = [0x10, 0x00, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01];
            buf[..10].copy_from_slice(&hdr);
        } else {
            // VP8 interframe frame tag (bit 0 = 1 -> interframe, show_frame = 1).
            buf[0] = 0x11;
            buf[1] = 0x00;
            buf[2] = 0x00;
        }
        Bytes::from(buf)
    }
}

/// A media file or synthetic source streamed to the browser, paced in real time.
enum Source {
    Ivf(IVFReader<BufReader<File>>),
    /// H.264 or H.265 access units.
    H26x(H26xSampleReader<BufReader<File>>),
    Ogg(Box<OggReader<BufReader<File>>>),
    /// Synthetic video paced to GCC's `target_bitrate()` (`cc-send` scenario).
    SyntheticVideo(SyntheticVideo),
}

/// Per-session congestion control telemetry for `cc-send` and receiver-side evaluation.
struct CcTelemetry {
    start: Instant,
    next_sample: Instant,
    first_tx: Option<Instant>,
    last_tx: Option<Instant>,
    tx_bytes: u64,
    tx_packets: u64,
    first_rx: Option<Instant>,
    last_rx: Option<Instant>,
    rx_bytes: u64,
    rx_packets: u64,
    /// Relative one-way delay tracker on received video RTP packets:
    /// `(last_ts_32, unwrapped_ts_64, first_ts_64, min_transit_ms)`.
    rx_delay_state: Option<(u32, i64, i64, f64)>,
    /// Sampled relative one-way queueing delays (ms) on received video RTP packets.
    rx_queue_delays_ms: Vec<f64>,
    /// Periodic telemetry snapshots (every 250 ms, up to 2000 samples).
    trace: Vec<Value>,
}

impl CcTelemetry {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            next_sample: now + Duration::from_millis(250),
            first_tx: None,
            last_tx: None,
            tx_bytes: 0,
            tx_packets: 0,
            first_rx: None,
            last_rx: None,
            rx_bytes: 0,
            rx_packets: 0,
            rx_delay_state: None,
            rx_queue_delays_ms: Vec::new(),
            trace: Vec::new(),
        }
    }

    fn record_tx(&mut self, now: Instant, bytes: usize) {
        self.first_tx.get_or_insert(now);
        self.last_tx = Some(now);
        self.tx_bytes += bytes as u64;
        self.tx_packets += 1;
    }

    fn record_rx_video(&mut self, now: Instant, rtp_timestamp: u32, payload_bytes: usize) {
        self.first_rx.get_or_insert(now);
        self.last_rx = Some(now);
        self.rx_bytes += payload_bytes as u64;
        self.rx_packets += 1;
        let arrival_ms = now.saturating_duration_since(self.start).as_secs_f64() * 1_000.0;
        match &mut self.rx_delay_state {
            None => {
                let ts = i64::from(rtp_timestamp);
                self.rx_delay_state = Some((rtp_timestamp, ts, ts, arrival_ms));
                self.rx_queue_delays_ms.push(0.0);
            }
            Some((last_ts, unwrapped, first_ts, min_transit)) => {
                let delta = rtp_timestamp.wrapping_sub(*last_ts) as i32;
                *last_ts = rtp_timestamp;
                *unwrapped += i64::from(delta);
                let send_rel_ms = (*unwrapped - *first_ts) as f64 / 90.0;
                let transit = arrival_ms - send_rel_ms;
                if transit < *min_transit {
                    *min_transit = transit;
                }
                let q_ms = (transit - *min_transit).max(0.0);
                if self.rx_queue_delays_ms.len() < 200_000 {
                    self.rx_queue_delays_ms.push(q_ms);
                }
            }
        }
    }

    fn maybe_sample(&mut self, now: Instant, handles: &DefaultInterceptorHandles) {
        if now < self.next_sample || self.trace.len() >= 2_000 {
            return;
        }
        while self.next_sample <= now {
            self.next_sample += Duration::from_millis(250);
        }
        let target_bps = handles.congestion_control.target_bitrate();
        let st = handles.congestion_control.stats();
        let rtt_ms = st.round_trip_time.map(|d| d.as_secs_f64() * 1_000.0);
        self.trace.push(json!({
            "tMs": now.saturating_duration_since(self.start).as_millis() as u64,
            "targetBps": target_bps,
            "delayBps": st.delay_based_bitrate,
            "lossBps": st.loss_based_bitrate,
            "bytesSent": self.tx_bytes,
            "packetsSent": self.tx_packets,
            "bytesReceived": self.rx_bytes,
            "packetsReceived": self.rx_packets,
            "rttMs": rtt_ms,
            "loss": st.packet_loss,
        }));
    }

    fn percentiles_ms(&self) -> (Option<f64>, Option<f64>) {
        if self.rx_queue_delays_ms.is_empty() {
            return (None, None);
        }
        let mut sorted = self.rx_queue_delays_ms.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p50 = sorted[sorted.len() / 2];
        let p95 = sorted[(sorted.len() * 95 / 100).min(sorted.len() - 1)];
        (Some(p50), Some(p95))
    }

    fn report(&self, profile: BehaviourProfile, handles: &DefaultInterceptorHandles) -> Value {
        let st = handles.congestion_control.stats();
        let tx_dur_s = self
            .first_tx
            .zip(self.last_tx)
            .map(|(a, b)| b.saturating_duration_since(a).as_secs_f64())
            .filter(|&d| d > 0.05);
        let rx_dur_s = self
            .first_rx
            .zip(self.last_rx)
            .map(|(a, b)| b.saturating_duration_since(a).as_secs_f64())
            .filter(|&d| d > 0.05);
        let (rx_p50, rx_p95) = self.percentiles_ms();
        json!({
            "profile": profile.name(),
            "hasFeedback": handles.congestion_control.has_feedback(),
            "feedbackReports": handles.congestion_control.feedback_reports(),
            "targetBitrateBps": handles.congestion_control.target_bitrate(),
            "delayBasedBps": st.delay_based_bitrate,
            "lossBasedBps": st.loss_based_bitrate,
            "rttMs": st.round_trip_time.map(|d| d.as_secs_f64() * 1_000.0),
            "packetLoss": st.packet_loss,
            "txBytes": self.tx_bytes,
            "txPackets": self.tx_packets,
            "txGoodputBps": tx_dur_s.map(|d| (self.tx_bytes as f64 * 8.0) / d),
            "rxBytes": self.rx_bytes,
            "rxPackets": self.rx_packets,
            "rxGoodputBps": rx_dur_s.map(|d| (self.rx_bytes as f64 * 8.0) / d),
            "rxQueueDelayP50Ms": rx_p50,
            "rxQueueDelayP95Ms": rx_p95,
            "trace": self.trace,
        })
    }
}

/// The sequence numbers received on one SSRC, extended past wrap-around (RFC 3550 A.1), so
/// a test can tell what is still missing after NACK / RTX recovery.
#[derive(Default)]
struct SeqCoverage {
    key: String,
    cycles: u64,
    last: Option<u16>,
    seen: HashSet<u64>,
    min: u64,
    max: u64,
}

impl SeqCoverage {
    fn add(&mut self, seq: u16) {
        let ext = match self.last {
            None => {
                self.cycles = 1 << 16;
                self.cycles | u64::from(seq)
            }
            Some(last) => {
                let diff = seq.wrapping_sub(last);
                if diff < 0x8000 {
                    if seq < last {
                        self.cycles += 1 << 16;
                    }
                    self.cycles | u64::from(seq)
                } else if seq > last {
                    // A late packet from before the last wrap.
                    (self.cycles - (1 << 16)) | u64::from(seq)
                } else {
                    self.cycles | u64::from(seq)
                }
            }
        };
        if self.last.is_none_or(|l| seq.wrapping_sub(l) < 0x8000) {
            self.last = Some(seq);
        }
        if self.seen.is_empty() {
            self.min = ext;
            self.max = ext;
        }
        self.min = self.min.min(ext);
        self.max = self.max.max(ext);
        self.seen.insert(ext);
    }

    /// The span from the first to the last sequence number and how many in it never arrived,
    /// leaving out the newest `tail` (still in flight or being repaired).
    fn report(&self, tail: u64) -> Value {
        let end = self.max.saturating_sub(tail);
        let span = if end >= self.min {
            end - self.min + 1
        } else {
            0
        };
        let missing = (self.min..=end)
            .filter(|s| span > 0 && !self.seen.contains(s))
            .count();
        json!({"key": self.key, "span": span, "missing": missing, "received": self.seen.len()})
    }
}

struct Outgoing {
    sender: RTCRtpSenderId,
    ssrc: u32,
    codec: RTCRtpCodec,
    source: Option<Source>,
    packetizer: Option<Box<dyn Packetizer + Send>>,
    next: Instant,
    sent_frames: u64,
    /// `switch-codec`: the tone sent instead of the fixture, while set.
    tone: Option<ToneSource>,
    /// When the fixture was last sent from (its timestamps skip the time the tone took).
    paused_at: Option<Instant>,
    /// The track the sender was given, for `replace-track` to give back.
    track: MediaStreamTrack,
    /// `replace-track` with `"track":false`: the sender has no track and nothing is sent.
    suspended: bool,
    /// The track's next sequence number: the fixture's and the tone's packetizers number on
    /// their own, and with one SSRC across clock rates (`switch-codec`) both run on the same
    /// stream, so the track numbers its packets itself (each new SSRC goes on from there).
    next_sequence: Option<u16>,
}

/// The mime type of an audio codec name of `audio_codecs` / `switch-codec`.
fn audio_mime(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_uppercase().as_str() {
        "OPUS" => MIME_TYPE_OPUS,
        "PCMU" => "audio/PCMU",
        "PCMA" => "audio/PCMA",
        "G722" => "audio/G722",
        _ => return None,
    })
}

/// `p`'s sequence number on the track's own run (`Outgoing::next_sequence`): the first packet
/// keeps its own.
fn renumber(next_sequence: &mut Option<u16>, p: &mut rtci::rtp::Packet) {
    let next = next_sequence.get_or_insert(p.header.sequence_number);
    p.header.sequence_number = *next;
    *next = next.wrapping_add(1);
}

/// An accepted ICE-TCP connection: frames for it go to its writer task.
type TcpOut = mpsc::UnboundedSender<Vec<u8>>;

/// What the WebSocket URL's query asks of a session.
#[derive(Clone)]
struct SessionOptions {
    ssrc_per_clock_rate: Option<bool>,
    /// `previous_addresses=1`: `with_dtls_new_association_on_previous_addresses(true)`.
    previous_addresses: bool,
    /// `video_red_ulpfec=1` / `=0`: `DefaultInterceptorOptions::video_red_ulpfec` (video `red`
    /// + `ulpfec` offered and ULPFEC in RED in the chain) whatever the profile says.
    video_red_ulpfec: Option<bool>,
    /// `drop_video_every=N`: every N-th video media packet in RED is discarded at the wire
    /// ([`DropEveryNthRedMedia`]).
    drop_video_every: Option<u64>,
    profile: BehaviourProfile,
    /// `bundle_policy=<name>`: `RTCConfigurationBuilder::with_bundle_policy`.
    bundle_policy: Option<RTCBundlePolicy>,
    /// `sctp_receive_buffer=N`: `with_sctp_max_receive_buffer_size(N)`.
    sctp_receive_buffer: Option<u32>,
    /// `zero_window_renege=1`: `with_sctp_zero_window_renege(true)`.
    zero_window_renege: bool,
    /// `drop_inbound_data=K`: see [`InboundDataDrop`].
    drop_inbound_data: Option<u64>,
}

/// `?drop_inbound_data=K`: once a data channel message has arrived, loses the K-th large DTLS
/// application-data datagram that arrives
/// (a DTLS 1.2 record of content type 23, RFC 6347 4.1, or a DTLS 1.3 ciphertext with the
/// unified header, RFC 9147 4), and then the next datagram of exactly its size, once. When the
/// browser sends messages of a length each of its own, one per DATA chunk, a datagram's size
/// names its message: the two lost are a chunk's first transmission and its first
/// retransmission. "Large" is over 600 bytes: a packet that carries a DATA chunk of such a
/// message, not a SACK.
struct InboundDataDrop {
    nth: u64,
    seen: u64,
    size: Option<usize>,
    dropped: u64,
}

impl InboundDataDrop {
    fn drops(&mut self, data: &[u8]) -> bool {
        let application_data = data.first().is_some_and(|&b| b == 23 || b & 0xe0 == 0x20);
        if !application_data || data.len() <= 600 || self.dropped >= 2 {
            return false;
        }
        match self.size {
            None => {
                self.seen += 1;
                if self.seen == self.nth {
                    self.size = Some(data.len());
                    self.dropped = 1;
                    return true;
                }
                false
            }
            Some(size) if size == data.len() => {
                self.dropped = 2;
                true
            }
            Some(_) => false,
        }
    }
}

struct Session {
    pc: RTCPeerConnection,
    interceptor_handles: DefaultInterceptorHandles,
    session_options: SessionOptions,
    cc: CcTelemetry,
    sock: UdpSocket,
    local: SocketAddr,
    /// One UDP socket per further transport (an m= section outside the BUNDLE group, RFC
    /// 9429 section 5.2.1), with the mid its candidate was gathered for.
    transport_socks: Vec<(UdpSocket, SocketAddr, String)>,
    ice_ip: IpAddr,
    /// The mDNS socket (5353, joined to 224.0.0.251): the peer connection resolves a
    /// browser's `.local` host candidates through it.
    mdns: Option<UdpSocket>,
    /// ICE-TCP (scenario `ice_tcp`): the passive candidate's listener and its connections.
    tcp_listener: Option<TcpListener>,
    tcp_local: Option<SocketAddr>,
    tcp_out: HashMap<SocketAddr, TcpOut>,
    tcp_in: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    /// Scenario `engine_tcp`: the driver of the engine's own TCP connections.
    driver: Option<stream_driver::StreamDriver>,
    /// Scenario `udp_blocked`: no ICE datagram leaves or is taken.
    udp_blocked: bool,
    candidates_added: bool,
    /// A transport needed new local candidates (`OnLocalCandidatesNeeded`): its candidates,
    /// gathered after the descriptions, are trickled to the browser.
    trickle_local: bool,
    out: Vec<Value>,
    media: String,
    /// Scenario `pipeline`: the browser's video through the video receive pipeline.
    #[cfg(feature = "pipeline")]
    video_pipeline: Option<VideoPipeline>,
    /// Scenario `send-svc`: VP9 L3T3 SVC sender through libvpx + FrameSender.
    #[cfg(feature = "pipeline")]
    svc_sender: Option<SvcSender>,
    /// Scenario `audio-neteq`: the browser's Opus audio through `rtci-audio`'s NetEQ jitter buffer.
    #[cfg(feature = "pipeline")]
    audio_neteq: Option<AudioNetEqPipeline>,
    scenario: Value,
    media_dir: String,
    outgoing: Vec<Outgoing>,
    /// track id -> (receiver kind, rid)
    tracks: HashMap<
        MediaStreamTrackId,
        (
            RtpCodecKind,
            Option<String>,
            rtci::rtp_transceiver::RTCRtpReceiverId,
        ),
    >,
    /// Simulcast layers share one track; each layer's SSRC names its RID.
    rid_by_ssrc: HashMap<u32, String>,
    rtp_by_key: BTreeMap<String, u64>,
    /// RTP packets and octets by payload type as they arrived on the wire, before the engine
    /// (which takes RED apart, for one) saw them.
    wire_rtp_received: BTreeMap<u8, (u64, u64)>,
    /// The same for what the engine put on the wire.
    wire_rtp_sent: BTreeMap<u8, (u64, u64)>,
    /// Datagrams each way by second of the session and kind (RFC 7983 section 7: STUN, DTLS,
    /// RTP, RTCP), for a cell to tell when the peer's media stopped and whether the
    /// transport and this side's RTCP went on (`wireTimeline` in the report).
    wire_timeline: WireTimeline,
    /// Video media packets `?drop_video_every=N` discarded.
    video_dropped: Arc<AtomicU64>,
    /// RTCP packets received, by type (`sr`, `rr`, `nack`, `pli`, `fir`, `twcc`, ...).
    rtcp_by_type: BTreeMap<String, u64>,
    /// `reflect`: the stream each SSRC this side sends carries, by that SSRC: the receiver and
    /// the browser's SSRC it came from. A key-frame request for what this side sends is
    /// passed to the browser for its source stream, as a forwarder does (only the source's
    /// encoder can make the key frame).
    reflected_from: HashMap<u32, (rtci::rtp_transceiver::RTCRtpReceiverId, u32)>,
    /// When a key-frame request was last passed on for each source SSRC.
    last_forwarded_pli: HashMap<u32, Instant>,
    /// Key-frame requests passed on to the browser (`reflect`).
    plis_forwarded: u64,
    /// The SSRCs whose RTP the engine discarded as unassociated (RFC 8830 3.1).
    discarded_ssrcs: Vec<u32>,
    coverage: HashMap<u32, SeqCoverage>,
    dc_echoed: u64,
    /// Data channel messages received, on every channel.
    dc_received: u64,
    /// `?drop_inbound_data=K`.
    inbound_drop: Option<InboundDataDrop>,
    rust_dc: Option<RTCDataChannelId>,
    /// This side's offer is outstanding (have-local-offer).
    have_local_offer: bool,
    rollbacks: u64,
    /// The RTP packets delivered before the answer to this side's last offer was applied
    /// (RFC 3264 section 5.1: media may overtake the answer).
    rtp_before_answer: u64,
    /// The DTLS transports (id, state) when this side last made an offer; those when it made
    /// the offer it last rolled back, and right after that rollback (RFC 9429 5.7: the
    /// rollback restores what the offer changed).
    transports_at_offer: Vec<(String, String)>,
    transports_at_rolled_back_offer: Vec<(String, String)>,
    transports_after_rollback: Vec<(String, String)>,
    connected: bool,
    state: String,
    /// The ICE transports whose DTLS transport reported "connected" in an
    /// `OnTransportEvent` (one per transport of the connection).
    transports_connected: std::collections::HashSet<String>,
    errors: Vec<String>,
}

impl Session {
    fn build_peer_connection(
        local: SocketAddr,
        options: &SessionOptions,
        video_dropped: Arc<AtomicU64>,
    ) -> Result<(RTCPeerConnection, DefaultInterceptorHandles)> {
        let profile = options.profile;
        let mut me = MediaEngine::for_profile(profile);
        me.register_default_codecs()?;
        configure_simulcast_extension_headers(&mut me)?;
        let mut interceptor_options = DefaultInterceptorOptions::for_profile(profile);
        if let Some(on) = options.video_red_ulpfec {
            interceptor_options.video_red_ulpfec = on;
        }
        let (registry, handles) = register_default_interceptors_with_options(
            Registry::new(),
            &mut me,
            &interceptor_options,
        )?;
        // Below the FEC encoder's wire tap (`Slot::FecWireImage`, 1 500) and the transport-wide
        // numbering: the packet was protected and numbered, then lost on its way.
        let registry = match options.drop_video_every {
            Some(every) => registry.with(
                rtci::interceptor::Slot::from(1_400),
                DropEveryNthRedMedia::new(every, video_dropped),
            ),
            None => registry,
        };
        // 256 KiB messages (what Chromium and WebKit state; RFC 8841 6.1), `.local` remote
        // candidates resolved over mDNS (a browser hides its host address by default).
        // Browsers do not announce SCTP message interleaving, and the engine's default then
        // holds what it sends to 16 KB (RFC 8831 section 6.6); the scenarios echo 64 KiB and
        // 256 KiB messages to a browser, so this peer sends as browsers do.
        let setting_engine = SettingEngineBuilder::new()
            .with_behaviour_profile(profile)
            .sctp(|s| {
                s.with_max_message_size(SctpMaxMessageSize::Bounded(
                    SctpMaxMessageSize::MAX_MESSAGE_SIZE,
                ))
                .with_message_size_limit_without_interleaving(false)
            })
            .mdns(|s| s.with_mode(MulticastDnsMode::QueryOnly));
        // The profile's value unless the URL names one (`Rfc`: a new SSRC per clock rate).
        let setting_engine = if options.previous_addresses {
            setting_engine.dtls(|s| s.with_new_association_on_previous_addresses(true))
        } else {
            setting_engine
        };
        let setting_engine = match options.ssrc_per_clock_rate {
            Some(per_clock_rate) => {
                setting_engine.media(|s| s.with_ssrc_per_clock_rate(per_clock_rate))
            }
            None => setting_engine,
        };
        let setting_engine = match options.sctp_receive_buffer {
            Some(size) => setting_engine.sctp(|s| s.with_max_receive_buffer_size(size)),
            None => setting_engine,
        };
        let setting_engine = if options.zero_window_renege {
            setting_engine.sctp(|s| s.with_zero_window_renege(true))
        } else {
            setting_engine
        }
        .build();
        println!(
            "session on {local}: behaviour profile {profile}, bundle policy {}",
            options.bundle_policy.unwrap_or_default()
        );
        let builder = match options.bundle_policy {
            Some(policy) => RTCPeerConnectionBuilder::new().with_configuration(
                RTCConfigurationBuilder::new()
                    .with_bundle_policy(policy)
                    .build(),
            ),
            None => RTCPeerConnectionBuilder::new(),
        };
        let pc = builder
            .with_media_engine(me)
            .with_setting_engine(setting_engine)
            .with_interceptor_registry(registry)
            .build(Instant::now())?;
        Ok((pc, handles))
    }

    async fn run(
        ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
        ip: IpAddr,
        media_dir: String,
        options: SessionOptions,
    ) -> Result<()> {
        let (mut ws_tx, mut ws_rx) = ws.split();
        let sock = UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
        let local = sock.local_addr()?;
        let video_dropped = Arc::new(AtomicU64::new(0));
        let (pc, interceptor_handles) =
            Self::build_peer_connection(local, &options, video_dropped.clone())?;
        let drop_inbound_data = options.drop_inbound_data;
        let mdns = match ip {
            IpAddr::V4(v4) => match rtci::mdns::MulticastSocket::new()
                .with_interface(v4)
                .into_std()
                .and_then(|s| {
                    s.set_nonblocking(true)?;
                    UdpSocket::from_std(s)
                }) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("no mDNS socket ({e}); .local candidates will not resolve");
                    None
                }
            },
            IpAddr::V6(_) => None,
        };
        let (tcp_in, mut tcp_in_rx) = mpsc::unbounded_channel();
        let mut s = Session {
            pc,
            interceptor_handles,
            session_options: options,
            cc: CcTelemetry::new(Instant::now()),
            sock,
            local,
            transport_socks: vec![],
            ice_ip: ip,
            mdns,
            tcp_listener: None,
            tcp_local: None,
            tcp_out: HashMap::new(),
            driver: None,
            udp_blocked: false,
            tcp_in,
            candidates_added: false,
            trickle_local: false,
            out: vec![],
            media: String::new(),
            #[cfg(feature = "pipeline")]
            video_pipeline: None,
            #[cfg(feature = "pipeline")]
            svc_sender: None,
            #[cfg(feature = "pipeline")]
            audio_neteq: None,
            scenario: Value::Null,
            media_dir,
            outgoing: vec![],
            tracks: HashMap::new(),
            rid_by_ssrc: HashMap::new(),
            rtp_by_key: BTreeMap::new(),
            wire_rtp_received: BTreeMap::new(),
            wire_rtp_sent: BTreeMap::new(),
            wire_timeline: WireTimeline::new(Instant::now()),
            video_dropped,
            rtcp_by_type: BTreeMap::new(),
            reflected_from: HashMap::new(),
            last_forwarded_pli: HashMap::new(),
            plis_forwarded: 0,
            discarded_ssrcs: vec![],
            coverage: HashMap::new(),
            dc_echoed: 0,
            dc_received: 0,
            inbound_drop: drop_inbound_data.map(|nth| InboundDataDrop {
                nth,
                seen: 0,
                size: None,
                dropped: 0,
            }),
            rust_dc: None,
            have_local_offer: false,
            rollbacks: 0,
            rtp_before_answer: 0,
            transports_at_offer: vec![],
            transports_at_rolled_back_offer: vec![],
            transports_after_rollback: vec![],
            connected: false,
            state: "new".to_owned(),
            transports_connected: Default::default(),
            errors: vec![],
        };

        let mut buf = vec![0u8; 2048];
        let mut mbuf = vec![0u8; 2048];
        let mut tbuf = vec![0u8; 2048];
        loop {
            let tick_now = Instant::now();
            s.pump_video_pipeline(tick_now);
            s.pump_audio_neteq(tick_now);
            s.drive()?;
            for v in s.out.drain(..) {
                ws_tx.send(Message::Text(v.to_string().into())).await?;
            }
            let now = Instant::now();
            let mut wake =
                s.pc.poll_timeout()
                    .unwrap_or(now + Duration::from_millis(100));
            for o in &s.outgoing {
                if o.source.is_some() {
                    wake = wake.min(o.next);
                }
            }
            if let Some(t) = s.video_pipeline_timeout(now) {
                wake = wake.min(t);
            }
            if let Some(t) = s.svc_next() {
                wake = wake.min(t);
            }
            if let Some(t) = s.audio_neteq_timeout() {
                wake = wake.min(t);
            }
            let delay = wake
                .saturating_duration_since(now)
                .min(Duration::from_millis(100));
            tokio::select! {
                msg = ws_rx.next() => match msg {
                    Some(Ok(Message::Text(t))) => {
                        let v: Value = serde_json::from_str(&t)?;
                        if let Err(e) = s.on_signal(v) {
                            s.errors.push(format!("{e:#}"));
                            s.out.push(json!({"type": "error", "error": format!("{e:#}")}));
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                },
                res = s.sock.recv_from(&mut buf) => {
                    let (n, peer) = res?;
                    let local = s.local;
                    s.feed(local, peer, TransportProtocol::UDP, &buf[..n]);
                }
                res = recv_any(&s.transport_socks, &mut tbuf) => {
                    if let Ok((n, peer, local)) = res {
                        s.feed(local, peer, TransportProtocol::UDP, &tbuf[..n]);
                    }
                }
                res = recv_opt(&s.mdns, &mut mbuf) => {
                    if let Ok((n, peer)) = res
                        && let Some(local) = s.mdns.as_ref().and_then(|m| m.local_addr().ok())
                    {
                        s.feed(local, peer, TransportProtocol::UDP, &mbuf[..n]);
                    }
                }
                res = accept_opt(&s.tcp_listener) => {
                    if let Ok((stream, from)) = res {
                        s.on_tcp_connection(stream, from);
                    }
                }
                input = driver_next(&mut s.driver) => s.on_driver_input(input),
                Some((from, frame)) = tcp_in_rx.recv() => {
                    if let Some(local) = s.tcp_local {
                        s.feed(local, from, TransportProtocol::TCP, &frame);
                    }
                }
                _ = tokio::time::sleep(delay) => {
                    let _ = s.pc.handle_timeout(Instant::now());
                }
            }
        }
        let _ = s.pc.close();
        Ok(())
    }

    fn feed(&mut self, local: SocketAddr, peer: SocketAddr, proto: TransportProtocol, data: &[u8]) {
        if self.udp_blocked && proto == TransportProtocol::UDP && local == self.local {
            return;
        }
        // Counted from the first data channel message on: before it, a DTLS 1.3 handshake
        // flight is large ciphertext with the unified header too.
        if proto == TransportProtocol::UDP
            && self.dc_received > 0
            && self.inbound_drop.as_mut().is_some_and(|d| d.drops(data))
        {
            return;
        }
        count_wire_rtp(&mut self.wire_rtp_received, data);
        self.wire_timeline
            .count(Instant::now(), WireDirection::Received, data);
        let _ = self.pc.handle_read(TaggedBytesMut {
            now: Instant::now(),
            transport: TransportContext {
                local_addr: local,
                peer_addr: peer,
                ecn: None,
                transport_protocol: proto,
            },
            message: BytesMut::from(data),
        });
    }

    /// What the stream driver has for the engine (scenario `engine_tcp`).
    fn on_driver_input(&mut self, input: stream_driver::DriverInput) {
        let now = Instant::now();
        match input {
            stream_driver::DriverInput::Event(event) => {
                let _ = self.pc.handle_stream_event(now, event);
            }
            stream_driver::DriverInput::Read { id, data } => {
                let _ = self.pc.handle_stream_read(now, id, &data);
            }
            stream_driver::DriverInput::Accepted(accepted) => {
                if let Some(id) = self.pc.handle_stream_accepted(
                    now,
                    accepted.listener,
                    accepted.local,
                    accepted.remote,
                ) && let Some(driver) = self.driver.as_mut()
                {
                    driver.adopt(id, accepted);
                }
            }
        }
    }

    /// A browser's active ICE-TCP connection to our passive candidate: RFC 4571 frames in both
    /// directions, each read frame handed to the session loop.
    fn on_tcp_connection(&mut self, stream: tokio::net::TcpStream, from: SocketAddr) {
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let tx = self.tcp_in.clone();
        tokio::spawn(async move {
            let mut decoder = TcpFrameDecoder::new();
            let mut b = vec![0u8; 16384];
            loop {
                match rd.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        decoder.extend_from_slice(&b[..n]);
                        while let Some(frame) = decoder.next_packet() {
                            if tx.send((from, frame)).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        let (otx, mut orx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(f) = orx.recv().await {
                if wr.write_all(&f).await.is_err() {
                    break;
                }
            }
        });
        self.tcp_out.insert(from, otx);
    }

    /// Adds this side's host candidates (before the first answer or offer, so the description
    /// carries them): UDP unless the scenario says `"udp": false`, and a passive TCP one with
    /// `"ice_tcp": true`.
    fn add_candidates(&mut self) -> Result<()> {
        if self.candidates_added {
            return Ok(());
        }
        self.candidates_added = true;
        if self.scenario["engine_tcp"].as_bool().unwrap_or(false) {
            self.driver = Some(stream_driver::StreamDriver::default());
            self.udp_blocked = self.scenario["udp_blocked"].as_bool().unwrap_or(false);
        }
        if self.scenario["udp"].as_bool().unwrap_or(true) {
            let host = CandidateHostConfig {
                base_config: CandidateConfig {
                    network: "udp".to_owned(),
                    address: self.local.ip().to_string(),
                    port: self.local.port(),
                    component: 1,
                    ..Default::default()
                },
                ..Default::default()
            }
            .new_candidate_host()?;
            self.pc
                .add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        }
        if self.scenario["ice_tcp"].as_bool().unwrap_or(false) {
            let std_listener = std::net::TcpListener::bind(SocketAddr::new(self.ice_ip, 0))?;
            std_listener.set_nonblocking(true)?;
            let listener = TcpListener::from_std(std_listener)?;
            let addr = listener.local_addr()?;
            let host = CandidateHostConfig {
                base_config: CandidateConfig {
                    network: "tcp".to_owned(),
                    address: addr.ip().to_string(),
                    port: addr.port(),
                    component: 1,
                    ..Default::default()
                },
                tcp_type: TcpType::Passive,
            }
            .new_candidate_host()?;
            self.pc
                .add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
            self.tcp_listener = Some(listener);
            self.tcp_local = Some(addr);
        }
        Ok(())
    }

    /// A host candidate, on a socket of its own, for each transport but the first: the
    /// sections a browser offers outside a BUNDLE group (`bundlePolicy: "max-compat"` with the
    /// group removed) each have one (RFC 9429 section 5.3.1).
    fn add_transport_candidates(&mut self) -> Result<()> {
        for (mid, index) in self.pc.ice_transport_sections().into_iter().skip(1) {
            if self.transport_socks.iter().any(|(_, _, m)| *m == mid) {
                continue;
            }
            let std_sock = std::net::UdpSocket::bind(SocketAddr::new(self.ice_ip, 0))?;
            std_sock.set_nonblocking(true)?;
            let sock = UdpSocket::from_std(std_sock)?;
            let local = sock.local_addr()?;
            let host = CandidateHostConfig {
                base_config: CandidateConfig {
                    network: "udp".to_owned(),
                    address: local.ip().to_string(),
                    port: local.port(),
                    component: 1,
                    ..Default::default()
                },
                ..Default::default()
            }
            .new_candidate_host()?;
            let mut candidate = RTCIceCandidate::from(&host).to_json()?;
            candidate.sdp_mid = Some(mid.clone());
            candidate.sdp_mline_index = Some(index);
            self.pc.add_local_candidate(candidate)?;
            self.transport_socks.push((sock, local, mid));
        }
        Ok(())
    }

    /// `OnLocalCandidatesNeeded`: the transport of `needed.mids[0]` holds none of its local
    /// candidates any more. When its previous addresses are refused (a new DTLS association
    /// runs on a new 3-tuple, RFC 8842 section 5.1) a new UDP socket takes their place: the
    /// previous one stays open (read and written as a transport socket) for the packets of the
    /// pair still selected. Otherwise (`DiscardedBySetting`) the same socket's candidate is
    /// given again. The candidate goes to the browser by trickle ICE.
    fn gather_anew(
        &mut self,
        needed: &rtci::peer_connection::event::RTCLocalCandidatesNeededEvent,
    ) -> Result<()> {
        let Some(mid) = needed.mids.first().cloned() else {
            return Ok(());
        };
        self.trickle_local = true;
        let main = needed.refused_addresses.contains(&self.local)
            || !self
                .transport_socks
                .iter()
                .any(|(_, _, m)| needed.mids.contains(m));
        let local = if !needed.reason.needs_new_addresses() {
            if main {
                self.local
            } else {
                self.transport_socks
                    .iter()
                    .find(|(_, _, m)| needed.mids.contains(m))
                    .map(|(_, local, _)| *local)
                    .unwrap_or(self.local)
            }
        } else {
            let std_sock = std::net::UdpSocket::bind(SocketAddr::new(self.ice_ip, 0))?;
            std_sock.set_nonblocking(true)?;
            let sock = UdpSocket::from_std(std_sock)?;
            let local = sock.local_addr()?;
            if main {
                // The previous socket is read and written as a transport socket from now on.
                let previous = std::mem::replace(&mut self.sock, sock);
                let previous_local = std::mem::replace(&mut self.local, local);
                self.transport_socks.push((
                    previous,
                    previous_local,
                    format!("previous:{previous_local}"),
                ));
            } else {
                for entry in self
                    .transport_socks
                    .iter_mut()
                    .filter(|(_, _, m)| needed.mids.contains(m))
                {
                    entry.2 = format!("previous:{}", entry.1);
                }
                self.transport_socks.push((sock, local, mid.clone()));
            }
            local
        };
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: local.ip().to_string(),
                port: local.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        let mut candidate = RTCIceCandidate::from(&host).to_json()?;
        candidate.sdp_mid = Some(mid.clone());
        candidate.sdp_mline_index = needed.sdp_mline_index;
        self.pc.add_local_candidate(candidate)?;
        self.pc.add_local_candidate(RTCIceCandidateInit {
            sdp_mid: Some(mid),
            sdp_mline_index: needed.sdp_mline_index,
            ..Default::default()
        })?;
        Ok(())
    }

    /// The connection's DTLS transports: (id, state).
    fn dtls_transport_states(&self) -> Vec<(String, String)> {
        self.pc
            .dtls_transports()
            .iter()
            .map(|t| (format!("{:?}", t.id()), t.state().to_string()))
            .collect()
    }

    fn send_offer(&mut self) -> Result<()> {
        self.transports_at_offer = self.dtls_transport_states();
        self.add_candidates()?;
        let offer = self.pc.create_offer(None)?;
        self.pc
            .set_local_description(Instant::now(), offer.clone())?;
        // The offer's other transports (RFC 9429 section 5.2.1: under `balanced` the first
        // section of each media type has one) get their candidates, which the local
        // description then lists.
        self.add_transport_candidates()?;
        let sdp = self
            .pc
            .local_description()
            .map_or(offer.sdp, |description| description.sdp);
        self.have_local_offer = true;
        self.out.push(json!({"type": "offer", "sdp": sdp}));
        Ok(())
    }

    fn on_signal(&mut self, v: Value) -> Result<()> {
        match v["type"].as_str().unwrap_or_default() {
            "offer" => {
                self.take_scenario(&v)?;
                self.add_candidates()?;
                // Glare: as the polite peer (RFC 9429 4.1.8.2, perfect negotiation), roll our
                // own offer back, answer theirs, then offer again.
                let reoffer = self.have_local_offer;
                if reoffer {
                    self.pc.set_local_description(
                        Instant::now(),
                        RTCSessionDescription::rollback(None)?,
                    )?;
                    self.have_local_offer = false;
                    self.rollbacks += 1;
                    self.transports_at_rolled_back_offer = self.transports_at_offer.clone();
                    self.transports_after_rollback = self.dtls_transport_states();
                }
                let offer =
                    RTCSessionDescription::offer(v["sdp"].as_str().unwrap_or_default().to_owned())?;
                self.pc.set_remote_description(Instant::now(), offer)?;
                self.add_transport_candidates()?;
                let answer = self.pc.create_answer(None)?;
                self.pc
                    .set_local_description(Instant::now(), answer.clone())?;
                self.out.push(json!({"type": "answer", "sdp": answer.sdp}));
                if reoffer {
                    self.send_offer()?;
                }
            }
            "answer" => {
                let answer = RTCSessionDescription::answer(
                    v["sdp"].as_str().unwrap_or_default().to_owned(),
                )?;
                self.rtp_before_answer = self.rtp_by_key.values().sum();
                self.pc.set_remote_description(Instant::now(), answer)?;
                self.have_local_offer = false;
            }
            "candidate" => {
                if v["candidate"].is_null() || v["candidate"]["candidate"].as_str() == Some("") {
                    return Ok(()); // end of candidates
                }
                let c: RTCIceCandidateInit = serde_json::from_value(v["candidate"].clone())?;
                self.pc.add_remote_candidate(c)?;
            }
            "request-offer" => {
                self.take_scenario(&v)?;
                let tracks: Vec<String> = v["tracks"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|t| t.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                // Sections this side only receives in ("audio" / "video"): what the browser
                // sends there may arrive before its answer does.
                let receive: Vec<RtpCodecKind> = v["receive"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|kind| match kind.as_str() {
                                Some("audio") => Some(RtpCodecKind::Audio),
                                Some("video") => Some(RtpCodecKind::Video),
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if v["ice_restart"].as_bool().unwrap_or(false) {
                    self.pc.restart_ice();
                }
                // With tracks, `data_channel` opens the channel too, before or after them.
                let data_channel = v["data_channel"].as_str();
                if !matches!(data_channel, None | Some("before") | Some("after")) {
                    return Err(anyhow!("request-offer: data_channel {data_channel:?}"));
                }
                let only_data = tracks.is_empty() && receive.is_empty();
                if only_data || data_channel == Some("before") {
                    let dc = self.pc.create_data_channel("from-rust", None)?;
                    self.rust_dc = Some(dc.id());
                }
                for kind in receive {
                    self.pc.add_transceiver_from_kind(
                        kind,
                        Some(rtci::rtp_transceiver::RTCRtpTransceiverInit::recvonly()),
                    )?;
                }
                for name in tracks {
                    self.add_send_track(&name.to_ascii_uppercase(), true)?;
                }
                if !only_data && data_channel == Some("after") {
                    let dc = self.pc.create_data_channel("from-rust", None)?;
                    self.rust_dc = Some(dc.id());
                }
                self.send_offer()?;
            }
            "switch-codec" => {
                let name = v["codec"].as_str().unwrap_or_default().to_ascii_uppercase();
                let o = self
                    .outgoing
                    .iter_mut()
                    .find(|o| codec_kind(&o.codec) == RtpCodecKind::Audio)
                    .ok_or_else(|| anyhow!("no audio track to switch"))?;
                // From one G.711 law to the other the tone goes on: its packetizer (timestamps)
                // and its sample clock; only the payload type and the law change.
                let previous = o.tone.take();
                o.tone = match name.as_str() {
                    "OPUS" => None,
                    "PCMU" | "PCMA" => {
                        let (packetizer, sample) =
                            previous.map_or((None, 0), |t| (t.packetizer, t.sample));
                        Some(ToneSource {
                            alaw: name == "PCMA",
                            mime: format!("audio/{name}"),
                            packetizer,
                            sample,
                        })
                    }
                    other => return Err(anyhow!("switch-codec: unknown codec {other:?}")),
                };
            }
            "replace-track" => {
                let kind = match v["kind"].as_str() {
                    Some("audio") => RtpCodecKind::Audio,
                    _ => RtpCodecKind::Video,
                };
                let with_track = v["track"].as_bool().unwrap_or(true);
                let i = self
                    .outgoing
                    .iter()
                    .position(|o| codec_kind(&o.codec) == kind)
                    .ok_or_else(|| anyhow!("replace-track: no {kind} track"))?;
                let (sender, track) = (self.outgoing[i].sender, self.outgoing[i].track.clone());
                self.pc
                    .rtp_sender(sender)
                    .ok_or_else(|| anyhow!("replace-track: no sender"))?
                    .replace_track(with_track.then_some(track))?;
                let now = Instant::now();
                let o = &mut self.outgoing[i];
                o.suspended = !with_track;
                if with_track {
                    o.next = now;
                } else {
                    o.paused_at.get_or_insert(now);
                }
            }
            "svc-target" => {
                let spatial = v["spatial"].as_u64().unwrap_or(2).min(2) as u8;
                let temporal = v["temporal"].as_u64().unwrap_or(2).min(2) as u8;
                self.set_svc_target(spatial, temporal);
            }
            "cc-pause" => {
                let paused = v["paused"].as_bool().unwrap_or(true);
                let now = Instant::now();
                for o in &mut self.outgoing {
                    if matches!(o.source, Some(Source::SyntheticVideo(_))) {
                        o.suspended = paused;
                        if paused {
                            o.paused_at.get_or_insert(now);
                        } else {
                            o.next = now;
                        }
                    }
                }
            }
            "report" => {
                let mut sent: Vec<Value> = vec![];
                for o in &self.outgoing {
                    // The SSRC the encoding sends with now (RFC 7160 4.1 moves it).
                    let wire = self.pc.rtp_sender(o.sender).and_then(|mut s| {
                        s.get_parameters()
                            .encodings
                            .first()
                            .and_then(|e| e.rtp_coding_parameters.ssrc)
                    });
                    sent.push(json!({
                        "mime": o.codec.mime_type,
                        "frames": o.sent_frames,
                        "ssrc": o.ssrc,
                        "wireSsrc": wire,
                        "tone": o.tone.as_ref().map(|t| t.mime.clone()),
                        "suspended": o.suspended,
                    }));
                }
                let coverage: Vec<Value> = self.coverage.values().map(|c| c.report(50)).collect();
                let answer = self
                    .pc
                    .local_description()
                    .map(|d| d.sdp)
                    .unwrap_or_default();
                let audio_neteq = self.audio_neteq_report();
                let stats = self.stats();
                let sctp = self.pc.sctp().map(|t| {
                    json!({
                        "state": t.state().to_string(),
                        "maxMessageSize": t.max_message_size(),
                        "maxChannels": t.max_channels(),
                    })
                });
                let sctp_stats =
                    self.pc
                        .sctp()
                        .and_then(|t| t.association_stats())
                        .map(|mut st| {
                            json!({
                                "datas": st.get_num_datas(),
                                "sacks": st.get_num_sacks(),
                                "reneged": st.get_num_reneged(),
                                "closedWindowGapFills": st.get_num_closed_window_gap_fills(),
                                "retransmissions": st.get_num_retransmissions(),
                            })
                        });
                let inbound_dropped = self
                    .inbound_drop
                    .as_ref()
                    .map(|d| json!({"count": d.dropped, "size": d.size, "largeSeen": d.seen}));
                let pipeline = self.video_pipeline_report();
                let svc = self.svc_report();
                self.out.push(json!({
                    "type": "report",
                    "rtp": self.rtp_by_key,
                    "wireRtp": {
                        "received": wire_rtp_json(&self.wire_rtp_received),
                        "sent": wire_rtp_json(&self.wire_rtp_sent),
                    },
                    "wireTimeline": self.wire_timeline.json(),
                    "wireTimelineNow": self.wire_timeline.start.elapsed().as_secs_f64(),
                    "dc_echoed": self.dc_echoed,
                    "dcReceived": self.dc_received,
                    "sent": sent,
                    "coverage": coverage,
                    "state": self.state,
                    "cryptex": self.pc.cryptex_negotiated(),
                    "rollbacks": self.rollbacks,
                    "rtpBeforeAnswer": self.rtp_before_answer,
                    "discardedRtp": self.pc.discarded_rtp_packets(),
                    "unnegotiatedPayloadTypeRtp": self.pc.unnegotiated_payload_type_rtp_packets(),
                    "transportsAtRolledBackOffer": self.transports_at_rolled_back_offer,
                    "transportsAfterRollback": self.transports_after_rollback,
                    "local_sdp": answer,
                    "stats": stats,
                    "transportsConnected": self.transports_connected.len(),
                    "rtcp": self.rtcp_by_type,
                    "plisForwarded": self.plis_forwarded,
                    "discardedSsrcs": self.discarded_ssrcs,
                    "sctp": sctp,
                    "sctpStats": sctp_stats,
                    "inboundDropped": inbound_dropped,
                    "fec": self.fec_stats(),
                    "videoDropped": self.video_dropped.load(Ordering::Relaxed),
                    "pipeline": pipeline,
                    "svc": svc,
                    "audioNetEq": audio_neteq,
                    "cc": self.cc.report(self.session_options.profile, &self.interceptor_handles),
                    "errors": self.errors,
                }));
            }
            other => return Err(anyhow!("unknown message type {other:?}")),
        }
        Ok(())
    }

    /// The engine's FEC counts that webrtc-stats has no member for
    /// (`RTCPeerConnection::fec_stats`): per outbound stream the FEC sent, per inbound stream
    /// the FEC received (all carriages, in RED among them), the packets FEC rebuilt and the
    /// discards by reason.
    fn fec_stats(&self) -> Value {
        let stats = self.pc.fec_stats();
        json!({
            "sent": stats.sent.iter().map(|s| json!({
                "ssrc": s.ssrc,
                "fecPacketsSent": s.fec_packets_sent,
                "fecBytesSent": s.fec_bytes_sent,
            })).collect::<Vec<_>>(),
            "received": stats.received.iter().map(|r| json!({
                "ssrc": r.ssrc,
                "fecPacketsReceived": r.fec_packets_received,
                "fecBytesReceived": r.fec_bytes_received,
                "fecPacketsInRed": r.fec_packets_in_red,
                "packetsRecovered": r.packets_recovered,
                "fecPacketsDiscarded": r.fec_packets_discarded,
                "discardedUnneeded": r.discarded_unneeded,
                "discardedExpired": r.discarded_expired,
                "discardedRejected": r.discarded_rejected,
            })).collect::<Vec<_>>(),
        })
    }

    /// The W3C stats a test compares with the browser's: RTP counters per SSRC, the remote
    /// candidates and the candidate pairs. A remote `.local` candidate keeps its name as its
    /// stats address after it resolves (the resolved address is not exposed,
    /// draft-ietf-mmusic-mdns-ice-candidates); the agent pairs it only once the name resolved,
    /// so a pair whose remote is that candidate shows the resolution.
    fn stats(&mut self) -> Value {
        let report = self.pc.get_stats(Instant::now(), StatsSelector::None);
        let inbound: Vec<Value> = report
            .inbound_rtp_streams()
            .map(|i| {
                let r = &i.received_rtp_stream_stats;
                json!({
                    "ssrc": r.rtp_stream_stats.ssrc,
                    "kind": r.rtp_stream_stats.kind.to_string(),
                    "packetsReceived": r.packets_received,
                    "w3c": serde_json::to_value(i).unwrap_or(Value::Null),
                })
            })
            .collect();
        // What the peer's RTCP reports said, as the engine took them in: a sender report makes
        // a remote-outbound-rtp (its `reportsSent` counts them), a report block about one of
        // this side's streams a remote-inbound-rtp (W3C webrtc-stats 7.5, 7.6). The engine's
        // RTCP session consumes SR and RR itself (they never reach `poll_read`), so these are
        // where a peer's reports show.
        let remote_inbound: Vec<Value> = report
            .iter()
            .filter_map(|e| match e {
                RTCStatsReportEntry::RemoteInboundRtp(r) => serde_json::to_value(r).ok(),
                _ => None,
            })
            .collect();
        let remote_outbound: Vec<Value> = report
            .iter()
            .filter_map(|e| match e {
                RTCStatsReportEntry::RemoteOutboundRtp(r) => serde_json::to_value(r).ok(),
                _ => None,
            })
            .collect();
        let outbound: Vec<Value> = report
            .outbound_rtp_streams()
            .map(|o| {
                let r = &o.sent_rtp_stream_stats;
                json!({
                    "ssrc": r.rtp_stream_stats.ssrc,
                    "kind": r.rtp_stream_stats.kind.to_string(),
                    "packetsSent": r.packets_sent,
                    "w3c": serde_json::to_value(o).unwrap_or(Value::Null),
                })
            })
            .collect();
        let remote_candidates: Vec<Value> = report
            .iter()
            .filter_map(|e| match e {
                RTCStatsReportEntry::RemoteCandidate(c) => Some(json!({
                    "type": c.candidate_type.to_string(),
                    "address": c.address,
                    "port": c.port,
                    "protocol": c.protocol,
                })),
                _ => None,
            })
            .collect();
        let candidate_pairs: Vec<Value> = report
            .candidate_pairs()
            .map(|p| {
                let remote = report.iter().find_map(|e| match e {
                    RTCStatsReportEntry::RemoteCandidate(c)
                        if c.stats.id == p.remote_candidate_id =>
                    {
                        Some(c)
                    }
                    _ => None,
                });
                json!({
                    "state": p.state,
                    "nominated": p.nominated,
                    "remoteType": remote.map(|c| c.candidate_type.to_string()),
                    "remoteAddress": remote.map(|c| c.address.clone()),
                    "remotePort": remote.map(|c| c.port),
                })
            })
            .collect();
        let transports: Vec<Value> = report
            .iter()
            .filter_map(|e| match e {
                RTCStatsReportEntry::Transport(t) => {
                    // The selected pair's two candidates, as W3C RTCIceCandidateStats.
                    let candidate = |id: &str| match report.get(id) {
                        Some(
                            RTCStatsReportEntry::LocalCandidate(c)
                            | RTCStatsReportEntry::RemoteCandidate(c),
                        ) => serde_json::to_value(c).unwrap_or(Value::Null),
                        _ => Value::Null,
                    };
                    let selected = report.iter().find_map(|e| match e {
                        RTCStatsReportEntry::IceCandidatePair(p)
                            if !t.selected_candidate_pair_id.is_empty()
                                && p.stats.id == t.selected_candidate_pair_id =>
                        {
                            Some(json!({
                                "local": candidate(&p.local_candidate_id),
                                "remote": candidate(&p.remote_candidate_id),
                            }))
                        }
                        _ => None,
                    });
                    Some(json!({
                        "dtlsState": t.dtls_state.to_string(),
                        "selectedCandidatePairId": t.selected_candidate_pair_id,
                        "tlsVersion": t.tls_version,
                        "dtlsCipher": t.dtls_cipher,
                        "tlsGroup": report.tls_group(&t.stats.id),
                        "srtpCipher": t.srtp_cipher,
                        "dtlsRole": serde_json::to_value(t).ok().and_then(|v| v.get("dtlsRole").cloned()),
                        "selectedPair": selected,
                        "packetsReceived": t.packets_received,
                        "bytesReceived": t.bytes_received,
                    }))
                }
                _ => None,
            })
            .collect();
        json!({
            "transports": transports,
            "inbound": inbound,
            "outbound": outbound,
            "remoteInbound": remote_inbound,
            "remoteOutbound": remote_outbound,
            "remoteCandidates": remote_candidates,
            "candidatePairs": candidate_pairs,
        })
    }

    /// The scenario, from the first message that carries one: the browser's first offer, or
    /// its first request for an offer of ours when this side offers first. It is set up
    /// before this side sets any description, since some of it (the header encryption policy)
    /// cannot change afterwards.
    fn take_scenario(&mut self, v: &Value) -> Result<()> {
        if self.scenario.is_null() && !v["scenario"].is_null() {
            self.scenario = v["scenario"].clone();
            self.setup_scenario()?;
        }
        Ok(())
    }

    fn setup_scenario(&mut self) -> Result<()> {
        let sc = self.scenario.clone();
        if let Some(name) = sc["profile"].as_str() {
            let named = BehaviourProfile::from_name(name)
                .ok_or_else(|| anyhow!("scenario: unknown profile {name:?}"))?;
            if named != self.session_options.profile {
                self.session_options.profile = named;
                let (pc, handles) = Self::build_peer_connection(
                    self.local,
                    &self.session_options,
                    self.video_dropped.clone(),
                )?;
                self.pc = pc;
                self.interceptor_handles = handles;
            }
        }
        for n in sc["negotiated"].as_array().cloned().unwrap_or_default() {
            let init = RTCDataChannelInit {
                ordered: n["ordered"].as_bool().unwrap_or(true),
                negotiated: n["id"].as_u64().map(|id| id as u16),
                ..Default::default()
            };
            self.pc
                .create_data_channel(n["label"].as_str().unwrap_or("negotiated"), Some(init))?;
        }
        // A scenario that names no policy keeps headers in the clear, as before the W3C
        // default ("negotiate") became the engine's.
        let policy = match sc["cryptex"].as_str() {
            Some("negotiate") => RTCRtpHeaderEncryptionPolicy::Negotiate,
            Some("require") => RTCRtpHeaderEncryptionPolicy::Require,
            _ => RTCRtpHeaderEncryptionPolicy::Disable,
        };
        self.pc.set_rtp_header_encryption_policy(policy)?;
        self.media = sc["media"].as_str().unwrap_or("").to_owned();
        if self.media == "send-svc" {
            self.start_svc_sender()?;
            return Ok(());
        }
        if self.media == "cc-send" {
            let video_codec = sc["video"].as_str().unwrap_or("VP8").to_ascii_uppercase();
            self.add_cc_send_track(&video_codec)?;
            return Ok(());
        }
        if self.media != "reflect" && self.media != "send" {
            return Ok(());
        }
        let mut names = vec![];
        if let Some(v) = sc["video"].as_str() {
            names.push(v.to_ascii_uppercase());
        }
        if sc["audio"].as_bool().unwrap_or(false) {
            names.push("OPUS".to_owned());
        }
        let with_source = self.media == "send";
        for name in names {
            self.add_send_track(&name, with_source)?;
        }
        Ok(())
    }

    /// Adds a synthetic video track paced to GCC's `target_bitrate()` (`cc-send` scenario).
    fn add_cc_send_track(&mut self, name: &str) -> Result<()> {
        let (c, kind) = codec(name).ok_or_else(|| anyhow!("unknown codec {name}"))?;
        if kind != RtpCodecKind::Video {
            return Err(anyhow!("cc-send requires a video codec, got {name}"));
        }
        let ssrc = rand::random::<u32>();
        let track = MediaStreamTrack::new(
            format!("rust-stream-{kind}"),
            format!("rust-track-cc-{name}"),
            format!("rust-track-{kind}"),
            kind,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: c.clone(),
                ..Default::default()
            }],
        );
        let sender = self.pc.add_track(track.clone())?;
        let fps = self.scenario["fps"].as_u64().unwrap_or(30).clamp(5, 60) as u32;
        let initial_bps = self.scenario["initial_kbps"].as_f64().unwrap_or(300.0) * 1_000.0;
        let min_bps = self.scenario["min_kbps"].as_f64().unwrap_or(50.0) * 1_000.0;
        let max_bps = self.scenario["max_kbps"].as_f64().unwrap_or(4_000.0) * 1_000.0;
        self.interceptor_handles
            .congestion_control
            .set_min_bitrate(Some(min_bps));
        self.interceptor_handles
            .congestion_control
            .set_session_bitrate_limit(Some(max_bps));
        self.outgoing.push(Outgoing {
            sender,
            ssrc,
            codec: c,
            source: Some(Source::SyntheticVideo(SyntheticVideo {
                fps,
                initial_bps,
                min_bps,
                max_bps,
                frame_index: 0,
            })),
            packetizer: None,
            next: Instant::now(),
            sent_frames: 0,
            tone: None,
            paused_at: None,
            track,
            suspended: false,
            next_sequence: None,
        });
        Ok(())
    }

    /// Adds a send track for codec `name`; with `with_source` it streams that codec's fixture
    /// (the scenario's `fixture` may name another file).
    fn add_send_track(&mut self, name: &str, with_source: bool) -> Result<()> {
        let (c, kind) = codec(name).ok_or_else(|| anyhow!("unknown codec {name}"))?;
        let ssrc = rand::random::<u32>();
        let track = MediaStreamTrack::new(
            format!("rust-stream-{kind}"),
            format!("rust-track-{kind}-{name}"),
            format!("rust-track-{kind}"),
            kind,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: c.clone(),
                ..Default::default()
            }],
        );
        let sender = self.pc.add_track(track.clone())?;
        if kind == RtpCodecKind::Audio
            && let Some(names) = self.scenario["audio_codecs"].as_array()
        {
            let capabilities = self
                .pc
                .rtp_sender(sender)
                .and_then(|s| s.get_capabilities(RtpCodecKind::Audio))
                .map(|c| c.codecs)
                .unwrap_or_default();
            let mut preferences = vec![];
            for name in names.iter().filter_map(Value::as_str) {
                let mime = audio_mime(name).ok_or_else(|| anyhow!("audio_codecs: {name:?}"))?;
                preferences.extend(
                    capabilities
                        .iter()
                        .filter(|c| c.mime_type.eq_ignore_ascii_case(mime))
                        .map(|rtp_codec| RTCRtpCodecParameters {
                            rtp_codec: rtp_codec.clone(),
                            payload_type: 0,
                        }),
                );
            }
            self.pc
                .rtp_transceiver(RTCRtpTransceiverId::from(sender))
                .ok_or_else(|| anyhow!("no transceiver for the audio track"))?
                .set_codec_preferences(preferences)?;
        }
        let source = if with_source {
            let kind_key = if kind == RtpCodecKind::Audio {
                "audio"
            } else {
                "video"
            };
            let file = self.scenario["fixture"][kind_key]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| default_fixture(name).to_owned());
            let path = format!("{}/{file}", self.media_dir);
            let open = || File::open(&path).map(BufReader::new);
            Some(match name {
                "VP8" | "VP9" | "AV1" => Source::Ivf(IVFReader::new(open()?)?.0),
                "H264" => Source::H26x(H26xSampleReader::new(open()?, 1 << 20, false)),
                "H265" => Source::H26x(H26xSampleReader::new(open()?, 1 << 20, true)),
                _ => Source::Ogg(Box::new(OggReader::new(open()?, true)?.0)),
            })
        } else {
            None
        };
        self.outgoing.push(Outgoing {
            sender,
            ssrc,
            codec: c,
            source,
            packetizer: None,
            next: Instant::now(),
            sent_frames: 0,
            tone: None,
            paused_at: None,
            track,
            suspended: false,
            next_sequence: None,
        });
        Ok(())
    }

    fn connected(&self) -> bool {
        self.connected
    }

    fn drive(&mut self) -> Result<()> {
        if let Some(driver) = self.driver.as_mut() {
            while let Some(command) = self.pc.poll_stream_command() {
                driver.execute(command);
            }
            while let Some(transmit) = self.pc.poll_stream_transmit() {
                driver.write(transmit);
            }
        }
        while let Some(m) = self.pc.poll_write() {
            let now = Instant::now();
            count_wire_rtp(&mut self.wire_rtp_sent, &m.message);
            if m.message.len() >= 12
                && (128..=191).contains(&m.message[0])
                && !(192..=223).contains(&m.message[1])
            {
                self.cc.record_tx(now, m.message.len());
            }
            self.wire_timeline
                .count(now, WireDirection::Sent, &m.message);
            let peer = m.transport.peer_addr;
            if self.udp_blocked
                && m.transport.transport_protocol == TransportProtocol::UDP
                && m.transport.local_addr == self.local
            {
                continue;
            }
            if m.transport.transport_protocol == TransportProtocol::TCP {
                if let Some(out) = self.tcp_out.get(&peer) {
                    let _ = out.send(frame_packet(&m.message));
                }
            } else if peer.port() == rtci::mdns::MDNS_PORT
                && let Some(mdns) = &self.mdns
            {
                let _ = mdns.try_send_to(&m.message, peer);
            } else if let Some((sock, _, _)) = self
                .transport_socks
                .iter()
                .find(|(_, local, _)| *local == m.transport.local_addr)
            {
                let _ = sock.try_send_to(&m.message, peer);
            } else {
                let _ = self.sock.try_send_to(&m.message, peer);
            }
        }
        while let Some(e) = self.pc.poll_event() {
            self.on_svc_event(&e);
            match e {
                // Scenario `engine_tcp`: the engine's TCP candidates come after the
                // description; they are trickled (RFC 8838).
                RTCPeerConnectionEvent::OnLocalCandidatesNeeded(needed) => {
                    if let Err(e) = self.gather_anew(&needed) {
                        self.errors.push(format!("gathering anew: {e:#}"));
                    }
                }
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev)
                    if self.driver.is_some() || self.trickle_local =>
                {
                    if let Some(c) = ev.candidate.filter(|c| !c.end_of_candidates)
                        && let Ok(init) = c.to_json()
                    {
                        self.out
                            .push(json!({"type": "candidate", "candidate": init}));
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    let kind = self
                        .pc
                        .rtp_receiver(init.receiver_id)
                        .map(|r| r.track().kind())
                        .unwrap_or(RtpCodecKind::Video);
                    if let Some(rid) = &init.rid {
                        self.rid_by_ssrc.insert(init.ssrc, rid.to_string());
                    }
                    if self.media == "pipeline" && kind == RtpCodecKind::Video {
                        self.start_video_pipeline(init.receiver_id);
                    }
                    if self.media == "audio-neteq" && kind == RtpCodecKind::Audio {
                        self.start_audio_neteq(init.ssrc);
                    }
                    self.tracks.insert(
                        init.track_id,
                        (kind, init.rid.map(|r| r.to_string()), init.receiver_id),
                    );
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id))
                    if Some(id) == self.rust_dc =>
                {
                    if let Some(mut dc) = self.pc.data_channel(id) {
                        let _ = dc.send_text(Instant::now(), "hello-from-rust");
                    }
                }
                RTCPeerConnectionEvent::OnTransportEvent(event)
                    if matches!(
                        event.event,
                        rtci::peer_connection::event::RTCTransportEventKind::DtlsStateChange(
                            rtci::peer_connection::transport::RTCDtlsTransportState::Connected
                        )
                    ) =>
                {
                    self.transports_connected
                        .insert(event.ice_transport.to_string());
                }
                RTCPeerConnectionEvent::OnUnassociatedRtpDiscarded(ssrc) => {
                    self.discarded_ssrcs.push(ssrc);
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(st) => {
                    self.connected =
                        st == rtci::peer_connection::state::RTCPeerConnectionState::Connected;
                    self.state = st.to_string();
                }
                _ => {}
            }
        }
        while let Some(TaggedRTCMessage { message, .. }) = self.pc.poll_read() {
            match message {
                RTCMessage::DataChannelMessage(id, msg) => {
                    self.dc_received += 1;
                    if Some(id) == self.rust_dc || self.scenario["echo"].as_bool() == Some(false) {
                        continue;
                    }
                    if let Some(mut dc) = self.pc.data_channel(id) {
                        let r = if msg.is_string {
                            dc.send_text(
                                Instant::now(),
                                String::from_utf8_lossy(&msg.data).into_owned(),
                            )
                        } else {
                            dc.send(Instant::now(), msg.data)
                        };
                        if r.is_ok() {
                            self.dc_echoed += 1;
                        }
                    }
                }
                RTCMessage::RtpPacket(track_id, pkt) => self.on_rtp(track_id, pkt),
                RTCMessage::RtcpPacket(_, packets) => {
                    for p in &packets {
                        *self.rtcp_by_type.entry(rtcp_name(&p.header())).or_default() += 1;
                    }
                    self.forward_key_frame_requests(&packets);
                }
                _ => {}
            }
        }
        if self.connected() {
            self.send_media()?;
            self.pump_svc(Instant::now())?;
            self.cc
                .maybe_sample(Instant::now(), &self.interceptor_handles);
        }
        Ok(())
    }

    fn on_rtp(&mut self, track_id: MediaStreamTrackId, mut pkt: rtci::rtp::Packet) {
        let Some((kind, rid, receiver_id)) = self.tracks.get(&track_id).cloned() else {
            return;
        };
        let mime = self
            .pc
            .rtp_receiver(receiver_id)
            .and_then(|mut r| {
                r.get_parameters()
                    .rtp_parameters
                    .codecs
                    .iter()
                    .find(|c| c.payload_type == pkt.header.payload_type)
                    .map(|c| c.rtp_codec.mime_type.clone())
            })
            .unwrap_or_else(|| format!("pt{}", pkt.header.payload_type));
        let rid = self.rid_by_ssrc.get(&pkt.header.ssrc).cloned().or(rid);
        let key = format!("{kind}:{}:{}", rid.unwrap_or_else(|| "-".into()), mime);
        *self.rtp_by_key.entry(key.clone()).or_default() += 1;
        let cov = self.coverage.entry(pkt.header.ssrc).or_default();
        cov.key = key;
        cov.add(pkt.header.sequence_number);
        if kind == RtpCodecKind::Video {
            self.cc
                .record_rx_video(Instant::now(), pkt.header.timestamp, pkt.payload.len() + 12);
        }
        if kind == RtpCodecKind::Video && self.video_pipeline_rtp(&pkt) {
            return;
        }
        if kind == RtpCodecKind::Audio && self.audio_neteq_rtp(&pkt) {
            return;
        }
        if self.media != "reflect" {
            return;
        }
        let Some(o) = self.outgoing.iter().find(|o| {
            codec_kind(&o.codec) == kind && o.codec.mime_type.eq_ignore_ascii_case(&mime)
        }) else {
            return;
        };
        let (sender, ssrc, want) = (o.sender, o.ssrc, o.codec.mime_type.clone());
        if let Some(mut s) = self.pc.rtp_sender(sender) {
            let pt = s
                .get_parameters()
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(&want))
                .map(|c| c.payload_type);
            if let Some(pt) = pt {
                pkt.header.payload_type = pt;
                self.reflected_from
                    .insert(ssrc, (receiver_id, pkt.header.ssrc));
                pkt.header.ssrc = ssrc;
                pkt.header.extensions.clear();
                pkt.header.extension = false;
                let _ = s.write_rtp(Instant::now(), pkt);
            }
        }
    }

    /// `reflect`: a Picture Loss Indication or Full Intra Request for a stream this side sends
    /// back asks the browser that sends its source for a key frame (a PLI for the source SSRC,
    /// RFC 4585 6.3.1), at most one every 200 ms per source; the browser repeats a request
    /// that is not answered.
    fn forward_key_frame_requests(&mut self, packets: &[Box<dyn rtci::rtcp::Packet>]) {
        use rtci::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
        use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
        if self.media != "reflect" {
            return;
        }
        let mut asked = Vec::new();
        for p in packets {
            let any = p.as_any();
            if let Some(pli) = any.downcast_ref::<PictureLossIndication>() {
                asked.push(pli.media_ssrc);
            } else if let Some(fir) = any.downcast_ref::<FullIntraRequest>() {
                asked.extend(fir.fir.iter().map(|entry| entry.ssrc));
            }
        }
        let now = Instant::now();
        for ssrc in asked {
            let Some(&(receiver_id, source)) = self.reflected_from.get(&ssrc) else {
                continue;
            };
            if self
                .last_forwarded_pli
                .get(&source)
                .is_some_and(|at| now.saturating_duration_since(*at) < Duration::from_millis(200))
            {
                continue;
            }
            if let Some(mut receiver) = self.pc.rtp_receiver(receiver_id) {
                let pli = PictureLossIndication {
                    sender_ssrc: 0,
                    media_ssrc: source,
                };
                if receiver.write_rtcp(now, vec![Box::new(pli)]).is_ok() {
                    self.last_forwarded_pli.insert(source, now);
                    self.plis_forwarded += 1;
                }
            }
        }
    }

    fn send_media(&mut self) -> Result<()> {
        let now = Instant::now();
        for i in 0..self.outgoing.len() {
            let o = &mut self.outgoing[i];
            if o.source.is_none() || o.suspended || o.next > now {
                continue;
            }
            if o.tone.is_some() {
                self.send_tone(i, now);
                continue;
            }
            // A track added by a renegotiation is not sent until its answer names a payload
            // type for it.
            let Some(pt) = self.pc.rtp_sender(o.sender).and_then(|mut s| {
                s.get_parameters()
                    .rtp_parameters
                    .codecs
                    .iter()
                    .find(|c| {
                        c.rtp_codec
                            .mime_type
                            .eq_ignore_ascii_case(&o.codec.mime_type)
                    })
                    .map(|c| c.payload_type)
            }) else {
                continue;
            };
            // Read current GCC target bitrate (honouring pacer pause when sender share is 0).
            let sender_id = self.outgoing[i].sender;
            let sender_share = self.pc.rtp_sender(sender_id).and_then(|s| {
                let targets = s.target_bitrates();
                (!targets.is_empty()).then(|| targets.iter().map(|(_, bps)| *bps).sum::<f64>())
            });
            let cc_target = self.interceptor_handles.transports.target_bitrate();
            let cc_target = if cc_target > 0.0 {
                cc_target
            } else {
                self.interceptor_handles.congestion_control.target_bitrate()
            };
            let o = &mut self.outgoing[i];
            let pk = o.packetizer.get_or_insert_with(|| {
                Box::new(rtci::rtp::packetizer::new_packetizer(
                    Instant::now(),
                    1200,
                    pt,
                    o.ssrc,
                    o.codec.payloader().expect("payloader"),
                    Box::new(rtci::rtp::sequence::new_random_sequencer()),
                    o.codec.clock_rate,
                ))
            });
            // One frame (an H.264 / H.265 access unit, an Opus packet, or a synthetic frame) per turn.
            let (data, samples, step): (Bytes, u32, Duration) = match o.source.as_mut().unwrap() {
                Source::Ivf(r) => match r.parse_next_frame() {
                    Ok((f, _)) => (f.freeze(), 3000, Duration::from_millis(33)),
                    Err(_) => {
                        o.source = None;
                        continue;
                    }
                },
                Source::H26x(r) => match r.next_sample() {
                    Ok(s) => {
                        let timed = s.timed;
                        (
                            s.data,
                            if timed { 3000 } else { 0 },
                            if timed {
                                Duration::from_millis(33)
                            } else {
                                Duration::ZERO
                            },
                        )
                    }
                    Err(_) => {
                        o.source = None;
                        continue;
                    }
                },
                Source::Ogg(r) => match next_audio_packet(r) {
                    Ok(d) => {
                        let n = opus_packet_samples(&d);
                        (
                            d.freeze(),
                            n,
                            Duration::from_micros(u64::from(n) * 1_000_000 / 48_000),
                        )
                    }
                    Err(_) => {
                        o.source = None;
                        continue;
                    }
                },
                Source::SyntheticVideo(synth) => {
                    let step = Duration::from_micros(1_000_000 / u64::from(synth.fps));
                    let samples = 90_000 / synth.fps;
                    // When the pacer pauses this sender (allocated target == 0), skip this frame.
                    if sender_share.is_some_and(|share| share <= 0.0) {
                        o.paused_at.get_or_insert(now);
                        o.next = now + step;
                        continue;
                    }
                    let effective_bps = sender_share
                        .filter(|&b| b > 0.0)
                        .or((cc_target > 0.0).then_some(cc_target))
                        .unwrap_or(synth.initial_bps);
                    (synth.next_frame(effective_bps), samples, step)
                }
            };
            // Back from the tone: the fixture's timestamps skip the time it was not sent.
            if let Some(paused) = o.paused_at.take() {
                let gap = now.saturating_duration_since(paused);
                pk.skip_samples((gap.as_secs_f64() * f64::from(o.codec.clock_rate)) as u32);
            }
            let packets = pk.packetize(now, &data, samples)?;
            o.sent_frames += 1;
            o.next = now + step;
            let sender = o.sender;
            if let Some(mut s) = self.pc.rtp_sender(sender) {
                let wire = s
                    .get_parameters()
                    .encodings
                    .first()
                    .and_then(|e| e.rtp_coding_parameters.ssrc);
                for mut p in packets {
                    // The encoding's SSRC now: a write with a codec of another clock rate
                    // moves it (RFC 7160 4.1).
                    if let Some(wire) = wire {
                        p.header.ssrc = wire;
                    }
                    // The number the parameters give the format now: the packetizer was made
                    // with the one they gave when the first frame went out.
                    p.header.payload_type = pt;
                    renumber(&mut o.next_sequence, &mut p);
                    let _ = s.write_rtp(now, p);
                }
            }
        }
        Ok(())
    }

    /// One 20 ms frame of outgoing track `i`'s tone (`switch-codec`), on the payload type the
    /// answer gave its format.
    fn send_tone(&mut self, i: usize, now: Instant) {
        let sender = self.outgoing[i].sender;
        let Some(mut s) = self.pc.rtp_sender(sender) else {
            return;
        };
        let parameters = s.get_parameters();
        let o = &mut self.outgoing[i];
        let tone = o.tone.as_mut().expect("a tone");
        let Some(pt) = parameters
            .rtp_parameters
            .codecs
            .iter()
            .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case(&tone.mime))
            .map(|c| c.payload_type)
        else {
            return;
        };
        let wire = parameters
            .encodings
            .first()
            .and_then(|e| e.rtp_coding_parameters.ssrc)
            .unwrap_or(o.ssrc);
        let codec = RTCRtpCodec {
            mime_type: tone.mime.clone(),
            clock_rate: 8000,
            channels: 1,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        };
        let frame = tone.frame();
        let pk = tone.packetizer.get_or_insert_with(|| {
            Box::new(rtci::rtp::packetizer::new_packetizer(
                now,
                1200,
                pt,
                wire,
                codec.payloader().expect("a G.711 payloader"),
                Box::new(rtci::rtp::sequence::new_random_sequencer()),
                8000,
            ))
        });
        let Ok(packets) = pk.packetize(now, &frame, 160) else {
            return;
        };
        o.paused_at.get_or_insert(now);
        o.sent_frames += 1;
        o.next = now + Duration::from_millis(20);
        for mut p in packets {
            p.header.ssrc = wire;
            // The packetizer may be the other law's (`switch-codec`): this one's number.
            p.header.payload_type = pt;
            renumber(&mut o.next_sequence, &mut p);
            let _ = s.write_rtp(now, p);
        }
    }
}

/// The next datagram on any of the transports' own sockets, with the local address it
/// arrived on.
async fn recv_any(
    socks: &[(UdpSocket, SocketAddr, String)],
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    if socks.is_empty() {
        return std::future::pending().await;
    }
    let readable = socks.iter().map(|(sock, _, _)| Box::pin(sock.readable()));
    let (_, index, _) = futures_util::future::select_all(readable).await;
    let (sock, local, _) = &socks[index];
    let (n, peer) = sock.try_recv_from(buf)?;
    Ok((n, peer, *local))
}

async fn recv_opt(
    sock: &Option<UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn driver_next(
    driver: &mut Option<stream_driver::StreamDriver>,
) -> stream_driver::DriverInput {
    match driver {
        Some(d) => d.next().await,
        None => std::future::pending().await,
    }
}

async fn accept_opt(
    listener: &Option<TcpListener>,
) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

/// The next Opus packet: one RTP payload (RFC 7587 4.2). A page may hold several packets and a
/// packet may span pages (RFC 3533 section 6), so packets are read, not pages. OpusHead and
/// OpusTags are stream headers, not packets to send (RFC 7845 section 3).
fn next_audio_packet(r: &mut OggReader<BufReader<File>>) -> rtci::Result<BytesMut> {
    loop {
        let (d, _) = r.next_packet()?;
        if !d.starts_with(b"OpusHead") && !d.starts_with(b"OpusTags") {
            return Ok(d);
        }
    }
}

/// The number of 48 kHz samples in an Opus packet, read from its TOC byte (RFC 6716 section
/// 3.1): the frame size its configuration gives, times its frame count.
fn opus_packet_samples(packet: &[u8]) -> u32 {
    let Some(&toc) = packet.first() else {
        return 0;
    };
    let config = toc >> 3;
    let frame: u32 = match config {
        // SILK-only: 10, 20, 40, 60 ms.
        0..=11 => [480, 960, 1920, 2880][usize::from(config % 4)],
        // Hybrid: 10, 20 ms.
        12..=15 => [480, 960][usize::from(config % 2)],
        // CELT-only: 2.5, 5, 10, 20 ms.
        _ => [120, 240, 480, 960][usize::from(config % 4)],
    };
    let frames: u32 = match toc & 0x03 {
        0 => 1,
        1 | 2 => 2,
        _ => packet.get(1).map_or(0, |b| u32::from(b & 0x3f)),
    };
    frame * frames
}

/// A short name for an RTCP packet's type and format (RFC 3550 6, RFC 4585 6, RFC 5104 4.3,
/// draft-holmer-rmcat-transport-wide-cc-extensions-01 3.1, RFC 8888 3).
/// Counts an RTP datagram under its payload type: RFC 7983 section 7 has RTP and RTCP start
/// with an octet in 128..=191, and RFC 5761 section 4 RTCP's second octet in 192..=223. STUN,
/// DTLS, RTCP and anything shorter than an RTP header are not counted.
fn count_wire_rtp(counts: &mut BTreeMap<u8, (u64, u64)>, datagram: &[u8]) {
    if datagram.len() < 12
        || !(128..=191).contains(&datagram[0])
        || (192..=223).contains(&datagram[1])
    {
        return;
    }
    let entry = counts.entry(datagram[1] & 0x7f).or_default();
    entry.0 += 1;
    entry.1 += datagram.len() as u64;
}

/// Which way a datagram crossed the wire, for [`WireTimeline`].
#[derive(Clone, Copy)]
enum WireDirection {
    Received,
    Sent,
}

/// The most seconds [`WireTimeline`] keeps (a cell's session is shorter).
const WIRE_TIMELINE_SECONDS: usize = 300;

/// Datagrams by second of the session, direction and kind: STUN (first octet 0..=3), DTLS
/// (20..=63), RTP and RTCP (128..=191, RTCP's second octet 192..=223), RFC 7983 section 7 and
/// RFC 5761 section 4. SRTCP leaves the first packet's header in the clear (RFC 3711 3.4).
struct WireTimeline {
    start: Instant,
    /// Per second: [stun, dtls, rtp, rtcp] received, then the same sent.
    seconds: Vec<[u32; 8]>,
}

impl WireTimeline {
    fn new(start: Instant) -> Self {
        Self {
            start,
            seconds: vec![],
        }
    }

    fn count(&mut self, now: Instant, direction: WireDirection, datagram: &[u8]) {
        let second = now.saturating_duration_since(self.start).as_secs() as usize;
        if second >= WIRE_TIMELINE_SECONDS || datagram.is_empty() {
            return;
        }
        let kind = match datagram[0] {
            0..=3 => 0,
            20..=63 => 1,
            128..=191 if datagram.len() > 1 && (192..=223).contains(&datagram[1]) => 3,
            128..=191 => 2,
            _ => return,
        };
        if self.seconds.len() <= second {
            self.seconds.resize(second + 1, [0; 8]);
        }
        let offset = match direction {
            WireDirection::Received => 0,
            WireDirection::Sent => 4,
        };
        self.seconds[second][offset + kind] += 1;
    }

    /// `[{"s": second, "in": {"stun","dtls","rtp","rtcp"}, "out": {...}}]`.
    fn json(&self) -> Value {
        let side = |c: &[u32]| json!({"stun": c[0], "dtls": c[1], "rtp": c[2], "rtcp": c[3]});
        Value::Array(
            self.seconds
                .iter()
                .enumerate()
                .map(|(s, c)| json!({"s": s, "in": side(&c[0..4]), "out": side(&c[4..8])}))
                .collect(),
        )
    }
}

/// `{"<payload type>": {"packets": n, "octets": n}}`.
fn wire_rtp_json(counts: &BTreeMap<u8, (u64, u64)>) -> Value {
    Value::Object(
        counts
            .iter()
            .map(|(pt, (packets, octets))| {
                (
                    pt.to_string(),
                    json!({"packets": packets, "octets": octets}),
                )
            })
            .collect(),
    )
}

fn rtcp_name(h: &rtci::rtcp::header::Header) -> String {
    use rtci::rtcp::header::PacketType;
    match (h.packet_type, h.count) {
        (PacketType::SenderReport, _) => "sr".into(),
        (PacketType::ReceiverReport, _) => "rr".into(),
        (PacketType::SourceDescription, _) => "sdes".into(),
        (PacketType::Goodbye, _) => "bye".into(),
        (PacketType::TransportSpecificFeedback, 1) => "nack".into(),
        (PacketType::TransportSpecificFeedback, 15) => "twcc".into(),
        (PacketType::TransportSpecificFeedback, 11) => "ccfb".into(),
        (PacketType::PayloadSpecificFeedback, 1) => "pli".into(),
        (PacketType::PayloadSpecificFeedback, 4) => "fir".into(),
        (PacketType::PayloadSpecificFeedback, 15) => "remb".into(),
        (PacketType::ExtendedReport, _) => "xr".into(),
        (t, fmt) => format!("{t:?}/{fmt}"),
    }
}

fn codec_kind(c: &RTCRtpCodec) -> RtpCodecKind {
    if c.mime_type.to_ascii_lowercase().starts_with("audio/") {
        RtpCodecKind::Audio
    } else {
        RtpCodecKind::Video
    }
}

/// `?drop_video_every=N`: discards every N-th media packet of a local video stream sent in RED
/// (`video/red` with `video/ulpfec` negotiated), counting from the N-th. FEC packets (a RED
/// packet whose block has the `ulpfec` payload type) and everything else pass. Placed nearer
/// the wire than the ULPFEC encoder's tap, so the FEC sent covers what this drops.
struct DropEveryNthRedMedia {
    every: u64,
    seen: u64,
    dropped: Arc<AtomicU64>,
    /// Media SSRC -> (RED payload type, ULPFEC payload type) of its section.
    streams: HashMap<u32, (u8, u8)>,
    reads: std::collections::VecDeque<rtci::interceptor::TaggedPacket>,
    writes: std::collections::VecDeque<rtci::interceptor::TaggedPacket>,
}

impl DropEveryNthRedMedia {
    fn new(every: u64, dropped: Arc<AtomicU64>) -> Self {
        Self {
            every,
            seen: 0,
            dropped,
            streams: HashMap::new(),
            reads: Default::default(),
            writes: Default::default(),
        }
    }
}

impl rtci::sansio::Protocol<rtci::interceptor::TaggedPacket, rtci::interceptor::TaggedPacket, ()>
    for DropEveryNthRedMedia
{
    type Rout = rtci::interceptor::TaggedPacket;
    type Wout = rtci::interceptor::TaggedPacket;
    type Eout = ();
    type Error = rtci::interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, msg: Self::Rout) -> std::result::Result<(), Self::Error> {
        self.reads.push_back(msg);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.reads.pop_front()
    }

    fn handle_write(&mut self, msg: Self::Wout) -> std::result::Result<(), Self::Error> {
        if let rtci::interceptor::Packet::Rtp(p) = &msg.message.packet
            && let Some((red, fec)) = self.streams.get(&p.header.ssrc).copied()
            && p.header.payload_type == red
            && p.payload.first().is_some_and(|block| block & 0x7F != fec)
        {
            self.seen += 1;
            if self.seen.is_multiple_of(self.every) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
        self.writes.push_back(msg);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.writes.pop_front()
    }

    fn handle_timeout(&mut self, _now: Instant) -> std::result::Result<(), Self::Error> {
        Ok(())
    }

    fn poll_timeout(&mut self) -> Option<Self::Time> {
        None
    }
}

impl rtci::interceptor::Interceptor for DropEveryNthRedMedia {
    fn bind_local_stream(&mut self, info: &rtci::interceptor::StreamInfo) {
        if !info.mime_type.to_ascii_lowercase().starts_with("video/") {
            return;
        }
        let format = |subtype: &str| {
            info.section_mime_types
                .iter()
                .find(|(_, mime)| {
                    mime.rsplit_once('/')
                        .is_some_and(|(_, s)| s.eq_ignore_ascii_case(subtype))
                })
                .map(|(pt, _)| *pt)
        };
        if let (Some(red), Some(fec)) = (format("red"), format("ulpfec")) {
            self.streams.insert(info.ssrc, (red, fec));
        }
    }

    fn unbind_local_stream(&mut self, info: &rtci::interceptor::StreamInfo) {
        self.streams.remove(&info.ssrc);
    }

    fn bind_remote_stream(&mut self, _info: &rtci::interceptor::StreamInfo) {}

    fn unbind_remote_stream(&mut self, _info: &rtci::interceptor::StreamInfo) {}
}

/// Scenario `pipeline`: the browser's video through `rtci-video` (package `rtci-video-interop`,
/// feature `pipeline`).
#[cfg(feature = "pipeline")]
struct VideoPipeline {
    rx: VideoReceiver,
    /// The decoder of each SSRC; `None` when no pure-Rust decoder decodes its codec.
    decoders: HashMap<u32, Option<Box<dyn VideoDecoder>>>,
    decoder_errors: u32,
    unsupported: u32,
    size: Option<(u32, u32)>,
    decoder_name: String,
}

#[cfg(feature = "pipeline")]
impl Session {
    /// Scenario `pipeline`: the receive pipeline for the first video track.
    fn start_video_pipeline(&mut self, receiver_id: rtci::rtp_transceiver::RTCRtpReceiverId) {
        if self.video_pipeline.is_some() {
            return;
        }
        let config = if self.scenario["receiveConfig"].as_str() == Some("chrome") {
            ReceiveConfig::chrome()
        } else {
            ReceiveConfig::default()
        };
        match VideoReceiver::new(&mut self.pc, receiver_id, config) {
            Ok(rx) => {
                self.video_pipeline = Some(VideoPipeline {
                    rx,
                    decoders: HashMap::new(),
                    decoder_errors: 0,
                    unsupported: 0,
                    size: None,
                    decoder_name: String::new(),
                })
            }
            Err(e) => self.errors.push(format!("video pipeline: {e}")),
        }
    }

    /// Scenario `pipeline`: the pipeline's next deadline.
    fn video_pipeline_timeout(&self, now: Instant) -> Option<Instant> {
        self.video_pipeline
            .as_ref()
            .and_then(|v| v.rx.poll_timeout(now))
    }

    /// Scenario `pipeline`: a video packet into the pipeline; `false` when there is none.
    fn video_pipeline_rtp(&mut self, pkt: &rtci::rtp::Packet) -> bool {
        let Some(vp) = &mut self.video_pipeline else {
            return false;
        };
        vp.rx.handle_rtp(Instant::now(), pkt);
        self.pump_video_pipeline(Instant::now());
        true
    }

    /// Scenario `pipeline`: runs the video receive pipeline's timers, decodes what it releases
    /// with the pure-Rust decoder of its codec and renders each picture at once.
    fn pump_video_pipeline(&mut self, now: Instant) {
        let Some(vp) = &mut self.video_pipeline else {
            return;
        };
        if let Err(e) = vp.rx.poll(&mut self.pc, now) {
            self.errors.push(format!("video pipeline: {e}"));
        }
        while let Some((ssrc, request)) = vp.rx.poll_frame(now) {
            let codec = request.frame.frame.codec;
            let decoder = vp
                .decoders
                .entry(ssrc)
                .or_insert_with(|| rtci_video::codec::decoder_for(codec));
            let decode_started = Instant::now();
            let outcome = match decoder.as_mut().map(|d| d.decode(&request.frame)) {
                Some(Ok(Some(p))) => {
                    let decode_time = decode_started.elapsed();
                    vp.size = Some((p.width, p.height));
                    if let Some(d) = decoder.as_ref() {
                        vp.decoder_name = d.implementation_name().to_owned();
                    }
                    DecodeOutcome::Decoded {
                        width: p.width,
                        height: p.height,
                        qp: p.qp,
                        decode_time,
                        request_key_frame: false,
                    }
                }
                Some(Ok(None)) => continue,
                Some(Err(_)) => {
                    vp.decoder_errors += 1;
                    DecodeOutcome::Failed
                }
                None => {
                    vp.unsupported += 1;
                    DecodeOutcome::Failed
                }
            };
            vp.rx
                .on_decoded(&mut self.pc, now, ssrc, request.token, outcome);
            if matches!(outcome, DecodeOutcome::Decoded { .. }) {
                vp.rx.on_rendered(ssrc, now);
            }
        }
        vp.rx.update_stats(&mut self.pc, now);
    }

    /// What the video pipeline decoded (scenario `pipeline`), for the `report` reply.
    fn video_pipeline_report(&mut self) -> Value {
        let Some(vp) = &mut self.video_pipeline else {
            return Value::Null;
        };
        let now = Instant::now();
        let streams: Vec<Value> = vp
            .rx
            .ssrcs()
            .into_iter()
            .filter_map(|ssrc| {
                let st = vp.rx.stats(ssrc, now)?;
                Some(json!({
                    "ssrc": ssrc,
                    "framesReceived": st.frames_received,
                    "framesDecoded": st.frames_decoded,
                    "keyFramesDecoded": st.key_frames_decoded,
                    "framesDropped": st.frames_dropped,
                    "freezeCount": st.freeze_count,
                    "totalFreezesDuration": st.total_freezes_duration,
                    "longestIntervalMs": st.longest_render_interval * 1000.0,
                    "keyFrameRequests": st.key_frame_requests_total(),
                    "jitterBufferDelay": st.jitter_buffer_delay,
                    "jitterBufferEmittedCount": st.jitter_buffer_emitted_count,
                    "jitterBufferTargetDelay": st.jitter_buffer_target_delay,
                    "jitterBufferMinimumDelay": st.jitter_buffer_minimum_delay,
                }))
            })
            .collect();
        json!({
            "streams": streams,
            "decoder": vp.decoder_name,
            "decoderErrors": vp.decoder_errors,
            "unsupported": vp.unsupported,
            "plisSent": vp.rx.plis_sent(),
            "width": vp.size.map(|s| s.0),
            "height": vp.size.map(|s| s.1),
        })
    }

    fn start_svc_sender(&mut self) -> Result<()> {
        let (c, kind) = codec("VP9").ok_or_else(|| anyhow!("no VP9 codec"))?;
        let ssrc = rand::random::<u32>();
        let track = MediaStreamTrack::new(
            "rust-stream-svc".to_owned(),
            "rust-track-video-VP9-L3T3".to_owned(),
            "rust-track-video".to_owned(),
            kind,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: c,
                active: true,
                ..Default::default()
            }],
        );
        let sender_id = self.pc.add_track(track)?;
        let width = 1280u32;
        let height = 720u32;
        match VpxSvcEncoder::new_l3t3(width, height, 30, 1_500_000) {
            Ok(encoder) => {
                let y_len = (width * height) as usize;
                let uv_len = ((width / 2) * (height / 2)) as usize;
                self.svc_sender = Some(SvcSender {
                    sender_id,
                    frame_sender: None,
                    encoder,
                    pattern: ScalabilityPattern::new(ScalabilityMode::L3T3),
                    width,
                    height,
                    target_spatial: 2,
                    target_temporal: 2,
                    targets_dirty: true,
                    force_keyframe: true,
                    timestamp: 0,
                    next: Instant::now(),
                    pictures: 0,
                    emitted_pictures: 0,
                    emitted_frames: 0,
                    latest_emitted: [[None; 3]; 3],
                    chain_latest_emitted: [None; 3],
                    by_layer: BTreeMap::new(),
                    y: vec![16; y_len],
                    u: vec![128; uv_len],
                    v: vec![128; uv_len],
                });
            }
            Err(e) => self.errors.push(format!("send-svc: {e}")),
        }
        Ok(())
    }

    fn set_svc_target(&mut self, spatial: u8, temporal: u8) {
        if let Some(svc) = &mut self.svc_sender {
            if spatial > svc.target_spatial {
                svc.force_keyframe = true;
            }
            svc.target_spatial = spatial.min(2);
            svc.target_temporal = temporal.min(2);
            svc.targets_dirty = true;
        }
    }

    fn on_svc_event(&mut self, event: &RTCPeerConnectionEvent) {
        if let Some(svc) = &mut self.svc_sender
            && let Some(fs) = &svc.frame_sender
            && !fs.key_frames_requested(event).is_empty()
        {
            svc.force_keyframe = true;
        }
    }

    fn svc_next(&self) -> Option<Instant> {
        self.svc_sender.as_ref().map(|s| s.next)
    }

    fn pump_svc(&mut self, now: Instant) -> Result<()> {
        let Some(svc) = &mut self.svc_sender else {
            return Ok(());
        };
        if now < svc.next {
            return Ok(());
        }
        if svc.frame_sender.is_none() {
            let mut fs = FrameSender::new(&mut self.pc, svc.sender_id)?;
            fs.set_scalability_mode(
                &mut self.pc,
                0,
                Some(ScalabilityMode::L3T3),
                Some((svc.width, svc.height)),
            )?;
            svc.frame_sender = Some(fs);
            svc.targets_dirty = true;
            svc.force_keyframe = true;
        }
        let fs = svc.frame_sender.as_mut().expect("frame sender");
        if svc.targets_dirty {
            let mut mask = 0u32;
            for (i, (ds, dt)) in svc.pattern.decode_target_layers().into_iter().enumerate() {
                if ds <= svc.target_spatial && dt <= svc.target_temporal {
                    mask |= 1u32 << i;
                }
            }
            if let Some(pk) = fs.packetizer(0) {
                let _ = pk.set_active_decode_targets(mask);
            }
            svc.targets_dirty = false;
        }

        // Fill an animated test pattern in I420.
        let w = svc.width as usize;
        let h = svc.height as usize;
        let shift = (svc.pictures as usize * 11) % w;
        let base_y = 40 + ((svc.pictures * 5) % 160) as u8;
        svc.y.fill(base_y);
        for row in 0..h {
            let line = &mut svc.y[row * w..(row + 1) * w];
            let bar_end = (shift + 96).min(w);
            line[shift..bar_end].fill(235);
        }
        let u_val = 64 + ((svc.pictures * 3) % 128) as u8;
        let v_val = 192 - ((svc.pictures * 3) % 128) as u8;
        svc.u.fill(u_val);
        svc.v.fill(v_val);

        let pic = I420 {
            width: svc.width,
            height: svc.height,
            y: &svc.y,
            u: &svc.u,
            v: &svc.v,
            y_stride: w,
            uv_stride: w / 2,
        };
        let key = svc.force_keyframe;
        svc.force_keyframe = false;
        let encoded_layers = svc
            .encoder
            .encode_l3t3(&pic, key)
            .map_err(|e| anyhow!("VP9 L3T3 encode: {e}"))?;
        let pattern_frames = svc.pattern.next_picture(key);
        if key {
            svc.latest_emitted = [[None; 3]; 3];
            svc.chain_latest_emitted = [None; 3];
        }
        let tid = pattern_frames.first().map_or(0, |f| f.temporal_id);
        if tid <= svc.target_temporal || key {
            for (enc, mut lf) in encoded_layers.into_iter().zip(pattern_frames) {
                if lf.spatial_id > svc.target_spatial {
                    continue;
                }
                let s = usize::from(lf.spatial_id);
                let t = usize::from(lf.temporal_id);
                lf.end_of_picture = lf.spatial_id == svc.target_spatial;
                lf.referenced_by_upper_layers = lf.spatial_id < svc.target_spatial;
                let candidates = if t == 0 { 0..1 } else { 0..t };
                let temp_ref = svc.latest_emitted[s][candidates]
                    .iter()
                    .flatten()
                    .max_by_key(|(_, p)| *p)
                    .copied();
                lf.temporal_reference =
                    temp_ref.map(|(_, ref_pic)| (svc.emitted_pictures - ref_pic) as u8);
                let mut fdiffs = Vec::new();
                if let Some((ref_frame, _)) = temp_ref {
                    fdiffs.push((svc.emitted_frames - ref_frame) as u16);
                }
                if lf.inter_layer_dependency {
                    fdiffs.push(1);
                }
                lf.fdiffs = fdiffs;
                lf.key_frame = lf.fdiffs.is_empty();
                let mut chain_fdiffs = Vec::with_capacity(3);
                for chain in 0..3 {
                    chain_fdiffs.push(
                        svc.chain_latest_emitted[chain]
                            .map_or(0, |latest| (svc.emitted_frames - latest).min(255) as u8),
                    );
                    if t == 0 && s <= chain {
                        svc.chain_latest_emitted[chain] = Some(svc.emitted_frames);
                    }
                }
                lf.chain_fdiffs = chain_fdiffs;

                let frame = EncodedFrame::new(enc.data, svc.timestamp)
                    .with_keyframe(lf.key_frame)
                    .with_layer(lf);
                fs.write_frame(&mut self.pc, now, 0, &frame)?;
                svc.latest_emitted[s][t] = Some((svc.emitted_frames, svc.emitted_pictures));
                svc.emitted_frames += 1;
                *svc.by_layer.entry(format!("s{s}t{t}")).or_default() += 1;
            }
            svc.emitted_pictures += 1;
        }
        svc.pictures += 1;
        svc.timestamp = svc.timestamp.wrapping_add(3000);
        svc.next += Duration::from_millis(33);
        if svc.next + Duration::from_millis(100) < now {
            svc.next = now;
        }
        Ok(())
    }

    fn svc_report(&self) -> Value {
        let Some(svc) = &self.svc_sender else {
            return Value::Null;
        };
        json!({
            "encoder": svc.encoder.implementation_name(),
            "pictures": svc.pictures,
            "emittedPictures": svc.emitted_pictures,
            "targetSpatial": svc.target_spatial,
            "targetTemporal": svc.target_temporal,
            "byLayer": svc.by_layer,
        })
    }

    /// Scenario `audio-neteq`: initializes NetEQ with an Opus decoder for the inbound audio track.
    fn start_audio_neteq(&mut self, ssrc: u32) {
        if self.audio_neteq.is_some() {
            return;
        }
        match OpusNetEqDecoder::new() {
            Ok(dec) => {
                let neteq = NetEq::new(dec, NetEqConfig::default());
                let frame_len = neteq.frame_10ms();
                self.audio_neteq = Some(AudioNetEqPipeline {
                    neteq,
                    ssrc: (ssrc != 0).then_some(ssrc),
                    origin: Instant::now(),
                    next_pull: None,
                    packets_pushed: 0,
                    pulls: 0,
                    sum_sq: 0.0,
                    total_pcm_samples: 0,
                    pcm_buf: vec![0.0; frame_len],
                });
            }
            Err(e) => self.errors.push(format!("audio-neteq: {e}")),
        }
    }

    /// Scenario `audio-neteq`: next 10 ms playout tick deadline.
    fn audio_neteq_timeout(&self) -> Option<Instant> {
        self.audio_neteq.as_ref().and_then(|a| a.next_pull)
    }

    /// Scenario `audio-neteq`: feeds one inbound audio RTP packet into NetEQ.
    fn audio_neteq_rtp(&mut self, pkt: &rtci::rtp::Packet) -> bool {
        let now = Instant::now();
        let Some(ap) = &mut self.audio_neteq else {
            return false;
        };
        if ap.ssrc.is_none() && pkt.header.ssrc != 0 {
            ap.ssrc = Some(pkt.header.ssrc);
        }
        if ap.next_pull.is_none() {
            ap.origin = now;
            ap.next_pull = Some(now);
        }
        let rel = now.saturating_duration_since(ap.origin);
        ap.neteq.push_rtp(rel, pkt);
        ap.packets_pushed += 1;
        self.pump_audio_neteq(now);
        true
    }

    /// Scenario `audio-neteq`: pulls due 10 ms frames from NetEQ and pushes W3C stats to `pc`.
    fn pump_audio_neteq(&mut self, now: Instant) {
        let Some(ap) = &mut self.audio_neteq else {
            return;
        };
        let mut pulled = 0usize;
        while let Some(tick_at) = ap.next_pull
            && tick_at <= now
            && pulled < 20
        {
            let rel = tick_at.saturating_duration_since(ap.origin);
            let _ = ap.neteq.get_audio(rel, &mut ap.pcm_buf);
            ap.sum_sq += ap
                .pcm_buf
                .iter()
                .map(|&s| {
                    let v = f64::from(s);
                    v * v
                })
                .sum::<f64>();
            ap.total_pcm_samples += ap.pcm_buf.len() as u64;
            ap.pulls += 1;
            ap.next_pull = Some(tick_at + Duration::from_millis(10));
            pulled += 1;
        }
        if let Some(ssrc) = ap.ssrc {
            self.pc
                .update_audio_receiver_stats(ssrc, ap.neteq.stats().to_stats_update());
        }
    }

    /// Scenario `audio-neteq`: JSON metrics for the `report` reply (flushing stats into `pc`).
    fn audio_neteq_report(&mut self) -> Value {
        self.pump_audio_neteq(Instant::now());
        let Some(ap) = &self.audio_neteq else {
            return Value::Null;
        };
        let st = ap.neteq.stats();
        let rms = if ap.total_pcm_samples > 0 {
            (ap.sum_sq / ap.total_pcm_samples as f64).sqrt()
        } else {
            0.0
        };
        json!({
            "ssrc": ap.ssrc,
            "packetsPushed": ap.packets_pushed,
            "pulls": ap.pulls,
            "totalSamplesReceived": st.total_samples_received,
            "concealedSamples": st.concealed_samples,
            "silentConcealedSamples": st.silent_concealed_samples,
            "concealmentEvents": st.concealment_events,
            "concealmentRatio": st.concealment_ratio(),
            "inBandFecPacketsReceived": st.in_band_fec_packets_received,
            "inBandFecBytesReceived": st.in_band_fec_bytes_received,
            "fecPacketsRecovered": st.fec_packets_recovered,
            "fecPacketsDiscarded": st.fec_packets_discarded,
            "jitterBufferDelay": st.jitter_buffer_delay,
            "jitterBufferTargetDelay": st.jitter_buffer_target_delay,
            "jitterBufferMinimumDelay": st.jitter_buffer_minimum_delay,
            "jitterBufferEmittedCount": st.jitter_buffer_emitted_count,
            "meanJitterBufferDelayMs": st.mean_jitter_buffer_delay().as_secs_f64() * 1000.0,
            "targetDelayMs": ap.neteq.target_delay().as_secs_f64() * 1000.0,
            "insertedSamplesForDeceleration": st.inserted_samples_for_deceleration,
            "removedSamplesForAcceleration": st.removed_samples_for_acceleration,
            "audioLevel": st.audio_level,
            "totalAudioEnergy": st.total_audio_energy,
            "rms": rms,
        })
    }
}

#[cfg(feature = "pipeline")]
struct SvcSender {
    sender_id: RTCRtpSenderId,
    frame_sender: Option<FrameSender>,
    encoder: VpxSvcEncoder,
    pattern: ScalabilityPattern,
    width: u32,
    height: u32,
    target_spatial: u8,
    target_temporal: u8,
    targets_dirty: bool,
    force_keyframe: bool,
    timestamp: u32,
    next: Instant,
    pictures: u64,
    emitted_pictures: u64,
    emitted_frames: u64,
    latest_emitted: [[Option<(u64, u64)>; 3]; 3],
    chain_latest_emitted: [Option<u64>; 3],
    by_layer: BTreeMap<String, u64>,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

/// Scenario `audio-neteq`: browser Opus audio decoded through `rtci-audio`'s NetEQ jitter buffer
/// (package `rtci-video-interop`, feature `pipeline`).
#[cfg(feature = "pipeline")]
struct AudioNetEqPipeline {
    neteq: NetEq<OpusNetEqDecoder>,
    ssrc: Option<u32>,
    origin: Instant,
    next_pull: Option<Instant>,
    packets_pushed: u64,
    pulls: u64,
    sum_sq: f64,
    total_pcm_samples: u64,
    pcm_buf: Vec<f32>,
}

/// Built without the `pipeline` feature (as `rtci`'s example): the scenario is refused.
#[cfg(not(feature = "pipeline"))]
impl Session {
    fn start_video_pipeline(&mut self, _receiver_id: rtci::rtp_transceiver::RTCRtpReceiverId) {
        self.errors.push(
            "video pipeline: this interop peer was built without it (build the rtci-video-interop \
             package with its pipeline feature)"
                .into(),
        );
    }

    fn video_pipeline_timeout(&self, _now: Instant) -> Option<Instant> {
        None
    }

    fn video_pipeline_rtp(&mut self, _pkt: &rtci::rtp::Packet) -> bool {
        false
    }

    fn pump_video_pipeline(&mut self, _now: Instant) {}

    fn video_pipeline_report(&mut self) -> Value {
        Value::Null
    }

    fn start_svc_sender(&mut self) -> Result<()> {
        self.errors.push(
            "send-svc: this interop peer was built without the pipeline feature (build the \
             rtci-video-interop package with its pipeline feature)"
                .into(),
        );
        Ok(())
    }

    fn set_svc_target(&mut self, _spatial: u8, _temporal: u8) {}

    fn on_svc_event(&mut self, _event: &RTCPeerConnectionEvent) {}

    fn svc_next(&self) -> Option<Instant> {
        None
    }

    fn pump_svc(&mut self, _now: Instant) -> Result<()> {
        Ok(())
    }

    fn svc_report(&self) -> Value {
        Value::Null
    }

    fn start_audio_neteq(&mut self, _ssrc: u32) {
        self.errors.push(
            "audio-neteq: this interop peer was built without it (build the rtci-video-interop \
             package with its pipeline feature)"
                .into(),
        );
    }

    fn audio_neteq_timeout(&self) -> Option<Instant> {
        None
    }

    fn audio_neteq_rtp(&mut self, _pkt: &rtci::rtp::Packet) -> bool {
        false
    }

    fn pump_audio_neteq(&mut self, _now: Instant) {}

    fn audio_neteq_report(&mut self) -> Value {
        Value::Null
    }
}
