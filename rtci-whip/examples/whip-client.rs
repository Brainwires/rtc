//! A WHIP ingest client (RFC 9725) on rtci and hyper: it offers to send VP8 video (single-layer
//! or 3-layer simulcast) and/or Opus audio from IVF/Ogg files, trickles its candidates by PATCH
//! with `If-Match`, responds to key-frame requests (PLI/FIR), and tears down cleanly with DELETE
//! on SIGINT or SIGTERM.
//!
//! Single-layer video + audio:
//! ```text
//! cargo run -p rtci-whip --example whip-client -- \
//!   --url http://127.0.0.1:8080/whip --video vp8.ivf --audio opus.ogg
//! ```
//!
//! Three-layer simulcast:
//! ```text
//! cargo run -p rtci-whip --example whip-client -- \
//!   --url http://127.0.0.1:8080/whip --simulcast q:vp8-q.ivf,h:vp8-h.ivf,f:vp8-f.ivf
//! ```

use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use clap::Parser;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client as HttpClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rtci::frame::{EncodedFrame, FrameCodec, FrameSender};
use rtci::interceptor::Registry;
use rtci::media::io::ivf_reader::IVFReader;
use rtci::media::io::ogg_reader::OggReader;
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    configure_simulcast_extension_headers, register_default_interceptors,
};
use rtci::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_VP8, MediaEngine,
};
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpSenderId, RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol as _;
use rtci_whip::Protocol;
use rtci_whip::client::{Client, OfferOutcome, Session};
use rtci_whip::sdpfrag::SdpFrag;
use stream_driver::peer::{PeerDriver, PeerDriverConfig};
use url::Url;

#[derive(Parser)]
#[command(about = "A WHIP publisher (RFC 9725) on rtci and hyper")]
struct Cli {
    /// The WHIP endpoint URL.
    #[arg(long, default_value = "http://127.0.0.1:8080/whip")]
    url: Url,
    /// The local address to gather on.
    #[arg(long, default_value = "127.0.0.1")]
    ip: IpAddr,
    /// Single-layer VP8 IVF file to stream.
    #[arg(long)]
    video: Option<PathBuf>,
    /// Comma-separated simulcast RID:path pairs (e.g. `q:vp8-q.ivf,h:vp8-h.ivf,f:vp8-f.ivf`).
    #[arg(long)]
    simulcast: Option<String>,
    /// Opus Ogg file to stream.
    #[arg(long)]
    audio: Option<PathBuf>,
    /// A bearer token for the endpoint.
    #[arg(long)]
    token: Option<String>,
}

type Http = HttpClient<HttpConnector, Full<Bytes>>;

struct VideoFrame {
    data: Bytes,
    keyframe: bool,
}

struct VideoLayer {
    rid: String,
    frames: Vec<VideoFrame>,
    cursor: usize,
    force_keyframe: bool,
}

impl VideoLayer {
    fn next_frame(&mut self) -> &VideoFrame {
        if self.force_keyframe {
            self.force_keyframe = false;
            if let Some(pos) = self.frames[self.cursor..]
                .iter()
                .position(|f| f.keyframe)
                .map(|off| self.cursor + off)
                .or_else(|| self.frames.iter().position(|f| f.keyframe))
            {
                self.cursor = pos;
            }
        }
        let idx = self.cursor;
        self.cursor = (self.cursor + 1) % self.frames.len();
        &self.frames[idx]
    }
}

struct AudioPacket {
    data: Bytes,
    samples: u32,
    duration: Duration,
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
        bail!("{} contains no frames", path.display());
    }
    Ok((frames, frame_duration))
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
        bail!("{} contains no Opus audio packets", path.display());
    }
    Ok(packets)
}

fn parse_simulcast(spec: &str) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    for entry in spec.split(',').filter(|s| !s.is_empty()) {
        let (rid, path) = entry
            .split_once(':')
            .ok_or_else(|| anyhow!("expected <rid>:<path>, got {entry:?}"))?;
        if rid.is_empty() || path.is_empty() {
            bail!("invalid simulcast entry {entry:?}");
        }
        out.push((rid.to_owned(), PathBuf::from(path)));
    }
    if out.is_empty() {
        bail!("--simulcast requires at least one <rid>:<path> entry");
    }
    Ok(out)
}

async fn send(http: &Http, request: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
    let response = http.request(request.map(Full::new)).await?;
    let (parts, body) = response.into_parts();
    Ok(http::Response::from_parts(
        parts,
        body.collect().await?.to_bytes(),
    ))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();
    if cli.video.is_some() && cli.simulcast.is_some() {
        bail!("use either --video or --simulcast, not both");
    }
    if cli.video.is_none() && cli.simulcast.is_none() && cli.audio.is_none() {
        bail!("provide at least one of --video, --simulcast, or --audio");
    }

    let mut video_layers: Vec<VideoLayer> = Vec::new();
    let mut video_step = Duration::from_millis(33);
    if let Some(spec) = &cli.simulcast {
        for (rid, path) in parse_simulcast(spec)? {
            let (frames, step) = load_ivf(&path)?;
            video_step = step;
            video_layers.push(VideoLayer {
                rid,
                frames,
                cursor: 0,
                force_keyframe: true,
            });
        }
    } else if let Some(path) = &cli.video {
        let (frames, step) = load_ivf(path)?;
        video_step = step;
        video_layers.push(VideoLayer {
            rid: String::new(),
            frames,
            cursor: 0,
            force_keyframe: true,
        });
    }
    let audio_packets = match &cli.audio {
        Some(path) => load_ogg_opus(path)?,
        None => Vec::new(),
    };

    let http: Http = HttpClient::builder(TokioExecutor::new()).build_http();

    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    configure_simulcast_extension_headers(&mut media_engine)?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let setting_engine = SettingEngineBuilder::new()
        .ice(|s| s.with_tcp_candidate_gathering(false))
        .build();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(setting_engine)
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;

    let video_sender_id = if !video_layers.is_empty() {
        let vp8 = RTCRtpCodec {
            mime_type: MIME_TYPE_VP8.to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![],
        };
        let encodings: Vec<RTCRtpEncodingParameters> = video_layers
            .iter()
            .map(|layer| RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    rid: layer.rid.clone(),
                    ssrc: Some(rtci::shared::random::random::<u32>()),
                    ..Default::default()
                },
                codec: vp8.clone(),
                active: true,
                ..Default::default()
            })
            .collect();
        let track = MediaStreamTrack::new(
            "whip-stream".to_owned(),
            "whip-video".to_owned(),
            "whip-video".to_owned(),
            RtpCodecKind::Video,
            encodings,
        );
        // RFC 9725 section 4.4.4: WHIP ingest offers `sendonly`.
        let tid = pc.add_transceiver_from_track(
            track,
            Some(RTCRtpTransceiverInit::with_direction(
                RTCRtpTransceiverDirection::Sendonly,
            )),
        )?;
        Some(RTCRtpSenderId::from(tid))
    } else {
        None
    };

    let audio_sender_id = if !audio_packets.is_empty() {
        let opus = RTCRtpCodec {
            mime_type: MIME_TYPE_OPUS.to_owned(),
            clock_rate: 48_000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: vec![],
        };
        let track = MediaStreamTrack::new(
            "whip-stream".to_owned(),
            "whip-audio".to_owned(),
            "whip-audio".to_owned(),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(rtci::shared::random::random::<u32>()),
                    ..Default::default()
                },
                codec: opus,
                active: true,
                ..Default::default()
            }],
        );
        let tid = pc.add_transceiver_from_track(
            track,
            Some(RTCRtpTransceiverInit::with_direction(
                RTCRtpTransceiverDirection::Sendonly,
            )),
        )?;
        Some(RTCRtpSenderId::from(tid))
    } else {
        None
    };

    let offer = pc.create_offer(None)?;
    let mut driver = PeerDriver::new(pc, PeerDriverConfig::on(vec![cli.ip]));
    driver
        .pc_mut()
        .set_local_description(Instant::now(), offer.clone())?;
    let (ufrag, pwd) = ice_credentials(&offer.sdp).ok_or_else(|| anyhow!("no ICE credentials"))?;
    let mid = first_mid(&offer.sdp).unwrap_or_else(|| "0".to_owned());

    let mut client = Client::new(Protocol::Whip, cli.url.clone(), cli.token.clone());
    let session: Session = loop {
        let response = send(&http, client.offer_request(&offer.sdp)?).await?;
        match client.read_offer_response(&response)? {
            OfferOutcome::Created(session) => break session,
            OfferOutcome::Redirect(to) => client = client.redirected(to),
            OfferOutcome::RetryAfter(wait) => {
                let wait = wait.unwrap_or(Duration::from_secs(1));
                println!("endpoint busy; retrying in {wait:?}");
                tokio::time::sleep(wait).await;
            }
            OfferOutcome::CounterOffer(_) => bail!("unexpected counter-offer on WHIP"),
            other => bail!("unexpected WHIP offer outcome: {other:?}"),
        }
    };
    println!("session {}", session.url);
    let answer = RTCSessionDescription::answer(session.answer.clone().unwrap_or_default())?;
    driver
        .pc_mut()
        .set_remote_description(Instant::now(), answer)?;

    let mut video_sender = match video_sender_id {
        Some(id) => Some(FrameSender::new(driver.pc_mut(), id)?),
        None => None,
    };
    let mut audio_sender = match audio_sender_id {
        Some(id) => Some(FrameSender::new(driver.pc_mut(), id)?),
        None => None,
    };

    let video_ticks = FrameCodec::Vp8.ticks(video_step);
    let mut video_ts = 0u32;
    let mut next_video = Instant::now();
    let mut audio_ts = 0u32;
    let mut audio_cursor = 0usize;
    let mut next_audio = Instant::now();

    let mut connected = false;
    let mut pending: Vec<String> = Vec::new();
    let mut ended = false;
    let stop = shutdown_signal();
    tokio::pin!(stop);

    loop {
        let now = Instant::now();
        let mut wait = Duration::from_millis(10);
        if connected {
            if video_sender.is_some() {
                wait = wait.min(next_video.saturating_duration_since(now));
            }
            if audio_sender.is_some() {
                wait = wait.min(next_audio.saturating_duration_since(now));
            }
        }
        tokio::select! {
            _ = &mut stop => break,
            stepped = driver.step(wait.max(Duration::from_millis(1))) => stepped?,
        }
        while let Some(event) = driver.poll_event() {
            if let Some(vs) = &video_sender {
                for enc_idx in vs.key_frames_requested(&event) {
                    if let Some(layer) = video_layers.get_mut(enc_idx) {
                        layer.force_keyframe = true;
                    }
                }
            }
            match event {
                RTCPeerConnectionEvent::OnIceCandidateEvent(ev) => match ev.candidate {
                    Some(c) if c.end_of_candidates => ended = true,
                    Some(c) => pending.push(c.to_json()?.candidate),
                    None => ended = true,
                },
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    println!("{state}");
                    if state == RTCPeerConnectionState::Connected {
                        connected = true;
                        let start = Instant::now();
                        next_video = start;
                        next_audio = start;
                    } else if state == RTCPeerConnectionState::Failed {
                        bail!("the connection failed");
                    }
                }
                _ => {}
            }
        }
        if !pending.is_empty() || std::mem::take(&mut ended) {
            let fragment =
                SdpFrag::for_section(&mid, "", &ufrag, &pwd, std::mem::take(&mut pending), false);
            let response = send(&http, session.trickle_request(&fragment)?).await?;
            if let Err(e) = session.read_trickle_response(&response) {
                log::warn!("trickle refused: {e}");
            }
        }
        while driver.pc_mut().poll_read().is_some() {}

        if !connected {
            continue;
        }
        let now = Instant::now();
        if let Some(vs) = &mut video_sender
            && now >= next_video
        {
            for layer in &mut video_layers {
                let frame = layer.next_frame();
                let encoded =
                    EncodedFrame::new(frame.data.clone(), video_ts).with_keyframe(frame.keyframe);
                if layer.rid.is_empty() {
                    vs.write_frame(driver.pc_mut(), now, 0, &encoded)?;
                } else {
                    vs.write_frame_to_rid(driver.pc_mut(), now, &layer.rid, &encoded)?;
                }
            }
            video_ts = video_ts.wrapping_add(video_ticks);
            next_video += video_step;
            if next_video + Duration::from_millis(100) < now {
                next_video = now;
            }
        }
        if let Some(asend) = &mut audio_sender
            && now >= next_audio
        {
            let pkt = &audio_packets[audio_cursor];
            audio_cursor = (audio_cursor + 1) % audio_packets.len();
            let encoded = EncodedFrame::new(pkt.data.clone(), audio_ts);
            asend.write_frame(driver.pc_mut(), now, 0, &encoded)?;
            audio_ts = audio_ts.wrapping_add(pkt.samples);
            next_audio += pkt.duration;
            if next_audio + Duration::from_millis(100) < now {
                next_audio = now;
            }
        }
    }

    let response = send(&http, session.delete_request()?).await?;
    println!("DELETE: {}", response.status());
    driver.pc_mut().close()?;
    Ok(())
}

fn attribute<'a>(sdp: &'a str, name: &str) -> Option<&'a str> {
    sdp.lines().find_map(|l| {
        l.trim()
            .strip_prefix("a=")?
            .strip_prefix(name)?
            .strip_prefix(':')
    })
}

fn ice_credentials(sdp: &str) -> Option<(String, String)> {
    Some((
        attribute(sdp, "ice-ufrag")?.to_owned(),
        attribute(sdp, "ice-pwd")?.to_owned(),
    ))
}

fn first_mid(sdp: &str) -> Option<String> {
    attribute(sdp, "mid").map(str::to_owned)
}

fn opus_packet_samples(packet: &[u8]) -> u32 {
    let Some(&toc) = packet.first() else {
        return 0;
    };
    let config = toc >> 3;
    let frame: u32 = match config {
        0..=11 => [480, 960, 1920, 2880][usize::from(config % 4)],
        12..=15 => [480, 960][usize::from(config % 2)],
        _ => [120, 240, 480, 960][usize::from(config % 4)],
    };
    let frames: u32 = match toc & 0x03 {
        0 => 1,
        1 | 2 => 2,
        _ => packet.get(1).map_or(0, |b| u32::from(b & 0x3f)),
    };
    frame * frames
}
