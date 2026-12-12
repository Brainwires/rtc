//! A WHEP player (draft-ietf-wish-whep-05) on rtci and hyper: it offers to receive audio and
//! video, trickles its candidates by PATCH and prints what it receives.
//!
//! `cargo run -p rtci-whip --example whep-client -- --url http://127.0.0.1:8080/whep`
//! (`examples/sfu` serves WHEP there). Ctrl-C ends the session with a DELETE.
//!
//! The WHEP half is `rtci_whip::client`: it builds `http::Request<Bytes>` values and reads
//! `http::Response`s; hyper carries them. The peer connection runs on `rtci-stream-driver`'s
//! `PeerDriver`, which binds the sockets and gathers; its candidates are buffered until the
//! `201 Created` names the session and then sent in one PATCH, later ones as they come (RFC 9725
//! section 4.3.2, which WHEP follows).

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use clap::Parser;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client as HttpClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rtci::interceptor::Registry;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol as _;
use rtci_whip::Protocol;
use rtci_whip::client::{Client, OfferOutcome, Session};
use rtci_whip::sdpfrag::SdpFrag;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use stream_driver::peer::{PeerDriver, PeerDriverConfig};
use url::Url;

#[derive(Parser)]
#[command(about = "A WHEP player on rtci and hyper")]
struct Cli {
    /// The WHEP endpoint URL.
    #[arg(long, default_value = "http://127.0.0.1:8080/whep")]
    url: Url,
    /// The local address to gather on.
    #[arg(long, default_value = "127.0.0.1")]
    ip: IpAddr,
    /// A bearer token for the endpoint.
    #[arg(long)]
    token: Option<String>,
}

type Http = HttpClient<HttpConnector, Full<Bytes>>;

async fn send(http: &Http, request: http::Request<Bytes>) -> Result<http::Response<Bytes>> {
    let response = http.request(request.map(Full::new)).await?;
    let (parts, body) = response.into_parts();
    Ok(http::Response::from_parts(
        parts,
        body.collect().await?.to_bytes(),
    ))
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();
    let http: Http = HttpClient::builder(TokioExecutor::new()).build_http();

    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;
    // draft-ietf-wish-whep-05 section 4.3.6: the player's offer "SHOULD use "recvonly"".
    for kind in [RtpCodecKind::Audio, RtpCodecKind::Video] {
        pc.add_transceiver_from_kind(
            kind,
            Some(RTCRtpTransceiverInit::with_direction(
                RTCRtpTransceiverDirection::Recvonly,
            )),
        )?;
    }
    let offer = pc.create_offer(None)?;
    let mut driver = PeerDriver::new(pc, PeerDriverConfig::on(vec![cli.ip]));
    driver
        .pc_mut()
        .set_local_description(Instant::now(), offer.clone())?;
    let (ufrag, pwd) = ice_credentials(&offer.sdp).ok_or_else(|| anyhow!("no ICE credentials"))?;
    let mid = first_mid(&offer.sdp).unwrap_or_else(|| "0".to_owned());

    // The offer, following redirects and waiting while the stream is not live.
    let mut client = Client::new(Protocol::Whep, cli.url.clone(), cli.token.clone());
    let session: Session = loop {
        let response = send(&http, client.offer_request(&offer.sdp)?).await?;
        match client.read_offer_response(&response)? {
            OfferOutcome::Created(session) => break session,
            OfferOutcome::Redirect(to) => client = client.redirected(to),
            OfferOutcome::RetryAfter(wait) => {
                let wait = wait.unwrap_or(Duration::from_secs(5));
                println!("not live yet; again in {wait:?}");
                tokio::time::sleep(wait).await;
            }
            OfferOutcome::CounterOffer(_) => bail!("a counter-offer: this player offers only"),
            other => bail!("unexpected WHEP offer outcome: {other:?}"),
        }
    };
    println!("session {}", session.url);
    let answer = RTCSessionDescription::answer(session.answer.clone().unwrap_or_default())?;
    driver
        .pc_mut()
        .set_remote_description(Instant::now(), answer)?;

    let mut pending: Vec<String> = vec![];
    let mut ended = false;
    let mut kinds = HashMap::new();
    let mut counts: HashMap<String, u64> = HashMap::new();
    let mut report = Instant::now() + Duration::from_secs(1);
    let stop = tokio::signal::ctrl_c();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            stepped = driver.step(Duration::from_millis(20)) => stepped?,
        }
        while let Some(event) = driver.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceCandidateEvent(event) => match event.candidate {
                    Some(c) if c.end_of_candidates => ended = true,
                    Some(c) => pending.push(c.to_json()?.candidate),
                    None => ended = true,
                },
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    println!("{state}");
                    if state == RTCPeerConnectionState::Failed {
                        bail!("the connection failed");
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    let kind = driver
                        .pc_mut()
                        .rtp_receiver(init.receiver_id)
                        .map(|r| r.track().kind().to_string())
                        .unwrap_or_default();
                    kinds.insert(init.track_id, kind);
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(dc_id)) => {
                    let label = driver
                        .pc_mut()
                        .data_channel(dc_id)
                        .map(|dc| dc.label().to_owned())
                        .unwrap_or_default();
                    println!("data channel {label:?} open");
                }
                _ => {}
            }
        }
        if !pending.is_empty() || std::mem::take(&mut ended) {
            let fragment =
                SdpFrag::for_section(&mid, "", &ufrag, &pwd, std::mem::take(&mut pending), false);
            let response = send(&http, session.trickle_request(&fragment)?).await?;
            if let Err(e) = session.read_trickle_response(&response) {
                println!("trickle refused: {e}");
            }
        }
        while let Some(read) = driver.pc_mut().poll_read() {
            match read.message {
                RTCMessage::RtpPacket(track, _) => {
                    *counts
                        .entry(kinds.get(&track).cloned().unwrap_or_default())
                        .or_default() += 1;
                }
                RTCMessage::DataChannelMessage(dc_id, msg) => {
                    println!("data channel {dc_id:?}: {} bytes", msg.data.len());
                }
                _ => {}
            }
        }
        if Instant::now() >= report {
            for (kind, packets) in counts.drain() {
                println!("{kind}: {packets} packets/s");
            }
            report = Instant::now() + Duration::from_secs(1);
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
