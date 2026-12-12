//! A WHIP ingest server (RFC 9725) on axum, each session an rtci peer connection.
//!
//! `cargo run -p rtci-whip --example whip-server -- --listen 127.0.0.1:8080 --ip 127.0.0.1`
//! then point a WHIP client at `http://127.0.0.1:8080/whip` (OBS 30+: Settings, Stream,
//! Service "WHIP"; GStreamer: `whipclientsink signaller::whip-endpoint=...`). It prints what
//! arrives on each track once a second. With `--token` the endpoint asks for that bearer token.
//!
//! The HTTP half is `rtci_whip::server::Endpoint`, which knows nothing of axum: the handler
//! turns axum's request into an `http::Request<Bytes>`, lets the endpoint read it and sends back
//! the `http::Response<Bytes>` it builds. Both trickle ICE and RFC 9725 section 4.3.3 ICE
//! restart PATCHes (rotating `ETag`) are handled, along with media tracks and DataChannels. Each
//! session binds its own UDP port; `examples/sfu` shows one port for every session.

use anyhow::Result;
use axum::Router;
use axum::extract::{Request, State};
use axum::response::Response;
use axum::routing::any;
use bytes::{Bytes, BytesMut};
use clap::Parser;
use rtci::interceptor::Registry;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol as _;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_whip::Protocol;
use rtci_whip::etag::EntityTag;
use rtci_whip::sdpfrag::SdpFrag;
use rtci_whip::server::{Endpoint, PatchKind, ServerRequest};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

#[derive(Parser)]
#[command(about = "A WHIP ingest server on rtci and axum")]
struct Cli {
    /// The HTTP listen address.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    /// The address the sessions' UDP sockets bind and announce.
    #[arg(long, default_value = "127.0.0.1")]
    ip: IpAddr,
    /// A bearer token the endpoint requires (RFC 9725 section 4.7.1).
    #[arg(long)]
    token: Option<String>,
}

/// What the HTTP side tells a session's task.
enum Command {
    Candidate(RTCIceCandidateInit),
    Restart {
        ufrag: String,
        pwd: String,
        candidates: Vec<(Option<String>, String)>,
        end_of_candidates: bool,
        reply: oneshot::Sender<Result<SdpFrag>>,
    },
    Close,
}

struct Session {
    commands: mpsc::UnboundedSender<Command>,
    etag: EntityTag,
    ice_generation: u64,
    remote_ufrag: String,
    remote_pwd: String,
}

struct App {
    endpoint: Endpoint,
    ip: IpAddr,
    sessions: Mutex<HashMap<String, Session>>,
    next: AtomicU64,
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();
    let mut endpoint = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/");
    if let Some(token) = cli.token.clone() {
        endpoint = endpoint.with_bearer_auth(move |t| t == token);
    }
    let app = Arc::new(App {
        endpoint,
        ip: cli.ip,
        sessions: Mutex::new(HashMap::new()),
        next: AtomicU64::new(1),
    });
    let router = Router::new()
        .route("/whip", any(handle))
        .route("/whip/session/{id}", any(handle))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(&cli.listen).await?;
    println!("WHIP endpoint: http://{}/whip", listener.local_addr()?);
    axum::serve(listener, router).await?;
    Ok(())
}

/// Every WHIP request: axum's request to `http::Request<Bytes>`, the endpoint, and back.
async fn handle(State(app): State<Arc<App>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let request = http::Request::from_parts(parts, body);
    let response = match app.endpoint.parse(&request) {
        Err(response) => response,
        Ok(ServerRequest::Offer { offer }) => match start(&app, offer).await {
            Ok(response) => response,
            Err(e) => app.endpoint.bad_request(&e.to_string()),
        },
        Ok(ServerRequest::Patch {
            session,
            if_match,
            fragment,
        }) => {
            let restart_action = {
                let sessions = app.sessions.lock().expect("sessions");
                match sessions.get(&session) {
                    None => Err(app.endpoint.not_found()),
                    Some(s) => match app.endpoint.patch_kind(
                        &fragment,
                        &if_match,
                        &s.remote_ufrag,
                        &s.remote_pwd,
                        &s.etag,
                    ) {
                        Err(response) => Err(response),
                        Ok(PatchKind::Restart) => {
                            let (ufrag, pwd) = fragment
                                .credentials()
                                .map(|(u, p)| (u.to_owned(), p.to_owned()))
                                .unwrap_or_default();
                            let candidates = fragment
                                .candidates()
                                .map(|(mid, c)| (mid.map(str::to_owned), c.to_owned()))
                                .collect();
                            let end_of_candidates = fragment.end_of_candidates
                                || fragment.media.iter().any(|m| m.end_of_candidates);
                            let (tx, rx) = oneshot::channel();
                            let _ = s.commands.send(Command::Restart {
                                ufrag: ufrag.clone(),
                                pwd: pwd.clone(),
                                candidates,
                                end_of_candidates,
                                reply: tx,
                            });
                            Ok(Some((ufrag, pwd, rx)))
                        }
                        Ok(PatchKind::Trickle) => {
                            for (mid, candidate) in fragment.candidates() {
                                let _ = s.commands.send(Command::Candidate(RTCIceCandidateInit {
                                    candidate: candidate.to_owned(),
                                    sdp_mid: mid.map(str::to_owned),
                                    ..Default::default()
                                }));
                            }
                            if fragment.end_of_candidates
                                || fragment.media.iter().any(|m| m.end_of_candidates)
                            {
                                let _ = s.commands.send(Command::Candidate(Default::default()));
                            }
                            Ok(None)
                        }
                        Ok(_) => Err(app.endpoint.unprocessable("unsupported PATCH kind")),
                    },
                }
            };
            match restart_action {
                Err(response) => response,
                Ok(None) => app.endpoint.trickled(),
                Ok(Some((new_ufrag, new_pwd, rx))) => match rx.await {
                    Ok(Ok(reply_frag)) => {
                        let mut sessions = app.sessions.lock().expect("sessions");
                        if let Some(s) = sessions.get_mut(&session) {
                            s.ice_generation += 1;
                            let new_etag =
                                EntityTag::new(format!("{session}-ice-{}", s.ice_generation))
                                    .expect("an entity-tag");
                            s.etag = new_etag.clone();
                            s.remote_ufrag = new_ufrag;
                            s.remote_pwd = new_pwd;
                            app.endpoint.restarted(&reply_frag, &new_etag)
                        } else {
                            app.endpoint.not_found()
                        }
                    }
                    Ok(Err(e)) => app.endpoint.unprocessable(&e.to_string()),
                    Err(_) => app.endpoint.not_found(),
                },
            }
        }
        Ok(ServerRequest::Answer { .. }) => app.endpoint.unprocessable("WHIP has no counter-offer"),
        Ok(ServerRequest::Delete { session }) => {
            match app.sessions.lock().expect("sessions").remove(&session) {
                Some(s) => {
                    let _ = s.commands.send(Command::Close);
                    app.endpoint.deleted()
                }
                None => app.endpoint.not_found(),
            }
        }
        Ok(_) => app.endpoint.unprocessable("unsupported request"),
    };
    response.map(axum::body::Body::from)
}

/// The value of the first `a=<name>:` line of `sdp`.
fn attribute<'a>(sdp: &'a str, name: &str) -> Option<&'a str> {
    sdp.lines().find_map(|l| {
        l.trim()
            .strip_prefix("a=")?
            .strip_prefix(name)?
            .strip_prefix(':')
    })
}

/// A new session for `offer`: a peer connection on a new UDP port, its host candidate in the
/// answer (RFC 9725 section 4.3.2: "the SDP answer SHALL contain the full list of ICE candidates
/// of the media server"), a task that runs it.
async fn start(app: &Arc<App>, offer: String) -> Result<http::Response<Bytes>> {
    let remote_ufrag = attribute(&offer, "ice-ufrag")
        .unwrap_or_default()
        .to_owned();
    let remote_pwd = attribute(&offer, "ice-pwd").unwrap_or_default().to_owned();
    let offer_sdp = offer.clone();
    let offer = RTCSessionDescription::offer(offer)?;
    let socket = UdpSocket::bind((app.ip, 0)).await?;
    let local = socket.local_addr()?;

    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(
            SettingEngineBuilder::new()
                .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                .ice(|s| s.with_failed_without_end_of_candidates(true))
                .build(),
        )
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;
    pc.set_remote_description(Instant::now(), offer)?;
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
    pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
    pc.add_local_candidate(RTCIceCandidateInit::default())?;
    let answer = pc.create_answer(None)?;
    pc.set_local_description(Instant::now(), answer)?;
    let answer = pc
        .local_description()
        .ok_or_else(|| anyhow::anyhow!("no local description"))?
        .sdp;

    let id = format!("s{}", app.next.fetch_add(1, Ordering::Relaxed));
    let etag = EntityTag::new(format!("{id}-ice-1")).expect("an entity-tag");
    let (commands, rx) = mpsc::unbounded_channel();
    app.sessions.lock().expect("sessions").insert(
        id.clone(),
        Session {
            commands,
            etag: etag.clone(),
            ice_generation: 1,
            remote_ufrag,
            remote_pwd,
        },
    );
    let task_app = app.clone();
    let task_id = id.clone();
    tokio::spawn(async move {
        if let Err(e) = run(&task_id, pc, socket, offer_sdp, rx).await {
            eprintln!("[{task_id}] {e}");
        }
        task_app.sessions.lock().expect("sessions").remove(&task_id);
        println!("[{task_id}] ended");
    });
    println!("[{id}] created, media on udp {local}");
    Ok(app.endpoint.created(&id, &answer, Some(&etag)))
}

/// A session's loop: the socket, the timers, the commands; counts what each track receives.
async fn run(
    id: &str,
    mut pc: RTCPeerConnection,
    socket: UdpSocket,
    mut last_remote_offer: String,
    mut commands: mpsc::UnboundedReceiver<Command>,
) -> Result<()> {
    let local = socket.local_addr()?;
    let mut buf = vec![0u8; 2048];
    let mut kinds = HashMap::new();
    let mut counts: HashMap<String, (u64, u64)> = HashMap::new();
    let mut report = Instant::now() + Duration::from_secs(1);
    loop {
        while let Some(m) = pc.poll_write() {
            socket.send_to(&m.message, m.transport.peer_addr).await?;
        }
        while let Some(event) = pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    println!("[{id}] {state}");
                    if matches!(
                        state,
                        RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                    ) {
                        return Ok(());
                    }
                }
                RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                    let kind = pc
                        .rtp_receiver(init.receiver_id)
                        .map(|r| r.track().kind().to_string())
                        .unwrap_or_default();
                    let name = match init.rid {
                        Some(rid) => format!("{kind} rid {rid}"),
                        None => kind,
                    };
                    println!("[{id}] track {name}");
                    kinds.insert(init.track_id, name);
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(dc_id)) => {
                    let label = pc
                        .data_channel(dc_id)
                        .map(|dc| dc.label().to_owned())
                        .unwrap_or_default();
                    println!("[{id}] data channel {label:?} open");
                }
                _ => {}
            }
        }
        while let Some(read) = pc.poll_read() {
            match read.message {
                RTCMessage::RtpPacket(track, packet) => {
                    let name = kinds.get(&track).cloned().unwrap_or_default();
                    let entry = counts.entry(name).or_default();
                    entry.0 += 1;
                    entry.1 += packet.payload.len() as u64;
                }
                RTCMessage::DataChannelMessage(dc_id, msg) => {
                    println!("[{id}] data channel {dc_id:?}: {} bytes", msg.data.len());
                }
                _ => {}
            }
        }
        let now = Instant::now();
        if now >= report {
            for (name, (packets, bytes)) in counts.drain() {
                println!(
                    "[{id}] {name}: {packets} packets, {} kbit/s",
                    bytes * 8 / 1000
                );
            }
            report = now + Duration::from_secs(1);
        }
        let deadline = pc
            .poll_timeout()
            .unwrap_or(now + Duration::from_secs(1))
            .min(report);
        tokio::select! {
            _ = tokio::time::sleep_until(deadline.into()) => {
                pc.handle_timeout(Instant::now())?;
            }
            command = commands.recv() => match command {
                Some(Command::Candidate(candidate)) => {
                    if let Err(e) = pc.add_remote_candidate(candidate) {
                        eprintln!("[{id}] candidate refused: {e}");
                    }
                }
                Some(Command::Restart {
                    ufrag,
                    pwd,
                    candidates,
                    end_of_candidates,
                    reply,
                }) => {
                    let result = handle_ice_restart(
                        &mut pc,
                        local,
                        &mut last_remote_offer,
                        &ufrag,
                        &pwd,
                        candidates,
                        end_of_candidates,
                    );
                    let _ = reply.send(result);
                }
                Some(Command::Close) | None => {
                    pc.close()?;
                    while let Some(m) = pc.poll_write() {
                        let _ = socket.send_to(&m.message, m.transport.peer_addr).await;
                    }
                    return Ok(());
                }
            },
            received = socket.recv_from(&mut buf) => {
                let (n, peer) = received?;
                pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: local,
                        peer_addr: peer,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
        }
    }
}

/// Applies an RFC 9725 section 4.3.3 ICE restart PATCH to `pc` by updating the remote
/// offer's ICE credentials and answering with a fresh ICE generation + host candidate.
fn handle_ice_restart(
    pc: &mut RTCPeerConnection,
    local: SocketAddr,
    last_remote_offer: &mut String,
    ufrag: &str,
    pwd: &str,
    candidates: Vec<(Option<String>, String)>,
    end_of_candidates: bool,
) -> Result<SdpFrag> {
    let mut updated = String::with_capacity(last_remote_offer.len() + 64);
    for line in last_remote_offer.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("a=ice-ufrag:") {
            updated.push_str("a=ice-ufrag:");
            updated.push_str(ufrag);
            updated.push_str("\r\n");
        } else if trimmed.starts_with("a=ice-pwd:") {
            updated.push_str("a=ice-pwd:");
            updated.push_str(pwd);
            updated.push_str("\r\n");
        } else if trimmed.starts_with("a=candidate:") || trimmed == "a=end-of-candidates" {
            continue;
        } else {
            updated.push_str(trimmed);
            updated.push_str("\r\n");
        }
    }
    let now = Instant::now();
    pc.set_remote_description(now, RTCSessionDescription::offer(updated.clone())?)?;
    *last_remote_offer = updated;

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
    let host_json = RTCIceCandidate::from(&host).to_json()?;
    pc.add_local_candidate(host_json.clone())?;
    pc.add_local_candidate(RTCIceCandidateInit::default())?;

    let answer = pc.create_answer(None)?;
    pc.set_local_description(now, answer)?;
    let answer_sdp = pc
        .local_description()
        .ok_or_else(|| anyhow::anyhow!("no local description after ICE restart"))?
        .sdp;

    for (mid, candidate) in candidates {
        let _ = pc.add_remote_candidate(RTCIceCandidateInit {
            candidate,
            sdp_mid: mid,
            ..Default::default()
        });
    }
    if end_of_candidates {
        let _ = pc.add_remote_candidate(RTCIceCandidateInit::default());
    }

    let local_ufrag = attribute(&answer_sdp, "ice-ufrag")
        .unwrap_or_default()
        .to_owned();
    let local_pwd = attribute(&answer_sdp, "ice-pwd")
        .unwrap_or_default()
        .to_owned();
    let mid = attribute(&answer_sdp, "mid").unwrap_or("0");
    let candidate_line = if host_json.candidate.starts_with("candidate:") {
        host_json.candidate
    } else {
        format!("candidate:{}", host_json.candidate)
    };
    Ok(SdpFrag::for_section(
        mid,
        "",
        &local_ufrag,
        &local_pwd,
        vec![candidate_line],
        true,
    ))
}
