//! Multi-core `rtci-sfu` benchmark server (`rtci_sfu::room::RoomManager` +
//! `rtci_sfu::shard::ShardSfuHost` with per-shard shared `UfragMux` UDP sockets).
//!
//! Exposes a lightweight HTTP/1.1 JSON SDP Offer/Answer signaling API matching
//! `mediasoup-server` and `livekit-adapter`:
//!   - `GET  /health`
//!   - `POST /publish`   `{"room","peer_id","sdp"}` -> `{"type":"answer","session_id","track_id","sdp"}`
//!   - `POST /subscribe` `{"room","peer_id","track_id","sdp"}` -> `{"type":"answer","session_id","sdp"}`
//!   - `DELETE /session/{id}`
//!   - `POST /reset`

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::Registry;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp_transceiver::RTCRtpSenderId;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci_sfu::bwe::TrackPriority;
use rtci_sfu::rewrite::CodecRewriter;
use rtci_sfu::room::{PublishedTrack, RoomConfig, RoomManager};
use rtci_sfu::shard::ShardSfuHost;
use rtci_stream_driver::shard::{
    NoopShardHandler, ShardContext, ShardHandle, ShardHandler, ShardPeerId,
};
use serde::{Deserialize, Serialize};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[derive(Clone)]
struct SubscriberTarget {
    shard_idx: usize,
    shard_handle: ShardHandle,
    peer_id: ShardPeerId,
    sender_id: RTCRtpSenderId,
    ssrc: u32,
    payload_type: u8,
}

struct SessionRecord {
    room: String,
    participant_id: String,
    shard_idx: usize,
    peer_id: ShardPeerId,
    track_id: Option<String>,
}

struct ServerState {
    host: Mutex<ShardSfuHost>,
    shard_handles: Vec<ShardHandle>,
    rooms: Mutex<RoomManager>,
    subscribers: Mutex<HashMap<String, SubscriberTarget>>,
    sessions: Mutex<HashMap<String, SessionRecord>>,
    next_seq: AtomicU64,
}

impl ServerState {
    fn new(shards: usize) -> Self {
        let host = ShardSfuHost::bind(shards, SocketAddr::new(LOOPBACK, 0), false, false, true)
            .expect("bind ShardSfuHost");
        let shard_handles = (0..host.shard_count())
            .map(|i| host.shard(i).clone())
            .collect();
        Self {
            host: Mutex::new(host),
            shard_handles,
            rooms: Mutex::new(RoomManager::new(RoomConfig::default())),
            subscribers: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.next_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{n}")
    }
}

fn vp8_codec() -> RTCRtpCodec {
    RTCRtpCodec {
        mime_type: "video/VP8".to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: vec![],
    }
}

fn is_rfc7741_vp8_keyframe(payload: &[u8]) -> bool {
    let Some(&first) = payload.first() else {
        return false;
    };
    // S bit must be 1 and PID must be 0.
    if (first & 0x10) == 0 || (first & 0x07) != 0 {
        return false;
    }
    let mut off = 1usize;
    if (first & 0x80) != 0 {
        let Some(&ext) = payload.get(off) else {
            return false;
        };
        off += 1;
        if (ext & 0x80) != 0 {
            let Some(&pid_hi) = payload.get(off) else {
                return false;
            };
            off += if (pid_hi & 0x80) != 0 { 2 } else { 1 };
        }
        if (ext & 0x40) != 0 {
            off += 1;
        }
        if (ext & 0x30) != 0 {
            off += 1;
        }
    }
    payload.get(off).is_some_and(|b| (b & 0x01) == 0)
}

fn build_pc(now: Instant) -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register default codecs");
    // Use a bare interceptor registry (no 300 kbps default GCC pacer) so loopback SFU
    // benchmarking matches mediasoup (100 Mbps initial BWE) without artificial pacing delay.
    let registry = Registry::new();
    let setting_engine = SettingEngineBuilder::new()
        .ice(|s| s.with_tcp_candidate_gathering(false))
        .build();
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(setting_engine)
        .build(now)
        .expect("build peer connection")
}

fn sdp_ufrag(sdp: &str) -> Option<String> {
    sdp.lines()
        .find_map(|l| l.trim().strip_prefix("a=ice-ufrag:"))
        .map(str::to_owned)
}

fn add_host_candidate_and_answer(
    pc: &mut RTCPeerConnection,
    now: Instant,
    local: SocketAddr,
) -> Result<(String, String), String> {
    let cand = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: local.ip().to_string(),
            port: local.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
    .map_err(|e| format!("host candidate: {e}"))?;
    let init = RTCIceCandidate::from(&cand)
        .to_json()
        .map_err(|e| format!("candidate json: {e}"))?;
    pc.add_local_candidate(init)
        .map_err(|e| format!("add_local_candidate: {e}"))?;
    pc.add_local_candidate(RTCIceCandidateInit::default())
        .map_err(|e| format!("add end-of-candidates: {e}"))?;
    let answer = pc
        .create_answer(None)
        .map_err(|e| format!("create_answer: {e}"))?;
    pc.set_local_description(now, answer)
        .map_err(|e| format!("set_local_description: {e}"))?;
    let sdp = pc
        .local_description()
        .map(|d| d.sdp.clone())
        .ok_or_else(|| "missing local_description".to_owned())?;
    let ufrag = sdp_ufrag(&sdp).ok_or_else(|| "missing ice-ufrag in answer".to_owned())?;
    Ok((sdp, ufrag))
}

struct PubForwardHandler {
    state: Arc<ServerState>,
    room_id: String,
    track_id: String,
    my_shard: usize,
    seen_any: bool,
}

impl ShardHandler for PubForwardHandler {
    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        let RTCMessage::RtpPacket(_, pkt) = message.message else {
            return;
        };
        let now = ctx.now();
        // Detect VP8 keyframe start per RFC 7741 §4.2 (S=1, PID=0, skipping optional X/I/L/T/K
        // descriptor bytes) + RFC 6386 §9.1 (P=0), or treat the very first packet as a keyframe.
        let is_vp8_keyframe = is_rfc7741_vp8_keyframe(&pkt.payload);
        let keyframe_start = !self.seen_any || is_vp8_keyframe;
        self.seen_any = true;

        let forwarded = {
            let mut rooms = self.state.rooms.lock().unwrap();
            let (fwd, _plis) = rooms.room_mut(&self.room_id).ingest_rtp(
                now,
                &self.track_id,
                "",
                keyframe_start,
                &pkt,
            );
            fwd
        };
        if forwarded.is_empty() {
            return;
        }

        let subs = self.state.subscribers.lock().unwrap();
        let mut cross_shard: Vec<(
            usize,
            ShardHandle,
            ShardPeerId,
            RTCRtpSenderId,
            rtci::rtp::Packet,
        )> = Vec::new();
        let mut local_sends: Vec<(ShardPeerId, RTCRtpSenderId, rtci::rtp::Packet)> = Vec::new();

        for mut item in forwarded {
            if let Some(target) = subs.get(&item.subscriber_id) {
                item.packet.header.ssrc = target.ssrc;
                item.packet.header.payload_type = target.payload_type;
                if target.shard_idx == self.my_shard {
                    local_sends.push((target.peer_id, target.sender_id, item.packet));
                } else {
                    cross_shard.push((
                        target.shard_idx,
                        target.shard_handle.clone(),
                        target.peer_id,
                        target.sender_id,
                        item.packet,
                    ));
                }
            }
        }
        drop(subs);

        // Zero-hop inline send for subscribers living on the same shard.
        for (peer_id, sender_id, packet) in local_sends {
            if let Some(pc) = ctx.pc_mut(peer_id)
                && let Some(mut sender) = pc.rtp_sender(sender_id)
            {
                let _ = sender.write_rtp(now, packet);
            }
        }

        // Batch cross-shard sends per target shard (1 wake per shard per packet instead of 1 per subscriber).
        if !cross_shard.is_empty() {
            let shard_count = self.state.shard_handles.len();
            let mut by_shard: Vec<Vec<(ShardPeerId, RTCRtpSenderId, rtci::rtp::Packet)>> =
                (0..shard_count).map(|_| Vec::new()).collect();
            for (sidx, _, pid, sid, pkt) in cross_shard {
                by_shard[sidx].push((pid, sid, pkt));
            }
            for (sidx, batch) in by_shard.into_iter().enumerate() {
                if batch.is_empty() {
                    continue;
                }
                let _ = self.state.shard_handles[sidx].post(move |octx| {
                    let onow = octx.now();
                    for (pid, sid, pkt) in batch {
                        if let Some(pc) = octx.pc_mut(pid)
                            && let Some(mut sender) = pc.rtp_sender(sid)
                        {
                            let _ = sender.write_rtp(onow, pkt);
                        }
                    }
                });
            }
        }
    }
}

#[derive(Deserialize)]
struct PublishReq {
    room: String,
    peer_id: String,
    sdp: String,
}

#[derive(Serialize)]
struct PublishResp {
    #[serde(rename = "type")]
    kind: &'static str,
    session_id: String,
    track_id: String,
    sdp: String,
}

#[derive(Deserialize)]
struct SubscribeReq {
    room: String,
    peer_id: String,
    track_id: String,
    sdp: String,
}

#[derive(Serialize)]
struct SubscribeResp {
    #[serde(rename = "type")]
    kind: &'static str,
    session_id: String,
    sdp: String,
}

fn handle_publish(state: &Arc<ServerState>, req: PublishReq) -> Result<PublishResp, String> {
    let now = Instant::now();
    let offer = RTCSessionDescription::offer(req.sdp).map_err(|e| format!("bad offer: {e}"))?;
    let mut pc = build_pc(now);
    pc.set_remote_description(now, offer)
        .map_err(|e| format!("set_remote_description: {e}"))?;

    let session_id = state.next_id("pub");
    let track_id = format!("{}-trk", session_id);

    let host = state.host.lock().unwrap();
    let shard_idx = (state.next_seq.load(Ordering::Relaxed) as usize) % host.shard_count();
    let (shared_id, local_addr) = host.shard_socket(shard_idx);

    let (answer_sdp, local_ufrag) = add_host_candidate_and_answer(&mut pc, now, local_addr)?;

    {
        let mut rooms = state.rooms.lock().unwrap();
        let room = rooms.room_mut(&req.room);
        room.join(req.peer_id.clone());
        room.publish_track(PublishedTrack {
            track_id: track_id.clone(),
            publisher_id: req.peer_id.clone(),
            kind: RtpCodecKind::Video,
            clock_rate: 90_000,
            codec_rewriter: CodecRewriter::Vp8,
            muted: false,
        });
    }

    let peer_id = host
        .shard(shard_idx)
        .add_peer_on_shared_socket(
            shared_id,
            Some(local_ufrag),
            pc,
            rtci_stream_driver::shard::ShardPeerConfig::on(vec![local_addr.ip()]),
            false,
            Box::new(PubForwardHandler {
                state: Arc::clone(state),
                room_id: req.room.clone(),
                track_id: track_id.clone(),
                my_shard: shard_idx,
                seen_any: false,
            }),
        )
        .map_err(|e| format!("add publisher peer: {e}"))?;
    drop(host);

    state.sessions.lock().unwrap().insert(
        session_id.clone(),
        SessionRecord {
            room: req.room,
            participant_id: req.peer_id,
            shard_idx,
            peer_id,
            track_id: Some(track_id.clone()),
        },
    );

    Ok(PublishResp {
        kind: "answer",
        session_id,
        track_id,
        sdp: answer_sdp,
    })
}

fn handle_subscribe(state: &Arc<ServerState>, req: SubscribeReq) -> Result<SubscribeResp, String> {
    let now = Instant::now();
    let offer = RTCSessionDescription::offer(req.sdp).map_err(|e| format!("bad offer: {e}"))?;
    let mut pc = build_pc(now);

    let session_id = state.next_id("sub");
    let sub_participant_id = format!("{}-{}", req.peer_id, session_id);
    let ssrc = 0x1000_0000u32.wrapping_add(
        (state.next_seq.fetch_add(1, Ordering::Relaxed) as u32).wrapping_mul(2654435761),
    );
    let track = MediaStreamTrack::new(
        "sfu".to_owned(),
        format!("sfu-video-{session_id}"),
        "sfu-video".to_owned(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec: vp8_codec(),
            ..Default::default()
        }],
    );
    let sender_id = pc.add_track(track).map_err(|e| format!("add_track: {e}"))?;
    pc.set_remote_description(now, offer)
        .map_err(|e| format!("set_remote_description: {e}"))?;

    let host = state.host.lock().unwrap();
    let shard_idx = (state.next_seq.load(Ordering::Relaxed) as usize) % host.shard_count();
    let (shared_id, local_addr) = host.shard_socket(shard_idx);
    let (answer_sdp, local_ufrag) = add_host_candidate_and_answer(&mut pc, now, local_addr)?;

    let (actual_ssrc, actual_pt) = {
        let mut sender = pc.rtp_sender(sender_id).ok_or("missing sender")?;
        let params = sender.get_parameters();
        let actual_ssrc = params
            .encodings
            .first()
            .and_then(|e| e.rtp_coding_parameters.ssrc)
            .unwrap_or(ssrc);
        let actual_pt = params
            .rtp_parameters
            .codecs
            .first()
            .map_or(96, |c| c.payload_type);
        (actual_ssrc, actual_pt)
    };

    let shard_handle = host.shard(shard_idx).clone();
    let peer_id = host
        .shard(shard_idx)
        .add_peer_on_shared_socket(
            shared_id,
            Some(local_ufrag),
            pc,
            rtci_stream_driver::shard::ShardPeerConfig::on(vec![local_addr.ip()]),
            false,
            Box::new(NoopShardHandler),
        )
        .map_err(|e| format!("add subscriber peer: {e}"))?;
    drop(host);

    state.subscribers.lock().unwrap().insert(
        sub_participant_id.clone(),
        SubscriberTarget {
            shard_idx,
            shard_handle,
            peer_id,
            sender_id,
            ssrc: actual_ssrc,
            payload_type: actual_pt,
        },
    );

    {
        let mut rooms = state.rooms.lock().unwrap();
        let room = rooms.room_mut(&req.room);
        room.join(sub_participant_id.clone());
        if !room.subscribe(&sub_participant_id, &req.track_id, TrackPriority::Normal) {
            return Err(format!("unknown track_id {}", req.track_id));
        }
    }

    state.sessions.lock().unwrap().insert(
        session_id.clone(),
        SessionRecord {
            room: req.room,
            participant_id: sub_participant_id,
            shard_idx,
            peer_id,
            track_id: None,
        },
    );

    Ok(SubscribeResp {
        kind: "answer",
        session_id,
        sdp: answer_sdp,
    })
}

fn handle_delete_session(state: &Arc<ServerState>, session_id: &str) {
    let rec = state.sessions.lock().unwrap().remove(session_id);
    if let Some(rec) = rec {
        state
            .subscribers
            .lock()
            .unwrap()
            .remove(&rec.participant_id);
        let mut rooms = state.rooms.lock().unwrap();
        let room = rooms.room_mut(&rec.room);
        if let Some(tid) = rec.track_id {
            room.unpublish_track(&tid);
        }
        room.leave(&rec.participant_id, Instant::now());
        drop(rooms);
        let _ = state.shard_handles[rec.shard_idx].remove_peer(rec.peer_id);
    }
}

fn handle_reset(state: &Arc<ServerState>) {
    let all_ids: Vec<String> = state.sessions.lock().unwrap().keys().cloned().collect();
    for id in all_ids {
        handle_delete_session(state, &id);
    }
    *state.rooms.lock().unwrap() = RoomManager::new(RoomConfig::default());
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 1_048_576 {
            return None;
        }
    }
    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
    Some((method, path, body))
}

fn write_json_response(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn main() {
    let mut http_addr: SocketAddr = "127.0.0.1:18080".parse().unwrap();
    let mut shards = std::thread::available_parallelism()
        .map(|n| n.get().min(4))
        .unwrap_or(2);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--http" => {
                if let Some(v) = it.next() {
                    http_addr = v.parse().expect("valid --http SocketAddr");
                }
            }
            "--shards" => {
                if let Some(v) = it.next() {
                    shards = v.parse::<usize>().expect("valid --shards").max(1);
                }
            }
            _ => {}
        }
    }

    let state = Arc::new(ServerState::new(shards));
    let listener = TcpListener::bind(http_addr).expect("bind HTTP listener");
    let bound = listener.local_addr().unwrap();
    eprintln!("rtci-sfu-bench-server listening on http://{bound} (shards={shards})");

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            let Some((method, path, body)) = read_http_request(&mut stream) else {
                return;
            };
            match (method.as_str(), path.as_str()) {
                ("GET", "/health") => {
                    write_json_response(
                        &mut stream,
                        "200 OK",
                        r#"{"status":"ok","server":"rtci-sfu"}"#,
                    );
                }
                ("POST", "/publish") => match serde_json::from_slice::<PublishReq>(&body) {
                    Ok(req) => match handle_publish(&state, req) {
                        Ok(resp) => {
                            let j = serde_json::to_string(&resp).unwrap();
                            write_json_response(&mut stream, "200 OK", &j);
                        }
                        Err(e) => {
                            let j = serde_json::json!({"error": e}).to_string();
                            write_json_response(&mut stream, "400 Bad Request", &j);
                        }
                    },
                    Err(e) => {
                        let j = serde_json::json!({"error": e.to_string()}).to_string();
                        write_json_response(&mut stream, "400 Bad Request", &j);
                    }
                },
                ("POST", "/subscribe") => match serde_json::from_slice::<SubscribeReq>(&body) {
                    Ok(req) => match handle_subscribe(&state, req) {
                        Ok(resp) => {
                            let j = serde_json::to_string(&resp).unwrap();
                            write_json_response(&mut stream, "200 OK", &j);
                        }
                        Err(e) => {
                            let j = serde_json::json!({"error": e}).to_string();
                            write_json_response(&mut stream, "400 Bad Request", &j);
                        }
                    },
                    Err(e) => {
                        let j = serde_json::json!({"error": e.to_string()}).to_string();
                        write_json_response(&mut stream, "400 Bad Request", &j);
                    }
                },
                ("POST", "/reset") => {
                    handle_reset(&state);
                    write_json_response(&mut stream, "200 OK", r#"{"ok":true}"#);
                }
                ("DELETE", p) if p.starts_with("/session/") => {
                    let sid = &p["/session/".len()..];
                    handle_delete_session(&state, sid);
                    write_json_response(&mut stream, "200 OK", r#"{"ok":true}"#);
                }
                _ => {
                    write_json_response(&mut stream, "404 Not Found", r#"{"error":"not found"}"#);
                }
            }
        });
    }
}
