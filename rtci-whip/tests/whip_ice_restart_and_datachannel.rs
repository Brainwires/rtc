//! End-to-end virtual-time WHIP tests covering DataChannel offers (`m=application`) and
//! RFC 9725 section 4.3.3 ICE restart PATCHes with `ETag` rotation and `412` stale-tag refusal.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci::peer_connection::configuration::RTCOfferOptions;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol as _;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_whip::Protocol;
use rtci_whip::client::{Client, OfferOutcome};
use rtci_whip::etag::EntityTag;
use rtci_whip::sdpfrag::SdpFrag;
use rtci_whip::server::{Endpoint, PatchKind, ServerRequest};
use url::Url;

fn attribute<'a>(sdp: &'a str, name: &str) -> Option<&'a str> {
    sdp.lines().find_map(|l| {
        l.trim()
            .strip_prefix("a=")?
            .strip_prefix(name)?
            .strip_prefix(':')
    })
}

fn host_candidate(addr: SocketAddr) -> RTCIceCandidateInit {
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
    .new_candidate_host()
    .expect("host candidate");
    RTCIceCandidate::from(&host).to_json().expect("json")
}

fn replace_ice_creds(sdp: &str, ufrag: &str, pwd: &str) -> String {
    let mut out = String::with_capacity(sdp.len() + 64);
    for line in sdp.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("a=ice-ufrag:") {
            out.push_str("a=ice-ufrag:");
            out.push_str(ufrag);
            out.push_str("\r\n");
        } else if trimmed.starts_with("a=ice-pwd:") {
            out.push_str("a=ice-pwd:");
            out.push_str(pwd);
            out.push_str("\r\n");
        } else if trimmed.starts_with("a=candidate:") || trimmed == "a=end-of-candidates" {
            continue;
        } else {
            out.push_str(trimmed);
            out.push_str("\r\n");
        }
    }
    out
}

fn pump(
    now: &mut Instant,
    client_pc: &mut RTCPeerConnection,
    client_addr: SocketAddr,
    server_pc: &mut RTCPeerConnection,
    server_addr: SocketAddr,
    mut done: impl FnMut(&[RTCPeerConnectionEvent], &[RTCMessage], &[RTCMessage]) -> bool,
) {
    let mut events_server = Vec::new();
    let mut msgs_client = Vec::new();
    let mut msgs_server = Vec::new();
    let mut q_c2s: VecDeque<BytesMut> = VecDeque::new();
    let mut q_s2c: VecDeque<BytesMut> = VecDeque::new();

    for _ in 0..400 {
        while let Some(m) = client_pc.poll_write() {
            q_c2s.push_back(m.message);
        }
        while let Some(m) = server_pc.poll_write() {
            q_s2c.push_back(m.message);
        }
        let mut moved = false;
        while let Some(buf) = q_c2s.pop_front() {
            moved = true;
            server_pc
                .handle_read(TaggedBytesMut {
                    now: *now,
                    transport: TransportContext {
                        local_addr: server_addr,
                        peer_addr: client_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: buf,
                })
                .expect("server read");
        }
        while let Some(buf) = q_s2c.pop_front() {
            moved = true;
            client_pc
                .handle_read(TaggedBytesMut {
                    now: *now,
                    transport: TransportContext {
                        local_addr: client_addr,
                        peer_addr: server_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: buf,
                })
                .expect("client read");
        }
        while client_pc.poll_event().is_some() {}
        while let Some(ev) = server_pc.poll_event() {
            events_server.push(ev);
        }
        while let Some(m) = client_pc.poll_read() {
            msgs_client.push(m.message);
        }
        while let Some(m) = server_pc.poll_read() {
            msgs_server.push(m.message);
        }
        if done(&events_server, &msgs_client, &msgs_server) {
            return;
        }
        if !moved {
            let next = match (client_pc.poll_timeout(), server_pc.poll_timeout()) {
                (Some(a), Some(b)) => a.min(b),
                (Some(t), None) | (None, Some(t)) => t,
                (None, None) => *now + Duration::from_millis(20),
            };
            *now = next.max(*now + Duration::from_millis(1));
            client_pc.handle_timeout(*now).expect("client timeout");
            server_pc.handle_timeout(*now).expect("server timeout");
        }
    }
    panic!("WHIP virtual-time pump timed out");
}

#[test]
fn whip_datachannel_and_ice_restart_patch_etag_rotation() {
    let mut now = Instant::now();
    let client_addr: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let server_addr: SocketAddr = "127.0.0.1:42002".parse().unwrap();

    let endpoint = Endpoint::new(Protocol::Whip, "/whip", "/whip/session/");
    let whip_client = Client::new(
        Protocol::Whip,
        Url::parse("http://127.0.0.1:8080/whip").unwrap(),
        None,
    );

    let mut client_pc = RTCPeerConnectionBuilder::new().build(now).unwrap();
    let mut server_pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(
            SettingEngineBuilder::new()
                .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                .build(),
        )
        .build(now)
        .unwrap();

    // 1. Client creates a DataChannel (`m=application`) and POSTs the WHIP offer.
    let dc_client = client_pc
        .create_data_channel("telemetry", None)
        .unwrap()
        .id();
    let offer = client_pc.create_offer(None).unwrap();
    client_pc.set_local_description(now, offer.clone()).unwrap();
    client_pc
        .add_local_candidate(host_candidate(client_addr))
        .unwrap();
    client_pc
        .add_local_candidate(RTCIceCandidateInit::default())
        .unwrap();

    let offer_req = whip_client.offer_request(&offer.sdp).unwrap();
    let ServerRequest::Offer { offer: offer_sdp } = endpoint.parse(&offer_req).unwrap() else {
        panic!("expected Offer");
    };
    let mut remote_ufrag = attribute(&offer_sdp, "ice-ufrag").unwrap().to_owned();
    let mut remote_pwd = attribute(&offer_sdp, "ice-pwd").unwrap().to_owned();
    let mut current_etag = EntityTag::new("s1-ice-1").unwrap();

    server_pc
        .set_remote_description(
            now,
            RTCSessionDescription::offer(offer_sdp.clone()).unwrap(),
        )
        .unwrap();
    server_pc
        .add_local_candidate(host_candidate(server_addr))
        .unwrap();
    server_pc
        .add_local_candidate(RTCIceCandidateInit::default())
        .unwrap();
    let answer = server_pc.create_answer(None).unwrap();
    server_pc.set_local_description(now, answer).unwrap();
    let answer_sdp = server_pc.local_description().unwrap().sdp;

    let created_resp = endpoint.created("s1", &answer_sdp, Some(&current_etag));
    let OfferOutcome::Created(mut session) =
        whip_client.read_offer_response(&created_resp).unwrap()
    else {
        panic!("expected 201 Created");
    };
    client_pc
        .set_remote_description(
            now,
            RTCSessionDescription::answer(session.answer.clone().unwrap()).unwrap(),
        )
        .unwrap();

    // 2. Client trickles its candidate via PATCH (204 No Content).
    let mid = attribute(&offer_sdp, "mid").unwrap_or("0").to_owned();
    let client_cand = host_candidate(client_addr);
    let cand_line = if client_cand.candidate.starts_with("candidate:") {
        client_cand.candidate.clone()
    } else {
        format!("candidate:{}", client_cand.candidate)
    };
    let trickle_frag = SdpFrag::for_section(
        &mid,
        "",
        &remote_ufrag,
        &remote_pwd,
        vec![cand_line.clone()],
        true,
    );
    let trickle_req = session.trickle_request(&trickle_frag).unwrap();
    let ServerRequest::Patch {
        if_match, fragment, ..
    } = endpoint.parse(&trickle_req).unwrap()
    else {
        panic!("expected Patch");
    };
    assert_eq!(
        endpoint
            .patch_kind(
                &fragment,
                &if_match,
                &remote_ufrag,
                &remote_pwd,
                &current_etag
            )
            .unwrap(),
        PatchKind::Trickle
    );
    for (m, c) in fragment.candidates() {
        server_pc
            .add_remote_candidate(RTCIceCandidateInit {
                candidate: c.to_owned(),
                sdp_mid: m.map(str::to_owned),
                ..Default::default()
            })
            .unwrap();
    }
    server_pc
        .add_remote_candidate(RTCIceCandidateInit::default())
        .unwrap();
    session.read_trickle_response(&endpoint.trickled()).unwrap();

    // Verify DataChannel opens and delivers message.
    let mut dc_server = None;
    pump(
        &mut now,
        &mut client_pc,
        client_addr,
        &mut server_pc,
        server_addr,
        |evs, _, _| {
            for ev in evs {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = ev {
                    dc_server = Some(*id);
                }
            }
            dc_server.is_some()
        },
    );
    let dc_server = dc_server.unwrap();
    client_pc
        .data_channel(dc_client)
        .unwrap()
        .send_text(now, "before-restart")
        .unwrap();
    pump(
        &mut now,
        &mut client_pc,
        client_addr,
        &mut server_pc,
        server_addr,
        |_, _, s_msgs| {
            s_msgs.iter().any(|m| {
            matches!(m, RTCMessage::DataChannelMessage(id, msg) if *id == dc_server && msg.data.as_ref() == b"before-restart")
        })
        },
    );

    // 3. RFC 9725 §4.3.3 ICE restart PATCH -> 200 OK with rotated ETag; old ETag gets 412.
    let stale_trickle = session.trickle_request(&trickle_frag).unwrap();
    let restart_offer = client_pc
        .create_offer(Some(RTCOfferOptions {
            ice_restart: true,
            ..Default::default()
        }))
        .unwrap();
    client_pc
        .set_local_description(now, restart_offer.clone())
        .unwrap();
    client_pc
        .add_local_candidate(host_candidate(client_addr))
        .unwrap();
    client_pc
        .add_local_candidate(RTCIceCandidateInit::default())
        .unwrap();

    let new_ufrag = attribute(&restart_offer.sdp, "ice-ufrag")
        .unwrap()
        .to_owned();
    let new_pwd = attribute(&restart_offer.sdp, "ice-pwd").unwrap().to_owned();
    assert_ne!(new_ufrag, remote_ufrag);

    let restart_frag = SdpFrag::for_section(&mid, "", &new_ufrag, &new_pwd, vec![cand_line], true);
    let restart_req = session.restart_request(&restart_frag).unwrap();
    let ServerRequest::Patch {
        if_match, fragment, ..
    } = endpoint.parse(&restart_req).unwrap()
    else {
        panic!("expected Restart Patch");
    };
    assert_eq!(
        endpoint
            .patch_kind(
                &fragment,
                &if_match,
                &remote_ufrag,
                &remote_pwd,
                &current_etag
            )
            .unwrap(),
        PatchKind::Restart
    );

    // Server applies restart and rotates ETag.
    let updated_offer = replace_ice_creds(&offer_sdp, &new_ufrag, &new_pwd);
    server_pc
        .set_remote_description(now, RTCSessionDescription::offer(updated_offer).unwrap())
        .unwrap();
    let srv_cand = host_candidate(server_addr);
    server_pc.add_local_candidate(srv_cand.clone()).unwrap();
    server_pc
        .add_local_candidate(RTCIceCandidateInit::default())
        .unwrap();
    let restart_answer = server_pc.create_answer(None).unwrap();
    server_pc
        .set_local_description(now, restart_answer)
        .unwrap();
    let restart_answer_sdp = server_pc.local_description().unwrap().sdp;
    for (m, c) in fragment.candidates() {
        server_pc
            .add_remote_candidate(RTCIceCandidateInit {
                candidate: c.to_owned(),
                sdp_mid: m.map(str::to_owned),
                ..Default::default()
            })
            .unwrap();
    }
    server_pc
        .add_remote_candidate(RTCIceCandidateInit::default())
        .unwrap();

    let srv_new_ufrag = attribute(&restart_answer_sdp, "ice-ufrag").unwrap();
    let srv_new_pwd = attribute(&restart_answer_sdp, "ice-pwd").unwrap();
    let srv_cand_line = if srv_cand.candidate.starts_with("candidate:") {
        srv_cand.candidate
    } else {
        format!("candidate:{}", srv_cand.candidate)
    };
    let reply_frag = SdpFrag::for_section(
        &mid,
        "",
        srv_new_ufrag,
        srv_new_pwd,
        vec![srv_cand_line],
        true,
    );
    let rotated_etag = EntityTag::new("s1-ice-2").unwrap();
    let restart_resp = endpoint.restarted(&reply_frag, &rotated_etag);
    assert_eq!(restart_resp.status(), http::StatusCode::OK);
    let parsed_reply = session.read_restart_response(&restart_resp).unwrap();
    assert_eq!(
        parsed_reply.credentials(),
        Some((srv_new_ufrag, srv_new_pwd))
    );
    assert_eq!(session.etag.as_ref(), Some(&rotated_etag));

    remote_ufrag = new_ufrag;
    remote_pwd = new_pwd;
    current_etag = rotated_etag;

    // A stale trickle carrying the pre-restart ETag MUST be rejected with 412 Precondition Failed.
    let ServerRequest::Patch {
        if_match: stale_match,
        fragment: stale_frag,
        ..
    } = endpoint.parse(&stale_trickle).unwrap()
    else {
        panic!("expected stale Patch");
    };
    let stale_err = endpoint
        .patch_kind(
            &stale_frag,
            &stale_match,
            &remote_ufrag,
            &remote_pwd,
            &current_etag,
        )
        .unwrap_err();
    assert_eq!(stale_err.status(), http::StatusCode::PRECONDITION_FAILED);

    // Client applies server's restart answer and DataChannel keeps flowing across the restart.
    client_pc
        .set_remote_description(
            now,
            RTCSessionDescription::answer(restart_answer_sdp).unwrap(),
        )
        .unwrap();
    client_pc
        .data_channel(dc_client)
        .unwrap()
        .send_text(now, "after-restart")
        .unwrap();
    pump(
        &mut now,
        &mut client_pc,
        client_addr,
        &mut server_pc,
        server_addr,
        |_, _, s_msgs| {
            s_msgs.iter().any(|m| {
            matches!(m, RTCMessage::DataChannelMessage(id, msg) if *id == dc_server && msg.data.as_ref() == b"after-restart")
        })
        },
    );
}
