//! Virtual-time integration tests for SDP-less [`DirectApi`](rtci::peer_connection::direct::DirectApi).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rtci::Error;
use rtci::data_channel::{RTCDataChannelInit, RTCDataChannelMessage};
use rtci::ice::candidate::candidate_host::CandidateHostConfig;
use rtci::ice::candidate::{Candidate, CandidateConfig};
use rtci::media_stream::MediaStreamTrackId;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::direct::{DirectReceiveStream, DirectSendStream, RTCSctpCapabilities};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    RTCDtlsParameters, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit, RTCIceParameters,
    RTCIceRole,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::{
    RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpHeaderExtensionParameters, RtpCodecKind,
};
use rtci::sansio::Protocol;
use rtci::shared::{EcnCodepoint, TaggedBytesMut, TransportContext, TransportProtocol};
use rtci::statistics::StatsSelector;
use rtci::statistics::report::RTCStatsReportEntry;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn host_candidate(addr: SocketAddr) -> RTCIceCandidateInit {
    let candidate: Candidate = CandidateHostConfig {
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
    RTCIceCandidate::from(&candidate)
        .to_json()
        .expect("candidate json")
}

fn wire_direct_ice_and_dtls(
    now: Instant,
    a: &mut RTCPeerConnection,
    addr_a: SocketAddr,
    b: &mut RTCPeerConnection,
    addr_b: SocketAddr,
    with_srtp: bool,
) -> TestResult {
    let (ufrag_a, pwd_a) = a.direct_api().local_ice_credentials()?;
    let (ufrag_b, pwd_b) = b.direct_api().local_ice_credentials()?;
    let fps_a = a.direct_api().local_dtls_fingerprints()?;
    let fps_b = b.direct_api().local_dtls_fingerprints()?;

    let cand_a = host_candidate(addr_a);
    let cand_b = host_candidate(addr_b);

    a.direct_api().add_local_candidate(cand_a.clone())?;
    a.direct_api()
        .add_local_candidate(RTCIceCandidateInit::default())?;
    b.direct_api().add_local_candidate(cand_b.clone())?;
    b.direct_api()
        .add_local_candidate(RTCIceCandidateInit::default())?;

    a.direct_api().add_remote_candidate(cand_b)?;
    a.direct_api().end_of_remote_candidates()?;
    b.direct_api().add_remote_candidate(cand_a)?;
    b.direct_api().end_of_remote_candidates()?;

    a.direct_api().start_transport(
        now,
        RTCIceRole::Controlling,
        RTCIceParameters {
            username_fragment: ufrag_b,
            password: pwd_b,
            ice_lite: false,
        },
        RTCDtlsParameters {
            role: RTCDtlsRole::Auto,
            fingerprints: fps_b,
        },
        with_srtp,
    )?;
    b.direct_api().start_transport(
        now,
        RTCIceRole::Controlled,
        RTCIceParameters {
            username_fragment: ufrag_a,
            password: pwd_a,
            ice_lite: false,
        },
        RTCDtlsParameters {
            role: RTCDtlsRole::Auto,
            fingerprints: fps_a,
        },
        with_srtp,
    )?;
    Ok(())
}

struct WireStep {
    events_a: Vec<RTCPeerConnectionEvent>,
    events_b: Vec<RTCPeerConnectionEvent>,
    messages_a: Vec<RTCMessage>,
    messages_b: Vec<RTCMessage>,
    a_to_b_ecn: Vec<Option<EcnCodepoint>>,
}

/// Pumps packets and timers between two virtual-time peers until `done` returns `true` or
/// `max_steps` iterations elapse. `drop_a_to_b` lets a test selectively drop datagrams.
fn pump_until(
    now: &mut Instant,
    a: &mut RTCPeerConnection,
    addr_a: SocketAddr,
    b: &mut RTCPeerConnection,
    addr_b: SocketAddr,
    mut drop_a_to_b: impl FnMut(usize, &[u8]) -> bool,
    mut done: impl FnMut(&RTCPeerConnection, &RTCPeerConnection, &WireStep) -> bool,
) -> TestResult {
    let mut step = WireStep {
        events_a: Vec::new(),
        events_b: Vec::new(),
        messages_a: Vec::new(),
        messages_b: Vec::new(),
        a_to_b_ecn: Vec::new(),
    };
    let mut a_to_b_count = 0usize;
    let mut q_a_to_b: VecDeque<(BytesMut, Option<EcnCodepoint>)> = VecDeque::new();
    let mut q_b_to_a: VecDeque<(BytesMut, Option<EcnCodepoint>)> = VecDeque::new();

    for _ in 0..400 {
        while let Some(msg) = a.poll_write() {
            a_to_b_count += 1;
            step.a_to_b_ecn.push(msg.transport.ecn);
            if !drop_a_to_b(a_to_b_count, &msg.message) {
                q_a_to_b.push_back((msg.message, msg.transport.ecn));
            }
        }
        while let Some(msg) = b.poll_write() {
            q_b_to_a.push_back((msg.message, msg.transport.ecn));
        }

        let mut progressed = false;
        while let Some((buf, ecn)) = q_a_to_b.pop_front() {
            progressed = true;
            b.handle_read(TaggedBytesMut {
                now: *now,
                transport: TransportContext {
                    local_addr: addr_b,
                    peer_addr: addr_a,
                    ecn,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: buf,
            })?;
        }
        while let Some((buf, ecn)) = q_b_to_a.pop_front() {
            progressed = true;
            a.handle_read(TaggedBytesMut {
                now: *now,
                transport: TransportContext {
                    local_addr: addr_a,
                    peer_addr: addr_b,
                    ecn,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: buf,
            })?;
        }

        while let Some(ev) = a.poll_event() {
            step.events_a.push(ev);
        }
        while let Some(ev) = b.poll_event() {
            step.events_b.push(ev);
        }
        while let Some(m) = a.poll_read() {
            step.messages_a.push(m.message);
        }
        while let Some(m) = b.poll_read() {
            step.messages_b.push(m.message);
        }

        if done(a, b, &step) {
            return Ok(());
        }

        if !progressed {
            let next = match (a.poll_timeout(), b.poll_timeout()) {
                (Some(ta), Some(tb)) => ta.min(tb),
                (Some(t), None) | (None, Some(t)) => t,
                (None, None) => *now + Duration::from_millis(20),
            };
            *now = next.max(*now + Duration::from_millis(1));
            a.handle_timeout(*now)?;
            b.handle_timeout(*now)?;
        }
    }

    Err("direct_api pump timed out before reaching target state".into())
}

#[test]
fn direct_api_datachannel_inband_and_negotiated() -> TestResult {
    let mut now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:41001".parse()?;
    let addr_b: SocketAddr = "127.0.0.1:41002".parse()?;

    let mut a = RTCPeerConnectionBuilder::new().build(now)?;
    let mut b = RTCPeerConnectionBuilder::new().build(now)?;

    // In-band channel initiated by A, plus pre-negotiated channel (stream 4) on both sides.
    let chat_a_id = a.create_data_channel("chat", None)?.id();
    let neg_opts = Some(RTCDataChannelInit {
        negotiated: Some(4),
        ..Default::default()
    });
    let neg_a_id = a.create_data_channel("ctrl", neg_opts.clone())?.id();
    let neg_b_id = b.create_data_channel("ctrl", neg_opts)?.id();

    a.direct_api()
        .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;
    b.direct_api()
        .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;
    wire_direct_ice_and_dtls(now, &mut a, addr_a, &mut b, addr_b, false)?;

    let mut chat_b_id = None;
    let mut chat_a_open = false;
    let mut neg_a_open = false;
    let mut neg_b_open = false;

    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            for ev in &step.events_a {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = ev {
                    if *id == chat_a_id {
                        chat_a_open = true;
                    }
                    if *id == neg_a_id {
                        neg_a_open = true;
                    }
                }
            }
            for ev in &step.events_b {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = ev {
                    if *id == neg_b_id {
                        neg_b_open = true;
                    } else {
                        chat_b_id = Some(*id);
                    }
                }
            }
            chat_a_open && neg_a_open && neg_b_open && chat_b_id.is_some()
        },
    )?;

    let chat_b_id = chat_b_id.expect("peer B opened in-band channel");
    assert_eq!(b.data_channel(chat_b_id).unwrap().label(), "chat");

    // Exchange bidirectional messages on both channels.
    a.data_channel(chat_a_id)
        .unwrap()
        .send_text(now, "hello-direct-inband")?;
    b.data_channel(neg_b_id)
        .unwrap()
        .send(now, BytesMut::from(&b"ctrl-ping"[..]))?;

    let mut got_chat = false;
    let mut got_ctrl = false;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            for msg in &step.messages_b {
                if let RTCMessage::DataChannelMessage(id, RTCDataChannelMessage { data, .. }) = msg
                    && *id == chat_b_id
                    && data.as_ref() == b"hello-direct-inband"
                {
                    got_chat = true;
                }
            }
            for msg in &step.messages_a {
                if let RTCMessage::DataChannelMessage(id, RTCDataChannelMessage { data, .. }) = msg
                    && *id == neg_a_id
                    && data.as_ref() == b"ctrl-ping"
                {
                    got_ctrl = true;
                }
            }
            got_chat && got_ctrl
        },
    )?;

    // Open a late in-band DataChannel after SCTP is already connected.
    let late_a_id = a.create_data_channel("late", None)?.id();
    let mut late_b_id = None;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            for ev in &step.events_b {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = ev
                    && *id != neg_b_id
                    && *id != chat_b_id
                {
                    late_b_id = Some(*id);
                }
            }
            late_b_id.is_some()
        },
    )?;
    assert_eq!(b.data_channel(late_b_id.unwrap()).unwrap().label(), "late");
    a.data_channel(late_a_id)
        .unwrap()
        .send_text(now, "late-ok")?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            step.messages_b.iter().any(|m| {
                matches!(
                    m,
                    RTCMessage::DataChannelMessage(id, RTCDataChannelMessage { data, .. })
                        if *id == late_b_id.unwrap() && data.as_ref() == b"late-ok"
                )
            })
        },
    )?;

    Ok(())
}

#[test]
fn direct_api_enable_sctp_after_dtls_connected() -> TestResult {
    let mut now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:41011".parse()?;
    let addr_b: SocketAddr = "127.0.0.1:41012".parse()?;

    let mut a = RTCPeerConnectionBuilder::new().build(now)?;
    let mut b = RTCPeerConnectionBuilder::new().build(now)?;

    wire_direct_ice_and_dtls(now, &mut a, addr_a, &mut b, addr_b, false)?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |pa, pb, _| {
            pa.connection_state() == RTCPeerConnectionState::Connected
                && pb.connection_state() == RTCPeerConnectionState::Connected
        },
    )?;

    // Enable SCTP only AFTER DTLS is already connected.
    let dc_a = a.create_data_channel("post-dtls", None)?.id();
    a.direct_api()
        .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;
    b.direct_api()
        .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;

    let mut dc_b = None;
    let mut dc_a_open = false;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            for ev in &step.events_a {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = ev
                    && *id == dc_a
                {
                    dc_a_open = true;
                }
            }
            for ev in &step.events_b {
                if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) = ev {
                    dc_b = Some(*id);
                }
            }
            dc_a_open && dc_b.is_some()
        },
    )?;

    a.data_channel(dc_a).unwrap().send_text(now, "after-dtls")?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            step.messages_b.iter().any(|m| {
                matches!(
                    m,
                    RTCMessage::DataChannelMessage(id, RTCDataChannelMessage { data, .. })
                        if *id == dc_b.unwrap() && data.as_ref() == b"after-dtls"
                )
            })
        },
    )?;
    Ok(())
}

fn vp8_codec_with_feedback(pt: u8) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: "video/VP8".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![
                RTCPFeedback {
                    typ: "nack".to_owned(),
                    parameter: String::new(),
                },
                RTCPFeedback {
                    typ: "nack".to_owned(),
                    parameter: "pli".to_owned(),
                },
                RTCPFeedback {
                    typ: "ccm".to_owned(),
                    parameter: "fir".to_owned(),
                },
                RTCPFeedback {
                    typ: "transport-cc".to_owned(),
                    parameter: String::new(),
                },
            ],
        },
        payload_type: pt,
    }
}

fn build_media_peer(now: Instant) -> TestResult<RTCPeerConnection> {
    let mut media_engine = MediaEngine::default();
    let registry = register_default_interceptors(Default::default(), &mut media_engine)?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(now)?)
}

#[test]
fn direct_api_rtp_rtx_pli_cryptex_and_mid_call_stream() -> TestResult {
    let mut now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:41021".parse()?;
    let addr_b: SocketAddr = "127.0.0.1:41022".parse()?;

    let mut a = build_media_peer(now)?;
    let mut b = build_media_peer(now)?;

    a.direct_api().set_cryptex(true);
    b.direct_api().set_cryptex(true);
    assert!(a.cryptex_negotiated());
    assert!(b.cryptex_negotiated());

    let header_extensions = vec![
        RTCRtpHeaderExtensionParameters {
            uri: rtci::sdp::extmap::SDES_MID_URI.to_owned(),
            id: 1,
            ..Default::default()
        },
        RTCRtpHeaderExtensionParameters {
            uri: rtci::sdp::extmap::TRANSPORT_CC_URI.to_owned(),
            id: 3,
            ..Default::default()
        },
    ];
    let vp8 = vp8_codec_with_feedback(96);
    let primary_ssrc = 0x1122_3344;
    let rtx_ssrc = 0x5566_7788;
    let track_id_b = MediaStreamTrackId::from("direct-video-track");

    let (tx_t_id, sender_id) = a.direct_api().declare_send_stream(
        now,
        DirectSendStream {
            mid: Some("video0".to_owned()),
            kind: RtpCodecKind::Video,
            ssrc: primary_ssrc,
            rtx_ssrc: Some(rtx_ssrc),
            fec_ssrc: None,
            rid: None,
            codec: vp8.clone(),
            rtx_payload_type: Some(97),
            header_extensions: header_extensions.clone(),
            rtcp_reduced_size: true,
        },
    )?;
    let (rx_t_id, receiver_id) = b.direct_api().declare_receive_stream(
        now,
        DirectReceiveStream {
            mid: Some("video0".to_owned()),
            kind: RtpCodecKind::Video,
            ssrc: primary_ssrc,
            rtx_ssrc: Some(rtx_ssrc),
            rid: None,
            codec: vp8,
            rtx_payload_type: Some(97),
            header_extensions,
            track_id: Some(track_id_b.clone()),
        },
    )?;

    // Direct-declared transceivers expose their mid without SDP.
    assert_eq!(
        a.rtp_transceiver(tx_t_id).unwrap().mid().as_deref(),
        Some("video0")
    );
    assert_eq!(
        b.rtp_transceiver(rx_t_id).unwrap().mid().as_deref(),
        Some("video0")
    );

    wire_direct_ice_and_dtls(now, &mut a, addr_a, &mut b, addr_b, true)?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |pa, pb, _| {
            pa.connection_state() == RTCPeerConnectionState::Connected
                && pb.connection_state() == RTCPeerConnectionState::Connected
        },
    )?;

    // Send 4 RTP packets; drop the 2nd SRTP packet in transit so NACK + RTX must recover seq=2.
    for seq in 1u16..=4 {
        now += Duration::from_millis(33);
        let pkt = rtp::Packet {
            header: rtp::header::Header {
                version: 2,
                payload_type: 96,
                sequence_number: seq,
                timestamp: u32::from(seq) * 3000,
                ssrc: primary_ssrc,
                marker: true,
                ..Default::default()
            },
            payload: BytesMut::from(format!("frame-{seq}").as_bytes()).freeze(),
        };
        a.rtp_sender(sender_id).unwrap().write_rtp(now, pkt)?;
    }

    let mut dropped_once = false;
    let mut rtp_seen = 0usize;
    let mut received_seqs = Vec::new();
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_idx, buf| {
            // Drop the 2nd RTP datagram from A->B (first byte in 128..=191 and not RTCP 200..=209).
            if buf.len() >= 2 && (128..=191).contains(&buf[0]) {
                let pt = buf[1] & 0x7f;
                if !(64..=95).contains(&pt) {
                    rtp_seen += 1;
                    if !dropped_once && rtp_seen == 2 {
                        dropped_once = true;
                        return true;
                    }
                }
            }
            false
        },
        |_, _, step| {
            received_seqs.clear();
            for m in &step.messages_b {
                if let RTCMessage::RtpPacket(tid, pkt) = m
                    && *tid == track_id_b
                {
                    received_seqs.push(pkt.header.sequence_number);
                }
            }
            received_seqs.sort_unstable();
            received_seqs == vec![1, 2, 3, 4]
        },
    )
    .map_err(|e| format!("rtx recovery failed (dropped={dropped_once}, rtp_seen={rtp_seen}, received={received_seqs:?}): {e}"))?;
    assert!(
        dropped_once,
        "test must have dropped packet #2 to exercise RTX"
    );

    // Request a keyframe via PLI from B's receiver and verify A surfaces OnKeyFrameRequest.
    b.rtp_receiver(receiver_id).unwrap().write_rtcp(
        now,
        vec![Box::new(PictureLossIndication {
            sender_ssrc: 0,
            media_ssrc: primary_ssrc,
        })],
    )?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            step.events_a.iter().any(|ev| {
                matches!(
                    ev,
                    RTCPeerConnectionEvent::OnKeyFrameRequest { sender, .. }
                        if *sender == sender_id
                )
            })
        },
    )
    .map_err(|e| format!("pli delivery failed: {e}"))?;

    // Dynamically add a second stream (audio Opus) mid-call without any SDP renegotiation.
    let opus = RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: "audio/opus".to_owned(),
            clock_rate: 48_000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: 111,
    };
    let audio_ssrc = 0xaaaa_bbbb;
    let audio_track_id = MediaStreamTrackId::from("direct-audio-track");
    let (_, audio_sender_id) = a.direct_api().declare_send_stream(
        now,
        DirectSendStream {
            mid: None,
            kind: RtpCodecKind::Audio,
            ssrc: audio_ssrc,
            rtx_ssrc: None,
            fec_ssrc: None,
            rid: None,
            codec: opus.clone(),
            rtx_payload_type: None,
            header_extensions: vec![],
            rtcp_reduced_size: false,
        },
    )?;
    let _ = b.direct_api().declare_receive_stream(
        now,
        DirectReceiveStream {
            mid: None,
            kind: RtpCodecKind::Audio,
            ssrc: audio_ssrc,
            rtx_ssrc: None,
            rid: None,
            codec: opus,
            rtx_payload_type: None,
            header_extensions: vec![],
            track_id: Some(audio_track_id.clone()),
        },
    )?;

    now += Duration::from_millis(20);
    a.rtp_sender(audio_sender_id).unwrap().write_rtp(
        now,
        rtp::Packet {
            header: rtp::header::Header {
                version: 2,
                payload_type: 111,
                sequence_number: 1,
                timestamp: 960,
                ssrc: audio_ssrc,
                ..Default::default()
            },
            payload: BytesMut::from(&b"opus-frame"[..]).freeze(),
        },
    )?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            step.messages_b.iter().any(|m| {
                matches!(
                    m,
                    RTCMessage::RtpPacket(tid, pkt)
                        if *tid == audio_track_id && pkt.header.ssrc == audio_ssrc
                )
            })
        },
    )?;

    // Verify outbound & inbound RTP stats are populated.
    let stats_a = a.get_stats(now, StatsSelector::None);
    let stats_b = b.get_stats(now, StatsSelector::None);
    assert!(stats_a.iter().any(|r| {
        matches!(
            r,
            RTCStatsReportEntry::OutboundRtp(o)
                if o.sent_rtp_stream_stats.rtp_stream_stats.ssrc == primary_ssrc
                    && o.sent_rtp_stream_stats.packets_sent >= 4
        )
    }));
    assert!(stats_b.iter().any(|r| {
        matches!(
            r,
            RTCStatsReportEntry::InboundRtp(i)
                if i.received_rtp_stream_stats.rtp_stream_stats.ssrc == primary_ssrc
                    && i.received_rtp_stream_stats.packets_received >= 3
        )
    }));

    Ok(())
}

#[test]
fn direct_api_ecn_ccfb_marks_ect1() -> TestResult {
    let mut now = Instant::now();
    let addr_a: SocketAddr = "127.0.0.1:41031".parse()?;
    let addr_b: SocketAddr = "127.0.0.1:41032".parse()?;

    let mut media_a = MediaEngine::default();
    let reg_a = register_default_interceptors(Default::default(), &mut media_a)?;
    let mut a = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_a)
        .with_interceptor_registry(reg_a)
        .with_setting_engine(
            SettingEngineBuilder::new()
                .congestion(|s| s.with_ecn_marking(rtci::interceptor::EcnMarking::L4s))
                .build(),
        )
        .build(now)?;
    let mut b = build_media_peer(now)?;

    a.direct_api().set_ecn(true);
    b.direct_api().set_ecn(true);

    let codec = RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: "video/VP8".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: vec![RTCPFeedback {
                typ: "ack".to_owned(),
                parameter: "ccfb".to_owned(),
            }],
        },
        payload_type: 96,
    };
    let ssrc = 0x2233_4455;
    let (_, sender_id) = a.direct_api().declare_send_stream(
        now,
        DirectSendStream {
            mid: Some("0".to_owned()),
            kind: RtpCodecKind::Video,
            ssrc,
            rtx_ssrc: None,
            fec_ssrc: None,
            rid: None,
            codec: codec.clone(),
            rtx_payload_type: None,
            header_extensions: vec![],
            rtcp_reduced_size: false,
        },
    )?;
    let _ = b.direct_api().declare_receive_stream(
        now,
        DirectReceiveStream {
            mid: Some("0".to_owned()),
            kind: RtpCodecKind::Video,
            ssrc,
            rtx_ssrc: None,
            rid: None,
            codec,
            rtx_payload_type: None,
            header_extensions: vec![],
            track_id: None,
        },
    )?;

    wire_direct_ice_and_dtls(now, &mut a, addr_a, &mut b, addr_b, true)?;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |pa, pb, _| {
            pa.connection_state() == RTCPeerConnectionState::Connected
                && pb.connection_state() == RTCPeerConnectionState::Connected
        },
    )?;

    now += Duration::from_millis(20);
    a.rtp_sender(sender_id).unwrap().write_rtp(
        now,
        rtp::Packet {
            header: rtp::header::Header {
                version: 2,
                payload_type: 96,
                sequence_number: 1,
                timestamp: 3000,
                ssrc,
                ..Default::default()
            },
            payload: BytesMut::from(&b"ecn-test"[..]).freeze(),
        },
    )?;

    let mut saw_ect1 = false;
    pump_until(
        &mut now,
        &mut a,
        addr_a,
        &mut b,
        addr_b,
        |_, _| false,
        |_, _, step| {
            if step.a_to_b_ecn.contains(&Some(EcnCodepoint::Ect1)) {
                saw_ect1 = true;
            }
            saw_ect1 && !step.messages_b.is_empty()
        },
    )?;
    assert!(
        saw_ect1,
        "direct ECN+CCFB stream should emit ECT(1) datagrams"
    );
    Ok(())
}

#[test]
fn direct_api_mutual_exclusion_and_validation() -> TestResult {
    let now = Instant::now();

    // 1. DirectApi -> JSEP rejected with InvalidStateError.
    let mut offer_source = RTCPeerConnectionBuilder::new().build(now)?;
    offer_source.create_data_channel("dc", None)?;
    let valid_offer = offer_source.create_offer(None)?;

    let mut direct_pc = RTCPeerConnectionBuilder::new().build(now)?;
    direct_pc.direct_api().end_of_remote_candidates()?;
    assert!(matches!(
        direct_pc.create_offer(None).unwrap_err(),
        Error::InvalidStateError
    ));
    assert!(matches!(
        direct_pc.create_answer(None).unwrap_err(),
        Error::InvalidStateError
    ));
    assert!(matches!(
        direct_pc
            .set_local_description(now, valid_offer.clone())
            .unwrap_err(),
        Error::InvalidStateError
    ));
    assert!(matches!(
        direct_pc
            .set_remote_description(now, valid_offer)
            .unwrap_err(),
        Error::InvalidStateError
    ));

    // 2. JSEP -> DirectApi rejected with InvalidStateError.
    let mut jsep_pc = RTCPeerConnectionBuilder::new().build(now)?;
    jsep_pc.create_data_channel("dc", None)?;
    let offer = jsep_pc.create_offer(None)?;
    jsep_pc.set_local_description(now, offer)?;
    assert!(matches!(
        jsep_pc.direct_api().end_of_remote_candidates().unwrap_err(),
        Error::InvalidStateError
    ));
    assert!(matches!(
        jsep_pc
            .direct_api()
            .enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)
            .unwrap_err(),
        Error::InvalidStateError
    ));

    // 3. Invalid DirectSendStream / DirectReceiveStream validation.
    let mut val_pc = RTCPeerConnectionBuilder::new().build(now)?;
    let err = val_pc
        .direct_api()
        .declare_send_stream(
            now,
            DirectSendStream {
                mid: None,
                kind: RtpCodecKind::Video,
                ssrc: 0,
                rtx_ssrc: None,
                fec_ssrc: None,
                rid: None,
                codec: vp8_codec_with_feedback(96),
                rtx_payload_type: None,
                header_extensions: vec![],
                rtcp_reduced_size: false,
            },
        )
        .unwrap_err();
    assert!(matches!(err, Error::TypeError(_)));

    // 4. Closed PeerConnection returns ErrConnectionClosed.
    val_pc.close()?;
    assert!(matches!(
        val_pc.direct_api().local_ice_credentials().unwrap_err(),
        Error::ErrConnectionClosed
    ));
    assert!(matches!(
        val_pc.direct_api().local_dtls_fingerprints().unwrap_err(),
        Error::ErrConnectionClosed
    ));
    Ok(())
}
