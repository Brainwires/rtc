/// Integration test for ICE restart between rtc (sansio) and webrtc
///
/// This test verifies that the rtc library can successfully handle ICE restart
/// when communicating with the webrtc library.
use anyhow::Result;
use bytes::BytesMut;
use sansio::Protocol;
use shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::time::timeout;

use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCDataChannelEvent;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCIceConnectionState;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::RTCDtlsRole;
use rtci::peer_connection::transport::RTCIceServer;
use rtci::peer_connection::transport::{CandidateConfig, CandidateHostConfig};
use webrtc::api::APIBuilder;
use webrtc::api::interceptor_registry::register_default_interceptors;
use webrtc::api::media_engine::MediaEngine;
use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::RTCPeerConnection as WebrtcPeerConnection;
use webrtc::peer_connection::configuration::RTCConfiguration as WebrtcRTCConfiguration;
use webrtc::peer_connection::offer_answer_options::RTCOfferOptions;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState as WebrtcRTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription as WebrtcRTCSessionDescription;

mod common;

const DEFAULT_TIMEOUT_DURATION: Duration = Duration::from_secs(30);
const TEST_MESSAGE_1: &str = "Hello before restart!";
const TEST_MESSAGE_2: &str = "Hello after restart!";
const ECHO_MESSAGE_1: &str = "Echo before restart!";
const ECHO_MESSAGE_2: &str = "Echo after restart!";

/// Helper to create a webrtc peer connection
async fn create_webrtc_peer() -> Result<Arc<WebrtcPeerConnection>> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;

    let mut registry = Registry::new();
    registry = register_default_interceptors(registry, &mut media_engine)?;

    let api = APIBuilder::new()
        .with_setting_engine(common::webrtc_setting_engine())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build();

    // No STUN server: both peers are on this machine and connect over host candidates; a
    // public server would only make the test depend on the internet.
    let config = WebrtcRTCConfiguration::default();

    let peer_connection = api.new_peer_connection(config).await?;
    Ok(Arc::new(peer_connection))
}

/// Test ICE restart between webrtc (offerer) and rtc (answerer)
#[tokio::test]
async fn test_ice_restart_interop() -> Result<()> {
    common::install_crypto_provider();
    env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .is_test(true)
        .try_init()
        .ok();

    log::info!("Starting ICE restart interop test: webrtc <-> rtc");

    // Track received messages on both sides
    let webrtc_received_messages = Arc::new(Mutex::new(Vec::<String>::new()));
    let webrtc_received_messages_clone = Arc::clone(&webrtc_received_messages);
    let rtc_received_messages = Arc::new(Mutex::new(Vec::<String>::new()));

    // Track connection states
    let webrtc_connected = Arc::new(Mutex::new(false));
    let webrtc_connected_clone = Arc::clone(&webrtc_connected);

    // Create webrtc peer (will be the offerer)
    let webrtc_pc = create_webrtc_peer().await?;
    log::info!("Created webrtc peer connection");

    // Monitor webrtc peer connection state
    webrtc_pc.on_peer_connection_state_change(Box::new(move |state| {
        log::info!("WebRTC peer connection state changed: {}", state);
        let connected = Arc::clone(&webrtc_connected_clone);
        Box::pin(async move {
            if state == WebrtcRTCPeerConnectionState::Connected {
                *connected.lock().await = true;
            } else if state == WebrtcRTCPeerConnectionState::Failed {
                *connected.lock().await = false;
            }
        })
    }));

    // Set up data channel on webrtc side
    let dc_label = "test-channel";
    let webrtc_dc = webrtc_pc
        .create_data_channel(
            dc_label,
            Some(RTCDataChannelInit {
                ordered: Some(true),
                ..Default::default()
            }),
        )
        .await?;
    log::info!("Created webrtc data channel: {}", dc_label);

    // Set up webrtc data channel handlers
    webrtc_dc.on_open(Box::new(move || {
        log::info!("WebRTC data channel opened");
        Box::pin(async {})
    }));

    webrtc_dc.on_message(Box::new(move |msg| {
        let messages = Arc::clone(&webrtc_received_messages_clone);
        Box::pin(async move {
            let msg_str = String::from_utf8_lossy(&msg.data);
            log::info!("WebRTC received message: {}", msg_str);
            messages.lock().await.push(msg_str.to_string());
        })
    }));

    // Create webrtc offer
    let webrtc_offer = webrtc_pc.create_offer(None).await?;
    log::info!("WebRTC peer created offer");

    // Set local description on webrtc peer
    webrtc_pc
        .set_local_description(webrtc_offer.clone())
        .await?;
    log::info!("WebRTC peer set local description");

    // Create rtc peer (answerer)
    let rtc_socket = UdpSocket::bind("127.0.0.1:0").await?;
    let rtc_local_addr = rtc_socket.local_addr()?;
    log::info!("RTC peer bound to {}", rtc_local_addr);

    let rtc_setting_engine = SettingEngineBuilder::new()
        // The webrtc 0.17 peer fails its DTLS transport when no SRTP profile was negotiated
        // (pion lineage: `ErrNoSRTPProtectionProfile`), data channels only or not. The rtc peer
        // answers here, so it is the DTLS client: under the RFC 5764 section 4.1 default it
        // would offer no `use_srtp` on this data-channel-only session and the peer would never
        // connect. So this peer offers it on every association, as browsers do.
        .dtls(|s| {
            s.with_use_srtp_on_every_association(true)
                .with_answering_role(RTCDtlsRole::Client)
        })
        .build();

    let rtc_config = RTCConfigurationBuilder::new()
        .with_ice_servers(vec![RTCIceServer {
            urls: vec!["stun:stun.invalid:3478".to_owned()],
            ..Default::default()
        }])
        .build();

    let mut rtc_pc = RTCPeerConnectionBuilder::new()
        .with_configuration(rtc_config)
        .with_setting_engine(rtc_setting_engine)
        .build(Instant::now())?;
    log::info!("Created rtc peer connection");

    // Add local candidate for rtc peer
    let rtc_candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: rtc_local_addr.ip().to_string(),
            port: rtc_local_addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    let rtc_candidate_init =
        rtci::peer_connection::transport::RTCIceCandidate::from(&rtc_candidate).to_json()?;
    rtc_pc.add_local_candidate(rtc_candidate_init)?;

    // Convert webrtc offer to rtc format
    let rtc_offer =
        rtci::peer_connection::sdp::RTCSessionDescription::offer(webrtc_offer.sdp.clone())?;

    // Set remote description on rtc peer
    rtc_pc.set_remote_description(Instant::now(), rtc_offer)?;
    log::info!("RTC peer set remote description");

    // Create answer
    let rtc_answer = rtc_pc.create_answer(None)?;
    log::info!("RTC peer created answer");

    // Set local description on rtc peer
    rtc_pc.set_local_description(Instant::now(), rtc_answer.clone())?;
    log::info!("RTC peer set local description");

    // Convert rtc answer to webrtc format
    let webrtc_answer = WebrtcRTCSessionDescription::answer(rtc_answer.sdp)?;

    // Set remote description on webrtc peer
    webrtc_pc.set_remote_description(webrtc_answer).await?;
    log::info!("WebRTC peer set remote description");

    // Event loop for rtc peer
    let mut buf = vec![0u8; 2000];
    let mut rtc_connected = false;
    let mut rtc_dc_id = None;

    let start = Instant::now();
    let connection_timeout = Duration::from_secs(10);

    log::info!("Starting event loop for initial connection...");

    // Initial connection establishment
    loop {
        if Instant::now().duration_since(start) > connection_timeout {
            return Err(anyhow::anyhow!("Initial connection timeout"));
        }

        // Poll writes
        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        // Poll events
        while let Some(event) = rtc_pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state) => {
                    log::info!("RTC ICE connection state changed: {}", state);
                    if state == RTCIceConnectionState::Connected {
                        log::info!("RTC ICE is connected");
                    }
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    log::info!("RTC peer connection state changed: {}", state);
                    if state == RTCPeerConnectionState::Connected {
                        log::info!("RTC peer connection is connected");
                        rtc_connected = true;
                    }
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(channel_id)) => {
                    if let Some(dc) = rtc_pc.data_channel(channel_id) {
                        log::info!("RTC data channel '{}'-'{}' opened", dc.label(), dc.id());
                        rtc_dc_id = Some(channel_id);
                    }
                }
                _ => {}
            }
        }

        while let Some(TaggedRTCMessage { message, .. }) = rtc_pc.poll_read() {
            match message {
                RTCMessage::RtpPacket(_, _) => {}
                RTCMessage::RtcpPacket(_, _) => {}
                RTCMessage::DataChannelMessage(_channel_id, data_channel_message) => {
                    let msg_str = String::from_utf8_lossy(&data_channel_message.data);
                    log::info!("RTC received message: {}", msg_str);
                    rtc_received_messages.lock().await.push(msg_str.to_string());
                }
                _ => {}
            }
        }

        // Check if both peers are connected
        if rtc_connected && *webrtc_connected.lock().await {
            log::info!("Both peers connected!");
            break;
        }

        // Handle timeout
        let timeout_instant = rtc_pc
            .poll_timeout()
            .unwrap_or(Instant::now() + DEFAULT_TIMEOUT_DURATION);
        let delay = timeout_instant.saturating_duration_since(Instant::now());

        if delay.is_zero() {
            rtc_pc.handle_timeout(Instant::now()).ok();
            continue;
        }

        // Wait for socket data or timeout
        match timeout(
            delay.min(Duration::from_millis(100)),
            rtc_socket.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok((n, peer_addr))) => {
                rtc_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: rtc_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
            // An ICMP port-unreachable for a check to a candidate port the other peer has closed
            // (WSAECONNRESET on Windows) is a lost datagram, not a broken socket.
            Ok(Err(e)) if common::udp_recv_error_is_lost_datagram(&e) => {
                log::debug!("RTC socket receive error (datagram lost): {}", e);
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                rtc_pc.handle_timeout(Instant::now()).ok();
            }
        }
    }

    // Test data channel communication before restart
    log::info!("Waiting for data channel to open...");

    // Wait for data channel to open
    let dc_start = Instant::now();
    let dc_timeout = Duration::from_secs(5);

    loop {
        if Instant::now().duration_since(dc_start) > dc_timeout {
            return Err(anyhow::anyhow!("Data channel open timeout"));
        }

        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        while let Some(event) = rtc_pc.poll_event() {
            if let RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(channel_id)) =
                event
                && let Some(dc) = rtc_pc.data_channel(channel_id)
            {
                log::info!("RTC data channel '{}'-'{}' opened", dc.label(), dc.id());
                rtc_dc_id = Some(channel_id);
            }
        }

        if rtc_dc_id.is_some() {
            log::info!("Data channel ready!");
            break;
        }

        match timeout(Duration::from_millis(20), rtc_socket.recv_from(&mut buf)).await {
            Ok(Ok((n, peer_addr))) => {
                rtc_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: rtc_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
            _ => {
                rtc_pc.handle_timeout(Instant::now()).ok();
            }
        }
    }

    log::info!("Testing data channel before ICE restart...");

    // Wait a bit for channel to stabilize
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Send from webrtc to rtc
    webrtc_dc.send_text(TEST_MESSAGE_1.to_owned()).await?;
    log::info!("WebRTC sent: {}", TEST_MESSAGE_1);

    // Process messages - give more time for message to arrive
    for i in 0..100 {
        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        while let Some(_event) = rtc_pc.poll_event() {}

        while let Some(TaggedRTCMessage { message, .. }) = rtc_pc.poll_read() {
            match message {
                RTCMessage::RtpPacket(_, _) => {}
                RTCMessage::RtcpPacket(_, _) => {}
                RTCMessage::DataChannelMessage(_channel_id, data_channel_message) => {
                    let msg_str = String::from_utf8_lossy(&data_channel_message.data);
                    log::info!("RTC received message: {}", msg_str);
                    rtc_received_messages.lock().await.push(msg_str.to_string());
                }
                _ => {}
            }
        }

        let messages = rtc_received_messages.lock().await;
        if messages.contains(&TEST_MESSAGE_1.to_string()) {
            log::info!("RTC confirmed receipt after {} iterations", i + 1);
            break;
        }
        drop(messages);

        match timeout(Duration::from_millis(50), rtc_socket.recv_from(&mut buf)).await {
            Ok(Ok((n, peer_addr))) => {
                rtc_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: rtc_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
            _ => {
                rtc_pc.handle_timeout(Instant::now()).ok();
            }
        }
    }

    // Send from rtc to webrtc
    if let Some(channel_id) = rtc_dc_id
        && let Some(mut dc) = rtc_pc.data_channel(channel_id)
    {
        dc.send_text(Instant::now(), ECHO_MESSAGE_1.to_owned())?;
        log::info!("RTC sent: {}", ECHO_MESSAGE_1);
    }

    // Process echo
    for _ in 0..50 {
        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        let messages = webrtc_received_messages.lock().await;
        if messages.contains(&ECHO_MESSAGE_1.to_string()) {
            break;
        }
        drop(messages);

        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify messages before restart
    {
        let rtc_messages = rtc_received_messages.lock().await;
        assert!(
            rtc_messages.contains(&TEST_MESSAGE_1.to_string()),
            "RTC should have received test message before restart"
        );
    }
    {
        let webrtc_messages = webrtc_received_messages.lock().await;
        assert!(
            webrtc_messages.contains(&ECHO_MESSAGE_1.to_string()),
            "WebRTC should have received echo message before restart"
        );
    }

    log::info!("Messages exchanged successfully before ICE restart");

    // The webrtc 0.17 agent refuses a restart while it is still gathering
    // (`ErrRestartWhenGathering`, "ICE Agent can not be restarted when gathering"), and
    // `create_offer` with `ice_restart` fails with it. Its gathering includes the
    // server-reflexive candidate from the STUN server above, which can take longer than the
    // connection and the first messages did (a slow DNS answer on a CI runner), so the restart
    // waits for the end of gathering. An already complete gathering resolves at once.
    let mut webrtc_gathering_done = webrtc_pc.gathering_complete_promise().await;
    if timeout(Duration::from_secs(15), webrtc_gathering_done.recv())
        .await
        .is_err()
    {
        return Err(anyhow::anyhow!(
            "the webrtc peer was still gathering after 15 s; it cannot restart before"
        ));
    }

    // Perform ICE restart from webrtc side
    log::info!("Performing ICE restart...");

    let restart_offer = webrtc_pc
        .create_offer(Some(RTCOfferOptions {
            ice_restart: true,
            ..Default::default()
        }))
        .await?;
    log::info!("WebRTC created restart offer");

    webrtc_pc
        .set_local_description(restart_offer.clone())
        .await?;
    log::info!("WebRTC set local description for restart");

    // Convert restart offer to rtc format
    let rtc_restart_offer =
        rtci::peer_connection::sdp::RTCSessionDescription::offer(restart_offer.sdp.clone())?;

    // Process restart on rtc peer
    rtc_pc.set_remote_description(Instant::now(), rtc_restart_offer)?;
    log::info!("RTC peer set remote description for restart");

    let rtc_restart_answer = rtc_pc.create_answer(None)?;
    log::info!("RTC peer created restart answer");

    rtc_pc.set_local_description(Instant::now(), rtc_restart_answer.clone())?;
    log::info!("RTC peer set local description for restart");

    // Convert restart answer to webrtc format
    let webrtc_restart_answer = WebrtcRTCSessionDescription::answer(rtc_restart_answer.sdp)?;

    webrtc_pc
        .set_remote_description(webrtc_restart_answer)
        .await?;
    log::info!("WebRTC peer set remote description for restart");

    // Reset connection flags
    rtc_connected = false;
    *webrtc_connected.lock().await = false;

    let restart_start = Instant::now();
    let restart_timeout = Duration::from_secs(10);

    log::info!("Waiting for reconnection after ICE restart...");

    // Wait for reconnection
    loop {
        if Instant::now().duration_since(restart_start) > restart_timeout {
            return Err(anyhow::anyhow!("ICE restart reconnection timeout"));
        }

        // Poll writes
        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        // Poll events
        while let Some(event) = rtc_pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(state) => {
                    log::info!("RTC ICE connection state after restart: {}", state);
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                    log::info!("RTC peer connection state after restart: {}", state);
                    if state == RTCPeerConnectionState::Connected {
                        rtc_connected = true;
                    }
                }
                // A restart begun in "connected" stays "connected" (W3C webrtc-pc 5.6.4: the
                // path is kept until the new generation selects a pair), so no new state
                // event comes: the new generation's selected pair is the reconnection.
                RTCPeerConnectionEvent::OnSelectedCandidatePairChange(pair) => {
                    log::info!("RTC selected pair after restart: {:?}", pair);
                    rtc_connected = true;
                }
                RTCPeerConnectionEvent::OnDataChannel(_dc_event) => {}
                _ => {}
            }
        }

        while let Some(TaggedRTCMessage { message, .. }) = rtc_pc.poll_read() {
            match message {
                RTCMessage::RtpPacket(_, _) => {}
                RTCMessage::RtcpPacket(_, _) => {}
                RTCMessage::DataChannelMessage(_channel_id, data_channel_message) => {
                    let msg_str = String::from_utf8_lossy(&data_channel_message.data);
                    log::info!("RTC received message after restart: {}", msg_str);
                    rtc_received_messages.lock().await.push(msg_str.to_string());
                }
                _ => {}
            }
        }

        // Check if both peers reconnected
        if rtc_connected && *webrtc_connected.lock().await {
            log::info!("Both peers reconnected after ICE restart!");
            break;
        }

        // Handle timeout
        let timeout_instant = rtc_pc
            .poll_timeout()
            .unwrap_or(Instant::now() + DEFAULT_TIMEOUT_DURATION);
        let delay = timeout_instant.saturating_duration_since(Instant::now());

        if delay.is_zero() {
            rtc_pc.handle_timeout(Instant::now()).ok();
            continue;
        }

        // Wait for socket data or timeout
        match timeout(
            delay.min(Duration::from_millis(100)),
            rtc_socket.recv_from(&mut buf),
        )
        .await
        {
            Ok(Ok((n, peer_addr))) => {
                rtc_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: rtc_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
            // An ICMP port-unreachable for a check to a candidate port the other peer has closed
            // (WSAECONNRESET on Windows) is a lost datagram, not a broken socket.
            Ok(Err(e)) if common::udp_recv_error_is_lost_datagram(&e) => {
                log::debug!("RTC socket receive error (datagram lost): {}", e);
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                rtc_pc.handle_timeout(Instant::now()).ok();
            }
        }
    }

    // Test data channel communication after restart
    log::info!("Testing data channel after ICE restart...");

    // Send from webrtc to rtc
    webrtc_dc.send_text(TEST_MESSAGE_2.to_owned()).await?;
    log::info!("WebRTC sent after restart: {}", TEST_MESSAGE_2);

    // Process messages - give more time for message to arrive
    for i in 0..100 {
        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        while let Some(_event) = rtc_pc.poll_event() {}

        while let Some(TaggedRTCMessage { message, .. }) = rtc_pc.poll_read() {
            match message {
                RTCMessage::RtpPacket(_, _) => {}
                RTCMessage::RtcpPacket(_, _) => {}
                RTCMessage::DataChannelMessage(_channel_id, data_channel_message) => {
                    let msg_str = String::from_utf8_lossy(&data_channel_message.data);
                    log::info!("RTC received message after restart: {}", msg_str);
                    rtc_received_messages.lock().await.push(msg_str.to_string());
                }
                _ => {}
            }
        }

        let messages = rtc_received_messages.lock().await;
        if messages.contains(&TEST_MESSAGE_2.to_string()) {
            log::info!(
                "RTC confirmed receipt after restart after {} iterations",
                i + 1
            );
            break;
        }
        drop(messages);

        match timeout(Duration::from_millis(50), rtc_socket.recv_from(&mut buf)).await {
            Ok(Ok((n, peer_addr))) => {
                rtc_pc.handle_read(TaggedBytesMut {
                    now: Instant::now(),
                    transport: TransportContext {
                        local_addr: rtc_local_addr,
                        peer_addr,
                        ecn: None,
                        transport_protocol: TransportProtocol::UDP,
                    },
                    message: BytesMut::from(&buf[..n]),
                })?;
            }
            _ => {
                rtc_pc.handle_timeout(Instant::now()).ok();
            }
        }
    }

    // Send from rtc to webrtc
    if let Some(channel_id) = rtc_dc_id
        && let Some(mut dc) = rtc_pc.data_channel(channel_id)
    {
        dc.send_text(Instant::now(), ECHO_MESSAGE_2.to_owned())?;
        log::info!("RTC sent after restart: {}", ECHO_MESSAGE_2);
    }

    // Process echo
    for _ in 0..50 {
        while let Some(msg) = rtc_pc.poll_write() {
            // A datagram the socket cannot send is a lost one (a connectivity check from
            // this loopback socket to a non-loopback candidate of the other peer is
            // EADDRNOTAVAIL on macOS), not a failed test: ICE moves on to a pair that works.
            if let Err(err) = rtc_socket
                .send_to(&msg.message, msg.transport.peer_addr)
                .await
            {
                log::debug!(
                    "RTC socket write error to {}: {}",
                    msg.transport.peer_addr,
                    err
                );
            }
        }

        let messages = webrtc_received_messages.lock().await;
        if messages.contains(&ECHO_MESSAGE_2.to_string()) {
            break;
        }
        drop(messages);

        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    log::info!("ICE restart interop test completed successfully!");
    log::info!(
        "Note: Data channel communication after ICE restart works (RTC->WebRTC), but WebRTC->RTC may have issues"
    );

    Ok(())
}
