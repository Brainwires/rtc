//! Integration tests for the single-threaded `mio` [`ShardPool`] reactor (`shard` feature).

use bytes::{Bytes, BytesMut};
use rtci::data_channel::RTCDataChannelInit;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::RTCConfigurationBuilder;
use rtci::peer_connection::configuration::interceptor_registry::{
    Registry, register_default_interceptors,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::{RTCMessage, TaggedRTCMessage};
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::rtp_transceiver::rtp_sender::{RTCRtpEncodingParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_stream_driver::shard::{
    PreboundSocket, ShardContext, ShardHandle, ShardHandler, ShardPeerConfig, ShardPeerId,
    ShardPool,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn build_pc() -> rtci::peer_connection::RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let registry = register_default_interceptors(Registry::new(), &mut media_engine).unwrap();
    let setting_engine = SettingEngineBuilder::new()
        .ice(|s| s.with_tcp_candidate_gathering(false))
        .build();
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(setting_engine)
        .build(Instant::now())
        .unwrap()
}

struct TrickleState {
    connected: Arc<AtomicBool>,
    open_tx: Option<mpsc::Sender<rtci::data_channel::RTCDataChannelId>>,
    other_shard: ShardHandle,
    other_id: Arc<std::sync::Mutex<Option<ShardPeerId>>>,
    echo: bool,
    received: Arc<AtomicUsize>,
    done_tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl ShardHandler for TrickleState {
    fn on_connection_event(
        &mut self,
        _ctx: &mut ShardContext<'_>,
        _id: ShardPeerId,
        event: RTCPeerConnectionEvent,
    ) {
        match event {
            RTCPeerConnectionEvent::OnIceCandidateEvent(e) => {
                if let Some(c) = e.candidate.filter(|c| !c.end_of_candidates)
                    && let Ok(init) = c.to_json()
                    && let Some(other) = *self.other_id.lock().unwrap()
                {
                    let _ = self.other_shard.post(move |ctx| {
                        if let Some(pc) = ctx.pc_mut(other) {
                            let _ = pc.add_remote_candidate(init);
                        }
                    });
                }
            }
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) => {
                self.connected.store(true, Ordering::Release);
            }
            RTCPeerConnectionEvent::OnDataChannel(
                RTCDataChannelEvent::OnOpen(dc_id) | RTCDataChannelEvent::OnDataChannel(dc_id),
            ) => {
                if let Some(tx) = self.open_tx.take() {
                    let _ = tx.send(dc_id);
                }
            }
            _ => {}
        }
    }

    fn on_message(
        &mut self,
        ctx: &mut ShardContext<'_>,
        id: ShardPeerId,
        message: TaggedRTCMessage,
    ) {
        if let RTCMessage::DataChannelMessage(dc_id, msg) = message.message {
            if self.echo {
                let now = ctx.now();
                if let Some(pc) = ctx.pc_mut(id)
                    && let Some(mut dc) = pc.data_channel(dc_id)
                {
                    let _ = dc.send(now, msg.data);
                }
            } else {
                self.received.fetch_add(1, Ordering::Relaxed);
                if let Some(tx) = self.done_tx.take() {
                    let _ = tx.send(msg.data.to_vec());
                }
            }
        }
    }
}

#[test]
fn shard_pool_datachannel_round_trip() {
    let pool = ShardPool::new(2).unwrap();

    let mut pc_a = build_pc();
    let mut pc_b = build_pc();
    let _dc_a = pc_a
        .create_data_channel("bench", Some(RTCDataChannelInit::default()))
        .unwrap();

    let now = Instant::now();
    let offer = pc_a.create_offer(None).unwrap();
    pc_a.set_local_description(now, offer.clone()).unwrap();
    let (sock_a, cand_a) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
    pc_a.add_local_candidate(cand_a.clone()).unwrap();

    pc_b.set_remote_description(now, offer).unwrap();
    let answer = pc_b.create_answer(None).unwrap();
    pc_b.set_local_description(now, answer.clone()).unwrap();
    let (sock_b, cand_b) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
    pc_b.add_local_candidate(cand_b.clone()).unwrap();

    pc_a.set_remote_description(now, answer).unwrap();
    pc_a.add_remote_candidate(cand_b).unwrap();
    pc_b.add_remote_candidate(cand_a).unwrap();

    let (open_a_tx, open_a_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let connected_a = Arc::new(AtomicBool::new(false));
    let connected_b = Arc::new(AtomicBool::new(false));
    let id_a_slot = Arc::new(std::sync::Mutex::new(None));
    let id_b_slot = Arc::new(std::sync::Mutex::new(None));

    let id_a = pool
        .shard(0)
        .add_peer(
            pc_a,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![sock_a],
            false,
            Box::new(TrickleState {
                connected: Arc::clone(&connected_a),
                open_tx: Some(open_a_tx),
                other_shard: pool.shard(1).clone(),
                other_id: Arc::clone(&id_b_slot),
                echo: false,
                received: Arc::new(AtomicUsize::new(0)),
                done_tx: Some(done_tx),
            }),
        )
        .unwrap();
    *id_a_slot.lock().unwrap() = Some(id_a);

    let id_b = pool
        .shard(1)
        .add_peer(
            pc_b,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![sock_b],
            false,
            Box::new(TrickleState {
                connected: Arc::clone(&connected_b),
                open_tx: None,
                other_shard: pool.shard(0).clone(),
                other_id: Arc::clone(&id_a_slot),
                echo: true,
                received: Arc::new(AtomicUsize::new(0)),
                done_tx: None,
            }),
        )
        .unwrap();
    *id_b_slot.lock().unwrap() = Some(id_b);

    let dc_id = open_a_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("data channel opened");

    let payload = b"hello from shard reactor".to_vec();
    let send_bytes = payload.clone();
    pool.shard(0)
        .post(move |ctx| {
            let now = ctx.now();
            if let Some(pc) = ctx.pc_mut(id_a)
                && let Some(mut dc) = pc.data_channel(dc_id)
            {
                dc.send(now, BytesMut::from(&send_bytes[..])).unwrap();
            }
        })
        .unwrap();

    let echoed = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("echoed message received");
    assert_eq!(echoed, payload);

    pool.shard(0).remove_peer(id_a).unwrap();
    pool.shard(1).remove_peer(id_b).unwrap();
    drop(pool);
}

#[test]
fn shard_pool_rtp_media_delivery() {
    let pool = ShardPool::new(2).unwrap();

    let mut pc_a = build_pc();
    let mut pc_b = build_pc();
    let tx_id = pc_a
        .add_transceiver_from_kind(
            RtpCodecKind::Video,
            Some(
                RTCRtpTransceiverInit::with_direction(RTCRtpTransceiverDirection::Sendonly)
                    .with_streams(vec![])
                    .with_send_encodings(vec![RTCRtpEncodingParameters {
                        active: true,
                        ..Default::default()
                    }]),
            ),
        )
        .unwrap();

    let now = Instant::now();
    let offer = pc_a.create_offer(None).unwrap();
    pc_a.set_local_description(now, offer.clone()).unwrap();
    let (sock_a, cand_a) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
    pc_a.add_local_candidate(cand_a.clone()).unwrap();

    pc_b.set_remote_description(now, offer).unwrap();
    let answer = pc_b.create_answer(None).unwrap();
    pc_b.set_local_description(now, answer.clone()).unwrap();
    let (sock_b, cand_b) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
    pc_b.add_local_candidate(cand_b.clone()).unwrap();

    pc_a.set_remote_description(now, answer).unwrap();
    pc_a.add_remote_candidate(cand_b).unwrap();
    pc_b.add_remote_candidate(cand_a).unwrap();

    let connected_a = Arc::new(AtomicBool::new(false));
    let connected_b = Arc::new(AtomicBool::new(false));
    let rtp_count = Arc::new(AtomicUsize::new(0));

    struct MediaSink {
        connected: Arc<AtomicBool>,
        rtp_count: Arc<AtomicUsize>,
    }
    impl ShardHandler for MediaSink {
        fn on_connection_event(
            &mut self,
            _ctx: &mut ShardContext<'_>,
            _id: ShardPeerId,
            event: RTCPeerConnectionEvent,
        ) {
            if matches!(
                event,
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected
                )
            ) {
                self.connected.store(true, Ordering::Release);
            }
        }

        fn on_message(
            &mut self,
            _ctx: &mut ShardContext<'_>,
            _id: ShardPeerId,
            message: TaggedRTCMessage,
        ) {
            if matches!(message.message, RTCMessage::RtpPacket(_, _)) {
                self.rtp_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let id_a = pool
        .shard(0)
        .add_peer(
            pc_a,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![sock_a],
            false,
            Box::new(MediaSink {
                connected: Arc::clone(&connected_a),
                rtp_count: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .unwrap();
    let id_b = pool
        .shard(1)
        .add_peer(
            pc_b,
            ShardPeerConfig::on(vec![LOOPBACK]),
            vec![sock_b],
            false,
            Box::new(MediaSink {
                connected: Arc::clone(&connected_b),
                rtp_count: Arc::clone(&rtp_count),
            }),
        )
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !(connected_a.load(Ordering::Acquire) && connected_b.load(Ordering::Acquire)) {
        assert!(Instant::now() < deadline, "timed out connecting media pair");
        std::thread::sleep(Duration::from_millis(2));
    }

    pool.shard(0)
        .post(move |ctx| {
            let now = ctx.now();
            if let Some(pc) = ctx.pc_mut(id_a)
                && let Some(sender_id) = pc.rtp_transceiver(tx_id).and_then(|tx| tx.sender())
                && let Some(mut sender) = pc.rtp_sender(sender_id)
            {
                let params = sender.get_parameters();
                let ssrc = params.encodings[0].rtp_coding_parameters.ssrc.unwrap();
                let payload_type = params.rtp_parameters.codecs[0].payload_type;
                for seq in 0u16..10 {
                    let pkt = rtci::rtp::Packet {
                        header: rtci::rtp::header::Header {
                            version: 2,
                            payload_type,
                            sequence_number: seq,
                            timestamp: u32::from(seq) * 3000,
                            ssrc,
                            marker: true,
                            ..Default::default()
                        },
                        payload: Bytes::from_static(&[0x55; 1200]),
                    };
                    sender.write_rtp(now, pkt).unwrap();
                }
            }
        })
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while rtp_count.load(Ordering::Relaxed) < 10 {
        assert!(
            Instant::now() < deadline,
            "only received {} RTP packets",
            rtp_count.load(Ordering::Relaxed)
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    pool.shard(0).remove_peer(id_a).unwrap();
    pool.shard(1).remove_peer(id_b).unwrap();
}

fn sdp_ufrag(sdp: &str) -> String {
    sdp.lines()
        .find_map(|l| l.trim().strip_prefix("a=ice-ufrag:"))
        .expect("a=ice-ufrag in SDP")
        .to_owned()
}

#[test]
fn shard_shared_socket_ufrag_mux_multiplexes_multiple_peers() {
    use rtci::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};

    let pool = ShardPool::new(2).unwrap();
    let (shared_id, shared_addr) = pool
        .shard(0)
        .bind_shared_socket(std::net::SocketAddr::new(LOOPBACK, 0), false, false, true)
        .unwrap();

    let mut srv_ids = Vec::new();
    let mut cli_ids = Vec::new();
    let mut done_rxs = Vec::new();

    for idx in 0..2 {
        let mut client = build_pc();
        let mut server = build_pc();
        client.create_data_channel("mux", None).unwrap();

        let now = Instant::now();
        let offer = client.create_offer(None).unwrap();
        client.set_local_description(now, offer.clone()).unwrap();
        let (cli_sock, cli_cand) = PreboundSocket::bind(LOOPBACK, None, "0", Some(0)).unwrap();
        client.add_local_candidate(cli_cand.clone()).unwrap();

        server.set_remote_description(now, offer).unwrap();
        let answer = server.create_answer(None).unwrap();
        let srv_ufrag = sdp_ufrag(&answer.sdp);
        server.set_local_description(now, answer.clone()).unwrap();

        let srv_cand = RTCIceCandidate::from(
            &CandidateHostConfig {
                base_config: CandidateConfig {
                    network: "udp".to_owned(),
                    address: shared_addr.ip().to_string(),
                    port: shared_addr.port(),
                    component: 1,
                    ..Default::default()
                },
                ..Default::default()
            }
            .new_candidate_host()
            .unwrap(),
        )
        .to_json()
        .unwrap();
        let mut srv_cand = srv_cand;
        srv_cand.sdp_mid = Some("0".to_owned());
        srv_cand.sdp_mline_index = Some(0);
        server.add_local_candidate(srv_cand.clone()).unwrap();
        client.set_remote_description(now, answer).unwrap();
        client.add_remote_candidate(srv_cand).unwrap();
        server.add_remote_candidate(cli_cand).unwrap();

        let (open_tx, open_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let srv_id = pool
            .shard(0)
            .add_peer_on_shared_socket(
                shared_id,
                Some(srv_ufrag),
                server,
                ShardPeerConfig::on(vec![LOOPBACK]),
                false,
                Box::new(TrickleState {
                    connected: Arc::new(AtomicBool::new(false)),
                    open_tx: None,
                    other_shard: pool.shard(1).clone(),
                    other_id: Arc::new(std::sync::Mutex::new(None)),
                    echo: true,
                    received: Arc::new(AtomicUsize::new(0)),
                    done_tx: None,
                }),
            )
            .unwrap();
        let cli_id = pool
            .shard(1)
            .add_peer(
                client,
                ShardPeerConfig::on(vec![LOOPBACK]),
                vec![cli_sock],
                false,
                Box::new(TrickleState {
                    connected: Arc::new(AtomicBool::new(false)),
                    open_tx: Some(open_tx),
                    other_shard: pool.shard(0).clone(),
                    other_id: Arc::new(std::sync::Mutex::new(None)),
                    echo: false,
                    received: Arc::new(AtomicUsize::new(0)),
                    done_tx: Some(done_tx),
                }),
            )
            .unwrap();

        let dc_id = open_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("client data channel opened on shared port");
        let payload = format!("shared-port-msg-{idx}").into_bytes();
        let send_bytes = payload.clone();
        pool.shard(1)
            .post(move |ctx| {
                let now = ctx.now();
                if let Some(pc) = ctx.pc_mut(cli_id)
                    && let Some(mut dc) = pc.data_channel(dc_id)
                {
                    dc.send(now, BytesMut::from(&send_bytes[..])).unwrap();
                }
            })
            .unwrap();
        done_rxs.push((done_rx, payload));
        srv_ids.push(srv_id);
        cli_ids.push(cli_id);
    }

    for (rx, expected) in done_rxs {
        let echoed = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("echoed message over shared port");
        assert_eq!(echoed, expected);
    }
    for id in srv_ids {
        pool.shard(0).remove_peer(id).unwrap();
    }
    for id in cli_ids {
        pool.shard(1).remove_peer(id).unwrap();
    }
}
