#![forbid(unsafe_code)]

//! Multi-core `ShardPool` (`mio` + shared-port `UfragMux`) WebRTC DataChannel echo demo.
//!
//! Spawns a 2-shard [`ShardPool`] without any async runtime (no `tokio`, no `smol`), binds a
//! shared UDP port on shard 0 via [`ShardHandle::bind_shared_socket`], connects two peer
//! connections multiplexed by ICE `ufrag`, and exchanges back-to-back DataChannel messages
//! echoed inline on the shard thread.

use bytes::BytesMut;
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
use rtci_stream_driver::shard::{
    ShardContext, ShardHandle, ShardHandler, ShardPeerConfig, ShardPeerId, ShardPool,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

fn build_pc() -> rtci::peer_connection::RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register default codecs");
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)
        .expect("register interceptors");
    let setting_engine = SettingEngineBuilder::new()
        .ice(|s| s.with_tcp_candidate_gathering(false))
        .build();
    RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(setting_engine)
        .build(Instant::now())
        .expect("build peer connection")
}

struct PeerHandler {
    other_shard: ShardHandle,
    other_id: Arc<Mutex<Option<ShardPeerId>>>,
    echo: bool,
    open_tx: Option<mpsc::Sender<rtci::data_channel::RTCDataChannelId>>,
    recv_tx: Option<mpsc::Sender<String>>,
}

impl ShardHandler for PeerHandler {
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
                println!(
                    "[{}] ICE + DTLS + SCTP connected",
                    if self.echo {
                        "server-shard"
                    } else {
                        "client-shard"
                    }
                );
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
            } else if let Some(tx) = &self.recv_tx {
                let text = String::from_utf8_lossy(&msg.data).into_owned();
                let _ = tx.send(text);
            }
        }
    }
}

fn main() {
    let pool = ShardPool::new(2).expect("create 2-shard mio pool");

    // Bind one shared UDP port on shard 0 (UfragMux demultiplexes peers sharing the port).
    let (shared_id, shared_addr) = pool
        .shard(0)
        .bind_shared_socket(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            false,
            false,
            true,
        )
        .expect("bind shared UDP socket");
    println!("Shard 0 shared UfragMux socket bound on {shared_addr}");

    let mut client = build_pc();
    let mut server = build_pc();

    let _dc = client
        .create_data_channel("echo", Some(RTCDataChannelInit::default()))
        .expect("create data channel");

    let now = Instant::now();
    let offer = client.create_offer(None).expect("create offer");
    client
        .set_local_description(now, offer.clone())
        .expect("client set_local_description");
    server
        .set_remote_description(now, offer)
        .expect("server set_remote_description");
    let answer = server.create_answer(None).expect("create answer");
    server
        .set_local_description(now, answer.clone())
        .expect("server set_local_description");
    client
        .set_remote_description(now, answer)
        .expect("client set_remote_description");

    let server_ufrag = server
        .local_description()
        .and_then(|d| d.unmarshal().ok())
        .and_then(|sdp| {
            sdp.media_descriptions
                .iter()
                .flat_map(|m| &m.attributes)
                .chain(sdp.attributes.iter())
                .find(|a| a.key == "ice-ufrag")
                .and_then(|a| a.value.clone())
        })
        .expect("server ice-ufrag");

    let client_id_slot = Arc::new(Mutex::new(None));
    let server_id_slot = Arc::new(Mutex::new(None));
    let (open_tx, open_rx) = mpsc::channel();
    let (recv_tx, recv_rx) = mpsc::channel();

    // Server lives on shard 0 attached to the shared UfragMux UDP port.
    let server_id = pool
        .shard(0)
        .add_peer_on_shared_socket(
            shared_id,
            Some(server_ufrag),
            server,
            ShardPeerConfig::on(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            true,
            Box::new(PeerHandler {
                other_shard: pool.shard(1).clone(),
                other_id: Arc::clone(&client_id_slot),
                echo: true,
                open_tx: None,
                recv_tx: None,
            }),
        )
        .expect("register server on shared socket");
    *server_id_slot.lock().unwrap() = Some(server_id);

    // Client lives on shard 1 with a regular loopback host socket.
    let client_id = pool
        .shard(1)
        .add_peer(
            client,
            ShardPeerConfig::on(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            Vec::new(),
            true,
            Box::new(PeerHandler {
                other_shard: pool.shard(0).clone(),
                other_id: Arc::clone(&server_id_slot),
                echo: false,
                open_tx: Some(open_tx),
                recv_tx: Some(recv_tx),
            }),
        )
        .expect("register client on shard 1");
    *client_id_slot.lock().unwrap() = Some(client_id);

    let dc_id = open_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("data channel opened");

    for seq in 1..=5 {
        let payload = format!("shard-ping-{seq}");
        let bytes = BytesMut::from(payload.as_bytes());
        pool.shard(1)
            .post(move |ctx| {
                let now = ctx.now();
                if let Some(pc) = ctx.pc_mut(client_id)
                    && let Some(mut dc) = pc.data_channel(dc_id)
                {
                    let _ = dc.send(now, bytes);
                }
            })
            .expect("post send");
        let echoed = recv_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("receive echo");
        assert_eq!(echoed, payload);
        println!("Echoed round-trip {seq}/5: {echoed}");
    }

    println!("ShardPool shared-port UfragMux demo completed cleanly.");
}
