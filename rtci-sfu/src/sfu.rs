//! The SFU itself, sans-I/O: peer connections, the one-port demultiplexer, forwarding and layer
//! selection, driven by the caller's datagrams and clock.
//!
//! * [`Sfu::publish`] and [`Sfu::subscribe`] take a WHIP or WHEP offer and give the answer (with
//!   the one host candidate of the shared port and the end of candidates); [`Sfu::trickle`]
//!   takes the client's candidates; [`Sfu::delete`] ends a session.
//! * [`Sfu::handle_datagram`] takes what arrived on the shared UDP port: `rtci-stream-driver`'s
//!   [`UfragMux`] routes it to its session by the ICE ufrag of the first check from its
//!   address, then by the address. [`Sfu::poll_transmit`] gives what to send.
//! * [`Sfu::handle_timeout`] / [`Sfu::poll_timeout`]: the engine's timers and the layer checks.
//!
//! One publisher at a time. Its audio goes to every subscriber; its video goes to each
//! subscriber as the layer [`crate::layers`] chooses for it, rewritten into one stream
//! ([`crate::rewrite`]). A subscriber's PLI or FIR becomes a PLI to the publisher for the layer
//! that subscriber gets; a switch asks for a key frame of the new layer. NACKs are answered on
//! each leg by the engine: the publisher leg's receiver asks the publisher for what it lost,
//! a subscriber leg's sender answers from its own history (RTX when negotiated).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtci::interceptor::Registry;
use rtci::media_stream::{MediaStreamTrack, MediaStreamTrackId};
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp;
use rtci::rtp::codec::av1::Av1Depacketizer;
use rtci::rtp::codec::dependency_descriptor::{
    DEPENDENCY_DESCRIPTOR_URI, DecodeTargetSelector, DependencyDescriptor,
    DependencyDescriptorReader,
};
use rtci::rtp::codec::h264::H264Packet;
use rtci::rtp::codec::h265::H265Packet;
use rtci::rtp::codec::vp8::Vp8Packet;
use rtci::rtp::codec::vp9::Vp9Packet;
use rtci::rtp::extension::video_layers_allocation_extension::{
    VIDEO_LAYERS_ALLOCATION_URI, VideoLayersAllocation,
};
use rtci::rtp::packetizer::Depacketizer;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability,
    RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpReceiverId, RTCRtpSenderId};
use rtci::sansio::Protocol as _;
use rtci::shared::marshal::{MarshalSize, Unmarshal};
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_stream_driver::sockets::UfragMux;
use rtci_whip::etag::EntityTag;
use rtci_whip::sdpfrag::SdpFrag;

use crate::layers::{Decision, Layer, LayerPolicy, LayerRates, SubscriberLayers};
use crate::rewrite::StreamRewriter;

/// The header extensions the SFU negotiates for video, beyond those of the default
/// interceptors (transport-wide congestion control, the dependency descriptor, ...): the
/// BUNDLE and simulcast stream identifiers, and the publisher's layer allocation.
const VIDEO_EXTENSIONS: [&str; 4] = [
    "urn:ietf:params:rtp-hdrext:sdes:mid",
    "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
    "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
    VIDEO_LAYERS_ALLOCATION_URI,
];

/// How the SFU is set up.
#[derive(Debug, Clone)]
pub struct SfuConfig {
    /// The shared UDP port's address: every session's one host candidate, and the local
    /// address of every datagram (RFC 8445 section 5.1.1.1).
    pub local: SocketAddr,
    /// Layer selection.
    pub policy: LayerPolicy,
    /// How often each subscriber's layer is decided again.
    pub layer_interval: Duration,
}

impl SfuConfig {
    /// The defaults on `local`.
    pub fn new(local: SocketAddr) -> Self {
        Self {
            local,
            policy: LayerPolicy::default(),
            layer_interval: Duration::from_millis(200),
        }
    }
}

/// Why an offer, cascade, shard, or session request is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SfuError {
    /// The offer does not parse, or carries no ICE credentials.
    #[error("the offer is not usable: {0}")]
    BadOffer(String),
    /// WHEP: nothing to play yet (no publisher, or none of its media has arrived).
    #[error("no stream is live")]
    NotLive,
    /// WHIP: a publisher is live already.
    #[error("a publisher is live already")]
    PublisherLive,
    /// No such session.
    #[error("no such session")]
    NoSuchSession,
    /// The engine refused an operation.
    #[error("the engine refused the operation: {0}")]
    Engine(#[from] rtci::Error),
    /// Cascade send called for an undeclared outbound SSRC.
    #[error("unknown cascade send ssrc {0}")]
    UnknownCascadeSendSsrc(u32),
    /// Cascade RTP sender is no longer present on the peer connection.
    #[error("cascade sender missing")]
    CascadeSenderMissing,
    /// Cascade PLI called for an undeclared inbound media SSRC.
    #[error("unknown cascade receive ssrc {0}")]
    UnknownCascadeReceiveSsrc(u32),
    /// Cascade RTP receiver is no longer present on the peer connection.
    #[error("cascade receiver missing")]
    CascadeReceiverMissing,
    /// Cascade SCTP control channel has not opened yet.
    #[error("cascade control channel not open yet")]
    CascadeControlChannelNotOpen,
    /// Cascade SCTP control channel has closed.
    #[error("cascade control channel closed")]
    CascadeControlChannelClosed,
    /// Underlying shard reactor error (feature `shard`).
    #[cfg(feature = "shard")]
    #[error("shard error: {0}")]
    Shard(#[from] rtci_stream_driver::shard::ShardError),
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// A session the SFU created: its id, its answer, the entity-tag of its ICE session.
#[derive(Debug, Clone)]
pub struct Created {
    /// The session id (the last segment of the session URL).
    pub id: String,
    /// The SDP answer.
    pub answer: String,
    /// The ICE session's entity-tag (RFC 9725 section 4.3.1).
    pub etag: EntityTag,
}

/// What a session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The WHIP publisher.
    Publisher,
    /// A WHEP subscriber.
    Subscriber,
}

struct Peer {
    pc: RTCPeerConnection,
    role: Role,
    remote_ufrag: String,
    remote_pwd: String,
    etag: EntityTag,
}

/// A codec the publisher sends and the receiver it arrives on.
#[derive(Debug, Clone)]
struct Media {
    receiver: RTCRtpReceiverId,
    codec: RTCRtpCodec,
}

struct Publisher {
    id: String,
    tracks: HashMap<MediaStreamTrackId, (RTCRtpReceiverId, RtpCodecKind)>,
    video: Option<Media>,
    audio: Option<Media>,
    /// The SSRC each layer (RID) arrives on.
    rid_ssrc: HashMap<String, u32>,
    rates: LayerRates,
    /// The negotiated ids of the layers allocation and dependency descriptor extensions.
    vla_id: Option<u8>,
    dd_id: Option<u8>,
    vla: Option<VideoLayersAllocation>,
    /// The RID of each RTP stream index of the allocation (learnt from the packets that carry
    /// the allocation of their own stream).
    vla_rid: HashMap<u8, String>,
    dd_reader: DependencyDescriptorReader,
    last_pli: HashMap<u32, Instant>,
}

impl Publisher {
    fn new(id: String) -> Self {
        Self {
            id,
            tracks: HashMap::new(),
            video: None,
            audio: None,
            rid_ssrc: HashMap::new(),
            rates: LayerRates::default(),
            vla_id: None,
            dd_id: None,
            vla: None,
            vla_rid: HashMap::new(),
            dd_reader: DependencyDescriptorReader::new(),
            last_pli: HashMap::new(),
        }
    }

    /// The layers that sent within the window, ascending by bitrate: the allocation's target
    /// for the stream when the publisher sends one, else the measured rate.
    fn layers(&mut self, now: Instant, window: Duration) -> Vec<Layer> {
        let mut layers: Vec<Layer> = self
            .rates
            .rates(now, window)
            .into_iter()
            .map(|(rid, measured)| {
                let announced = self.vla.as_ref().and_then(|vla| {
                    let index = self
                        .vla_rid
                        .iter()
                        .find(|(_, r)| **r == rid)
                        .map(|(i, _)| *i)?;
                    vla.stream_bitrate_kbps(index)
                });
                Layer {
                    rid,
                    bitrate_bps: announced.map_or(measured, |kbps| kbps as f64 * 1000.0),
                }
            })
            .collect();
        layers.sort_by(|a, b| {
            a.bitrate_bps
                .total_cmp(&b.bitrate_bps)
                .then_with(|| a.rid.cmp(&b.rid))
        });
        layers
    }
}

/// One outgoing stream of a subscriber.
struct Leg {
    sender: RTCRtpSenderId,
    ssrc: u32,
    codec: RTCRtpCodec,
    payload_type: Option<u8>,
    dd_id: Option<u8>,
    rewriter: StreamRewriter,
}

impl Leg {
    fn new(sender: RTCRtpSenderId, ssrc: u32, codec: RTCRtpCodec) -> Self {
        let vp8 = codec.mime_type.eq_ignore_ascii_case("video/VP8");
        Self {
            sender,
            ssrc,
            rewriter: StreamRewriter::new(codec.clock_rate, vp8),
            codec,
            payload_type: None,
            dd_id: None,
        }
    }

    /// Sends `packet` (already rewritten) on this leg: the leg's SSRC and negotiated payload
    /// type, the publisher's header extensions removed (their ids are the publisher leg's) and,
    /// for SVC, the dependency descriptor under this leg's id.
    fn write(
        &mut self,
        pc: &mut RTCPeerConnection,
        now: Instant,
        mut packet: rtp::Packet,
        dependency_descriptor: Option<Bytes>,
    ) {
        let Some(mut sender) = pc.rtp_sender(self.sender) else {
            return;
        };
        if self.payload_type.is_none() {
            let parameters = sender.get_parameters();
            self.payload_type = parameters
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| {
                    c.rtp_codec
                        .mime_type
                        .eq_ignore_ascii_case(&self.codec.mime_type)
                })
                .map(|c| c.payload_type);
            self.dd_id = parameters
                .rtp_parameters
                .header_extensions
                .iter()
                .find(|e| e.uri == DEPENDENCY_DESCRIPTOR_URI)
                .and_then(|e| u8::try_from(e.id).ok());
        }
        packet.header.ssrc = self.ssrc;
        if let Some(pt) = self.payload_type {
            packet.header.payload_type = pt;
        }
        packet.header.extension = false;
        packet.header.extensions.clear();
        packet.header.extensions_padding = 0;
        if let (Some(id), Some(dd)) = (self.dd_id, dependency_descriptor) {
            let _ = packet.header.set_extension_upgrading(id, dd);
        }
        if let Err(e) = sender.write_rtp(now, packet) {
            log::debug!("forwarding to sender {:?}: {e}", self.sender);
        }
    }
}

struct Subscriber {
    video: Option<Leg>,
    audio: Option<Leg>,
    layers: SubscriberLayers,
    /// SVC (one stream with the dependency descriptor): which frames this subscriber gets.
    svc: Option<DecodeTargetSelector>,
    manual_svc: Option<(u8, u8)>,
}

/// The SFU (module documentation).
pub struct Sfu {
    config: SfuConfig,
    peers: HashMap<String, Peer>,
    mux: UfragMux<String>,
    /// Remote addresses a session sent to before any check from them routed them (the
    /// answer to its own check can come first).
    sent_to: HashMap<SocketAddr, String>,
    publisher: Option<Publisher>,
    subscribers: HashMap<String, Subscriber>,
    outbox: VecDeque<(SocketAddr, BytesMut)>,
    next_id: u64,
    next_layer_check: Option<Instant>,
}

impl std::fmt::Debug for Sfu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sfu")
            .field("local", &self.config.local)
            .field("sessions", &self.peers.len())
            .field("publisher", &self.publisher.as_ref().map(|p| &p.id))
            .field("subscribers", &self.subscribers.len())
            .finish()
    }
}

/// The value of the first `a=<name>:` line of an SDP description.
pub fn sdp_attribute<'a>(sdp: &'a str, name: &str) -> Option<&'a str> {
    sdp.lines().find_map(|l| {
        l.trim()
            .strip_prefix("a=")?
            .strip_prefix(name)?
            .strip_prefix(':')
    })
}

/// Whether `payload` (of a codec of MIME type `mime`) starts a key frame.
pub fn is_keyframe_start(mime: &str, payload: &Bytes) -> bool {
    match mime.to_ascii_lowercase().as_str() {
        "video/vp8" => Vp8Packet::default().is_key_frame_start(payload),
        "video/vp9" => Vp9Packet::default().is_key_frame_start(payload),
        "video/h264" => H264Packet::default().is_key_frame_start(payload),
        "video/h265" => H265Packet::default().is_key_frame_start(payload),
        "video/av1" => Av1Depacketizer::default().is_key_frame_start(payload),
        _ => false,
    }
}

impl Sfu {
    /// An SFU whose sessions share the UDP port at `config.local`.
    pub fn new(config: SfuConfig) -> Self {
        Self {
            config,
            peers: HashMap::new(),
            mux: UfragMux::new(),
            sent_to: HashMap::new(),
            publisher: None,
            subscribers: HashMap::new(),
            outbox: VecDeque::new(),
            next_id: 1,
            next_layer_check: None,
        }
    }

    /// The shared port's address.
    pub fn local(&self) -> SocketAddr {
        self.config.local
    }

    /// The role of session `id`.
    pub fn role(&self, id: &str) -> Option<Role> {
        self.peers.get(id).map(|p| p.role)
    }

    /// The remote ICE credentials and the entity-tag of session `id`'s ICE session.
    pub fn ice_session(&self, id: &str) -> Option<(&str, &str, &EntityTag)> {
        self.peers
            .get(id)
            .map(|p| (p.remote_ufrag.as_str(), p.remote_pwd.as_str(), &p.etag))
    }

    /// The publisher's session id.
    pub fn publisher(&self) -> Option<&str> {
        self.publisher.as_ref().map(|p| p.id.as_str())
    }

    /// The publisher's layers now, ascending by bitrate.
    pub fn layers(&mut self, now: Instant) -> Vec<Layer> {
        let window = self.config.policy.window;
        self.publisher
            .as_mut()
            .map(|p| p.layers(now, window))
            .unwrap_or_default()
    }

    /// Subscriber `id`'s (current, target) layer.
    pub fn subscriber_layers(&self, id: &str) -> Option<(Option<String>, Option<String>)> {
        self.subscribers.get(id).map(|s| {
            (
                s.layers.current().map(str::to_owned),
                s.layers.target().map(str::to_owned),
            )
        })
    }

    /// Every subscriber with its (current, target) layer, by session id.
    pub fn subscriber_list(&self) -> Vec<(String, Option<String>, Option<String>)> {
        let mut out: Vec<_> = self
            .subscribers
            .iter()
            .map(|(id, s)| {
                (
                    id.clone(),
                    s.layers.current().map(str::to_owned),
                    s.layers.target().map(str::to_owned),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// The knob: subscriber `id` gets layer `rid` (`None`: as its estimate allows). Takes effect
    /// at the next layer check, which this brings forward to now.
    pub fn set_manual_layer(&mut self, now: Instant, id: &str, rid: Option<String>) -> bool {
        let Some(s) = self.subscribers.get_mut(id) else {
            return false;
        };
        s.layers.set_manual(rid);
        self.next_layer_check = Some(now);
        true
    }

    /// The SVC knob: subscriber `id` gets spatial layer `s` and temporal layers up to `t`
    /// (`None`: as its estimate allows).
    pub fn set_manual_svc(&mut self, now: Instant, id: &str, layers: Option<(u8, u8)>) -> bool {
        let Some(s) = self.subscribers.get_mut(id) else {
            return false;
        };
        s.manual_svc = layers;
        self.next_layer_check = Some(now);
        true
    }

    fn new_pc(&self, now: Instant) -> Result<RTCPeerConnection, SfuError> {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        for uri in VIDEO_EXTENSIONS {
            media_engine.register_header_extension(
                RTCRtpHeaderExtensionCapability {
                    uri: uri.to_owned(),
                },
                RtpCodecKind::Video,
                None,
            )?;
        }
        media_engine.register_header_extension(
            RTCRtpHeaderExtensionCapability {
                uri: VIDEO_EXTENSIONS[0].to_owned(),
            },
            RtpCodecKind::Audio,
            None,
        )?;
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
        Ok(RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    // The server is the DTLS server, as WHIP's example answer has it.
                    .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                    // Browsers do not signal the end of their candidates.
                    .ice(|s| {
                        s.with_failed_without_end_of_candidates(true)
                            .with_tcp_candidate_gathering(false)
                    })
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(now)?)
    }

    fn credentials(offer: &str) -> Result<(String, String), SfuError> {
        match (
            sdp_attribute(offer, "ice-ufrag"),
            sdp_attribute(offer, "ice-pwd"),
        ) {
            (Some(u), Some(p)) => Ok((u.to_owned(), p.to_owned())),
            _ => Err(SfuError::BadOffer("no a=ice-ufrag / a=ice-pwd".to_owned())),
        }
    }

    /// Answers on `pc` (its remote offer set): the shared port's host candidate and the end of
    /// candidates in the answer (RFC 9725 section 4.3.2: "the SDP answer SHALL contain the full
    /// list of ICE candidates of the media server"), the local ufrags routed to the session.
    fn answer(
        &mut self,
        now: Instant,
        mut pc: RTCPeerConnection,
        role: Role,
        (remote_ufrag, remote_pwd): (String, String),
    ) -> Result<Created, SfuError> {
        let local = self.config.local;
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
        .new_candidate_host()
        .map_err(rtci::Error::from)?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        pc.add_local_candidate(RTCIceCandidateInit::default())?;
        let answer = pc.create_answer(None)?;
        pc.set_local_description(now, answer)?;
        let answer = pc
            .local_description()
            .map(|d| d.sdp)
            .ok_or_else(|| SfuError::BadOffer("no answer".to_owned()))?;
        let id = format!(
            "{}{}",
            if role == Role::Publisher { "p" } else { "s" },
            self.next_id
        );
        self.next_id += 1;
        for ufrag in pc.ice_username_fragments() {
            self.mux.register(&ufrag, id.clone());
        }
        let etag = EntityTag::new(format!("{id}-1")).expect("an entity-tag");
        self.peers.insert(
            id.clone(),
            Peer {
                pc,
                role,
                remote_ufrag,
                remote_pwd,
                etag: etag.clone(),
            },
        );
        Ok(Created { id, answer, etag })
    }

    /// WHIP: the publisher's offer.
    ///
    /// # Errors
    ///
    /// [`SfuError::PublisherLive`] while another publisher is; a bad offer; the engine's
    /// refusal.
    pub fn publish(&mut self, now: Instant, offer: &str) -> Result<Created, SfuError> {
        if self.publisher.is_some() {
            return Err(SfuError::PublisherLive);
        }
        let credentials = Self::credentials(offer)?;
        let description = RTCSessionDescription::offer(offer.to_owned())
            .map_err(|e| SfuError::BadOffer(e.to_string()))?;
        let mut pc = self.new_pc(now)?;
        pc.set_remote_description(now, description)?;
        let created = self.answer(now, pc, Role::Publisher, credentials)?;
        self.publisher = Some(Publisher::new(created.id.clone()));
        for s in self.subscribers.values_mut() {
            s.layers.reset();
            s.svc = None;
            for leg in [&mut s.video, &mut s.audio].into_iter().flatten() {
                leg.rewriter.reset_source();
            }
        }
        self.process(now);
        Ok(created)
    }

    /// WHEP: a subscriber's offer. It gets a sender for each kind the publisher sends.
    ///
    /// # Errors
    ///
    /// [`SfuError::NotLive`] until the publisher's media has arrived (its codecs are what the
    /// subscribers are sent); a bad offer; the engine's refusal.
    pub fn subscribe(&mut self, now: Instant, offer: &str) -> Result<Created, SfuError> {
        let Some(publisher) = &self.publisher else {
            return Err(SfuError::NotLive);
        };
        let codecs: Vec<(RtpCodecKind, RTCRtpCodec)> = [
            (RtpCodecKind::Video, &publisher.video),
            (RtpCodecKind::Audio, &publisher.audio),
        ]
        .into_iter()
        .filter_map(|(kind, m)| m.as_ref().map(|m| (kind, m.codec.clone())))
        .collect();
        if codecs.is_empty() {
            return Err(SfuError::NotLive);
        }
        let credentials = Self::credentials(offer)?;
        let description = RTCSessionDescription::offer(offer.to_owned())
            .map_err(|e| SfuError::BadOffer(e.to_string()))?;
        let mut pc = self.new_pc(now)?;
        let mut legs = vec![];
        for (kind, codec) in codecs {
            let ssrc = rand::random::<u32>();
            let name = if kind == RtpCodecKind::Video {
                "video"
            } else {
                "audio"
            };
            let track = MediaStreamTrack::new(
                "sfu".to_owned(),
                format!("sfu-{name}-{}", self.next_id),
                format!("sfu-{name}"),
                kind,
                vec![RTCRtpEncodingParameters {
                    rtp_coding_parameters: RTCRtpCodingParameters {
                        ssrc: Some(ssrc),
                        ..Default::default()
                    },
                    codec: codec.clone(),
                    ..Default::default()
                }],
            );
            let sender = pc.add_track(track)?;
            legs.push((kind, Leg::new(sender, ssrc, codec)));
        }
        pc.set_remote_description(now, description)?;
        let created = self.answer(now, pc, Role::Subscriber, credentials)?;
        let mut subscriber = Subscriber {
            video: None,
            audio: None,
            layers: SubscriberLayers::default(),
            svc: None,
            manual_svc: None,
        };
        for (kind, leg) in legs {
            match kind {
                RtpCodecKind::Video => subscriber.video = Some(leg),
                _ => subscriber.audio = Some(leg),
            }
        }
        self.subscribers.insert(created.id.clone(), subscriber);
        self.next_layer_check = Some(now);
        self.process(now);
        Ok(created)
    }

    /// The client's trickled candidates for session `id` (RFC 9725 section 4.3.2: a candidate
    /// the session cannot use is discarded silently).
    pub fn trickle(&mut self, now: Instant, id: &str, fragment: &SdpFrag) -> bool {
        let Some(peer) = self.peers.get_mut(id) else {
            return false;
        };
        for (mid, candidate) in fragment.candidates() {
            let init = RTCIceCandidateInit {
                candidate: candidate.to_owned(),
                sdp_mid: mid.map(str::to_owned),
                ..Default::default()
            };
            if let Err(e) = peer.pc.add_remote_candidate(init) {
                log::debug!("[{id}] candidate discarded: {e}");
            }
        }
        let ended =
            fragment.end_of_candidates || fragment.media.iter().any(|m| m.end_of_candidates);
        if ended {
            let _ = peer.pc.add_remote_candidate(RTCIceCandidateInit::default());
        }
        self.process(now);
        true
    }

    /// Ends session `id` (a DELETE, or its connection failed or closed).
    pub fn delete(&mut self, now: Instant, id: &str) -> bool {
        let Some(mut peer) = self.peers.remove(id) else {
            return false;
        };
        let _ = peer.pc.close();
        while let Some(m) = peer.pc.poll_write() {
            self.outbox.push_back((m.transport.peer_addr, m.message));
        }
        self.mux.unregister(&id.to_owned());
        self.sent_to.retain(|_, s| s != id);
        self.subscribers.remove(id);
        if self.publisher.as_ref().is_some_and(|p| p.id == id) {
            self.publisher = None;
        }
        log::info!("[{id}] ended");
        let _ = now;
        true
    }

    /// A datagram that arrived on the shared port from `from`.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let Some(id) = self
            .mux
            .route(from, data)
            .or_else(|| self.sent_to.get(&from).cloned())
        else {
            log::trace!("a datagram from {from} for no session");
            return;
        };
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let read = peer.pc.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
                local_addr: self.config.local,
                peer_addr: from,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(data),
        });
        if let Err(e) = read {
            log::debug!("[{id}] {e}");
        }
        self.process(now);
    }

    /// The next datagram to send from the shared port: (destination, bytes).
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, BytesMut)> {
        if let Some(t) = self.outbox.pop_front() {
            return Some(t);
        }
        for (id, peer) in &mut self.peers {
            if let Some(m) = peer.pc.poll_write() {
                let to = m.transport.peer_addr;
                self.sent_to.entry(to).or_insert_with(|| id.clone());
                return Some((to, m.message));
            }
        }
        None
    }

    /// When [`handle_timeout`](Self::handle_timeout) is next due.
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        self.peers
            .values_mut()
            .filter_map(|p| p.pc.poll_timeout())
            .chain(self.next_layer_check)
            .min()
    }

    /// The clock reached `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        for (id, peer) in &mut self.peers {
            if peer.pc.poll_timeout().is_some_and(|t| t <= now)
                && let Err(e) = peer.pc.handle_timeout(now)
            {
                log::debug!("[{id}] {e}");
            }
        }
        if self.next_layer_check.is_some_and(|t| t <= now) {
            self.check_layers(now);
            self.next_layer_check =
                (!self.subscribers.is_empty()).then(|| now + self.config.layer_interval);
        }
        self.process(now);
    }

    /// Decides every subscriber's layer again and asks the publisher for the key frames the
    /// switches need.
    fn check_layers(&mut self, now: Instant) {
        let policy = self.config.policy;
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        let layers = publisher.layers(now, policy.window);
        let mut wanted = vec![];
        for (id, s) in &mut self.subscribers {
            let Some(peer) = self.peers.get_mut(id) else {
                continue;
            };
            let estimate = s.video.as_ref().and_then(|leg| {
                let sender = peer.pc.rtp_sender(leg.sender)?;
                let targets = sender.target_bitrates();
                (!targets.is_empty()).then(|| targets.iter().map(|(_, bps)| bps).sum::<f64>())
            });
            if s.layers.update(now, &layers, estimate, &policy) {
                log::info!(
                    "[{id}] target layer {:?} (estimate {:?} bit/s)",
                    s.layers.target(),
                    estimate.map(|e| e.round())
                );
            }
            if let Some(rid) = s.layers.keyframe_wanted(now, &policy)
                && let Some(ssrc) = publisher.rid_ssrc.get(&rid)
            {
                wanted.push(*ssrc);
            }
            if let Some(selector) = &mut s.svc {
                let (sid, tid) = s
                    .manual_svc
                    .or_else(|| svc_target(publisher.vla.as_ref(), estimate, policy.headroom))
                    .unwrap_or((u8::MAX, u8::MAX));
                selector.set_target(sid, tid);
                if selector.switch_pending(&publisher.dd_reader)
                    && let Some(ssrc) = publisher.rid_ssrc.get("")
                {
                    wanted.push(*ssrc);
                }
            }
        }
        for ssrc in wanted {
            self.request_keyframe(now, ssrc);
        }
    }

    /// A PLI to the publisher for the stream `ssrc`, at most one per key frame interval.
    fn request_keyframe(&mut self, now: Instant, ssrc: u32) {
        let interval = self.config.policy.keyframe_interval;
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        if publisher
            .last_pli
            .get(&ssrc)
            .is_some_and(|at| now.saturating_duration_since(*at) < interval)
        {
            return;
        }
        let Some(receiver) = publisher.video.as_ref().map(|m| m.receiver) else {
            return;
        };
        publisher.last_pli.insert(ssrc, now);
        let Some(peer) = self.peers.get_mut(&publisher.id) else {
            return;
        };
        if let Some(mut r) = peer.pc.rtp_receiver(receiver) {
            log::debug!("PLI for ssrc {ssrc}");
            let _ = r.write_rtcp(
                now,
                vec![Box::new(PictureLossIndication {
                    sender_ssrc: 0,
                    media_ssrc: ssrc,
                })],
            );
        }
    }

    /// Reads every session's events and the publisher's media, and forwards.
    fn process(&mut self, now: Instant) {
        let mut closed = vec![];
        let mut keyframes = vec![];
        let publisher_id = self.publisher.as_ref().map(|p| p.id.clone());
        let mut media: Vec<(MediaStreamTrackId, rtp::Packet)> = vec![];
        for (id, peer) in &mut self.peers {
            while let Some(event) = peer.pc.poll_event() {
                match event {
                    RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                        log::info!("[{id}] {state}");
                        if matches!(
                            state,
                            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                        ) {
                            closed.push(id.clone());
                        }
                    }
                    RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                        if let Some(publisher) = self.publisher.as_mut()
                            && publisher.id == *id
                        {
                            let kind = peer
                                .pc
                                .rtp_receiver(init.receiver_id)
                                .map(|r| r.track().kind())
                                .unwrap_or(RtpCodecKind::Unspecified);
                            log::info!("[{id}] {kind} track, rid {:?}", init.rid);
                            publisher
                                .tracks
                                .insert(init.track_id, (init.receiver_id, kind));
                        }
                    }
                    RTCPeerConnectionEvent::OnKeyFrameRequest { .. } => {
                        // A subscriber lost a key frame: ask the publisher for one of the
                        // layer this subscriber gets.
                        if let Some(s) = self.subscribers.get(id)
                            && let Some(current) = s.layers.current()
                        {
                            keyframes.push(current.to_owned());
                        }
                    }
                    _ => {}
                }
            }
            while let Some(read) = peer.pc.poll_read() {
                if Some(id) == publisher_id.as_ref()
                    && let RTCMessage::RtpPacket(track, packet) = read.message
                {
                    media.push((track, packet));
                }
            }
        }
        for (track, packet) in media {
            self.forward(now, &track, packet);
        }
        for rid in keyframes {
            if let Some(ssrc) = self.publisher.as_ref().and_then(|p| p.rid_ssrc.get(&rid)) {
                let ssrc = *ssrc;
                self.request_keyframe(now, ssrc);
            }
        }
        for id in closed {
            self.delete(now, &id);
        }
    }

    /// One packet of the publisher to every subscriber.
    fn forward(&mut self, now: Instant, track: &MediaStreamTrackId, packet: rtp::Packet) {
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        let Some(&(receiver, kind)) = publisher.tracks.get(track) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&publisher.id) else {
            return;
        };
        let ssrc = packet.header.ssrc;
        let (rid, codec, extensions) = {
            let Some(mut r) = peer.pc.rtp_receiver(receiver) else {
                return;
            };
            let rid = r.track().rid(ssrc).cloned().unwrap_or_default();
            let parameters = r.get_parameters();
            let codec = parameters
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| c.payload_type == packet.header.payload_type)
                .map(|c| c.rtp_codec.clone());
            let id_of = |uri: &str| {
                parameters
                    .rtp_parameters
                    .header_extensions
                    .iter()
                    .find(|e| e.uri == uri)
                    .and_then(|e| u8::try_from(e.id).ok())
            };
            (
                rid,
                codec,
                (
                    id_of(VIDEO_LAYERS_ALLOCATION_URI),
                    id_of(DEPENDENCY_DESCRIPTOR_URI),
                ),
            )
        };
        let Some(codec) = codec else {
            return;
        };

        if kind == RtpCodecKind::Audio {
            publisher.audio.get_or_insert(Media { receiver, codec });
            for (id, s) in &mut self.subscribers {
                let (Some(leg), Some(peer)) = (s.audio.as_mut(), self.peers.get_mut(id)) else {
                    continue;
                };
                let mut out = packet.clone();
                if leg.rewriter.source() != Some(ssrc) {
                    leg.rewriter.switch(now, &mut out);
                } else if !leg.rewriter.rewrite(now, &mut out) {
                    continue;
                }
                leg.write(&mut peer.pc, now, out, None);
            }
            return;
        }

        if publisher.video.is_none() {
            (publisher.vla_id, publisher.dd_id) = extensions;
        }
        let mime = codec.mime_type.clone();
        publisher.video.get_or_insert(Media { receiver, codec });
        publisher.rid_ssrc.insert(rid.clone(), ssrc);
        // What the layer costs on the wire, near enough: header and payload (SRTP, UDP and IP
        // add a few dozen bytes more per packet).
        publisher.rates.record(
            now,
            &rid,
            packet.header.marshal_size() + packet.payload.len(),
        );
        if let Some(id) = publisher.vla_id
            && let Some(raw) = packet.header.get_extension(id)
            && let Ok(vla) = VideoLayersAllocation::unmarshal(&mut raw.clone())
        {
            publisher.vla_rid.insert(vla.rtp_stream_index, rid.clone());
            publisher.vla = Some(vla);
        }
        let dd_raw = publisher
            .dd_id
            .filter(|_| rid.is_empty())
            .and_then(|id| packet.header.get_extension(id));
        let descriptor: Option<DependencyDescriptor> = dd_raw
            .as_ref()
            .and_then(|raw| publisher.dd_reader.read(raw).ok().flatten());
        let keyframe = is_keyframe_start(&mime, &packet.payload);

        for (id, s) in &mut self.subscribers {
            let (Some(leg), Some(peer)) = (s.video.as_mut(), self.peers.get_mut(id)) else {
                continue;
            };
            // SVC: the selector sees every descriptor in order and says which frames this
            // subscriber gets; it exists once the subscriber's leg negotiated the descriptor.
            let mut svc_forward = true;
            if let Some(descriptor) = &descriptor {
                if s.svc.is_none() && leg.dd_id.is_some() {
                    s.svc = Some(DecodeTargetSelector::new(u8::MAX, u8::MAX));
                }
                if let Some(selector) = &mut s.svc {
                    svc_forward = selector.forward(descriptor, &publisher.dd_reader);
                }
            }
            let mut out = packet.clone();
            let forwarded = match s.layers.on_packet(&rid, keyframe) {
                Decision::Switch => {
                    log::info!("[{id}] now forwarding layer {rid:?}");
                    leg.rewriter.switch(now, &mut out);
                    true
                }
                Decision::Forward if svc_forward => leg.rewriter.rewrite(now, &mut out),
                Decision::Forward => {
                    leg.rewriter.skip(&packet);
                    false
                }
                Decision::Drop => false,
            };
            if forwarded {
                leg.write(&mut peer.pc, now, out, dd_raw.clone());
            }
        }
    }
}

/// The (spatial, temporal) layers of an SVC stream (RTP stream 0 of the allocation) that fit
/// `estimate_bps` with `headroom`: the highest whose target bitrate does, else the lowest.
pub fn svc_target(
    vla: Option<&VideoLayersAllocation>,
    estimate_bps: Option<f64>,
    headroom: f64,
) -> Option<(u8, u8)> {
    let vla = vla?;
    let estimate = estimate_bps?;
    let mut candidates: Vec<(u64, u8, u8)> = vla
        .layers_of_stream(0)
        .flat_map(|l| {
            l.target_bitrate_kbps_per_temporal_layer
                .iter()
                .enumerate()
                .map(move |(t, kbps)| (*kbps, l.spatial_id, t as u8))
        })
        .collect();
    candidates.sort();
    let lowest = candidates.first().map(|(_, s, t)| (*s, *t))?;
    Some(
        candidates
            .iter()
            .rev()
            .find(|(kbps, _, _)| *kbps as f64 * 1000.0 <= estimate * headroom)
            .map_or(lowest, |(_, s, t)| (*s, *t)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci::rtp::extension::video_layers_allocation_extension::SpatialLayer;

    #[test]
    fn sdp_attributes_and_key_frames() {
        let sdp = "v=0\r\na=ice-ufrag:abcd\r\na=ice-pwd:efgh\r\n";
        assert_eq!(sdp_attribute(sdp, "ice-ufrag"), Some("abcd"));
        assert_eq!(sdp_attribute(sdp, "ice-pwd"), Some("efgh"));
        assert_eq!(sdp_attribute(sdp, "mid"), None);
        // VP8: S = 1, PID = 0, then the payload header with P = 0 (RFC 7741 section 4.3).
        assert!(is_keyframe_start(
            "video/VP8",
            &Bytes::from_static(&[0x10, 0x00])
        ));
        assert!(!is_keyframe_start(
            "video/VP8",
            &Bytes::from_static(&[0x10, 0x01])
        ));
        assert!(!is_keyframe_start(
            "video/VP8",
            &Bytes::from_static(&[0x00, 0x00])
        ));
        assert!(!is_keyframe_start(
            "audio/opus",
            &Bytes::from_static(&[0x10, 0x00])
        ));
    }

    #[test]
    fn the_svc_target_is_the_highest_layer_that_fits() {
        let layer = |sid: u8, kbps: &[u64]| SpatialLayer {
            rtp_stream_index: 0,
            spatial_id: sid,
            target_bitrate_kbps_per_temporal_layer: kbps.to_vec(),
            ..Default::default()
        };
        let vla = VideoLayersAllocation {
            rtp_stream_index: 0,
            resolution_and_frame_rate_is_valid: false,
            active_spatial_layers: vec![layer(0, &[50, 80, 100]), layer(1, &[200, 300, 400])],
        };
        assert_eq!(svc_target(Some(&vla), Some(1_000_000.0), 0.9), Some((1, 2)));
        assert_eq!(svc_target(Some(&vla), Some(340_000.0), 0.9), Some((1, 1)));
        assert_eq!(svc_target(Some(&vla), Some(120_000.0), 0.9), Some((0, 2)));
        assert_eq!(svc_target(Some(&vla), Some(10_000.0), 0.9), Some((0, 0)));
        assert_eq!(svc_target(None, Some(1.0), 0.9), None);
        assert_eq!(svc_target(Some(&vla), None, 0.9), None);
    }
}
