//! Zero-SDP cross-node SFU cascading over [`RTCPeerConnection::direct_api`].
//!
//! Two SFU nodes connect directly over an encrypted DTLS/SRTP/SCTP trunk without exchanging
//! SDP offers or answers: ICE credentials + DTLS fingerprints + stream SSRCs are declared
//! directly via `DirectApi`, RTP packets forward with minimal overhead, and a reliable SCTP
//! control channel carries track announcements and PLI forwarding across nodes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use crate::error::SfuError;
use bytes::BytesMut;
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::RTCPeerConnection;
use rtci::peer_connection::direct::{DirectReceiveStream, DirectSendStream, RTCSctpCapabilities};
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsFingerprint, RTCDtlsParameters, RTCDtlsRole,
    RTCIceCandidate, RTCIceParameters, RTCIceRole,
};
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::{RTCRtpCodecParameters, RtpCodecKind};
use rtci::rtp_transceiver::{RTCRtpReceiverId, RTCRtpSenderId};
use rtci::sansio::Protocol as _;
type Result<T> = std::result::Result<T, SfuError>;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};

/// Label of the SCTP control channel carried on a [`CascadeLink`].
pub const CASCADE_CONTROL_LABEL: &str = "rtci-sfu-cascade-ctrl";

/// Out-of-band handshake parameters exchanged over a cluster control plane to establish a
/// zero-SDP [`CascadeLink`] between two SFU nodes.
#[derive(Debug, Clone)]
pub struct CascadeEndpointInfo {
    /// Node's local ICE username fragment & password.
    pub ice: RTCIceParameters,
    /// Node's local DTLS certificate fingerprints.
    pub fingerprints: Vec<RTCDtlsFingerprint>,
    /// Node's reachable UDP socket address.
    pub addr: SocketAddr,
}

impl CascadeEndpointInfo {
    /// Reads the local ICE credentials and DTLS fingerprints from `pc` and pairs them with
    /// `addr`.
    ///
    /// # Errors
    ///
    /// Fails if `pc` is closed or certificate fingerprinting fails.
    pub fn from_peer_connection(pc: &mut RTCPeerConnection, addr: SocketAddr) -> Result<Self> {
        let api = pc.direct_api();
        let (username_fragment, password) = api.local_ice_credentials()?;
        let fingerprints = api.local_dtls_fingerprints()?;
        Ok(Self {
            ice: RTCIceParameters {
                username_fragment,
                password,
                ice_lite: false,
            },
            fingerprints,
            addr,
        })
    }
}

/// Control messages exchanged over the encrypted SCTP control channel between SFU nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CascadeControl {
    /// Announces a cascaded track published on the remote node.
    TrackAnnounce {
        /// Logical track ID.
        track_id: String,
        /// SSRC carrying this track on the cascade trunk.
        ssrc: u32,
        /// RTP payload type.
        payload_type: u8,
        /// Media kind (`"video"` or `"audio"`).
        kind: String,
    },
    /// Withdraws a previously announced cascaded track.
    TrackRemove {
        /// Logical track ID.
        track_id: String,
    },
    /// Requests a keyframe for `ssrc` from the upstream SFU node.
    RequestKeyframe {
        /// Target stream SSRC.
        ssrc: u32,
    },
}

impl CascadeControl {
    /// Encodes a control message into compact UTF-8 line format (no serde overhead).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        let s = match self {
            Self::TrackAnnounce {
                track_id,
                ssrc,
                payload_type,
                kind,
            } => format!("ANN\t{track_id}\t{ssrc}\t{payload_type}\t{kind}"),
            Self::TrackRemove { track_id } => format!("REM\t{track_id}"),
            Self::RequestKeyframe { ssrc } => format!("PLI\t{ssrc}"),
        };
        BytesMut::from(s.as_bytes())
    }

    /// Decodes a control message previously encoded by [`Self::encode`].
    #[must_use]
    pub fn decode(data: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(data).ok()?;
        let mut parts = text.split('\t');
        match parts.next()? {
            "ANN" => Some(Self::TrackAnnounce {
                track_id: parts.next()?.to_owned(),
                ssrc: parts.next()?.parse().ok()?,
                payload_type: parts.next()?.parse().ok()?,
                kind: parts.next()?.to_owned(),
            }),
            "REM" => Some(Self::TrackRemove {
                track_id: parts.next()?.to_owned(),
            }),
            "PLI" => Some(Self::RequestKeyframe {
                ssrc: parts.next()?.parse().ok()?,
            }),
            _ => None,
        }
    }
}

/// Events surfaced by [`CascadeLink::poll_event`].
#[derive(Debug)]
#[non_exhaustive]
pub enum CascadeEvent {
    /// Cascade DTLS/ICE/SCTP trunk is connected and ready to forward media.
    Connected,
    /// Control channel opened.
    ControlOpen,
    /// Received an RTP packet on a cascaded receive stream.
    Rtp {
        /// SSRC of the cascaded stream.
        ssrc: u32,
        /// RTP packet.
        packet: rtp::Packet,
    },
    /// Received a control message from the peer SFU node.
    Control(CascadeControl),
    /// Received an RTCP PLI for an outbound cascaded SSRC.
    Pli {
        /// Media SSRC for which a keyframe was requested.
        media_ssrc: u32,
    },
    /// Cascade connection failed or closed.
    Closed,
}

/// A sans-I/O encrypted SFU-to-SFU cascade link built directly on `RTCPeerConnection::direct_api()`.
pub struct CascadeLink {
    pc: RTCPeerConnection,
    local_addr: SocketAddr,
    control_dc: Option<RTCDataChannelId>,
    senders: HashMap<u32, RTCRtpSenderId>,
    receivers: HashMap<u32, RTCRtpReceiverId>,
    events: Vec<CascadeEvent>,
}

impl CascadeLink {
    /// Initializes a zero-SDP cascade link from an already-constructed `RTCPeerConnection`,
    /// configuring ICE, DTLS, SCTP, and local/remote host candidates via `DirectApi`.
    ///
    /// Exactly one side must pass `controlling = true` (which opens the SCTP control channel
    /// and runs ICE Controlling + DTLS Server while the other runs ICE Controlled + DTLS
    /// Client via `RTCDtlsRole::Auto`).
    ///
    /// # Errors
    ///
    /// Fails if `DirectApi` rejects the credentials, fingerprint, or candidates.
    pub fn connect(
        mut pc: RTCPeerConnection,
        now: Instant,
        local: &CascadeEndpointInfo,
        remote: &CascadeEndpointInfo,
        controlling: bool,
    ) -> Result<Self> {
        let local_cand = RTCIceCandidate::from(
            &CandidateHostConfig {
                base_config: CandidateConfig {
                    network: "udp".to_owned(),
                    address: local.addr.ip().to_string(),
                    port: local.addr.port(),
                    component: 1,
                    ..Default::default()
                },
                ..Default::default()
            }
            .new_candidate_host()
            .map_err(rtci::Error::from)?,
        )
        .to_json()?;
        let remote_cand = RTCIceCandidate::from(
            &CandidateHostConfig {
                base_config: CandidateConfig {
                    network: "udp".to_owned(),
                    address: remote.addr.ip().to_string(),
                    port: remote.addr.port(),
                    component: 1,
                    ..Default::default()
                },
                ..Default::default()
            }
            .new_candidate_host()
            .map_err(rtci::Error::from)?,
        )
        .to_json()?;

        let ice_role = if controlling {
            RTCIceRole::Controlling
        } else {
            RTCIceRole::Controlled
        };
        let remote_dtls = RTCDtlsParameters {
            role: RTCDtlsRole::Auto,
            fingerprints: remote.fingerprints.clone(),
        };

        {
            let mut api = pc.direct_api();
            api.add_local_candidate(local_cand)?;
            api.add_remote_candidate(remote_cand)?;
            api.end_of_remote_candidates()?;
            api.start_transport(now, ice_role, remote.ice.clone(), remote_dtls, true)?;
            api.enable_sctp(now, RTCSctpCapabilities::default(), 5000, 5000)?;
        }

        let control_dc = if controlling {
            Some(pc.create_data_channel(CASCADE_CONTROL_LABEL, None)?.id())
        } else {
            None
        };

        Ok(Self {
            pc,
            local_addr: local.addr,
            control_dc,
            senders: HashMap::new(),
            receivers: HashMap::new(),
            events: Vec::new(),
        })
    }

    /// Declares an outbound cascaded RTP stream on this link without SDP renegotiation.
    ///
    /// # Errors
    ///
    /// Fails if `DirectApi::declare_send_stream` rejects the stream parameters.
    pub fn declare_send_track(
        &mut self,
        now: Instant,
        mid: impl Into<String>,
        ssrc: u32,
        codec: RTCRtpCodecParameters,
        kind: RtpCodecKind,
    ) -> Result<RTCRtpSenderId> {
        let stream = DirectSendStream {
            mid: Some(mid.into()),
            kind,
            ssrc,
            rtx_ssrc: None,
            fec_ssrc: None,
            rid: None,
            codec,
            rtx_payload_type: None,
            header_extensions: Vec::new(),
            rtcp_reduced_size: true,
        };
        let (_, id) = self.pc.direct_api().declare_send_stream(now, stream)?;
        self.senders.insert(ssrc, id);
        Ok(id)
    }

    /// Declares an inbound cascaded RTP stream on this link without SDP renegotiation.
    ///
    /// # Errors
    ///
    /// Fails if `DirectApi::declare_receive_stream` rejects the stream parameters.
    pub fn declare_receive_track(
        &mut self,
        now: Instant,
        mid: impl Into<String>,
        ssrc: u32,
        codec: RTCRtpCodecParameters,
        kind: RtpCodecKind,
    ) -> Result<RTCRtpReceiverId> {
        let stream = DirectReceiveStream {
            mid: Some(mid.into()),
            kind,
            ssrc,
            rtx_ssrc: None,
            rid: None,
            codec,
            rtx_payload_type: None,
            header_extensions: Vec::new(),
            track_id: Some(format!("cascade-rx-{ssrc}").into()),
        };
        let (_, id) = self.pc.direct_api().declare_receive_stream(now, stream)?;
        self.receivers.insert(ssrc, id);
        Ok(id)
    }

    /// Sends an RTP packet over the previously declared outbound stream `ssrc`.
    ///
    /// # Errors
    ///
    /// Fails if `ssrc` was not declared or `write_rtp` fails.
    pub fn send_rtp(&mut self, now: Instant, ssrc: u32, mut packet: rtp::Packet) -> Result<()> {
        let sender_id = *self
            .senders
            .get(&ssrc)
            .ok_or(SfuError::UnknownCascadeSendSsrc(ssrc))?;
        packet.header.ssrc = ssrc;
        let mut sender = self
            .pc
            .rtp_sender(sender_id)
            .ok_or(SfuError::CascadeSenderMissing)?;
        Ok(sender.write_rtp(now, packet)?)
    }

    /// Sends an RTCP PLI for an inbound cascaded stream `media_ssrc`.
    ///
    /// # Errors
    ///
    /// Fails if `media_ssrc` was not declared or writing RTCP fails.
    pub fn send_pli(&mut self, now: Instant, media_ssrc: u32) -> Result<()> {
        let receiver_id = *self
            .receivers
            .get(&media_ssrc)
            .ok_or(SfuError::UnknownCascadeReceiveSsrc(media_ssrc))?;
        let mut receiver = self
            .pc
            .rtp_receiver(receiver_id)
            .ok_or(SfuError::CascadeReceiverMissing)?;
        Ok(receiver.write_rtcp(
            now,
            vec![Box::new(PictureLossIndication {
                sender_ssrc: 0,
                media_ssrc,
            })],
        )?)
    }

    /// Sends a [`CascadeControl`] message over the SCTP control channel.
    ///
    /// # Errors
    ///
    /// Fails if the control DataChannel is not open yet or SCTP send fails.
    pub fn send_control(&mut self, now: Instant, msg: &CascadeControl) -> Result<()> {
        let dc_id = self
            .control_dc
            .ok_or(SfuError::CascadeControlChannelNotOpen)?;
        let mut dc = self
            .pc
            .data_channel(dc_id)
            .ok_or(SfuError::CascadeControlChannelClosed)?;
        Ok(dc.send(now, msg.encode())?)
    }

    /// Feeds an inbound UDP datagram into the cascade link and drains resulting events.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let _ = self.pc.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
                local_addr: self.local_addr,
                peer_addr: from,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(data),
        });
        self.drain_engine();
    }

    /// Drives the link's timers at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        let _ = self.pc.handle_timeout(now);
        self.drain_engine();
    }

    /// Returns the next timer deadline, if any.
    #[must_use]
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        self.pc.poll_timeout()
    }

    /// Returns the next outbound UDP datagram `(destination, bytes)`, if any.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, BytesMut)> {
        self.pc
            .poll_write()
            .map(|d| (d.transport.peer_addr, d.message))
    }

    /// Returns the next [`CascadeEvent`], if any.
    pub fn poll_event(&mut self) -> Option<CascadeEvent> {
        if self.events.is_empty() {
            None
        } else {
            Some(self.events.remove(0))
        }
    }

    /// Borrows the underlying [`RTCPeerConnection`].
    #[must_use]
    pub fn pc(&self) -> &RTCPeerConnection {
        &self.pc
    }

    fn drain_engine(&mut self) {
        while let Some(ev) = self.pc.poll_event() {
            match ev {
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected,
                ) => self.events.push(CascadeEvent::Connected),
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed,
                ) => self.events.push(CascadeEvent::Closed),
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    self.control_dc = Some(id);
                    self.events.push(CascadeEvent::ControlOpen);
                }
                _ => {}
            }
        }
        while let Some(msg) = self.pc.poll_read() {
            match msg.message {
                RTCMessage::RtpPacket(_, pkt) => {
                    let ssrc = pkt.header.ssrc;
                    self.events.push(CascadeEvent::Rtp { ssrc, packet: pkt });
                }
                RTCMessage::RtcpPacket(_, pkts) => {
                    for p in pkts {
                        if let Some(pli) = p.as_any().downcast_ref::<PictureLossIndication>() {
                            self.events.push(CascadeEvent::Pli {
                                media_ssrc: pli.media_ssrc,
                            });
                        }
                    }
                }
                RTCMessage::DataChannelMessage(_, dc_msg) => {
                    if let Some(ctrl) = CascadeControl::decode(&dc_msg.data) {
                        self.events.push(CascadeEvent::Control(ctrl));
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rtci::interceptor::Registry;
    use rtci::peer_connection::RTCPeerConnectionBuilder;
    use rtci::peer_connection::configuration::RTCConfigurationBuilder;
    use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
    use rtci::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
    use rtci::rtp_transceiver::rtp_sender::{RTCPFeedback, RTCRtpCodec};
    use std::time::Duration;

    fn make_node(addr: SocketAddr, now: Instant) -> (RTCPeerConnection, CascadeEndpointInfo) {
        let mut me = MediaEngine::default();
        me.register_default_codecs().unwrap();
        let mut reg = Registry::new();
        reg = register_default_interceptors(reg, &mut me).unwrap();
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_media_engine(me)
            .with_interceptor_registry(reg)
            .build(now)
            .unwrap();
        let info = CascadeEndpointInfo::from_peer_connection(&mut pc, addr).unwrap();
        (pc, info)
    }

    fn pump(
        a: &mut CascadeLink,
        b: &mut CascadeLink,
        a_addr: SocketAddr,
        b_addr: SocketAddr,
        now: Instant,
    ) {
        for _ in 0..8 {
            let mut moved = false;
            while let Some((_, data)) = a.poll_transmit() {
                b.handle_datagram(now, a_addr, &data);
                moved = true;
            }
            while let Some((_, data)) = b.poll_transmit() {
                a.handle_datagram(now, b_addr, &data);
                moved = true;
            }
            if !moved {
                break;
            }
        }
    }

    #[test]
    fn direct_api_cascade_forwards_rtp_control_and_pli_without_sdp() {
        let mut now = Instant::now();
        let addr_a: SocketAddr = "192.0.2.1:7000".parse().unwrap();
        let addr_b: SocketAddr = "192.0.2.2:7000".parse().unwrap();
        let (pc_a, info_a) = make_node(addr_a, now);
        let (pc_b, info_b) = make_node(addr_b, now);

        let mut link_a = CascadeLink::connect(pc_a, now, &info_a, &info_b, true).unwrap();
        let mut link_b = CascadeLink::connect(pc_b, now, &info_b, &info_a, false).unwrap();

        let vp8 = RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_VP8.to_owned(),
                clock_rate: 90_000,
                channels: 0,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: vec![RTCPFeedback {
                    typ: "nack".to_owned(),
                    parameter: "pli".to_owned(),
                }],
            },
            payload_type: 96,
        };
        link_a
            .declare_send_track(now, "0", 0xCAFE_0001, vp8.clone(), RtpCodecKind::Video)
            .unwrap();
        link_b
            .declare_receive_track(now, "0", 0xCAFE_0001, vp8, RtpCodecKind::Video)
            .unwrap();

        let mut ctrl_open_a = false;
        let mut ctrl_open_b = false;
        for _ in 0..200 {
            pump(&mut link_a, &mut link_b, addr_a, addr_b, now);
            while let Some(ev) = link_a.poll_event() {
                if matches!(ev, CascadeEvent::ControlOpen) {
                    ctrl_open_a = true;
                }
            }
            while let Some(ev) = link_b.poll_event() {
                if matches!(ev, CascadeEvent::ControlOpen) {
                    ctrl_open_b = true;
                }
            }
            if ctrl_open_a && ctrl_open_b {
                break;
            }
            now += Duration::from_millis(10);
            link_a.handle_timeout(now);
            link_b.handle_timeout(now);
        }
        assert!(
            ctrl_open_a && ctrl_open_b,
            "cascade trunk & control DC opened"
        );

        let announce = CascadeControl::TrackAnnounce {
            track_id: "cam-1".into(),
            ssrc: 0xCAFE_0001,
            payload_type: 96,
            kind: "video".into(),
        };
        link_a.send_control(now, &announce).unwrap();
        link_a
            .send_rtp(
                now,
                0xCAFE_0001,
                rtp::Packet {
                    header: rtp::header::Header {
                        version: 2,
                        payload_type: 96,
                        sequence_number: 42,
                        timestamp: 90_000,
                        ssrc: 0xCAFE_0001,
                        marker: true,
                        ..Default::default()
                    },
                    payload: Bytes::from_static(&[0x10, 0x00, 0xAA, 0xBB]),
                },
            )
            .unwrap();
        link_b.send_pli(now, 0xCAFE_0001).unwrap();

        let mut got_ctrl = None;
        let mut got_rtp = false;
        let mut got_pli = false;
        for _ in 0..20 {
            pump(&mut link_a, &mut link_b, addr_a, addr_b, now);
            while let Some(ev) = link_b.poll_event() {
                match ev {
                    CascadeEvent::Control(c) => got_ctrl = Some(c),
                    CascadeEvent::Rtp { ssrc, packet } => {
                        assert_eq!(ssrc, 0xCAFE_0001);
                        assert_eq!(packet.header.sequence_number, 42);
                        got_rtp = true;
                    }
                    _ => {}
                }
            }
            while let Some(ev) = link_a.poll_event() {
                if matches!(
                    ev,
                    CascadeEvent::Pli {
                        media_ssrc: 0xCAFE_0001
                    }
                ) {
                    got_pli = true;
                }
            }
            if got_ctrl.is_some() && got_rtp && got_pli {
                break;
            }
            now += Duration::from_millis(5);
            link_a.handle_timeout(now);
            link_b.handle_timeout(now);
        }

        assert_eq!(got_ctrl, Some(announce));
        assert!(got_rtp, "Node B received cascaded RTP packet");
        assert!(got_pli, "Node A received PLI over cascade trunk");
    }
}
