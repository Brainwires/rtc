//! RFC 7941 sections 4.2.3 and 4.2.4 at the interceptor handler: the peer's reports, read by the
//! handler, acknowledge the streams they name in the send policy that `RTCRtpSender::write_rtp`
//! applies; a report on one SSRC acknowledges no other.

use super::*;
use interceptor::StreamInfo;
use rtcp::reception_report::ReceptionReport;
use sansio::Protocol;
use shared::TransportContext;

const MID_ID: u8 = 4;
const MEDIA_SSRC: u32 = 0x5151_0001;
const RTX_SSRC: u32 = 0x5151_0002;

/// Hands out on `poll_write` whatever it was given on `handle_write`; reads go nowhere.
#[derive(Default)]
struct QueueChain {
    writes: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for QueueChain {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = interceptor::Error;
    type Time = Instant;

    fn handle_read(&mut self, _: TaggedPacket) -> interceptor::Result<()> {
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        None
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> interceptor::Result<()> {
        self.writes.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        self.writes.pop_front()
    }
    fn handle_event(&mut self, _: ()) -> interceptor::Result<()> {
        Ok(())
    }
    fn poll_event(&mut self) -> Option<()> {
        None
    }
    fn handle_timeout(&mut self, _: Instant) -> interceptor::Result<()> {
        Ok(())
    }
    fn poll_timeout(&mut self) -> Option<Instant> {
        None
    }
    fn close(&mut self) -> interceptor::Result<()> {
        Ok(())
    }
}

impl Interceptor for QueueChain {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}

fn header_with_mid(ssrc: u32, sequence_number: u16) -> rtp::Header {
    let mut header = rtp::Header {
        version: 2,
        payload_type: 96,
        ssrc,
        sequence_number,
        ..Default::default()
    };
    header
        .set_extension(MID_ID, bytes::Bytes::from_static(b"0"))
        .unwrap();
    header
}

fn receiver_report(ssrc: u32, last_sequence_number: u32) -> Packet {
    Packet::Rtcp(vec![Box::new(ReceiverReport {
        ssrc: 0x0909_0909,
        reports: vec![ReceptionReport {
            ssrc,
            last_sequence_number,
            ..Default::default()
        }],
        ..Default::default()
    })])
}

const IDS: super::super::sdes_send_policy::SdesExtensionIds =
    super::super::sdes_send_policy::SdesExtensionIds {
        mid: MID_ID,
        rid: 0,
        rrid: 0,
    };

/// A connection's interceptor handler, with the send policy `write_rtp` uses in its context.
struct Rig {
    ctx: InterceptorHandlerContext,
    chain: QueueChain,
    transceivers: Vec<RTCRtpTransceiverInternal>,
    media_engine: MediaEngine,
    stats: RTCStatsAccumulator,
}

impl Rig {
    fn new() -> Self {
        Self {
            ctx: InterceptorHandlerContext {
                is_dtls_handshake_complete: true,
                ..Default::default()
            },
            chain: QueueChain::default(),
            transceivers: vec![],
            media_engine: MediaEngine::default(),
            stats: RTCStatsAccumulator::default(),
        }
    }

    /// Whether the policy leaves the MID on the stream's next packet.
    fn send_keeps_mid(&mut self, ssrc: u32, sequence_number: u16) -> bool {
        let mut header = header_with_mid(ssrc, sequence_number);
        self.ctx.sdes_send_policy.on_send(&mut header, IDS);
        header.get_extension(MID_ID).is_some()
    }

    /// RTCP the peer sent, read through the handler.
    fn receive(&mut self, packet: Packet) {
        let mut handler = InterceptorHandler::new(
            &mut self.ctx,
            &mut self.transceivers,
            &self.media_engine,
            &mut self.chain,
            &mut self.stats,
            None,
        );
        handler
            .handle_read(TaggedRTCMessageInternal {
                now: Instant::now(),
                transport: TransportContext::default(),
                message: RTCMessageInternal::Rtp(RTPMessage::Packet(packet)),
            })
            .unwrap();
    }
}

#[test]
fn a_report_the_handler_reads_acknowledges_the_stream_it_names() {
    let mut rig = Rig::new();
    for sequence_number in 1..=5 {
        assert!(rig.send_keeps_mid(MEDIA_SSRC, sequence_number));
    }
    assert!(rig.send_keeps_mid(RTX_SSRC, 700));

    rig.receive(receiver_report(MEDIA_SSRC, 3));
    assert!(!rig.send_keeps_mid(MEDIA_SSRC, 6), "acknowledged");
    assert!(
        rig.send_keeps_mid(RTX_SSRC, 701),
        "a report on another SSRC acknowledges nothing"
    );
}
