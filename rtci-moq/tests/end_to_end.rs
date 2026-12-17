//! End-to-end integration tests for `rtci-moq`: wire-encoded control flow,
//! WebRTC RTP <-> MoQ bridging, multi-subscriber fan-out, late-joiner catch-up,
//! subgroup stream framing, and deterministic malformed-input fuzzing.

use bytes::Bytes;
use rtci_moq::{
    Announce, BridgeCodec, ClientSetup, ControlMessage, FilterType, FullTrackName,
    GroupCacheConfig, GroupOrder, MoqObject, MoqRelay, MoqToRtpDepacketizer, ObjectStatus,
    RelayConfig, Role, RtpBridgeConfig, RtpToMoqPacketizer, SessionId, SetupVersion, Subscribe,
    TrackNamespace, Unsubscribe, decode_rtp_metadata,
};
use rtp::header::Header;
use rtp::packet::Packet;

fn make_rtp(seq: u16, ts: u32, marker: bool, pt: u8, ssrc: u32, payload: &[u8]) -> Packet {
    Packet {
        header: Header {
            marker,
            payload_type: pt,
            sequence_number: seq,
            timestamp: ts,
            ssrc,
            ..Header::default()
        },
        payload: Bytes::copy_from_slice(payload),
    }
}

#[test]
fn whip_rtp_to_moq_relay_to_whep_rtp_end_to_end() {
    let mut relay = MoqRelay::new(
        RelayConfig::new()
            .with_cache_config(GroupCacheConfig::new().with_max_groups(4))
            .with_subscriber_queue_capacity(64),
    )
    .unwrap();

    let pub_id = SessionId(100);
    let live_sub = SessionId(200);
    let late_sub = SessionId(201);

    for (sid, role) in [
        (pub_id, Role::Publisher),
        (live_sub, Role::Subscriber),
        (late_sub, Role::Subscriber),
    ] {
        relay.add_session(sid).unwrap();
        let wire = ControlMessage::ClientSetup(
            ClientSetup::new(vec![SetupVersion::DRAFT_11, SetupVersion::DRAFT_08], role)
                .with_path("/moq/v1"),
        )
        .to_bytes()
        .unwrap();
        let consumed = relay.handle_control_bytes(sid, &wire).unwrap();
        assert_eq!(consumed, wire.len());
        let resp = relay.poll_outbound_control(sid).unwrap();
        assert!(matches!(resp, ControlMessage::ServerSetup(_)));
    }

    let ns = TrackNamespace::from_parts(["live", "whip", "stage-1"]).unwrap();
    let track = FullTrackName::new(ns.clone(), b"video");

    // Publisher announces via wire bytes.
    let ann_wire = ControlMessage::Announce(Announce::new(ns))
        .to_bytes()
        .unwrap();
    relay.handle_control_bytes(pub_id, &ann_wire).unwrap();
    assert!(matches!(
        relay.poll_outbound_control(pub_id),
        Some(ControlMessage::AnnounceOk(_))
    ));

    // Live subscriber subscribes via wire bytes.
    let sub_wire = ControlMessage::Subscribe(
        Subscribe::new(0, 11, track.clone())
            .with_priority(32)
            .with_group_order(GroupOrder::Ascending)
            .with_filter(FilterType::LatestGroup),
    )
    .to_bytes()
    .unwrap();
    relay.handle_control_bytes(live_sub, &sub_wire).unwrap();
    assert!(matches!(
        relay.poll_outbound_control(live_sub),
        Some(ControlMessage::SubscribeOk(_))
    ));

    // Bridge 2 GOPs of VP8 RTP packets (GOP 0: KF + P, GOP 1: 2-packet KF + P).
    let mut packer = RtpToMoqPacketizer::new(RtpBridgeConfig::new(1).with_publisher_priority(16));
    let ingress_packets = vec![
        // GOP 0 keyframe (VP8: S=1, PID=0 -> 0x10; P=0 -> 0x00)
        make_rtp(1, 90_000, true, 96, 0xABCD, &[0x10, 0x00, 1, 2, 3]),
        // GOP 0 delta (P=1 -> 0x01)
        make_rtp(2, 93_000, true, 96, 0xABCD, &[0x10, 0x01, 4, 5]),
        // GOP 1 fragmented keyframe (2 RTP packets sharing ts=96_000)
        make_rtp(3, 96_000, false, 96, 0xABCD, &[0x10, 0x00, 6, 7]),
        make_rtp(4, 96_000, true, 96, 0xABCD, &[0x00, 8, 9]),
        // GOP 1 delta
        make_rtp(5, 99_000, true, 96, 0xABCD, &[0x10, 0x01, 10, 11]),
    ];

    for pkt in &ingress_packets {
        for obj in packer.push_rtp_auto(pkt, BridgeCodec::Vp8).unwrap() {
            relay.publish_object(pub_id, &track, obj).unwrap();
        }
    }

    // Live subscriber drains all 4 MoQ objects and depacketizes back into all 5 RTP packets.
    let mut live_objs = Vec::new();
    while let Some(obj) = relay.poll_outbound_object(live_sub) {
        assert_eq!(obj.track_alias, 11);
        live_objs.push(obj);
    }
    assert_eq!(live_objs.len(), 4);
    assert_eq!(live_objs[0].location(), (0, 0));
    assert_eq!(live_objs[1].location(), (0, 1));
    assert_eq!(live_objs[2].location(), (1, 0));
    assert_eq!(live_objs[3].location(), (1, 1));

    // Encode GOP 1 as a unidirectional MoQT subgroup stream and decode it back.
    let mut subgroup_wire = Vec::new();
    MoqObject::encode_subgroup_stream(&live_objs[2..], &mut subgroup_wire).unwrap();
    let decoded_gop1 = MoqObject::decode_subgroup_stream(&subgroup_wire).unwrap();
    assert_eq!(decoded_gop1, live_objs[2..]);

    let mut live_depacker = MoqToRtpDepacketizer::new();
    let mut recovered = Vec::new();
    for obj in &live_objs {
        recovered.extend(live_depacker.push_moq_object(obj).unwrap());
    }
    assert_eq!(recovered, ingress_packets);

    // Late joiner joins now with LatestGroup -> receives GOP 1 (keyframe + delta) immediately!
    let late_sub_wire = ControlMessage::Subscribe(
        Subscribe::new(0, 88, track.clone()).with_filter(FilterType::LatestGroup),
    )
    .to_bytes()
    .unwrap();
    relay
        .handle_control_bytes(late_sub, &late_sub_wire)
        .unwrap();
    match relay.poll_outbound_control(late_sub) {
        Some(ControlMessage::SubscribeOk(ok)) => {
            assert_eq!(ok.largest_group_object, Some((1, 1)));
        }
        other => panic!("expected SubscribeOk, got {other:?}"),
    }

    let mut late_depacker = MoqToRtpDepacketizer::new()
        .with_ssrc(0xDEAD_BEEF)
        .with_rewrite_sequence_numbers(1000);
    let mut late_pkts = Vec::new();
    while let Some(obj) = relay.poll_outbound_object(late_sub) {
        assert_eq!(obj.track_alias, 88);
        assert_eq!(obj.group_id, 1);
        let meta = decode_rtp_metadata(&obj.payload).unwrap();
        assert_eq!(meta.is_keyframe, obj.object_id == 0);
        late_pkts.extend(late_depacker.push_moq_object(&obj).unwrap());
    }
    // GOP 1 has 3 RTP packets (2 for fragmented keyframe + 1 for delta).
    assert_eq!(late_pkts.len(), 3);
    assert_eq!(late_pkts[0].header.sequence_number, 1000);
    assert_eq!(late_pkts[1].header.sequence_number, 1001);
    assert_eq!(late_pkts[2].header.sequence_number, 1002);
    assert!(late_pkts.iter().all(|p| p.header.ssrc == 0xDEAD_BEEF));

    // Clean unsubscribe and disconnect.
    relay
        .handle_control(live_sub, ControlMessage::Unsubscribe(Unsubscribe::new(0)))
        .unwrap();
    relay.remove_session(pub_id).unwrap();
    assert!(matches!(
        relay.poll_outbound_control(late_sub),
        Some(ControlMessage::SubscribeDone(_))
    ));
}

#[test]
fn deterministic_malformed_wire_sweep_never_panics() {
    // Deterministic PRNG (xorshift64) feeding malformed inputs into all wire decoders.
    let mut state: u64 = 0x5EED_CAFE_1234_5678;
    let mut next_u8 = || -> u8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    let mut depacker = MoqToRtpDepacketizer::new();
    for len in 0..=64 {
        for _ in 0..8 {
            let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
            let _ = rtci_moq::decode_varint(&buf);
            let _ = ControlMessage::decode(&buf);
            let _ = MoqObject::decode_datagram(&buf);
            let _ = MoqObject::decode_subgroup_stream(&buf);
            let obj = MoqObject::new(1, 0, 0, 0, 0, Bytes::from(buf));
            let _ = depacker.push_moq_object(&obj);
        }
    }

    // Status-only objects produce empty packet list without error.
    let eog = MoqObject::with_status(1, 0, 0, 5, 0, ObjectStatus::EndOfGroup);
    assert!(depacker.push_moq_object(&eog).unwrap().is_empty());
}
