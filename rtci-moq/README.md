# `rtci-moq`

Pure-Rust, sans-I/O **IETF Media over QUIC Transport (`draft-ietf-moq-transport`)** companion crate for [`rtci`](https://github.com/Brainwires/rtci).

`rtci-moq` provides the wire codec, bounded GOP-aware object cache, pub/sub fan-out relay engine, and WebRTC RTP <-> MoQ Object bridge with **zero async runtime lock-in**, **zero ambient clock reads**, and `#![forbid(unsafe_code)]`.

## Architecture

```text
  WebRTC / WHIP RTP Ingress                        QUIC / WebTransport Peers
  (rtci::rtp::packet::Packet)                      (Control & Subgroup Streams)
             │                                                  │
             ▼                                                  ▼
   ┌───────────────────┐                            ┌──────────────────────┐
   │ RtpToMoqPacketizer│  keyframe -> new group_id  │   wire::ControlMessage│
   │  (src/bridge.rs)  ├──────────┐                 │   wire::MoqObject    │
   └───────────────────┘          │                 │   varint (RFC 9000)  │
                                  ▼                 └──────────┬───────────┘
                         ┌────────────────────────────┐        │
                         │         MoqRelay           │◄───────┘
                         │  • Setup / Version Neg.    │
                         │  • Namespace Prefix Router │
                         │  • Per-Track GroupCache    │◄── keyframe-aligned catch-up
                         │  • Priority + GroupOrder   │    & FETCH range queries
                         │  • Whole-Group Drop on Q   │
                         └─────────────┬──────────────┘
                                       │
                    ┌──────────────────┴──────────────────┐
                    ▼                                     ▼
        QUIC Subgroup / Datagram               MoqToRtpDepacketizer
        (native MoQ subscribers)               (WebRTC / WHEP egress)
```

## Modules

| Module | Purpose |
|---|---|
| `varint` | RFC 9000 §16 1/2/4/8-byte QUIC variable-length integer encoder/decoder with typed errors. |
| `error` | `#[non_exhaustive]` typed `MoqError` enum covering framing, session, routing, and bridge errors. |
| `wire` | `ControlMessage` (`ClientSetup`, `ServerSetup`, `Announce*`, `Unannounce`, `Subscribe*`, `Unsubscribe`, `SubscribeDone`, `Fetch`, `GoAway`, `MaxSubscribeId`) + `SubgroupHeader`, `ObjectHeader`, `ObjectStatus`, `MoqObject`, `GroupOrder`, `FilterType`. |
| `cache` | Bounded GOP/group-aware ring cache (`GroupCache`) with keyframe-aligned late-joiner catch-up and whole-group eviction. |
| `relay` | Sans-I/O `MoqRelay` and `MoqSession` pub/sub fan-out engine with priority scheduling, backpressure group-drop, and `RelayStats`. |
| `bridge` | Lossless WebRTC RTP <-> MoQ Object bridge (`RtpToMoqPacketizer` / `MoqToRtpDepacketizer`) with automatic VP8/H.264 keyframe detection and Opus periodic group rotation. |

## Quick Start

```rust
use bytes::Bytes;
use rtci_moq::{
    Announce, BridgeCodec, ClientSetup, ControlMessage, FilterType, FullTrackName, MoqRelay,
    MoqToRtpDepacketizer, RelayConfig, Role, RtpBridgeConfig, RtpToMoqPacketizer, SessionId,
    SetupVersion, Subscribe, TrackNamespace,
};
use rtp::header::Header;
use rtp::packet::Packet;

let mut relay = MoqRelay::new(RelayConfig::new()).unwrap();
let pub_id = SessionId(1);
let sub_id = SessionId(2);

for (id, role) in [(pub_id, Role::Publisher), (sub_id, Role::Subscriber)] {
    relay.add_session(id).unwrap();
    relay
        .handle_control(
            id,
            ControlMessage::ClientSetup(ClientSetup::new(vec![SetupVersion::DRAFT_11], role)),
        )
        .unwrap();
}

let ns = TrackNamespace::from_parts(["live", "whip-room"]).unwrap();
let track = FullTrackName::new(ns.clone(), b"video");
relay
    .handle_control(pub_id, ControlMessage::Announce(Announce::new(ns)))
    .unwrap();
relay
    .handle_control(
        sub_id,
        ControlMessage::Subscribe(Subscribe::new(0, 7, track.clone()).with_filter(FilterType::LatestGroup)),
    )
    .unwrap();

// Bridge an incoming WebRTC VP8 keyframe RTP packet into MoQ and fan it out.
let mut packer = RtpToMoqPacketizer::new(RtpBridgeConfig::new(1));
let rtp_in = Packet {
    header: Header {
        marker: true,
        payload_type: 96,
        sequence_number: 1,
        timestamp: 90_000,
        ssrc: 0x1234_5678,
        ..Header::default()
    },
    payload: Bytes::from_static(&[0x10, 0x00, 0xDE, 0xAD]),
};
for obj in packer.push_rtp_auto(&rtp_in, BridgeCodec::Vp8).unwrap() {
    relay.publish_object(pub_id, &track, obj).unwrap();
}

// Subscriber edge reconstructs RTP packets ready for a downstream WebRTC PeerConnection.
let delivered = relay.poll_outbound_object(sub_id).unwrap();
let mut depacker = MoqToRtpDepacketizer::new().with_ssrc(0xCAFE_BABE);
let rtp_out = depacker.push_moq_object(&delivered).unwrap();
assert_eq!(rtp_out[0].header.ssrc, 0xCAFE_BABE);
```

## License

Dual-licensed under `MIT OR Apache-2.0`, matching the `rtci` workspace.
