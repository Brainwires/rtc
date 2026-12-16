# rtci-ingest

Pure-Rust, zero-`unsafe`, sans-I/O media ingest protocols for [`rtci`](https://github.com/Brainwires/rtci).

`rtci-ingest` bridges legacy and broadcast ingest protocols directly into WebRTC `rtp::packet::Packet`s without transcoding:

- **RTSP 1.0 Client (`rtsp`, RFC 2326)**: Sans-I/O `OPTIONS -> DESCRIBE -> SETUP (TCP interleaved) -> PLAY -> TEARDOWN` state machine, Basic authentication, SDP track discovery, and RFC 2326 §10.12 `$` interleaved RTP/RTCP framing with arbitrary TCP segmentation reassembly.
- **RTMP 1.0 Ingest Server (`rtmp`)**: Complete C0/C1/C2 <-> S0/S1/S2 handshake, RTMP chunk stream demuxer (1/2/3-byte CSID, FMT 0/1/2/3, extended timestamps, `SetChunkSize`), AMF0 command codec (`connect`, `releaseStream`, `FCPublish`, `createStream`, `publish`), FLV video/audio demuxing (AVCC H.264, Enhanced-RTMP FourCC HEVC/AV1/VP9, AAC, Opus).
- **SRT + MPEG-TS Ingest (`srt`, `mpegts`)**: SRT Induction + Conclusion handshake with `SRT_CMD_SID` stream ID extraction, Keepalive/ACK/Shutdown control packets, ordered data packet delivery, and 188-byte MPEG-TS PAT/PMT/PES demuxing with 33-bit 90 kHz PTS/DTS extraction.
- **RFC 6184 H.264 RTP Packetizer (`h264`)**: Converts Annex-B and AVCC NAL units into MTU-bounded WebRTC RTP packets (Single NALU + FU-A fragmentation), caching SPS/PPS parameter sets and injecting them before IDR keyframes.

## Sans-I/O Pattern

Every protocol engine in `rtci-ingest` performs no network I/O of its own:

1. Feed incoming bytes via `feed(&[u8])` (TCP streams) or `feed_datagram(&[u8])` (UDP/SRT).
2. Drain outbound bytes to send via `poll_transmit()`.
3. Drain parsed `IngestEvent` values (`StreamPublished`, `TrackDiscovered`, `RtpPacket`, `Closed`) via `poll_event()`.
