# rtci-record

Server-side A/V synchronized WebM/Matroska and fragmented MP4 (fMP4 / CMAF) muxed recorder
with keyframe-aligned segmentation for WebRTC (`#![forbid(unsafe_code)]`, sans-I/O core).

## Features

- **A/V RTP Timeline Synchronization (`sync`)**:
  - `RtpClock` unwraps independent 32-bit RTP clocks (90 kHz video, 48 kHz Opus audio)
    across `u32::MAX -> 0` boundaries into monotonic 64-bit millisecond/nanosecond timelines.
  - `TimelineSync` anchors late-joining audio or video tracks cleanly without negative
    timestamps or backward jumps.
- **Pure-Rust EBML & WebM / Matroska Muxer (`ebml`, `webm`)**:
  - Full RFC 8794 VINT encoder/decoder (element IDs, minimal and fixed-width patchable
    sizes, streaming unknown-size markers).
  - `WebmMuxer<W: Write>` supporting VP8 (`V_VP8`), VP9 (`V_VP9`), AV1 (`V_AV1`), H.264
    (`V_MPEG4/ISO/AVC`), H.265 (`V_MPEGH/ISO/HEVC`), and Opus (`A_OPUS` with standard
    RFC 7845 19-byte `OpusHead` `CodecPrivate`).
  - Automatic `Cluster` rotation on video keyframes and whenever relative `SimpleBlock`
    timestamps approach `i16::MAX` (~32.7 s).
- **Fragmented MP4 / CMAF Muxer (`fmp4`)**:
  - `Fmp4Muxer` emitting `ftyp` + `moov` initialization segments (`avc1`/`avcC`,
    `hvc1`/`hvcC`, `av01`/`av1C`, `vp09`/`vpcC`, `Opus`/`dOps`, `mvex`/`trex`) and
    per-GOP `moof` (`mfhd`, `traf`/`tfhd`/`tfdt`/`trun`) + `mdat` fragments with exact
    `default-base-is-moof` byte offsets.
- **Keyframe-Aligned Segmenting Recorder (`recorder`)**:
  - `Recorder` emits self-contained in-memory `RecordedSegment` buffers ready for local
    disk (`FileSegmentSink`) or object-store (S3/GCS) upload without splitting mid-GOP.

## License

MIT or Apache-2.0.
