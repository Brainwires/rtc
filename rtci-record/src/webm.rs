//! Spec-compliant WebM / Matroska streaming muxer (`WebmMuxer<W: Write>`).
//!
//! Produces valid EBML/WebM bitstreams containing:
//! - EBML Header (`DocType = "webm"`, `DocTypeVersion = 4`, `DocTypeReadVersion = 2`)
//! - Streaming `Segment` with `Info` (`TimestampScale = 1_000_000` ns = 1 ms,
//!   `MuxingApp = "rtci-record"`, `WritingApp = "rtci-record"`)
//! - `Tracks` entries for VP8 (`V_VP8`), VP9 (`V_VP9`), AV1 (`V_AV1`), H.264
//!   (`V_MPEG4/ISO/AVC`), H.265 (`V_MPEGH/ISO/HEVC`), and Opus (`A_OPUS` with
//!   standard RFC 7845 19-byte `OpusHead` `CodecPrivate`)
//! - Exact-sized `Cluster` elements rotated automatically on video keyframes or whenever
//!   the relative `SimpleBlock` timestamp would exceed `i16::MAX` (`32_767` ms)

use std::io::Write;

use crate::ebml;
use crate::error::{RecordError, Result};
use crate::{AudioCodec, AudioTrackConfig, VideoCodec, VideoTrackConfig};

/// Default timestamp scale: `1_000_000` ns = 1 millisecond per WebM timestamp unit.
pub const WEBM_TIMESTAMP_SCALE_NS: u64 = 1_000_000;

/// Matroska/WebM Opus `SeekPreRoll` required by RFC 7845 / WebM Opus mapping (80 ms).
pub const OPUS_SEEK_PRE_ROLL_NS: u64 = 80_000_000;

/// Default `MuxingApp` and `WritingApp` identifier written to `Segment -> Info`.
pub const DEFAULT_APP_NAME: &str = "rtci-record";

/// EBML / Matroska element IDs used by the WebM muxer.
pub mod ids {
    /// EBML header master element.
    pub const EBML: u32 = 0x1A45_DFA3;
    /// EBML version (uint, `1`).
    pub const EBML_VERSION: u32 = 0x4286;
    /// EBML read version (uint, `1`).
    pub const EBML_READ_VERSION: u32 = 0x42F7;
    /// EBML max ID length (uint, `4`).
    pub const EBML_MAX_ID_LENGTH: u32 = 0x42F2;
    /// EBML max size length (uint, `8`).
    pub const EBML_MAX_SIZE_LENGTH: u32 = 0x42F3;
    /// EBML DocType (ASCII string, `"webm"`).
    pub const DOC_TYPE: u32 = 0x4282;
    /// EBML DocTypeVersion (uint, `4`).
    pub const DOC_TYPE_VERSION: u32 = 0x4287;
    /// EBML DocTypeReadVersion (uint, `2`).
    pub const DOC_TYPE_READ_VERSION: u32 = 0x4285;

    /// Top-level Segment master element.
    pub const SEGMENT: u32 = 0x1853_8067;

    /// Segment Info master element.
    pub const INFO: u32 = 0x1549_A966;
    /// TimestampScale (uint, nanoseconds per tick).
    pub const TIMESTAMP_SCALE: u32 = 0x2A_D7B1;
    /// MuxingApp (UTF-8 string).
    pub const MUXING_APP: u32 = 0x4D80;
    /// WritingApp (UTF-8 string).
    pub const WRITING_APP: u32 = 0x5741;

    /// Tracks master element.
    pub const TRACKS: u32 = 0x1654_AE6B;
    /// TrackEntry master element.
    pub const TRACK_ENTRY: u32 = 0xAE;
    /// TrackNumber (uint, 1-based).
    pub const TRACK_NUMBER: u32 = 0xD7;
    /// TrackUID (uint, non-zero unique identifier).
    pub const TRACK_UID: u32 = 0x73C5;
    /// TrackType (uint: `1` = video, `2` = audio).
    pub const TRACK_TYPE: u32 = 0x83;
    /// FlagLacing (uint: `0` = no lacing).
    pub const FLAG_LACING: u32 = 0x9C;
    /// CodecID (ASCII string).
    pub const CODEC_ID: u32 = 0x86;
    /// CodecPrivate (binary).
    pub const CODEC_PRIVATE: u32 = 0x63A2;
    /// CodecDelay (uint, nanoseconds).
    pub const CODEC_DELAY: u32 = 0x56AA;
    /// SeekPreRoll (uint, nanoseconds).
    pub const SEEK_PRE_ROLL: u32 = 0x56BB;

    /// Video track settings master element.
    pub const VIDEO: u32 = 0xE0;
    /// PixelWidth (uint).
    pub const PIXEL_WIDTH: u32 = 0xB0;
    /// PixelHeight (uint).
    pub const PIXEL_HEIGHT: u32 = 0xBA;

    /// Audio track settings master element.
    pub const AUDIO: u32 = 0xE1;
    /// SamplingFrequency (64-bit IEEE float).
    pub const SAMPLING_FREQUENCY: u32 = 0xB5;
    /// Channels (uint).
    pub const CHANNELS: u32 = 0x9F;

    /// Cluster master element.
    pub const CLUSTER: u32 = 0x1F43_B675;
    /// Cluster Timestamp (uint, in TimestampScale units).
    pub const CLUSTER_TIMESTAMP: u32 = 0xE7;
    /// SimpleBlock (binary).
    pub const SIMPLE_BLOCK: u32 = 0xA3;
}

/// SimpleBlock flag bit indicating a keyframe (random access point).
pub const SIMPLE_BLOCK_FLAG_KEYFRAME: u8 = 0x80;

/// TrackType value for video tracks in Matroska/WebM.
const TRACK_TYPE_VIDEO: u64 = 1;
/// TrackType value for audio tracks in Matroska/WebM.
const TRACK_TYPE_AUDIO: u64 = 2;

/// Returns the Matroska/WebM `CodecID` string for a [`VideoCodec`].
#[must_use]
pub fn video_codec_id(codec: VideoCodec) -> &'static str {
    match codec {
        VideoCodec::Vp8 => "V_VP8",
        VideoCodec::Vp9 => "V_VP9",
        VideoCodec::Av1 => "V_AV1",
        VideoCodec::H264 => "V_MPEG4/ISO/AVC",
        VideoCodec::H265 => "V_MPEGH/ISO/HEVC",
    }
}

/// Returns the Matroska/WebM `CodecID` string for an [`AudioCodec`].
#[must_use]
pub fn audio_codec_id(codec: AudioCodec) -> &'static str {
    match codec {
        AudioCodec::Opus => "A_OPUS",
    }
}

/// Builds the standard RFC 7845 19-byte `OpusHead` identification header used as
/// `CodecPrivate` for `A_OPUS` tracks in WebM/Matroska.
///
/// # Errors
///
/// Returns [`RecordError::InvalidCodecConfig`] if `channels` is `0` or `> 255`,
/// or `sample_rate` is `0`.
pub fn build_opus_head(audio: &AudioTrackConfig) -> Result<[u8; 19]> {
    if audio.channels == 0 || audio.channels > 255 {
        return Err(RecordError::InvalidCodecConfig(
            "Opus channel count must be between 1 and 255",
        ));
    }
    if audio.sample_rate == 0 {
        return Err(RecordError::InvalidCodecConfig(
            "Opus sample rate must be greater than zero",
        ));
    }
    let mut head = [0u8; 19];
    head[0..8].copy_from_slice(b"OpusHead");
    head[8] = 1; // Version = 1 (RFC 7845 Section 5.1)
    head[9] = audio.channels as u8;
    head[10..12].copy_from_slice(&audio.pre_skip.to_le_bytes());
    head[12..16].copy_from_slice(&audio.sample_rate.to_le_bytes());
    head[16..18].copy_from_slice(&audio.output_gain.to_le_bytes());
    head[18] = 0; // Channel Mapping Family = 0 (mono / stereo)
    Ok(head)
}

/// Configuration for [`WebmMuxer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebmConfig {
    /// Optional video track configuration.
    pub video: Option<VideoTrackConfig>,
    /// Optional audio track configuration.
    pub audio: Option<AudioTrackConfig>,
    /// EBML `DocType` string (defaults to `"webm"`).
    pub doc_type: String,
    /// `MuxingApp` string written to `Segment -> Info` (defaults to `"rtci-record"`).
    pub muxing_app: String,
    /// `WritingApp` string written to `Segment -> Info` (defaults to `"rtci-record"`).
    pub writing_app: String,
}

impl WebmConfig {
    /// Creates a new WebM muxer configuration with optional video and audio tracks.
    #[must_use]
    pub fn new(video: Option<VideoTrackConfig>, audio: Option<AudioTrackConfig>) -> Self {
        Self {
            video,
            audio,
            doc_type: "webm".to_owned(),
            muxing_app: DEFAULT_APP_NAME.to_owned(),
            writing_app: DEFAULT_APP_NAME.to_owned(),
        }
    }
}

/// Streaming WebM / Matroska muxer writing to any `std::io::Write` sink.
#[derive(Debug)]
pub struct WebmMuxer<W: Write> {
    writer: W,
    video_track_number: Option<u32>,
    audio_track_number: Option<u32>,
    cluster_start_ms: Option<u64>,
    cluster_blocks: Vec<u8>,
    bytes_written: usize,
    clusters_written: u64,
    finalized: bool,
}

impl<W: Write> WebmMuxer<W> {
    /// Creates a new WebM muxer and immediately emits the EBML Header, streaming
    /// `Segment` header, `Info`, and `Tracks` elements into `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::NoTracksConfigured`] if both `video` and `audio` are `None`,
    /// [`RecordError::InvalidCodecConfig`] if track parameters are invalid, or
    /// [`RecordError::Io`] on write failure.
    pub fn new(mut writer: W, config: WebmConfig) -> Result<Self> {
        if config.video.is_none() && config.audio.is_none() {
            return Err(RecordError::NoTracksConfigured);
        }

        let mut next_track_num = 1u32;
        let video_track_number = config.video.as_ref().map(|_| {
            let n = next_track_num;
            next_track_num += 1;
            n
        });
        let audio_track_number = config.audio.as_ref().map(|_| {
            let n = next_track_num;
            next_track_num += 1;
            n
        });

        let mut header_buf = Vec::with_capacity(256);
        write_ebml_header(&mut header_buf, &config.doc_type)?;
        ebml::write_master_unknown_size(&mut header_buf, ids::SEGMENT)?;
        write_info(&mut header_buf, &config.muxing_app, &config.writing_app)?;
        write_tracks(
            &mut header_buf,
            config.video.as_ref().zip(video_track_number),
            config.audio.as_ref().zip(audio_track_number),
        )?;

        writer.write_all(&header_buf)?;

        Ok(Self {
            writer,
            video_track_number,
            audio_track_number,
            cluster_start_ms: None,
            cluster_blocks: Vec::new(),
            bytes_written: header_buf.len(),
            clusters_written: 0,
            finalized: false,
        })
    }

    /// Returns the 1-based Matroska track number assigned to the video track, if configured.
    #[must_use]
    pub fn video_track_number(&self) -> Option<u32> {
        self.video_track_number
    }

    /// Returns the 1-based Matroska track number assigned to the audio track, if configured.
    #[must_use]
    pub fn audio_track_number(&self) -> Option<u32> {
        self.audio_track_number
    }

    /// Returns the exact number of bytes already flushed to the underlying writer.
    #[must_use]
    pub fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// Returns the estimated total byte count including any buffered pending cluster.
    #[must_use]
    pub fn estimated_total_bytes(&self) -> usize {
        if self.cluster_blocks.is_empty() {
            self.bytes_written
        } else {
            // Cluster ID (4) + VINT size (<=4) + Timestamp element (~10) + blocks
            self.bytes_written + self.cluster_blocks.len() + 18
        }
    }

    /// Returns the number of completed clusters flushed so far.
    #[must_use]
    pub fn clusters_written(&self) -> u64 {
        self.clusters_written
    }

    /// Writes a video frame at `timestamp_ms` (in milliseconds since stream start).
    ///
    /// Automatically rotates to a new `Cluster` whenever `is_keyframe` is `true` (and the
    /// active cluster is non-empty) or whenever the relative timestamp would overflow `i16`.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::AlreadyFinalized`] if finalized, [`RecordError::UnknownTrack`]
    /// if no video track was configured, or [`RecordError::InvalidFramePayload`] if `data`
    /// is empty.
    pub fn write_video_frame(
        &mut self,
        timestamp_ms: u64,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<()> {
        let track_num = self
            .video_track_number
            .ok_or(RecordError::UnknownTrack(1))?;
        self.write_block_inner(track_num, timestamp_ms, is_keyframe, true, data)
    }

    /// Writes an audio frame at `timestamp_ms` (in milliseconds since stream start).
    ///
    /// Opus audio blocks are marked with the keyframe flag (`0x80`) because each Opus packet
    /// is independently decodable. Audio frames rotate clusters only when the relative
    /// timestamp exceeds `i16::MAX` (`32_767` ms).
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::AlreadyFinalized`] if finalized, [`RecordError::UnknownTrack`]
    /// if no audio track was configured, or [`RecordError::InvalidFramePayload`] if `data`
    /// is empty.
    pub fn write_audio_frame(&mut self, timestamp_ms: u64, data: &[u8]) -> Result<()> {
        let track_num = self
            .audio_track_number
            .ok_or(RecordError::UnknownTrack(2))?;
        self.write_block_inner(track_num, timestamp_ms, true, false, data)
    }

    /// Writes a raw `SimpleBlock` for an explicit 1-based `track_number`.
    ///
    /// # Errors
    ///
    /// Fails if finalized, `track_number` is not configured, `data` is empty, or on I/O error.
    pub fn write_simple_block(
        &mut self,
        track_number: u32,
        timestamp_ms: u64,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<()> {
        let is_video = self.video_track_number == Some(track_number);
        let is_audio = self.audio_track_number == Some(track_number);
        if !is_video && !is_audio {
            return Err(RecordError::UnknownTrack(track_number));
        }
        self.write_block_inner(track_number, timestamp_ms, is_keyframe, is_video, data)
    }

    fn write_block_inner(
        &mut self,
        track_number: u32,
        timestamp_ms: u64,
        is_keyframe: bool,
        rotate_on_keyframe: bool,
        data: &[u8],
    ) -> Result<()> {
        if self.finalized {
            return Err(RecordError::AlreadyFinalized);
        }
        if data.is_empty() {
            return Err(RecordError::InvalidFramePayload(
                "frame payload cannot be empty",
            ));
        }

        let need_rotate = if let Some(cluster_start) = self.cluster_start_ms {
            let rel = i128::from(timestamp_ms) - i128::from(cluster_start);
            let out_of_i16_range = rel < i128::from(i16::MIN) || rel > i128::from(i16::MAX);
            out_of_i16_range
                || (rotate_on_keyframe && is_keyframe && !self.cluster_blocks.is_empty())
        } else {
            false
        };

        if need_rotate {
            self.flush_cluster()?;
        }

        let cluster_start = *self.cluster_start_ms.get_or_insert(timestamp_ms);
        let rel_i128 = i128::from(timestamp_ms) - i128::from(cluster_start);
        let rel_ts = i16::try_from(rel_i128).map_err(|_| RecordError::TimestampOverflow)?;

        let mut block = Vec::with_capacity(4 + data.len());
        ebml::write_vint_size(&mut block, u64::from(track_number))?;
        block.extend_from_slice(&rel_ts.to_be_bytes());
        block.push(if is_keyframe {
            SIMPLE_BLOCK_FLAG_KEYFRAME
        } else {
            0x00
        });
        block.extend_from_slice(data);

        ebml::write_binary_element(&mut self.cluster_blocks, ids::SIMPLE_BLOCK, &block)?;
        Ok(())
    }

    /// Flushes the currently buffered `Cluster` (if any) to the underlying writer.
    ///
    /// # Errors
    ///
    /// Propagates EBML or I/O write errors.
    pub fn flush_cluster(&mut self) -> Result<()> {
        let Some(cluster_start) = self.cluster_start_ms.take() else {
            return Ok(());
        };
        if self.cluster_blocks.is_empty() {
            return Ok(());
        }

        let mut cluster_body = Vec::with_capacity(12 + self.cluster_blocks.len());
        ebml::write_uint_element(&mut cluster_body, ids::CLUSTER_TIMESTAMP, cluster_start)?;
        cluster_body.extend_from_slice(&self.cluster_blocks);
        self.cluster_blocks.clear();

        let mut cluster_elem = Vec::with_capacity(12 + cluster_body.len());
        ebml::write_binary_element(&mut cluster_elem, ids::CLUSTER, &cluster_body)?;

        self.writer.write_all(&cluster_elem)?;
        self.bytes_written += cluster_elem.len();
        self.clusters_written += 1;
        Ok(())
    }

    /// Finalizes the muxer in place, flushing any pending cluster and the underlying writer.
    ///
    /// Subsequent write calls will return [`RecordError::AlreadyFinalized`].
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::AlreadyFinalized`] if already finalized, or an I/O error.
    pub fn finalize(&mut self) -> Result<()> {
        if self.finalized {
            return Err(RecordError::AlreadyFinalized);
        }
        self.flush_cluster()?;
        self.writer.flush()?;
        self.finalized = true;
        Ok(())
    }

    /// Finalizes the muxer and returns the underlying writer.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::AlreadyFinalized`] if already finalized, or an I/O error.
    pub fn finish(mut self) -> Result<W> {
        self.finalize()?;
        Ok(self.writer)
    }

    /// Consumes the muxer and returns the underlying writer without flushing.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.writer
    }
}

fn write_ebml_header(out: &mut Vec<u8>, doc_type: &str) -> Result<()> {
    if doc_type.is_empty() {
        return Err(RecordError::InvalidCodecConfig(
            "EBML DocType cannot be empty",
        ));
    }
    let mut body = Vec::with_capacity(36);
    ebml::write_uint_element(&mut body, ids::EBML_VERSION, 1)?;
    ebml::write_uint_element(&mut body, ids::EBML_READ_VERSION, 1)?;
    ebml::write_uint_element(&mut body, ids::EBML_MAX_ID_LENGTH, 4)?;
    ebml::write_uint_element(&mut body, ids::EBML_MAX_SIZE_LENGTH, 8)?;
    ebml::write_string_element(&mut body, ids::DOC_TYPE, doc_type)?;
    ebml::write_uint_element(&mut body, ids::DOC_TYPE_VERSION, 4)?;
    ebml::write_uint_element(&mut body, ids::DOC_TYPE_READ_VERSION, 2)?;
    ebml::write_binary_element(out, ids::EBML, &body)
}

fn write_info(out: &mut Vec<u8>, muxing_app: &str, writing_app: &str) -> Result<()> {
    let mut body = Vec::with_capacity(64);
    ebml::write_uint_element(&mut body, ids::TIMESTAMP_SCALE, WEBM_TIMESTAMP_SCALE_NS)?;
    ebml::write_string_element(&mut body, ids::MUXING_APP, muxing_app)?;
    ebml::write_string_element(&mut body, ids::WRITING_APP, writing_app)?;
    ebml::write_binary_element(out, ids::INFO, &body)
}

fn write_tracks(
    out: &mut Vec<u8>,
    video: Option<(&VideoTrackConfig, u32)>,
    audio: Option<(&AudioTrackConfig, u32)>,
) -> Result<()> {
    let mut tracks_body = Vec::with_capacity(128);

    if let Some((v, track_num)) = video {
        if v.width == 0 || v.height == 0 {
            return Err(RecordError::InvalidCodecConfig(
                "video width and height must be greater than zero",
            ));
        }
        let mut entry = Vec::with_capacity(64);
        ebml::write_uint_element(&mut entry, ids::TRACK_NUMBER, u64::from(track_num))?;
        ebml::write_uint_element(&mut entry, ids::TRACK_UID, u64::from(track_num))?;
        ebml::write_uint_element(&mut entry, ids::TRACK_TYPE, TRACK_TYPE_VIDEO)?;
        ebml::write_uint_element(&mut entry, ids::FLAG_LACING, 0)?;
        ebml::write_string_element(&mut entry, ids::CODEC_ID, video_codec_id(v.codec))?;
        if !v.codec_private.is_empty() {
            ebml::write_binary_element(&mut entry, ids::CODEC_PRIVATE, &v.codec_private)?;
        }

        let mut video_elem = Vec::with_capacity(16);
        ebml::write_uint_element(&mut video_elem, ids::PIXEL_WIDTH, u64::from(v.width))?;
        ebml::write_uint_element(&mut video_elem, ids::PIXEL_HEIGHT, u64::from(v.height))?;
        ebml::write_binary_element(&mut entry, ids::VIDEO, &video_elem)?;

        ebml::write_binary_element(&mut tracks_body, ids::TRACK_ENTRY, &entry)?;
    }

    if let Some((a, track_num)) = audio {
        let opus_head = build_opus_head(a)?;
        let codec_delay_ns = (u64::from(a.pre_skip) * 1_000_000_000) / 48_000;

        let mut entry = Vec::with_capacity(96);
        ebml::write_uint_element(&mut entry, ids::TRACK_NUMBER, u64::from(track_num))?;
        ebml::write_uint_element(&mut entry, ids::TRACK_UID, u64::from(track_num))?;
        ebml::write_uint_element(&mut entry, ids::TRACK_TYPE, TRACK_TYPE_AUDIO)?;
        ebml::write_uint_element(&mut entry, ids::FLAG_LACING, 0)?;
        ebml::write_string_element(&mut entry, ids::CODEC_ID, audio_codec_id(a.codec))?;
        ebml::write_binary_element(&mut entry, ids::CODEC_PRIVATE, &opus_head)?;
        ebml::write_uint_element(&mut entry, ids::CODEC_DELAY, codec_delay_ns)?;
        ebml::write_uint_element(&mut entry, ids::SEEK_PRE_ROLL, OPUS_SEEK_PRE_ROLL_NS)?;

        let mut audio_elem = Vec::with_capacity(24);
        ebml::write_float64_element(
            &mut audio_elem,
            ids::SAMPLING_FREQUENCY,
            f64::from(a.sample_rate),
        )?;
        ebml::write_uint_element(&mut audio_elem, ids::CHANNELS, u64::from(a.channels))?;
        ebml::write_binary_element(&mut entry, ids::AUDIO, &audio_elem)?;

        ebml::write_binary_element(&mut tracks_body, ids::TRACK_ENTRY, &entry)?;
    }

    ebml::write_binary_element(out, ids::TRACKS, &tracks_body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebml::VintSize;

    /// Minimal EBML element parsed from a byte slice for structural verification.
    #[derive(Debug)]
    struct EbmlElem<'a> {
        id: u32,
        size: VintSize,
        payload: &'a [u8],
    }

    fn parse_elements(mut data: &[u8]) -> Vec<EbmlElem<'_>> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let (id, id_len) = ebml::decode_element_id(data).expect("valid element ID");
            let (size, sz_len) = ebml::decode_vint_size(&data[id_len..]).expect("valid VINT size");
            let body_start = id_len + sz_len;
            match size {
                VintSize::Known(len) => {
                    let len = len as usize;
                    let payload = &data[body_start..body_start + len];
                    out.push(EbmlElem { id, size, payload });
                    data = &data[body_start + len..];
                }
                VintSize::Unknown => {
                    let payload = &data[body_start..];
                    out.push(EbmlElem { id, size, payload });
                    break;
                }
            }
        }
        out
    }

    fn read_uint(bytes: &[u8]) -> u64 {
        let mut val = 0u64;
        for &b in bytes {
            val = (val << 8) | u64::from(b);
        }
        val
    }

    #[test]
    fn webm_structural_verification_all_headers_tracks_opus_and_clusters() {
        let video = VideoTrackConfig::new(VideoCodec::Vp9, 1280, 720)
            .with_codec_private(vec![0x01, 0x01, 0x00]);
        let audio = AudioTrackConfig::opus(48_000, 2);

        let mut muxer = WebmMuxer::new(Vec::new(), WebmConfig::new(Some(video), Some(audio)))
            .expect("create WebmMuxer");

        assert_eq!(muxer.video_track_number(), Some(1));
        assert_eq!(muxer.audio_track_number(), Some(2));

        // GOP 1: t=0 keyframe, t=20 audio, t=33 delta
        muxer.write_video_frame(0, true, b"VP9-KEY-0").unwrap();
        muxer.write_audio_frame(20, b"OPUS-0").unwrap();
        muxer.write_video_frame(33, false, b"VP9-DELTA-1").unwrap();

        // GOP 2: keyframe at t=1000 rotates cluster automatically
        muxer.write_video_frame(1000, true, b"VP9-KEY-1").unwrap();
        muxer.write_audio_frame(1020, b"OPUS-1").unwrap();

        // Timestamp > 32.767s without a keyframe MUST rotate cluster automatically
        muxer
            .write_video_frame(1000 + 32_767, false, b"VP9-EDGE-MAX")
            .unwrap();
        muxer
            .write_video_frame(1000 + 32_768, false, b"VP9-WRAP-CLUSTER")
            .unwrap();

        let bytes = muxer.finish().unwrap();

        // 1. Verify EBML magic bytes
        assert_eq!(&bytes[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);

        // 2. Parse top-level elements: EBML + Segment (unknown streaming size)
        let top = parse_elements(&bytes);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].id, ids::EBML);
        assert_eq!(top[1].id, ids::SEGMENT);
        assert_eq!(top[1].size, VintSize::Unknown);

        // 3. Verify EBML Header fields
        let ebml_children = parse_elements(top[0].payload);
        let doc_type = ebml_children
            .iter()
            .find(|e| e.id == ids::DOC_TYPE)
            .expect("DocType");
        assert_eq!(doc_type.payload, b"webm");
        assert_eq!(
            read_uint(
                ebml_children
                    .iter()
                    .find(|e| e.id == ids::DOC_TYPE_VERSION)
                    .unwrap()
                    .payload
            ),
            4
        );
        assert_eq!(
            read_uint(
                ebml_children
                    .iter()
                    .find(|e| e.id == ids::DOC_TYPE_READ_VERSION)
                    .unwrap()
                    .payload
            ),
            2
        );

        // 4. Parse Segment children: Info, Tracks, and 3 Clusters
        let seg_children = parse_elements(top[1].payload);
        assert_eq!(seg_children[0].id, ids::INFO);
        assert_eq!(seg_children[1].id, ids::TRACKS);

        // Verify Info
        let info_children = parse_elements(seg_children[0].payload);
        assert_eq!(
            read_uint(
                info_children
                    .iter()
                    .find(|e| e.id == ids::TIMESTAMP_SCALE)
                    .unwrap()
                    .payload
            ),
            1_000_000
        );
        assert_eq!(
            info_children
                .iter()
                .find(|e| e.id == ids::MUXING_APP)
                .unwrap()
                .payload,
            b"rtci-record"
        );
        assert_eq!(
            info_children
                .iter()
                .find(|e| e.id == ids::WRITING_APP)
                .unwrap()
                .payload,
            b"rtci-record"
        );

        // Verify Tracks (VP9 video + Opus audio with 19-byte RFC 7845 OpusHead)
        let track_entries = parse_elements(seg_children[1].payload);
        assert_eq!(track_entries.len(), 2);

        let v_fields = parse_elements(track_entries[0].payload);
        assert_eq!(
            v_fields
                .iter()
                .find(|e| e.id == ids::CODEC_ID)
                .unwrap()
                .payload,
            b"V_VP9"
        );
        assert_eq!(
            v_fields
                .iter()
                .find(|e| e.id == ids::CODEC_PRIVATE)
                .unwrap()
                .payload,
            &[0x01, 0x01, 0x00]
        );
        let v_settings = parse_elements(
            v_fields
                .iter()
                .find(|e| e.id == ids::VIDEO)
                .unwrap()
                .payload,
        );
        assert_eq!(
            read_uint(
                v_settings
                    .iter()
                    .find(|e| e.id == ids::PIXEL_WIDTH)
                    .unwrap()
                    .payload
            ),
            1280
        );
        assert_eq!(
            read_uint(
                v_settings
                    .iter()
                    .find(|e| e.id == ids::PIXEL_HEIGHT)
                    .unwrap()
                    .payload
            ),
            720
        );

        let a_fields = parse_elements(track_entries[1].payload);
        assert_eq!(
            a_fields
                .iter()
                .find(|e| e.id == ids::CODEC_ID)
                .unwrap()
                .payload,
            b"A_OPUS"
        );
        let opus_priv = a_fields
            .iter()
            .find(|e| e.id == ids::CODEC_PRIVATE)
            .unwrap()
            .payload;
        assert_eq!(opus_priv.len(), 19);
        assert_eq!(&opus_priv[0..8], b"OpusHead");
        assert_eq!(opus_priv[8], 1); // version
        assert_eq!(opus_priv[9], 2); // stereo
        assert_eq!(u16::from_le_bytes([opus_priv[10], opus_priv[11]]), 312);
        assert_eq!(
            u32::from_le_bytes([opus_priv[12], opus_priv[13], opus_priv[14], opus_priv[15]]),
            48_000
        );
        assert_eq!(opus_priv[18], 0);

        // 5. Verify Clusters and SimpleBlocks
        let clusters: Vec<_> = seg_children
            .iter()
            .filter(|e| e.id == ids::CLUSTER)
            .collect();
        assert_eq!(clusters.len(), 3);

        // Cluster 0: base=0ms, 3 blocks
        let c0 = parse_elements(clusters[0].payload);
        assert_eq!(read_uint(c0[0].payload), 0);
        assert_eq!(c0.len(), 4); // Timestamp + 3 SimpleBlocks
        // Block 0: track 1 (0x81), rel_ts 0, keyframe 0x80, payload "VP9-KEY-0"
        assert_eq!(c0[1].payload[0], 0x81);
        assert_eq!(i16::from_be_bytes([c0[1].payload[1], c0[1].payload[2]]), 0);
        assert_eq!(c0[1].payload[3], 0x80);
        assert_eq!(&c0[1].payload[4..], b"VP9-KEY-0");
        // Block 1: track 2 (0x82), rel_ts 20, keyframe 0x80, payload "OPUS-0"
        assert_eq!(c0[2].payload[0], 0x82);
        assert_eq!(i16::from_be_bytes([c0[2].payload[1], c0[2].payload[2]]), 20);
        assert_eq!(c0[2].payload[3], 0x80);
        assert_eq!(&c0[2].payload[4..], b"OPUS-0");
        // Block 2: track 1 (0x81), rel_ts 33, delta 0x00, payload "VP9-DELTA-1"
        assert_eq!(c0[3].payload[0], 0x81);
        assert_eq!(i16::from_be_bytes([c0[3].payload[1], c0[3].payload[2]]), 33);
        assert_eq!(c0[3].payload[3], 0x00);
        assert_eq!(&c0[3].payload[4..], b"VP9-DELTA-1");

        // Cluster 1: base=1000ms, includes block at exact i16::MAX (32767)
        let c1 = parse_elements(clusters[1].payload);
        assert_eq!(read_uint(c1[0].payload), 1000);
        assert_eq!(c1.len(), 4);
        assert_eq!(
            i16::from_be_bytes([c1[3].payload[1], c1[3].payload[2]]),
            i16::MAX
        );
        assert_eq!(&c1[3].payload[4..], b"VP9-EDGE-MAX");

        // Cluster 2: rotated automatically at 1000 + 32768 = 33768 ms!
        let c2 = parse_elements(clusters[2].payload);
        assert_eq!(read_uint(c2[0].payload), 33_768);
        assert_eq!(c2.len(), 2);
        assert_eq!(i16::from_be_bytes([c2[1].payload[1], c2[1].payload[2]]), 0);
        assert_eq!(c2[1].payload[3], 0x00);
        assert_eq!(&c2[1].payload[4..], b"VP9-WRAP-CLUSTER");
    }

    #[test]
    fn webm_supports_all_five_video_codecs() {
        let codecs = [
            (VideoCodec::Vp8, "V_VP8"),
            (VideoCodec::Vp9, "V_VP9"),
            (VideoCodec::Av1, "V_AV1"),
            (VideoCodec::H264, "V_MPEG4/ISO/AVC"),
            (VideoCodec::H265, "V_MPEGH/ISO/HEVC"),
        ];
        for (codec, expected_id) in codecs {
            let v = VideoTrackConfig::new(codec, 640, 480);
            let mut m = WebmMuxer::new(Vec::new(), WebmConfig::new(Some(v), None)).unwrap();
            m.write_video_frame(0, true, b"frame").unwrap();
            let bytes = m.finish().unwrap();
            assert!(
                bytes
                    .windows(expected_id.len())
                    .any(|w| w == expected_id.as_bytes()),
                "missing codec ID {expected_id}"
            );
        }
    }

    #[test]
    fn webm_rejects_empty_tracks_and_writes_after_finalize() {
        assert!(matches!(
            WebmMuxer::new(Vec::new(), WebmConfig::new(None, None)),
            Err(RecordError::NoTracksConfigured)
        ));

        let mut m = WebmMuxer::new(
            Vec::new(),
            WebmConfig::new(None, Some(AudioTrackConfig::opus(48_000, 1))),
        )
        .unwrap();
        m.write_audio_frame(0, b"opus").unwrap();
        m.finalize().unwrap();
        assert!(matches!(
            m.write_audio_frame(20, b"more"),
            Err(RecordError::AlreadyFinalized)
        ));
    }

    #[test]
    fn webm_handles_negative_relative_bframe_pts_and_audio_only_wrap() {
        // Minor B-frame reordering fits in signed i16 relative timestamp inside same cluster.
        let mut m = WebmMuxer::new(
            Vec::new(),
            WebmConfig::new(
                Some(VideoTrackConfig::new(VideoCodec::H264, 640, 360)),
                None,
            ),
        )
        .unwrap();
        m.write_video_frame(100, true, b"I-100").unwrap();
        m.write_video_frame(67, false, b"B-67").unwrap();
        assert_eq!(m.clusters_written(), 0);
        let bytes = m.finish().unwrap();

        let top = parse_elements(&bytes);
        let seg_children = parse_elements(top[1].payload);
        let clusters: Vec<_> = seg_children
            .iter()
            .filter(|e| e.id == ids::CLUSTER)
            .collect();
        assert_eq!(clusters.len(), 1);
        let c0 = parse_elements(clusters[0].payload);
        assert_eq!(read_uint(c0[0].payload), 100);
        assert_eq!(
            i16::from_be_bytes([c0[2].payload[1], c0[2].payload[2]]),
            -33
        );

        // Audio-only stream automatically rotates clusters past 32.767s.
        let mut audio_only = WebmMuxer::new(
            Vec::new(),
            WebmConfig::new(None, Some(AudioTrackConfig::opus(48_000, 1))),
        )
        .unwrap();
        assert_eq!(audio_only.audio_track_number(), Some(1));
        audio_only.write_audio_frame(0, b"a0").unwrap();
        audio_only.write_audio_frame(32_767, b"a1").unwrap();
        audio_only.write_audio_frame(32_768, b"a2").unwrap();
        assert_eq!(audio_only.clusters_written(), 1);
        let a_bytes = audio_only.finish().unwrap();
        let a_top = parse_elements(&a_bytes);
        let a_seg = parse_elements(a_top[1].payload);
        let a_clusters: Vec<_> = a_seg.iter().filter(|e| e.id == ids::CLUSTER).collect();
        assert_eq!(a_clusters.len(), 2);
    }
}
