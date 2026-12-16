//! Keyframe-aligned segmenting recorder and file segment sink.
//!
//! [`Recorder`] wraps [`crate::sync::TimelineSync`] and either [`crate::webm::WebmMuxer`]
//! or [`crate::fmp4::Fmp4Muxer`] to emit complete, self-contained [`RecordedSegment`]
//! buffers in memory (ready for local disk or object-store upload such as S3/GCS without
//! forcing any I/O model on callers). [`FileSegmentSink`] is a small helper for persisting
//! numbered segments to a local directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{RecordError, Result};
use crate::fmp4::{Fmp4Config, Fmp4Muxer};
use crate::sync::TimelineSync;
use crate::webm::{WebmConfig, WebmMuxer};
use crate::{AudioTrackConfig, VideoTrackConfig};

/// Internal timeline track ID for the video track.
const SYNC_VIDEO_TRACK_ID: u32 = 1;
/// Internal timeline track ID for the audio track.
const SYNC_AUDIO_TRACK_ID: u32 = 2;

/// Output container format produced by [`Recorder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContainerFormat {
    /// WebM / Matroska container (`.webm`).
    Webm,
    /// Fragmented MP4 / ISO BMFF CMAF container (`.mp4`).
    Fmp4,
}

impl ContainerFormat {
    /// Returns the conventional lowercase file extension for this container format.
    #[must_use]
    pub const fn file_extension(self) -> &'static str {
        match self {
            Self::Webm => "webm",
            Self::Fmp4 => "mp4",
        }
    }
}

/// Controls when [`Recorder`] rotates and emits a completed [`RecordedSegment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentPolicy {
    /// Maximum segment duration in milliseconds before rotation is triggered.
    pub max_duration_ms: Option<u64>,
    /// Maximum segment byte size before rotation is triggered.
    pub max_bytes: Option<usize>,
    /// When `true` and a video track is configured, rotation waits for the next video
    /// keyframe so segments never split mid-GOP.
    pub align_to_keyframe: bool,
}

impl Default for SegmentPolicy {
    fn default() -> Self {
        Self {
            max_duration_ms: None,
            max_bytes: None,
            align_to_keyframe: true,
        }
    }
}

impl SegmentPolicy {
    /// Creates a policy with no automatic rotation limits (single segment emitted on `finish()`).
    #[must_use]
    pub fn unsegmented() -> Self {
        Self::default()
    }

    /// Sets the maximum segment duration in milliseconds.
    #[must_use]
    pub fn with_max_duration_ms(mut self, max_duration_ms: u64) -> Self {
        self.max_duration_ms = Some(max_duration_ms);
        self
    }

    /// Sets the maximum segment size in bytes.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    /// Configures whether rotation waits for a video keyframe before cutting a segment.
    #[must_use]
    pub fn with_align_to_keyframe(mut self, align_to_keyframe: bool) -> Self {
        self.align_to_keyframe = align_to_keyframe;
        self
    }
}

/// A completed, self-contained recorded media segment ready for disk or object-store upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedSegment {
    /// Zero-based monotonically increasing segment sequence number.
    pub sequence: u64,
    /// Unified recording timeline start timestamp of this segment in milliseconds.
    pub start_ms: u64,
    /// Duration covered by this segment in milliseconds.
    pub duration_ms: u64,
    /// Container format of `data`.
    pub format: ContainerFormat,
    /// Complete, self-contained container file bytes (headers/init segment + media data).
    pub data: Vec<u8>,
    /// Total number of video frames contained in this segment.
    pub video_frames: u64,
    /// Total number of audio frames contained in this segment.
    pub audio_frames: u64,
}

/// Configuration for [`Recorder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderConfig {
    /// Target container format (`Webm` or `Fmp4`).
    pub format: ContainerFormat,
    /// Optional video track configuration.
    pub video: Option<VideoTrackConfig>,
    /// Optional audio track configuration.
    pub audio: Option<AudioTrackConfig>,
    /// Segment rotation policy.
    pub segment_policy: SegmentPolicy,
}

impl RecorderConfig {
    /// Creates a new recorder configuration.
    #[must_use]
    pub fn new(
        format: ContainerFormat,
        video: Option<VideoTrackConfig>,
        audio: Option<AudioTrackConfig>,
    ) -> Self {
        Self {
            format,
            video,
            audio,
            segment_policy: SegmentPolicy::default(),
        }
    }

    /// Sets the [`SegmentPolicy`] for this recorder.
    #[must_use]
    pub fn with_segment_policy(mut self, segment_policy: SegmentPolicy) -> Self {
        self.segment_policy = segment_policy;
        self
    }
}

#[derive(Debug)]
enum ActiveSegmentMuxer {
    Webm(WebmMuxer<Vec<u8>>),
    Fmp4 { muxer: Fmp4Muxer, buffer: Vec<u8> },
}

impl ActiveSegmentMuxer {
    fn new(config: &RecorderConfig) -> Result<Self> {
        match config.format {
            ContainerFormat::Webm => {
                let muxer = WebmMuxer::new(
                    Vec::new(),
                    WebmConfig::new(config.video.clone(), config.audio.clone()),
                )?;
                Ok(Self::Webm(muxer))
            }
            ContainerFormat::Fmp4 => {
                let muxer =
                    Fmp4Muxer::new(Fmp4Config::new(config.video.clone(), config.audio.clone()))?;
                let buffer = muxer.init_segment()?;
                Ok(Self::Fmp4 { muxer, buffer })
            }
        }
    }

    fn estimated_bytes(&self) -> usize {
        match self {
            Self::Webm(m) => m.estimated_total_bytes(),
            Self::Fmp4 { muxer, buffer } => {
                let buffered = muxer.buffered_payload_bytes();
                if buffered == 0 {
                    buffer.len()
                } else {
                    // Approximate moof + mdat header overhead for size-threshold checks.
                    buffer.len() + buffered + 128
                }
            }
        }
    }

    fn write_video(
        &mut self,
        rel_pts_ms: u64,
        track_ticks: u64,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<()> {
        match self {
            Self::Webm(m) => m.write_video_frame(rel_pts_ms, is_keyframe, data),
            Self::Fmp4 { muxer, buffer } => {
                if let Some(frag) = muxer.write_video_frame(track_ticks, None, is_keyframe, data)? {
                    buffer.extend_from_slice(&frag);
                }
                Ok(())
            }
        }
    }

    fn write_audio(&mut self, rel_pts_ms: u64, track_ticks: u64, data: &[u8]) -> Result<()> {
        match self {
            Self::Webm(m) => m.write_audio_frame(rel_pts_ms, data),
            Self::Fmp4 { muxer, .. } => muxer.write_audio_frame(track_ticks, None, data),
        }
    }

    fn finish(self) -> Result<Vec<u8>> {
        match self {
            Self::Webm(m) => m.finish(),
            Self::Fmp4 {
                mut muxer,
                mut buffer,
            } => {
                if let Some(frag) = muxer.finish()? {
                    buffer.extend_from_slice(&frag);
                }
                Ok(buffer)
            }
        }
    }
}

/// Server-side A/V synchronized segmenting recorder.
///
/// Accepts encoded video and audio frames (with either raw 32-bit RTP timestamps or
/// pre-normalized millisecond timestamps), synchronizes independent audio/video RTP
/// clocks across wraparounds and late joins, muxes into WebM or fMP4, and emits
/// keyframe-aligned self-contained [`RecordedSegment`]s.
#[derive(Debug)]
pub struct Recorder {
    config: RecorderConfig,
    sync: TimelineSync,
    active: Option<ActiveSegmentMuxer>,
    next_sequence: u64,
    segment_start_ms: Option<u64>,
    segment_max_ms: u64,
    segment_video_frames: u64,
    segment_audio_frames: u64,
    finalized: bool,
}

impl Recorder {
    /// Creates a new segmenting recorder from `config`.
    ///
    /// # Errors
    ///
    /// Validates tracks, codecs, and RTP clock rates immediately, returning
    /// [`RecordError::NoTracksConfigured`], [`RecordError::UnsupportedCodec`],
    /// [`RecordError::InvalidCodecConfig`], or [`RecordError::InvalidClockRate`] on invalid
    /// configuration.
    pub fn new(config: RecorderConfig) -> Result<Self> {
        if config.video.is_none() && config.audio.is_none() {
            return Err(RecordError::NoTracksConfigured);
        }

        let mut sync = TimelineSync::new();
        if let Some(ref v) = config.video {
            sync.add_track(SYNC_VIDEO_TRACK_ID, v.clock_rate)?;
        }
        if let Some(ref a) = config.audio {
            sync.add_track(SYNC_AUDIO_TRACK_ID, a.clock_rate)?;
        }

        let active = ActiveSegmentMuxer::new(&config)?;

        Ok(Self {
            config,
            sync,
            active: Some(active),
            next_sequence: 0,
            segment_start_ms: None,
            segment_max_ms: 0,
            segment_video_frames: 0,
            segment_audio_frames: 0,
            finalized: false,
        })
    }

    /// Returns the active [`RecorderConfig`].
    #[must_use]
    pub fn config(&self) -> &RecorderConfig {
        &self.config
    }

    /// Returns the sequence number that will be assigned to the next emitted segment.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Pushes an encoded video frame using its 32-bit RTP timestamp.
    ///
    /// Returns `Ok(Some(segment))` if this frame triggered rotation of the previous segment.
    ///
    /// # Errors
    ///
    /// Fails if finalized, no video track is configured, `data` is empty, or muxing fails.
    pub fn push_video_rtp(
        &mut self,
        rtp_timestamp: u32,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        let synced = self.sync.observe(SYNC_VIDEO_TRACK_ID, rtp_timestamp)?;
        self.push_video_internal(synced.pts_ms, synced.track_ticks, is_keyframe, data)
    }

    /// Pushes an encoded video frame using its 32-bit RTP timestamp and a deterministic
    /// caller-supplied arrival time (for accurate A/V lip-sync with late-joining tracks).
    ///
    /// # Errors
    ///
    /// Fails if finalized, no video track is configured, `data` is empty, or muxing fails.
    pub fn push_video_rtp_at(
        &mut self,
        rtp_timestamp: u32,
        arrival: Duration,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        let synced = self
            .sync
            .observe_at(SYNC_VIDEO_TRACK_ID, rtp_timestamp, arrival)?;
        self.push_video_internal(synced.pts_ms, synced.track_ticks, is_keyframe, data)
    }

    /// Pushes an encoded audio frame using its 32-bit RTP timestamp.
    ///
    /// Returns `Ok(Some(segment))` if this frame triggered rotation of the previous segment.
    ///
    /// # Errors
    ///
    /// Fails if finalized, no audio track is configured, `data` is empty, or muxing fails.
    pub fn push_audio_rtp(
        &mut self,
        rtp_timestamp: u32,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        let synced = self.sync.observe(SYNC_AUDIO_TRACK_ID, rtp_timestamp)?;
        self.push_audio_internal(synced.pts_ms, synced.track_ticks, data)
    }

    /// Pushes an encoded audio frame using its 32-bit RTP timestamp and a deterministic
    /// caller-supplied arrival time.
    ///
    /// # Errors
    ///
    /// Fails if finalized, no audio track is configured, `data` is empty, or muxing fails.
    pub fn push_audio_rtp_at(
        &mut self,
        rtp_timestamp: u32,
        arrival: Duration,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        let synced = self
            .sync
            .observe_at(SYNC_AUDIO_TRACK_ID, rtp_timestamp, arrival)?;
        self.push_audio_internal(synced.pts_ms, synced.track_ticks, data)
    }

    /// Pushes an encoded video frame with a pre-normalized timeline timestamp in milliseconds.
    ///
    /// # Errors
    ///
    /// Fails if finalized, no video track is configured, `data` is empty, or muxing fails.
    pub fn push_video_frame(
        &mut self,
        pts_ms: u64,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        let clock_rate = self
            .config
            .video
            .as_ref()
            .ok_or(RecordError::UnknownTrack(SYNC_VIDEO_TRACK_ID))?
            .clock_rate;
        let ticks = ms_to_ticks(pts_ms, clock_rate)?;
        self.push_video_internal(pts_ms, ticks, is_keyframe, data)
    }

    /// Pushes an encoded audio frame with a pre-normalized timeline timestamp in milliseconds.
    ///
    /// # Errors
    ///
    /// Fails if finalized, no audio track is configured, `data` is empty, or muxing fails.
    pub fn push_audio_frame(
        &mut self,
        pts_ms: u64,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        let clock_rate = self
            .config
            .audio
            .as_ref()
            .ok_or(RecordError::UnknownTrack(SYNC_AUDIO_TRACK_ID))?
            .clock_rate;
        let ticks = ms_to_ticks(pts_ms, clock_rate)?;
        self.push_audio_internal(pts_ms, ticks, data)
    }

    /// Finalizes the recorder and flushes the active segment if it contains any frames.
    ///
    /// Returns `Ok(None)` if no frames were recorded in the current segment. Subsequent
    /// calls to push frames or `finish()` return [`RecordError::AlreadyFinalized`].
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::AlreadyFinalized`] if already finalized, or any muxing error.
    pub fn finish(&mut self) -> Result<Option<RecordedSegment>> {
        self.ensure_open()?;
        self.finalized = true;

        let active = self.active.take().ok_or(RecordError::AlreadyFinalized)?;
        if !self.segment_has_frames() {
            return Ok(None);
        }

        let start_ms = self.segment_start_ms.unwrap_or(0);
        let duration_ms = self.segment_max_ms.saturating_sub(start_ms);
        let segment = self.build_segment(active, start_ms, duration_ms)?;
        Ok(Some(segment))
    }

    fn ensure_open(&self) -> Result<()> {
        if self.finalized {
            Err(RecordError::AlreadyFinalized)
        } else {
            Ok(())
        }
    }

    fn segment_has_frames(&self) -> bool {
        self.segment_video_frames > 0 || self.segment_audio_frames > 0
    }

    fn push_video_internal(
        &mut self,
        pts_ms: u64,
        track_ticks: u64,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        if data.is_empty() {
            return Err(RecordError::InvalidFramePayload(
                "video frame payload cannot be empty",
            ));
        }

        let emitted = self.maybe_rotate(pts_ms, is_keyframe)?;

        let seg_start = *self.segment_start_ms.get_or_insert(pts_ms);
        if pts_ms > self.segment_max_ms {
            self.segment_max_ms = pts_ms;
        }
        let rel_ms = pts_ms.saturating_sub(seg_start);

        let active = self.active.as_mut().ok_or(RecordError::AlreadyFinalized)?;
        active.write_video(rel_ms, track_ticks, is_keyframe, data)?;
        self.segment_video_frames += 1;

        Ok(emitted)
    }

    fn push_audio_internal(
        &mut self,
        pts_ms: u64,
        track_ticks: u64,
        data: &[u8],
    ) -> Result<Option<RecordedSegment>> {
        if data.is_empty() {
            return Err(RecordError::InvalidFramePayload(
                "audio frame payload cannot be empty",
            ));
        }

        let emitted = self.maybe_rotate(pts_ms, false)?;

        let seg_start = *self.segment_start_ms.get_or_insert(pts_ms);
        if pts_ms > self.segment_max_ms {
            self.segment_max_ms = pts_ms;
        }
        let rel_ms = pts_ms.saturating_sub(seg_start);

        let active = self.active.as_mut().ok_or(RecordError::AlreadyFinalized)?;
        active.write_audio(rel_ms, track_ticks, data)?;
        self.segment_audio_frames += 1;

        Ok(emitted)
    }

    fn maybe_rotate(
        &mut self,
        incoming_pts_ms: u64,
        is_video_keyframe: bool,
    ) -> Result<Option<RecordedSegment>> {
        if !self.segment_has_frames() {
            return Ok(None);
        }

        let seg_start = self.segment_start_ms.unwrap_or(0);
        let policy = &self.config.segment_policy;

        let duration_reached = policy
            .max_duration_ms
            .is_some_and(|max_dur| incoming_pts_ms.saturating_sub(seg_start) >= max_dur);

        let bytes_reached = policy.max_bytes.is_some_and(|max_bytes| {
            self.active
                .as_ref()
                .is_some_and(|m| m.estimated_bytes() >= max_bytes)
        });

        if !duration_reached && !bytes_reached {
            return Ok(None);
        }

        // Enforce keyframe alignment when video is configured: never split mid-GOP.
        if policy.align_to_keyframe && self.config.video.is_some() && !is_video_keyframe {
            return Ok(None);
        }

        let old_active = self.active.take().ok_or(RecordError::AlreadyFinalized)?;
        let duration_ms = incoming_pts_ms.saturating_sub(seg_start);
        let completed = self.build_segment(old_active, seg_start, duration_ms)?;

        // Prepare fresh self-contained muxer for the next segment.
        self.active = Some(ActiveSegmentMuxer::new(&self.config)?);
        self.segment_start_ms = None;
        self.segment_max_ms = 0;
        self.segment_video_frames = 0;
        self.segment_audio_frames = 0;

        Ok(Some(completed))
    }

    fn build_segment(
        &mut self,
        muxer: ActiveSegmentMuxer,
        start_ms: u64,
        duration_ms: u64,
    ) -> Result<RecordedSegment> {
        let data = muxer.finish()?;
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        Ok(RecordedSegment {
            sequence,
            start_ms,
            duration_ms,
            format: self.config.format,
            data,
            video_frames: self.segment_video_frames,
            audio_frames: self.segment_audio_frames,
        })
    }
}

fn ms_to_ticks(ms: u64, clock_rate: u32) -> Result<u64> {
    let ticks = (u128::from(ms) * u128::from(clock_rate)) / 1_000;
    u64::try_from(ticks).map_err(|_| RecordError::TimestampOverflow)
}

/// Helper sink that writes numbered [`RecordedSegment`] files to a local directory.
#[derive(Debug, Clone)]
pub struct FileSegmentSink {
    dir: PathBuf,
    prefix: String,
}

impl FileSegmentSink {
    /// Creates a new file sink writing `<dir>/<prefix>_<sequence:06>.<ext>`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, prefix: impl Into<String>) -> Self {
        Self {
            dir: dir.into(),
            prefix: prefix.into(),
        }
    }

    /// Returns the output directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Computes the output file path for `segment`.
    #[must_use]
    pub fn segment_path(&self, segment: &RecordedSegment) -> PathBuf {
        self.dir.join(format!(
            "{}_{:06}.{}",
            self.prefix,
            segment.sequence,
            segment.format.file_extension()
        ))
    }

    /// Creates the target directory if needed and writes `segment.data` to disk, returning
    /// the written file path.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Io`] on filesystem failure.
    pub fn write_segment(&self, segment: &RecordedSegment) -> Result<PathBuf> {
        fs::create_dir_all(&self.dir)?;
        let path = self.segment_path(segment);
        fs::write(&path, &segment.data)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AudioTrackConfig, VideoCodec, VideoTrackConfig};

    #[test]
    fn keyframe_aligned_rotation_never_splits_mid_gop_webm_and_fmp4() {
        for (format, codec) in [
            (ContainerFormat::Webm, VideoCodec::Vp9),
            (ContainerFormat::Fmp4, VideoCodec::H264),
        ] {
            let config = RecorderConfig::new(
                format,
                Some(VideoTrackConfig::new(codec, 1280, 720)),
                Some(AudioTrackConfig::opus(48_000, 2)),
            )
            .with_segment_policy(
                SegmentPolicy::default()
                    .with_max_duration_ms(1000)
                    .with_align_to_keyframe(true),
            );

            let mut rec = Recorder::new(config).unwrap();
            let mut segments = Vec::new();

            // GOP 0: keyframe at 0 ms, delta frames up to 1500 ms (past 1000 ms limit!).
            // Must NOT rotate on delta frames or audio frames!
            assert!(rec.push_video_frame(0, true, b"KEY-0").unwrap().is_none());
            assert!(rec.push_audio_frame(0, b"AUD-0").unwrap().is_none());
            assert!(
                rec.push_video_frame(500, false, b"P-500")
                    .unwrap()
                    .is_none()
            );
            assert!(rec.push_audio_frame(500, b"AUD-500").unwrap().is_none());
            // At 1000 ms and 1400 ms, duration >= max_duration_ms, but NOT a keyframe!
            assert!(
                rec.push_video_frame(1000, false, b"P-1000")
                    .unwrap()
                    .is_none()
            );
            assert!(rec.push_audio_frame(1200, b"AUD-1200").unwrap().is_none());
            assert!(
                rec.push_video_frame(1400, false, b"P-1400")
                    .unwrap()
                    .is_none()
            );

            // Keyframe at 1500 ms MUST trigger rotation of segment 0!
            let seg0 = rec
                .push_video_frame(1500, true, b"KEY-1")
                .unwrap()
                .expect("keyframe past max_duration_ms must emit segment 0");
            assert_eq!(seg0.sequence, 0);
            assert_eq!(seg0.start_ms, 0);
            assert_eq!(seg0.duration_ms, 1500);
            assert_eq!(seg0.video_frames, 4); // KEY-0, P-500, P-1000, P-1400
            assert_eq!(seg0.audio_frames, 3); // AUD-0, AUD-500, AUD-1200
            assert_eq!(seg0.format, format);
            segments.push(seg0);

            // GOP 1 frames in segment 1
            assert!(rec.push_audio_frame(1520, b"AUD-1520").unwrap().is_none());
            assert!(
                rec.push_video_frame(2000, false, b"P-2000")
                    .unwrap()
                    .is_none()
            );

            // Finish flushes segment 1 cleanly
            let seg1 = rec
                .finish()
                .unwrap()
                .expect("finish must flush trailing segment 1");
            assert_eq!(seg1.sequence, 1);
            assert_eq!(seg1.start_ms, 1500);
            assert_eq!(seg1.duration_ms, 500);
            assert_eq!(seg1.video_frames, 2); // KEY-1, P-2000
            assert_eq!(seg1.audio_frames, 1); // AUD-1520
            segments.push(seg1);

            // Subsequent push or finish must fail with AlreadyFinalized.
            assert!(matches!(
                rec.push_video_frame(2500, true, b"late"),
                Err(RecordError::AlreadyFinalized)
            ));
            assert!(matches!(rec.finish(), Err(RecordError::AlreadyFinalized)));

            // Verify every emitted segment is a complete self-contained container.
            for seg in &segments {
                match format {
                    ContainerFormat::Webm => {
                        assert_eq!(&seg.data[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);
                    }
                    ContainerFormat::Fmp4 => {
                        assert_eq!(&seg.data[4..8], b"ftyp");
                        assert!(seg.data.windows(4).any(|w| w == b"moov"));
                        assert!(seg.data.windows(4).any(|w| w == b"moof"));
                        assert!(seg.data.windows(4).any(|w| w == b"mdat"));
                    }
                }
            }
        }
    }

    #[test]
    fn recorder_rtp_wraparound_and_max_bytes_rotation() {
        let config = RecorderConfig::new(
            ContainerFormat::Webm,
            Some(VideoTrackConfig::new(VideoCodec::Av1, 640, 360)),
            Some(AudioTrackConfig::opus(48_000, 1)),
        )
        .with_segment_policy(
            SegmentPolicy::default()
                .with_max_bytes(256)
                .with_align_to_keyframe(true),
        );

        let mut rec = Recorder::new(config).unwrap();

        // Start right before 32-bit RTP wraparound.
        let v_rtp_0 = 0xFFFF_F000u32;
        let a_rtp_0 = 0xFFFF_FE00u32;
        assert!(
            rec.push_video_rtp_at(v_rtp_0, Duration::from_millis(0), true, &[0xAB; 200])
                .unwrap()
                .is_none()
        );
        assert!(
            rec.push_audio_rtp_at(a_rtp_0, Duration::from_millis(20), &[0xCD; 64])
                .unwrap()
                .is_none()
        );

        // Next video keyframe crosses 32-bit wraparound (+45_000 ticks = 500 ms) and triggers byte rotation.
        let v_rtp_1 = v_rtp_0.wrapping_add(45_000);
        let seg0 = rec
            .push_video_rtp_at(v_rtp_1, Duration::from_millis(500), true, &[0xEF; 100])
            .unwrap()
            .expect("max_bytes should trigger rotation on keyframe");
        assert_eq!(seg0.sequence, 0);
        assert_eq!(seg0.start_ms, 0);
        assert_eq!(seg0.duration_ms, 500);

        let seg1 = rec.finish().unwrap().expect("segment 1");
        assert_eq!(seg1.sequence, 1);
        assert_eq!(seg1.start_ms, 500);
    }

    #[test]
    fn file_segment_sink_writes_numbered_files() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("rtci_record_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let sink = FileSegmentSink::new(&dir, "session");
        let seg = RecordedSegment {
            sequence: 3,
            start_ms: 6000,
            duration_ms: 2000,
            format: ContainerFormat::Fmp4,
            data: b"example-fmp4-bytes".to_vec(),
            video_frames: 60,
            audio_frames: 100,
        };

        let path = sink.write_segment(&seg).unwrap();
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some("session_000003.mp4")
        );
        assert_eq!(fs::read(&path).unwrap(), b"example-fmp4-bytes");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audio_only_segmentation_and_empty_finish() {
        // Empty recorder returns Ok(None) on finish().
        let empty_cfg = RecorderConfig::new(
            ContainerFormat::Webm,
            None,
            Some(AudioTrackConfig::opus(48_000, 2)),
        );
        let mut empty_rec = Recorder::new(empty_cfg).unwrap();
        assert!(empty_rec.finish().unwrap().is_none());

        // Audio-only recorder rotates strictly on max_duration_ms.
        let cfg = RecorderConfig::new(
            ContainerFormat::Fmp4,
            None,
            Some(AudioTrackConfig::opus(48_000, 2)),
        )
        .with_segment_policy(SegmentPolicy::default().with_max_duration_ms(1000));

        let mut rec = Recorder::new(cfg).unwrap();
        assert!(rec.push_audio_frame(0, b"a0").unwrap().is_none());
        assert!(rec.push_audio_frame(500, b"a1").unwrap().is_none());
        let seg0 = rec
            .push_audio_frame(1000, b"a2")
            .unwrap()
            .expect("audio-only rotation at 1000 ms");
        assert_eq!(seg0.sequence, 0);
        assert_eq!(seg0.duration_ms, 1000);
        assert_eq!(seg0.audio_frames, 2);
        assert_eq!(seg0.video_frames, 0);

        let seg1 = rec.finish().unwrap().expect("trailing audio segment");
        assert_eq!(seg1.sequence, 1);
        assert_eq!(seg1.start_ms, 1000);
        assert_eq!(seg1.audio_frames, 1);
    }
}
