//! Spec-compliant Fragmented MP4 (fMP4 / ISO BMFF / CMAF) muxer.
//!
//! Generates:
//! - Initialization segments (`ftyp` + `moov` containing `mvhd`, `trak`/`tkhd`/`mdia`/`mdhd`/
//!   `hdlr`/`minf`/`stbl`/`stsd`, and `mvex`/`trex`)
//! - Per-GOP media fragments (`moof` containing `mfhd` and `traf`/`tfhd`/`tfdt`/`trun` with
//!   `default-base-is-moof` exact byte offsets + `mdat`)
//!
//! Supported video codecs: H.264 (`avc1`/`avcC`), H.265 (`hvc1`/`hvcC`), AV1 (`av01`/`av1C`),
//! and VP9 (`vp09`/`vpcC`). Supported audio codec: Opus (`Opus`/`dOps`).

use crate::error::{RecordError, Result};
use crate::{AudioCodec, AudioTrackConfig, VideoCodec, VideoTrackConfig};

/// Sample flags for a sync sample / keyframe (`sample_depends_on = 2`, `is_non_sync = 0`).
pub const SAMPLE_FLAGS_KEYFRAME: u32 = 0x0200_0000;

/// Sample flags for a non-sync / delta video frame (`sample_depends_on = 1`, `is_non_sync = 1`).
pub const SAMPLE_FLAGS_DELTA: u32 = 0x0101_0000;

/// `tfhd` flag indicating `default-base-is-moof` (ISO/IEC 14496-12 Section 8.8.7).
const TFHD_FLAG_DEFAULT_BASE_IS_MOOF: u32 = 0x0002_0000;

/// `trun` flags: `data-offset-present | sample-duration-present | sample-size-present | sample-flags-present`.
const TRUN_FLAGS: u32 = 0x0000_0001 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400;

/// Identity transformation matrix for `mvhd` and `tkhd`.
const IDENTITY_MATRIX: [u32; 9] = [0x0001_0000, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000];

/// Configuration for [`Fmp4Muxer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fmp4Config {
    /// Optional video track configuration (H.264, H.265, AV1, or VP9).
    pub video: Option<VideoTrackConfig>,
    /// Optional audio track configuration (Opus).
    pub audio: Option<AudioTrackConfig>,
}

impl Fmp4Config {
    /// Creates a new fMP4 muxer configuration.
    #[must_use]
    pub fn new(video: Option<VideoTrackConfig>, audio: Option<AudioTrackConfig>) -> Self {
        Self { video, audio }
    }
}

#[derive(Debug, Clone)]
struct PendingSample {
    decode_time_ticks: u64,
    duration_ticks: Option<u32>,
    is_keyframe: bool,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct TrackFragmentState {
    track_id: u32,
    timescale: u32,
    default_duration: u32,
    last_duration: u32,
    samples: Vec<PendingSample>,
}

impl TrackFragmentState {
    fn new(track_id: u32, timescale: u32, default_duration: u32) -> Self {
        Self {
            track_id,
            timescale,
            default_duration,
            last_duration: default_duration,
            samples: Vec::new(),
        }
    }

    fn buffered_payload_bytes(&self) -> usize {
        self.samples.iter().map(|s| s.data.len()).sum()
    }
}

/// Fragmented MP4 (CMAF / ISO BMFF) muxer emitting initialization segments and per-GOP
/// `moof` + `mdat` media fragments.
#[derive(Debug)]
pub struct Fmp4Muxer {
    config: Fmp4Config,
    video_track: Option<TrackFragmentState>,
    audio_track: Option<TrackFragmentState>,
    next_sequence_number: u32,
    finalized: bool,
}

impl Fmp4Muxer {
    /// Creates a new fMP4 muxer and validates track/codec configuration.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`RecordError::NoTracksConfigured`] if neither video nor audio is configured
    /// - [`RecordError::UnsupportedCodec`] if video uses an unsupported codec (such as VP8)
    /// - [`RecordError::InvalidCodecConfig`] if dimensions, clock rates, or audio parameters are invalid
    pub fn new(config: Fmp4Config) -> Result<Self> {
        if config.video.is_none() && config.audio.is_none() {
            return Err(RecordError::NoTracksConfigured);
        }

        let mut next_track_id = 1u32;

        let video_track = if let Some(ref v) = config.video {
            validate_video_for_fmp4(v)?;
            let id = next_track_id;
            next_track_id += 1;
            let default_dur = (v.clock_rate / 30).max(1);
            Some(TrackFragmentState::new(id, v.clock_rate, default_dur))
        } else {
            None
        };

        let audio_track = if let Some(ref a) = config.audio {
            validate_audio_for_fmp4(a)?;
            let id = next_track_id;
            let default_dur = (a.clock_rate / 50).max(1); // 20 ms default for Opus
            Some(TrackFragmentState::new(id, a.clock_rate, default_dur))
        } else {
            None
        };

        Ok(Self {
            config,
            video_track,
            audio_track,
            next_sequence_number: 1,
            finalized: false,
        })
    }

    /// Returns the 1-based ISO BMFF `track_id` assigned to the video track, if configured.
    #[must_use]
    pub fn video_track_id(&self) -> Option<u32> {
        self.video_track.as_ref().map(|t| t.track_id)
    }

    /// Returns the 1-based ISO BMFF `track_id` assigned to the audio track, if configured.
    #[must_use]
    pub fn audio_track_id(&self) -> Option<u32> {
        self.audio_track.as_ref().map(|t| t.track_id)
    }

    /// Returns the next `mfhd` fragment sequence number (starts at `1`).
    #[must_use]
    pub fn next_sequence_number(&self) -> u32 {
        self.next_sequence_number
    }

    /// Returns the number of buffered media payload bytes waiting in the active fragment.
    #[must_use]
    pub fn buffered_payload_bytes(&self) -> usize {
        self.video_track
            .as_ref()
            .map_or(0, TrackFragmentState::buffered_payload_bytes)
            + self
                .audio_track
                .as_ref()
                .map_or(0, TrackFragmentState::buffered_payload_bytes)
    }

    /// Returns `true` if any video or audio samples are buffered in the current fragment.
    #[must_use]
    pub fn has_buffered_samples(&self) -> bool {
        self.video_track
            .as_ref()
            .is_some_and(|t| !t.samples.is_empty())
            || self
                .audio_track
                .as_ref()
                .is_some_and(|t| !t.samples.is_empty())
    }

    /// Serializes the CMAF/fMP4 initialization segment (`ftyp` + `moov`).
    ///
    /// This can be emitted once at the start of a stream or prepended to each standalone
    /// segment to make every segment independently playable.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::BoxSizeOverflow`] if a box exceeds 4 GiB.
    pub fn init_segment(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(512);
        write_ftyp(&mut out)?;

        let mut moov_body = Vec::with_capacity(512);
        let next_track_id =
            1 + u32::from(self.video_track.is_some()) + u32::from(self.audio_track.is_some());
        write_mvhd(&mut moov_body, next_track_id)?;

        if let (Some(v_cfg), Some(v_state)) = (&self.config.video, &self.video_track) {
            write_video_trak(&mut moov_body, v_state.track_id, v_cfg)?;
        }
        if let (Some(a_cfg), Some(a_state)) = (&self.config.audio, &self.audio_track) {
            write_audio_trak(&mut moov_body, a_state.track_id, a_cfg)?;
        }

        // mvex -> trex per track
        let mut mvex_body = Vec::with_capacity(64);
        if let Some(ref v_state) = self.video_track {
            write_trex(&mut mvex_body, v_state.track_id, v_state.default_duration)?;
        }
        if let Some(ref a_state) = self.audio_track {
            write_trex(&mut mvex_body, a_state.track_id, a_state.default_duration)?;
        }
        write_box(&mut moov_body, *b"mvex", &mvex_body)?;

        write_box(&mut out, *b"moov", &moov_body)?;
        Ok(out)
    }

    /// Appends a video frame at `decode_time_ticks` (in the video track's `clock_rate` timescale).
    ///
    /// When `is_keyframe` is `true` and samples are already buffered in the active fragment,
    /// the completed previous GOP is flushed as a `moof + mdat` fragment (using
    /// `decode_time_ticks` to compute the exact final video sample duration) and returned as
    /// `Ok(Some(fragment_bytes))`.
    ///
    /// # Errors
    ///
    /// Fails if finalized, no video track is configured, or `data` is empty.
    pub fn write_video_frame(
        &mut self,
        decode_time_ticks: u64,
        duration_ticks: Option<u32>,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if self.finalized {
            return Err(RecordError::AlreadyFinalized);
        }
        if self.video_track.is_none() {
            return Err(RecordError::UnknownTrack(1));
        }
        if data.is_empty() {
            return Err(RecordError::InvalidFramePayload(
                "video frame payload cannot be empty",
            ));
        }

        let emitted = if is_keyframe && self.has_buffered_samples() {
            self.flush_fragment_with_next_pts(Some(decode_time_ticks), None)?
        } else {
            None
        };

        let v = self
            .video_track
            .as_mut()
            .ok_or(RecordError::UnknownTrack(1))?;
        v.samples.push(PendingSample {
            decode_time_ticks,
            duration_ticks,
            is_keyframe,
            data: data.to_vec(),
        });

        Ok(emitted)
    }

    /// Appends an audio frame at `decode_time_ticks` (in the audio track's `clock_rate` timescale).
    ///
    /// # Errors
    ///
    /// Fails if finalized, no audio track is configured, or `data` is empty.
    pub fn write_audio_frame(
        &mut self,
        decode_time_ticks: u64,
        duration_ticks: Option<u32>,
        data: &[u8],
    ) -> Result<()> {
        if self.finalized {
            return Err(RecordError::AlreadyFinalized);
        }
        let Some(ref mut a) = self.audio_track else {
            return Err(RecordError::UnknownTrack(2));
        };
        if data.is_empty() {
            return Err(RecordError::InvalidFramePayload(
                "audio frame payload cannot be empty",
            ));
        }

        a.samples.push(PendingSample {
            decode_time_ticks,
            duration_ticks,
            is_keyframe: true,
            data: data.to_vec(),
        });
        Ok(())
    }

    /// Convenience helper converting milliseconds to video timescale ticks and writing a video frame.
    ///
    /// # Errors
    ///
    /// Propagates [`Fmp4Muxer::write_video_frame`] or [`RecordError::TimestampOverflow`].
    pub fn write_video_frame_ms(
        &mut self,
        pts_ms: u64,
        is_keyframe: bool,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let timescale = self
            .video_track
            .as_ref()
            .ok_or(RecordError::UnknownTrack(1))?
            .timescale;
        let ticks = ms_to_ticks(pts_ms, timescale)?;
        self.write_video_frame(ticks, None, is_keyframe, data)
    }

    /// Convenience helper converting milliseconds to audio timescale ticks and writing an audio frame.
    ///
    /// # Errors
    ///
    /// Propagates [`Fmp4Muxer::write_audio_frame`] or [`RecordError::TimestampOverflow`].
    pub fn write_audio_frame_ms(&mut self, pts_ms: u64, data: &[u8]) -> Result<()> {
        let timescale = self
            .audio_track
            .as_ref()
            .ok_or(RecordError::UnknownTrack(2))?
            .timescale;
        let ticks = ms_to_ticks(pts_ms, timescale)?;
        self.write_audio_frame(ticks, None, data)
    }

    /// Flushes all currently buffered samples into a single `moof` + `mdat` media fragment.
    ///
    /// Returns `Ok(None)` if no samples are currently buffered.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::BoxSizeOverflow`] if fragment size exceeds 4 GiB.
    pub fn flush_fragment(&mut self) -> Result<Option<Vec<u8>>> {
        self.flush_fragment_with_next_pts(None, None)
    }

    /// Finalizes the muxer, flushing any remaining buffered samples as a final fragment.
    ///
    /// Subsequent writes will return [`RecordError::AlreadyFinalized`].
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::AlreadyFinalized`] if already finalized.
    pub fn finish(&mut self) -> Result<Option<Vec<u8>>> {
        if self.finalized {
            return Err(RecordError::AlreadyFinalized);
        }
        let frag = self.flush_fragment()?;
        self.finalized = true;
        Ok(frag)
    }

    fn flush_fragment_with_next_pts(
        &mut self,
        next_video_pts: Option<u64>,
        next_audio_pts: Option<u64>,
    ) -> Result<Option<Vec<u8>>> {
        if !self.has_buffered_samples() {
            return Ok(None);
        }

        let seq_num = self.next_sequence_number;
        self.next_sequence_number = self
            .next_sequence_number
            .checked_add(1)
            .ok_or(RecordError::TimestampOverflow)?;

        // Collect active tracks in track_id order (video then audio).
        let mut built_trafs: Vec<(Vec<u8>, usize, Vec<u8>)> = Vec::with_capacity(2);

        if let Some(ref mut v) = self.video_track
            && !v.samples.is_empty()
        {
            built_trafs.push(build_traf_and_mdat(v, next_video_pts)?);
        }
        if let Some(ref mut a) = self.audio_track
            && !a.samples.is_empty()
        {
            built_trafs.push(build_traf_and_mdat(a, next_audio_pts)?);
        }

        // Build moof body: mfhd + trafs, recording each trun data_offset patch position.
        let mut moof_body = Vec::new();
        write_mfhd(&mut moof_body, seq_num)?;

        let mut offset_patch_positions = Vec::with_capacity(built_trafs.len());
        let mut mdat_track_offsets = Vec::with_capacity(built_trafs.len());
        let mut running_mdat_offset = 0usize;

        for (traf_bytes, rel_data_offset_pos, track_mdat) in &built_trafs {
            // +8 accounts for the outer `moof` 8-byte header when computing absolute position inside `moof`.
            let pos_in_moof = 8 + moof_body.len() + *rel_data_offset_pos;
            offset_patch_positions.push(pos_in_moof);
            mdat_track_offsets.push(running_mdat_offset);
            running_mdat_offset += track_mdat.len();
            moof_body.extend_from_slice(traf_bytes);
        }

        let mut fragment = Vec::with_capacity(8 + moof_body.len() + 8 + running_mdat_offset);
        write_box(&mut fragment, *b"moof", &moof_body)?;
        let moof_size = fragment.len();

        // Patch exact data_offset = moof_size + 8 (mdat header) + track offset in mdat.
        for (patch_pos, mdat_off) in offset_patch_positions.into_iter().zip(mdat_track_offsets) {
            let abs_off = moof_size + 8 + mdat_off;
            let data_offset =
                i32::try_from(abs_off).map_err(|_| RecordError::BoxSizeOverflow(abs_off))?;
            fragment[patch_pos..patch_pos + 4].copy_from_slice(&data_offset.to_be_bytes());
        }

        // Append mdat box containing all track payloads in matching order.
        let mdat_total = 8usize
            .checked_add(running_mdat_offset)
            .ok_or(RecordError::BoxSizeOverflow(running_mdat_offset))?;
        let mdat_size_u32 =
            u32::try_from(mdat_total).map_err(|_| RecordError::BoxSizeOverflow(mdat_total))?;
        fragment.extend_from_slice(&mdat_size_u32.to_be_bytes());
        fragment.extend_from_slice(b"mdat");
        for (_, _, track_mdat) in built_trafs {
            fragment.extend_from_slice(&track_mdat);
        }

        Ok(Some(fragment))
    }
}

/// Builds a `traf` box (with placeholder `data_offset = 0`) and returns:
/// `(traf_bytes, data_offset_pos_within_traf, contiguous_mdat_payload)`.
fn build_traf_and_mdat(
    track: &mut TrackFragmentState,
    next_fragment_pts: Option<u64>,
) -> Result<(Vec<u8>, usize, Vec<u8>)> {
    let samples = std::mem::take(&mut track.samples);
    let base_decode_time = samples[0].decode_time_ticks;

    // Resolve per-sample durations.
    let mut durations = Vec::with_capacity(samples.len());
    for i in 0..samples.len() {
        let dur = if let Some(explicit) = samples[i].duration_ticks {
            explicit
        } else if i + 1 < samples.len() {
            let diff = samples[i + 1]
                .decode_time_ticks
                .saturating_sub(samples[i].decode_time_ticks);
            u32::try_from(diff)
                .ok()
                .filter(|&d| d > 0)
                .unwrap_or(track.last_duration)
        } else if let Some(next_pts) = next_fragment_pts {
            let diff = next_pts.saturating_sub(samples[i].decode_time_ticks);
            u32::try_from(diff)
                .ok()
                .filter(|&d| d > 0)
                .unwrap_or(track.last_duration)
        } else {
            track.last_duration
        };
        track.last_duration = dur;
        durations.push(dur);
    }

    let mut traf_body = Vec::with_capacity(64 + samples.len() * 12);

    // tfhd (FullBox v0, flags = default-base-is-moof)
    write_full_box(
        &mut traf_body,
        *b"tfhd",
        0,
        TFHD_FLAG_DEFAULT_BASE_IS_MOOF,
        &track.track_id.to_be_bytes(),
    )?;

    // tfdt (FullBox v1, 64-bit base_media_decode_time)
    write_full_box(
        &mut traf_body,
        *b"tfdt",
        1,
        0,
        &base_decode_time.to_be_bytes(),
    )?;

    // trun (FullBox v0, flags = TRUN_FLAGS)
    let trun_start_in_traf_body = traf_body.len();
    let mut trun_body = Vec::with_capacity(8 + samples.len() * 12);
    let sample_count =
        u32::try_from(samples.len()).map_err(|_| RecordError::BoxSizeOverflow(samples.len()))?;
    trun_body.extend_from_slice(&sample_count.to_be_bytes());
    trun_body.extend_from_slice(&0i32.to_be_bytes()); // data_offset placeholder

    let total_payload: usize = samples.iter().map(|s| s.data.len()).sum();
    let mut mdat_payload = Vec::with_capacity(total_payload);

    for (sample, dur) in samples.into_iter().zip(durations) {
        let sz = u32::try_from(sample.data.len())
            .map_err(|_| RecordError::BoxSizeOverflow(sample.data.len()))?;
        let flags = if sample.is_keyframe {
            SAMPLE_FLAGS_KEYFRAME
        } else {
            SAMPLE_FLAGS_DELTA
        };
        trun_body.extend_from_slice(&dur.to_be_bytes());
        trun_body.extend_from_slice(&sz.to_be_bytes());
        trun_body.extend_from_slice(&flags.to_be_bytes());
        mdat_payload.extend_from_slice(&sample.data);
    }

    write_full_box(&mut traf_body, *b"trun", 0, TRUN_FLAGS, &trun_body)?;

    let mut traf_box = Vec::with_capacity(8 + traf_body.len());
    write_box(&mut traf_box, *b"traf", &traf_body)?;

    // Offset of trun's 4-byte `data_offset` field relative to the start of `traf_box`:
    // traf header (8) + trun start in traf_body + trun FullBox header (12) + sample_count (4)
    let data_offset_pos_in_traf = 8 + trun_start_in_traf_body + 12 + 4;

    Ok((traf_box, data_offset_pos_in_traf, mdat_payload))
}

fn validate_video_for_fmp4(v: &VideoTrackConfig) -> Result<()> {
    match v.codec {
        VideoCodec::H264 | VideoCodec::H265 | VideoCodec::Av1 | VideoCodec::Vp9 => {}
        VideoCodec::Vp8 => return Err(RecordError::UnsupportedCodec(VideoCodec::Vp8)),
    }
    if v.width == 0
        || v.height == 0
        || v.width > u32::from(u16::MAX)
        || v.height > u32::from(u16::MAX)
    {
        return Err(RecordError::InvalidCodecConfig(
            "video dimensions must be between 1 and 65535 for fMP4",
        ));
    }
    if v.clock_rate == 0 {
        return Err(RecordError::InvalidClockRate(0));
    }
    Ok(())
}

fn validate_audio_for_fmp4(a: &AudioTrackConfig) -> Result<()> {
    match a.codec {
        AudioCodec::Opus => {}
    }
    if a.channels == 0 || a.channels > 255 {
        return Err(RecordError::InvalidCodecConfig(
            "Opus channel count must be between 1 and 255",
        ));
    }
    if a.sample_rate == 0 {
        return Err(RecordError::InvalidCodecConfig(
            "audio sample rate must be greater than zero",
        ));
    }
    if a.clock_rate == 0 {
        return Err(RecordError::InvalidClockRate(0));
    }
    Ok(())
}

fn ms_to_ticks(ms: u64, timescale: u32) -> Result<u64> {
    let ticks = (u128::from(ms) * u128::from(timescale)) / 1_000;
    u64::try_from(ticks).map_err(|_| RecordError::TimestampOverflow)
}

fn write_box(out: &mut Vec<u8>, box_type: [u8; 4], body: &[u8]) -> Result<()> {
    let total = 8usize
        .checked_add(body.len())
        .ok_or(RecordError::BoxSizeOverflow(body.len()))?;
    let size = u32::try_from(total).map_err(|_| RecordError::BoxSizeOverflow(total))?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&box_type);
    out.extend_from_slice(body);
    Ok(())
}

fn write_full_box(
    out: &mut Vec<u8>,
    box_type: [u8; 4],
    version: u8,
    flags: u32,
    body: &[u8],
) -> Result<()> {
    let total = 12usize
        .checked_add(body.len())
        .ok_or(RecordError::BoxSizeOverflow(body.len()))?;
    let size = u32::try_from(total).map_err(|_| RecordError::BoxSizeOverflow(total))?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&box_type);
    out.push(version);
    out.push(((flags >> 16) & 0xFF) as u8);
    out.push(((flags >> 8) & 0xFF) as u8);
    out.push((flags & 0xFF) as u8);
    out.extend_from_slice(body);
    Ok(())
}

fn write_ftyp(out: &mut Vec<u8>) -> Result<()> {
    let mut body = Vec::with_capacity(24);
    body.extend_from_slice(b"iso5"); // major_brand
    body.extend_from_slice(&512u32.to_be_bytes()); // minor_version
    body.extend_from_slice(b"iso5");
    body.extend_from_slice(b"iso6");
    body.extend_from_slice(b"mp41");
    body.extend_from_slice(b"cmfc");
    write_box(out, *b"ftyp", &body)
}

fn write_mvhd(out: &mut Vec<u8>, next_track_id: u32) -> Result<()> {
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&1000u32.to_be_bytes()); // timescale (1 ms)
    body.extend_from_slice(&0u32.to_be_bytes()); // duration (0 for fragmented)
    body.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate = 1.0
    body.extend_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    body.extend_from_slice(&[0u8; 10]); // reserved
    for &m in &IDENTITY_MATRIX {
        body.extend_from_slice(&m.to_be_bytes());
    }
    body.extend_from_slice(&[0u8; 24]); // pre_defined[6]
    body.extend_from_slice(&next_track_id.to_be_bytes());
    write_full_box(out, *b"mvhd", 0, 0, &body)
}

fn write_tkhd(
    out: &mut Vec<u8>,
    track_id: u32,
    is_audio: bool,
    width: u32,
    height: u32,
) -> Result<()> {
    let mut body = Vec::with_capacity(80);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&track_id.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    body.extend_from_slice(&0u32.to_be_bytes()); // duration
    body.extend_from_slice(&[0u8; 8]); // reserved2
    body.extend_from_slice(&0u16.to_be_bytes()); // layer
    body.extend_from_slice(&0u16.to_be_bytes()); // alternate_group
    let volume: u16 = if is_audio { 0x0100 } else { 0 };
    body.extend_from_slice(&volume.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // reserved3
    for &m in &IDENTITY_MATRIX {
        body.extend_from_slice(&m.to_be_bytes());
    }
    body.extend_from_slice(&(width << 16).to_be_bytes()); // 16.16 fixed-point width
    body.extend_from_slice(&(height << 16).to_be_bytes()); // 16.16 fixed-point height
    // flags = 0x03 (track_enabled | track_in_movie)
    write_full_box(out, *b"tkhd", 0, 0x0000_0003, &body)
}

fn write_mdhd(out: &mut Vec<u8>, timescale: u32) -> Result<()> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&timescale.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes()); // duration
    body.extend_from_slice(&0x55C4u16.to_be_bytes()); // language = "und"
    body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    write_full_box(out, *b"mdhd", 0, 0, &body)
}

fn write_hdlr(out: &mut Vec<u8>, handler_type: [u8; 4], name: &[u8]) -> Result<()> {
    let mut body = Vec::with_capacity(20 + name.len());
    body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    body.extend_from_slice(&handler_type);
    body.extend_from_slice(&[0u8; 12]); // reserved
    body.extend_from_slice(name);
    write_full_box(out, *b"hdlr", 0, 0, &body)
}

fn write_dinf(out: &mut Vec<u8>) -> Result<()> {
    let mut url_box = Vec::with_capacity(12);
    write_full_box(&mut url_box, *b"url ", 0, 0x0000_0001, &[])?;

    let mut dref_body = Vec::with_capacity(4 + url_box.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    dref_body.extend_from_slice(&url_box);

    let mut dinf_body = Vec::with_capacity(16 + dref_body.len());
    write_full_box(&mut dinf_body, *b"dref", 0, 0, &dref_body)?;
    write_box(out, *b"dinf", &dinf_body)
}

fn write_empty_sample_table_stubs(stbl_body: &mut Vec<u8>) -> Result<()> {
    // stts: entry_count = 0
    write_full_box(stbl_body, *b"stts", 0, 0, &0u32.to_be_bytes())?;
    // stsc: entry_count = 0
    write_full_box(stbl_body, *b"stsc", 0, 0, &0u32.to_be_bytes())?;
    // stsz: sample_size = 0, sample_count = 0
    write_full_box(stbl_body, *b"stsz", 0, 0, &[0u8; 8])?;
    // stco: entry_count = 0
    write_full_box(stbl_body, *b"stco", 0, 0, &0u32.to_be_bytes())?;
    Ok(())
}

fn write_video_trak(out: &mut Vec<u8>, track_id: u32, v: &VideoTrackConfig) -> Result<()> {
    let mut trak_body = Vec::with_capacity(256);
    write_tkhd(&mut trak_body, track_id, false, v.width, v.height)?;

    let mut mdia_body = Vec::with_capacity(256);
    write_mdhd(&mut mdia_body, v.clock_rate)?;
    write_hdlr(&mut mdia_body, *b"vide", b"VideoHandler\0")?;

    let mut minf_body = Vec::with_capacity(256);
    // vmhd (FullBox v0, flags = 1, 8 zero bytes)
    write_full_box(&mut minf_body, *b"vmhd", 0, 0x0000_0001, &[0u8; 8])?;
    write_dinf(&mut minf_body)?;

    let mut stbl_body = Vec::with_capacity(200);
    write_video_stsd(&mut stbl_body, v)?;
    write_empty_sample_table_stubs(&mut stbl_body)?;
    write_box(&mut minf_body, *b"stbl", &stbl_body)?;

    write_box(&mut mdia_body, *b"minf", &minf_body)?;
    write_box(&mut trak_body, *b"mdia", &mdia_body)?;
    write_box(out, *b"trak", &trak_body)
}

fn write_video_stsd(out: &mut Vec<u8>, v: &VideoTrackConfig) -> Result<()> {
    let sample_entry_type = match v.codec {
        VideoCodec::H264 => *b"avc1",
        VideoCodec::H265 => *b"hvc1",
        VideoCodec::Av1 => *b"av01",
        VideoCodec::Vp9 => *b"vp09",
        VideoCodec::Vp8 => return Err(RecordError::UnsupportedCodec(VideoCodec::Vp8)),
    };

    let mut entry_body = Vec::with_capacity(128);
    entry_body.extend_from_slice(&[0u8; 6]); // reserved
    entry_body.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    entry_body.extend_from_slice(&[0u8; 16]); // pre_defined + reserved + pre_defined2[3]
    entry_body.extend_from_slice(&(v.width as u16).to_be_bytes());
    entry_body.extend_from_slice(&(v.height as u16).to_be_bytes());
    entry_body.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution (72 dpi)
    entry_body.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution (72 dpi)
    entry_body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    entry_body.extend_from_slice(&1u16.to_be_bytes()); // frame_count
    entry_body.extend_from_slice(&[0u8; 32]); // compressorname
    entry_body.extend_from_slice(&0x0018u16.to_be_bytes()); // depth = 24
    entry_body.extend_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1

    match v.codec {
        VideoCodec::H264 => {
            // Minimal valid Baseline L3.1 AVCDecoderConfigurationRecord if caller omitted codec_private.
            const DEFAULT_AVCC: &[u8] = &[0x01, 0x42, 0xC0, 0x1F, 0xFF, 0xE0, 0x00];
            let payload = if v.codec_private.is_empty() {
                DEFAULT_AVCC
            } else {
                &v.codec_private
            };
            write_box(&mut entry_body, *b"avcC", payload)?;
        }
        VideoCodec::H265 => {
            // Minimal valid 23-byte HEVCDecoderConfigurationRecord if caller omitted codec_private.
            const DEFAULT_HVCC: &[u8] = &[
                0x01, // configurationVersion = 1
                0x01, // general_profile_idc = 1 (Main)
                0x60, 0x00, 0x00, 0x00, // general_profile_compatibility_flags
                0x90, 0x00, 0x00, 0x00, 0x00, 0x00, // general_constraint_indicator_flags
                0x5D, // general_level_idc = 93 (Level 3.1)
                0xF0, 0x00, // min_spatial_segmentation_idc
                0xFC, // parallelismType
                0xFD, // chromaFormat = 1 (4:2:0)
                0xF8, // bitDepthLumaMinus8 = 0
                0xF8, // bitDepthChromaMinus8 = 0
                0x00, 0x00, // avgFrameRate
                0x0F, // constantFrameRate/numTemporalLayers/lengthSizeMinusOne=3
                0x00, // numOfArrays = 0
            ];
            let payload = if v.codec_private.is_empty() {
                DEFAULT_HVCC
            } else {
                &v.codec_private
            };
            write_box(&mut entry_body, *b"hvcC", payload)?;
        }
        VideoCodec::Av1 => {
            // Minimal 4-byte AV1CodecConfigurationRecord (marker=1, version=1, profile=0, level=4, 8-bit 4:2:0).
            const DEFAULT_AV1C: &[u8] = &[0x81, 0x04, 0x0C, 0x00];
            let payload = if v.codec_private.is_empty() {
                DEFAULT_AV1C
            } else {
                &v.codec_private
            };
            write_box(&mut entry_body, *b"av1C", payload)?;
        }
        VideoCodec::Vp9 => {
            // VPCodecConfigurationBox (`vpcC`) is a FullBox (version = 1, flags = 0).
            const DEFAULT_VPCC: &[u8] = &[
                0x00, // profile = 0
                0x0A, // level = 10 (1.0)
                0x82, // bitDepth=8 (0x80) | chromaSubsampling=1 (0x02) | videoFullRangeFlag=0
                0x01, // colourPrimaries = BT.709
                0x01, // transferCharacteristics = BT.709
                0x01, // matrixCoefficients = BT.709
                0x00, 0x00, // codecInitializationDataSize = 0
            ];
            let payload = if v.codec_private.is_empty() {
                DEFAULT_VPCC
            } else {
                &v.codec_private
            };
            write_full_box(&mut entry_body, *b"vpcC", 1, 0, payload)?;
        }
        VideoCodec::Vp8 => return Err(RecordError::UnsupportedCodec(VideoCodec::Vp8)),
    }

    let mut stsd_body = Vec::with_capacity(12 + entry_body.len());
    stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    write_box(&mut stsd_body, sample_entry_type, &entry_body)?;
    write_full_box(out, *b"stsd", 0, 0, &stsd_body)
}

fn write_audio_trak(out: &mut Vec<u8>, track_id: u32, a: &AudioTrackConfig) -> Result<()> {
    let mut trak_body = Vec::with_capacity(256);
    write_tkhd(&mut trak_body, track_id, true, 0, 0)?;

    let mut mdia_body = Vec::with_capacity(256);
    write_mdhd(&mut mdia_body, a.clock_rate)?;
    write_hdlr(&mut mdia_body, *b"soun", b"SoundHandler\0")?;

    let mut minf_body = Vec::with_capacity(256);
    // smhd (FullBox v0, flags = 0, balance = 0, reserved = 0)
    write_full_box(&mut minf_body, *b"smhd", 0, 0, &[0u8; 4])?;
    write_dinf(&mut minf_body)?;

    let mut stbl_body = Vec::with_capacity(160);
    write_audio_stsd(&mut stbl_body, a)?;
    write_empty_sample_table_stubs(&mut stbl_body)?;
    write_box(&mut minf_body, *b"stbl", &stbl_body)?;

    write_box(&mut mdia_body, *b"minf", &minf_body)?;
    write_box(&mut trak_body, *b"mdia", &mdia_body)?;
    write_box(out, *b"trak", &trak_body)
}

fn write_audio_stsd(out: &mut Vec<u8>, a: &AudioTrackConfig) -> Result<()> {
    let mut entry_body = Vec::with_capacity(64);
    entry_body.extend_from_slice(&[0u8; 6]); // reserved
    entry_body.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    entry_body.extend_from_slice(&[0u8; 8]); // reserved[2]
    entry_body.extend_from_slice(&a.channels.to_be_bytes());
    entry_body.extend_from_slice(&16u16.to_be_bytes()); // samplesize = 16
    entry_body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    entry_body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    let sample_rate_16_16 = (a.sample_rate & 0xFFFF) << 16;
    entry_body.extend_from_slice(&sample_rate_16_16.to_be_bytes());

    // dOps (OpusSpecificBox per Encapsulation of Opus in ISO BMFF: big-endian fields!)
    let mut dops = Vec::with_capacity(11);
    dops.push(0); // Version = 0
    dops.push(a.channels as u8); // OutputChannelCount
    dops.extend_from_slice(&a.pre_skip.to_be_bytes()); // PreSkip (BE)
    dops.extend_from_slice(&a.sample_rate.to_be_bytes()); // InputSampleRate (BE)
    dops.extend_from_slice(&a.output_gain.to_be_bytes()); // OutputGain (BE)
    dops.push(0); // ChannelMappingFamily = 0
    write_box(&mut entry_body, *b"dOps", &dops)?;

    let mut stsd_body = Vec::with_capacity(12 + entry_body.len());
    stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    write_box(&mut stsd_body, *b"Opus", &entry_body)?;
    write_full_box(out, *b"stsd", 0, 0, &stsd_body)
}

fn write_trex(out: &mut Vec<u8>, track_id: u32, default_duration: u32) -> Result<()> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&track_id.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes()); // default_sample_description_index
    body.extend_from_slice(&default_duration.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_size
    body.extend_from_slice(&0u32.to_be_bytes()); // default_sample_flags
    write_full_box(out, *b"trex", 0, 0, &body)
}

fn write_mfhd(out: &mut Vec<u8>, sequence_number: u32) -> Result<()> {
    write_full_box(out, *b"mfhd", 0, 0, &sequence_number.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parsed ISO BMFF box view for structural validation in unit tests.
    #[derive(Debug)]
    struct Mp4Box<'a> {
        box_type: [u8; 4],
        offset: usize,
        size: usize,
        body: &'a [u8],
    }

    fn parse_boxes(data: &[u8]) -> Vec<Mp4Box<'_>> {
        let mut boxes = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            assert!(pos + 8 <= data.len(), "truncated box header at {pos}");
            let size = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
                as usize;
            let box_type = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
            assert!(
                size >= 8 && pos + size <= data.len(),
                "invalid box size {size} at {pos}"
            );
            boxes.push(Mp4Box {
                box_type,
                offset: pos,
                size,
                body: &data[pos + 8..pos + size],
            });
            pos += size;
        }
        boxes
    }

    fn find_box<'a>(boxes: &'a [Mp4Box<'a>], fourcc: &[u8; 4]) -> &'a Mp4Box<'a> {
        boxes
            .iter()
            .find(|b| &b.box_type == fourcc)
            .unwrap_or_else(|| panic!("missing box {:?}", std::str::from_utf8(fourcc)))
    }

    #[test]
    fn fmp4_init_segment_supports_h264_h265_av1_vp9_and_opus_and_rejects_vp8() {
        // VP8 is unsupported in CMAF/fMP4.
        let vp8 = VideoTrackConfig::new(VideoCodec::Vp8, 640, 480);
        assert!(matches!(
            Fmp4Muxer::new(Fmp4Config::new(Some(vp8), None)),
            Err(RecordError::UnsupportedCodec(VideoCodec::Vp8))
        ));

        let cases = [
            (
                VideoCodec::H264,
                *b"avc1",
                *b"avcC",
                vec![1, 0x64, 0, 0x1F, 0xFF, 0xE0, 0],
            ),
            (
                VideoCodec::H265,
                *b"hvc1",
                *b"hvcC",
                vec![
                    1, 1, 0x60, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 0x5D, 0xF0, 0, 0xFC, 0xFD, 0xF8,
                    0xF8, 0, 0, 0x0F, 0,
                ],
            ),
            (
                VideoCodec::Av1,
                *b"av01",
                *b"av1C",
                vec![0x81, 0x04, 0x0C, 0x00],
            ),
            (
                VideoCodec::Vp9,
                *b"vp09",
                *b"vpcC",
                vec![0, 0x0A, 0x82, 1, 1, 1, 0, 0],
            ),
        ];

        for (codec, sample_4cc, cfg_4cc, codec_priv) in cases {
            let video = VideoTrackConfig::new(codec, 1920, 1080).with_codec_private(codec_priv);
            let audio = AudioTrackConfig::opus(48_000, 2);
            let muxer = Fmp4Muxer::new(Fmp4Config::new(Some(video), Some(audio))).unwrap();
            let init = muxer.init_segment().unwrap();

            let top = parse_boxes(&init);
            assert_eq!(top.len(), 2);
            assert_eq!(&top[0].box_type, b"ftyp");
            assert_eq!(&top[1].box_type, b"moov");

            let moov_children = parse_boxes(top[1].body);
            let _mvhd = find_box(&moov_children, b"mvhd");
            let mvex = find_box(&moov_children, b"mvex");
            let trex_boxes = parse_boxes(mvex.body);
            assert_eq!(trex_boxes.len(), 2);
            assert!(trex_boxes.iter().all(|b| &b.box_type == b"trex"));

            let traks: Vec<_> = moov_children
                .iter()
                .filter(|b| &b.box_type == b"trak")
                .collect();
            assert_eq!(traks.len(), 2);

            // Inspect video trak -> mdia -> minf -> stbl -> stsd -> <sample_4cc> -> <cfg_4cc>
            let v_trak = parse_boxes(traks[0].body);
            let _tkhd = find_box(&v_trak, b"tkhd");
            let v_mdia = parse_boxes(find_box(&v_trak, b"mdia").body);
            let _mdhd = find_box(&v_mdia, b"mdhd");
            let v_hdlr = find_box(&v_mdia, b"hdlr");
            assert_eq!(&v_hdlr.body[8..12], b"vide");
            let v_minf = parse_boxes(find_box(&v_mdia, b"minf").body);
            let v_stbl = parse_boxes(find_box(&v_minf, b"stbl").body);
            let v_stsd = find_box(&v_stbl, b"stsd");
            // stsd FullBox body: version/flags (4) + entry_count (4) + entry boxes
            let v_entries = parse_boxes(&v_stsd.body[8..]);
            assert_eq!(v_entries.len(), 1);
            assert_eq!(v_entries[0].box_type, sample_4cc);
            // VideoSampleEntry fixed header = 78 bytes before child boxes
            let v_cfg_boxes = parse_boxes(&v_entries[0].body[78..]);
            assert_eq!(v_cfg_boxes[0].box_type, cfg_4cc);

            // Inspect audio trak -> stsd -> Opus -> dOps
            let a_trak = parse_boxes(traks[1].body);
            let a_mdia = parse_boxes(find_box(&a_trak, b"mdia").body);
            let a_hdlr = find_box(&a_mdia, b"hdlr");
            assert_eq!(&a_hdlr.body[8..12], b"soun");
            let a_minf = parse_boxes(find_box(&a_mdia, b"minf").body);
            let a_stbl = parse_boxes(find_box(&a_minf, b"stbl").body);
            let a_stsd = find_box(&a_stbl, b"stsd");
            let a_entries = parse_boxes(&a_stsd.body[8..]);
            assert_eq!(a_entries.len(), 1);
            assert_eq!(&a_entries[0].box_type, b"Opus");
            // AudioSampleEntry fixed header = 28 bytes before dOps
            let dops_boxes = parse_boxes(&a_entries[0].body[28..]);
            assert_eq!(&dops_boxes[0].box_type, b"dOps");
            assert_eq!(dops_boxes[0].body.len(), 11);
            assert_eq!(dops_boxes[0].body[0], 0); // version
            assert_eq!(dops_boxes[0].body[1], 2); // channels
            assert_eq!(
                u16::from_be_bytes([dops_boxes[0].body[2], dops_boxes[0].body[3]]),
                312
            );
            assert_eq!(
                u32::from_be_bytes([
                    dops_boxes[0].body[4],
                    dops_boxes[0].body[5],
                    dops_boxes[0].body[6],
                    dops_boxes[0].body[7]
                ]),
                48_000
            );
        }
    }

    #[test]
    fn fmp4_multi_fragment_trun_offsets_sequence_numbers_and_tfdt_monotonicity() {
        let video = VideoTrackConfig::new(VideoCodec::H264, 1280, 720);
        let audio = AudioTrackConfig::opus(48_000, 2);
        let mut muxer = Fmp4Muxer::new(Fmp4Config::new(Some(video), Some(audio))).unwrap();

        // Fragment 1 (GOP 1): 2 video frames + 2 audio frames
        assert!(
            muxer
                .write_video_frame(0, None, true, b"H264-IDR-0")
                .unwrap()
                .is_none()
        );
        muxer.write_audio_frame(0, None, b"OPUS-A0").unwrap();
        assert!(
            muxer
                .write_video_frame(3000, None, false, b"H264-P-1")
                .unwrap()
                .is_none()
        );
        muxer
            .write_audio_frame(960, None, b"OPUS-A1-LONGER")
            .unwrap();

        // Fragment 2 triggered by next video keyframe at 6000 ticks
        let frag1 = muxer
            .write_video_frame(6000, None, true, b"H264-IDR-2")
            .unwrap()
            .expect("keyframe should flush fragment 1");
        muxer.write_audio_frame(1920, None, b"OPUS-A2").unwrap();
        let frag2 = muxer
            .finish()
            .unwrap()
            .expect("finish should flush fragment 2");

        // Verify writes after finish fail.
        assert!(matches!(
            muxer.write_video_frame(9000, None, true, b"late"),
            Err(RecordError::AlreadyFinalized)
        ));

        type ParsedSample = (u32, u32, Vec<u8>);
        type ParsedTrackRun = (u32, u64, Vec<ParsedSample>);

        // Helper to validate a moof+mdat fragment and extract exact samples via trun data_offset.
        let verify_fragment = |frag: &[u8], expected_seq: u32| -> Vec<ParsedTrackRun> {
            let top = parse_boxes(frag);
            assert_eq!(top.len(), 2);
            assert_eq!(&top[0].box_type, b"moof");
            assert_eq!(&top[1].box_type, b"mdat");
            assert_eq!(top[0].size + top[1].size, frag.len());

            let moof_pos = top[0].offset;
            let moof_children = parse_boxes(top[0].body);
            let mfhd = find_box(&moof_children, b"mfhd");
            let seq = u32::from_be_bytes([mfhd.body[4], mfhd.body[5], mfhd.body[6], mfhd.body[7]]);
            assert_eq!(seq, expected_seq);

            let mut extracted = Vec::new();
            for traf in moof_children.iter().filter(|b| &b.box_type == b"traf") {
                let traf_children = parse_boxes(traf.body);
                let tfhd = find_box(&traf_children, b"tfhd");
                let track_id =
                    u32::from_be_bytes([tfhd.body[4], tfhd.body[5], tfhd.body[6], tfhd.body[7]]);
                let tfdt = find_box(&traf_children, b"tfdt");
                assert_eq!(tfdt.body[0], 1, "tfdt must be version 1 (64-bit)");
                let base_decode_time = u64::from_be_bytes([
                    tfdt.body[4],
                    tfdt.body[5],
                    tfdt.body[6],
                    tfdt.body[7],
                    tfdt.body[8],
                    tfdt.body[9],
                    tfdt.body[10],
                    tfdt.body[11],
                ]);

                let trun = find_box(&traf_children, b"trun");
                let sample_count =
                    u32::from_be_bytes([trun.body[4], trun.body[5], trun.body[6], trun.body[7]])
                        as usize;
                let data_offset =
                    i32::from_be_bytes([trun.body[8], trun.body[9], trun.body[10], trun.body[11]]);
                assert!(data_offset > 0);
                let mut cursor = moof_pos + (data_offset as usize);
                // Verify offset lands inside mdat payload!
                assert!(cursor >= top[1].offset + 8);

                let mut samples = Vec::with_capacity(sample_count);
                for i in 0..sample_count {
                    let row = 12 + i * 12;
                    let dur = u32::from_be_bytes([
                        trun.body[row],
                        trun.body[row + 1],
                        trun.body[row + 2],
                        trun.body[row + 3],
                    ]);
                    let sz = u32::from_be_bytes([
                        trun.body[row + 4],
                        trun.body[row + 5],
                        trun.body[row + 6],
                        trun.body[row + 7],
                    ]) as usize;
                    let flags = u32::from_be_bytes([
                        trun.body[row + 8],
                        trun.body[row + 9],
                        trun.body[row + 10],
                        trun.body[row + 11],
                    ]);
                    let sample_bytes = frag[cursor..cursor + sz].to_vec();
                    cursor += sz;
                    samples.push((dur, flags, sample_bytes));
                }
                extracted.push((track_id, base_decode_time, samples));
            }
            extracted
        };

        let f1 = verify_fragment(&frag1, 1);
        assert_eq!(f1.len(), 2);
        // Track 1 (video): base_decode_time = 0, exact durations 3000 + 3000 == 6000 (next tfdt!)
        assert_eq!(f1[0].0, 1);
        assert_eq!(f1[0].1, 0);
        assert_eq!(
            f1[0].2,
            vec![
                (3000, SAMPLE_FLAGS_KEYFRAME, b"H264-IDR-0".to_vec()),
                (3000, SAMPLE_FLAGS_DELTA, b"H264-P-1".to_vec()),
            ]
        );
        // Track 2 (audio): base_decode_time = 0
        assert_eq!(f1[1].0, 2);
        assert_eq!(f1[1].1, 0);
        assert_eq!(
            f1[1].2,
            vec![
                (960, SAMPLE_FLAGS_KEYFRAME, b"OPUS-A0".to_vec()),
                (960, SAMPLE_FLAGS_KEYFRAME, b"OPUS-A1-LONGER".to_vec()),
            ]
        );

        let f2 = verify_fragment(&frag2, 2);
        assert_eq!(f2.len(), 2);
        // Track 1 (video): base_decode_time = 6000 == f1_tfdt + sum(f1_durations)
        assert_eq!(f2[0].0, 1);
        assert_eq!(f2[0].1, 6000);
        assert_eq!(
            f2[0].2,
            vec![(3000, SAMPLE_FLAGS_KEYFRAME, b"H264-IDR-2".to_vec())]
        );
        // Track 2 (audio): base_decode_time = 1920 > 0 (monotonic!)
        assert_eq!(f2[1].0, 2);
        assert_eq!(f2[1].1, 1920);
        assert_eq!(
            f2[1].2,
            vec![(960, SAMPLE_FLAGS_KEYFRAME, b"OPUS-A2".to_vec())]
        );
    }

    #[test]
    fn fmp4_audio_only_and_ms_helpers() {
        let mut muxer = Fmp4Muxer::new(Fmp4Config::new(
            None,
            Some(AudioTrackConfig::opus(48_000, 1)),
        ))
        .unwrap();
        assert_eq!(muxer.video_track_id(), None);
        assert_eq!(muxer.audio_track_id(), Some(1));

        let init = muxer.init_segment().unwrap();
        let top = parse_boxes(&init);
        assert_eq!(&top[0].box_type, b"ftyp");
        assert_eq!(&top[1].box_type, b"moov");

        muxer.write_audio_frame_ms(0, b"opus-0").unwrap();
        muxer.write_audio_frame_ms(20, b"opus-1").unwrap();
        let frag = muxer.finish().unwrap().expect("audio fragment");
        let frag_boxes = parse_boxes(&frag);
        assert_eq!(frag_boxes.len(), 2);
        assert_eq!(&frag_boxes[0].box_type, b"moof");
        assert_eq!(&frag_boxes[1].box_type, b"mdat");
    }
}
