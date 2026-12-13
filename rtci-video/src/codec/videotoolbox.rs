//! Hardware-accelerated H.264 and HEVC (H.265) encoding and decoding via Apple's
//! **VideoToolbox** framework (feature `videotoolbox`), loaded dynamically at run time via
//! `libloading` (`dlopen`).
//!
//! Building with `--features videotoolbox` compiles zero C/Objective-C code, requires no Xcode
//! SDK headers, and preserves MSRV `1.89` across all platforms. On macOS, it drives Apple
//! Silicon Media Engine or Intel Quick Sync hardware directly via IOSurface-backed
//! `CVPixelBufferPool`s, with live `set_bitrate` / `set_rates` reconfiguration (no session
//! teardown on bitrate changes) and zero-reordering low-latency WebRTC output (Annex-B).

/// Video codec supported by [`VideoToolboxEncoder`] and [`VideoToolboxDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VideoToolboxCodec {
    /// H.264 / AVC (default Constrained Baseline AutoLevel, configurable via
    /// [`VideoToolboxEncoderConfig`]; Annex-B wire format).
    H264,
    /// H.265 / HEVC (Main AutoLevel, Annex-B wire format).
    Hevc,
}

/// Input pixel format accepted by [`VideoToolboxEncoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum VideoToolboxInputFormat {
    /// 8-bit 4:2:0 planar (`I420`, `kCVPixelFormatType_420YpCbCr8Planar`).
    #[default]
    I420,
    /// 32-bit BGRA (`kCVPixelFormatType_32BGRA`), letting Apple VideoToolbox convert to YUV in
    /// hardware (ideal for macOS ScreenCaptureKit frames).
    Bgra,
}

/// H.264 / AVC profile level requested from [`VideoToolboxEncoder`].
///
/// Only applies when [`VideoToolboxEncoderConfig::codec`] is [`VideoToolboxCodec::H264`];
/// ignored for HEVC sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum VideoToolboxH264Profile {
    /// Constrained Baseline Profile (`profile_idc = 66`, `AutoLevel`) — widest WebRTC
    /// interoperability (default, matching [`VideoToolboxEncoder::new`]).
    #[default]
    ConstrainedBaseline,
    /// Main Profile (`profile_idc = 77`, `AutoLevel`) — adds CABAC entropy coding.
    Main,
    /// High Profile (`profile_idc = 100`, `AutoLevel`) — adds CABAC and 8×8 transforms for
    /// sharper edges and text at the same bitrate.
    High,
}

/// Configuration for [`VideoToolboxEncoder::with_config`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct VideoToolboxEncoderConfig {
    /// Target video codec (H.264 or HEVC).
    pub codec: VideoToolboxCodec,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Expected frame rate in frames per second.
    pub fps: u32,
    /// Target average bitrate in bits per second.
    pub bitrate_bps: u32,
    /// Input pixel format accepted by the encoder.
    pub input_format: VideoToolboxInputFormat,
    /// H.264 profile level (ignored for HEVC).
    pub h264_profile: VideoToolboxH264Profile,
    /// Optional maximum allowed encoded frame QP (`1..=51`, lower = higher quality floor),
    /// mapped to `kVTCompressionPropertyKey_MaxAllowedFrameQP` (macOS 12+).
    pub max_frame_qp: Option<u32>,
    /// Optional compression quality hint (`0.0..=1.0`, higher = better quality), mapped to
    /// `kVTCompressionPropertyKey_Quality`.
    pub quality: Option<f32>,
    /// Optional speed-vs-quality trade-off hint mapped to
    /// `kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality` (macOS 11+).
    /// `Some(false)` prioritizes quality; `Some(true)` prioritizes speed; `None` leaves
    /// VideoToolbox's default untouched.
    pub prioritize_encoding_speed_over_quality: Option<bool>,
}

impl VideoToolboxEncoderConfig {
    /// Creates an encoder configuration with the same defaults as [`VideoToolboxEncoder::new`]
    /// (`I420` input, `ConstrainedBaseline` profile, no QP/quality/speed overrides).
    #[must_use]
    pub fn new(
        codec: VideoToolboxCodec,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
    ) -> Self {
        Self {
            codec,
            width,
            height,
            fps,
            bitrate_bps,
            input_format: VideoToolboxInputFormat::I420,
            h264_profile: VideoToolboxH264Profile::ConstrainedBaseline,
            max_frame_qp: None,
            quality: None,
            prioritize_encoding_speed_over_quality: None,
        }
    }

    /// Sets the input pixel format (`I420` or hardware-converted `Bgra`).
    #[must_use]
    pub fn with_input_format(mut self, fmt: VideoToolboxInputFormat) -> Self {
        self.input_format = fmt;
        self
    }

    /// Sets the H.264 profile level (ignored for HEVC).
    #[must_use]
    pub fn with_h264_profile(mut self, profile: VideoToolboxH264Profile) -> Self {
        self.h264_profile = profile;
        self
    }

    /// Sets the maximum allowed encoded frame QP (`1..=51`; clamped to `1..=51`).
    #[must_use]
    pub fn with_max_frame_qp(mut self, max_qp: u32) -> Self {
        self.max_frame_qp = Some(max_qp.clamp(1, 51));
        self
    }

    /// Sets the compression quality hint (`0.0..=1.0`; clamped to `0.0..=1.0`).
    #[must_use]
    pub fn with_quality(mut self, quality: f32) -> Self {
        self.quality = Some(quality.clamp(0.0, 1.0));
        self
    }

    /// Sets `kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality`.
    ///
    /// Pass `false` to prioritize visual quality over speed, or `true` to prioritize speed.
    #[must_use]
    pub fn with_prioritize_encoding_speed_over_quality(mut self, prioritize_speed: bool) -> Self {
        self.prioritize_encoding_speed_over_quality = Some(prioritize_speed);
        self
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr::{null, null_mut};
    use std::sync::{Mutex, OnceLock};

    use libloading::Library;

    use super::{
        VideoToolboxCodec, VideoToolboxEncoderConfig, VideoToolboxH264Profile,
        VideoToolboxInputFormat,
    };
    use crate::decoder::{DecodeError, DecodedPicture, VideoDecoder};
    use crate::encoder::{EncodeError, EncodedPicture, VideoEncoder};
    use crate::frame::EncodedFrame;
    use crate::picture::{I420, I420Buffer};

    type OSStatus = i32;
    type CVReturn = i32;
    type OSType = u32;
    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFArrayRef = *const c_void;
    type CFIndex = isize;
    type VTCompressionSessionRef = *mut c_void;
    type VTDecompressionSessionRef = *mut c_void;
    type CVPixelBufferRef = *mut c_void;
    type CVPixelBufferPoolRef = *mut c_void;
    type CVImageBufferRef = *mut c_void;
    type CMSampleBufferRef = *mut c_void;
    type CMBlockBufferRef = *mut c_void;
    type CMFormatDescriptionRef = *const c_void;

    const K_CF_NUMBER_SINT32_TYPE: CFIndex = 3;
    const K_CF_NUMBER_FLOAT32_TYPE: CFIndex = 5;
    const K_CF_NUMBER_FLOAT64_TYPE: CFIndex = 6;
    const K_CV_PIXEL_FORMAT_NV12: OSType = u32::from_be_bytes(*b"420v");
    const K_CV_PIXEL_FORMAT_BGRA: OSType = u32::from_be_bytes(*b"BGRA");
    const K_CM_VIDEO_CODEC_H264: OSType = u32::from_be_bytes(*b"avc1");
    const K_CM_VIDEO_CODEC_HEVC: OSType = u32::from_be_bytes(*b"hvc1");
    const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;
    const K_CM_TIME_FLAGS_VALID: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CMTime {
        value: i64,
        timescale: i32,
        flags: u32,
        epoch: i64,
    }

    impl CMTime {
        const fn make(value: i64, timescale: i32) -> Self {
            Self {
                value,
                timescale,
                flags: K_CM_TIME_FLAGS_VALID,
                epoch: 0,
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CMSampleTimingInfo {
        duration: CMTime,
        presentation_time_stamp: CMTime,
        decode_time_stamp: CMTime,
    }

    type VTCompressionOutputCallback = unsafe extern "C" fn(
        output_callback_ref_con: *mut c_void,
        source_frame_ref_con: *mut c_void,
        status: OSStatus,
        info_flags: u32,
        sample_buffer: CMSampleBufferRef,
    );

    type VTDecompressionOutputCallback = unsafe extern "C" fn(
        decompression_output_ref_con: *mut c_void,
        source_frame_ref_con: *mut c_void,
        status: OSStatus,
        info_flags: u32,
        image_buffer: CVImageBufferRef,
        presentation_time_stamp: CMTime,
        presentation_duration: CMTime,
    );

    #[repr(C)]
    struct VTDecompressionOutputCallbackRecord {
        callback: Option<VTDecompressionOutputCallback>,
        ref_con: *mut c_void,
    }

    #[allow(non_snake_case)]
    struct VtApi {
        _cf: Library,
        _cv: Library,
        _cm: Library,
        _vt: Library,

        // CoreFoundation
        CFRelease: unsafe extern "C" fn(cf: CFTypeRef),
        CFDictionaryCreateMutable: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            capacity: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFMutableDictionaryRef,
        CFDictionarySetValue: unsafe extern "C" fn(
            dict: CFMutableDictionaryRef,
            key: *const c_void,
            value: *const c_void,
        ),
        CFDictionaryGetValue:
            unsafe extern "C" fn(dict: CFDictionaryRef, key: *const c_void) -> *const c_void,
        CFNumberCreate: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            the_type: CFIndex,
            value_ptr: *const c_void,
        ) -> CFNumberRef,
        CFArrayGetCount: unsafe extern "C" fn(array: CFArrayRef) -> CFIndex,
        CFArrayGetValueAtIndex:
            unsafe extern "C" fn(array: CFArrayRef, idx: CFIndex) -> *const c_void,
        CFBooleanGetValue: unsafe extern "C" fn(boolean: CFBooleanRef) -> u8,
        kCFBooleanTrue: CFBooleanRef,
        kCFBooleanFalse: CFBooleanRef,
        kCFAllocatorNull: CFAllocatorRef,
        kCFTypeDictionaryKeyCallBacks: *const c_void,
        kCFTypeDictionaryValueCallBacks: *const c_void,

        // CoreVideo
        CVPixelBufferCreate: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            width: usize,
            height: usize,
            pixel_format_type: OSType,
            pixel_buffer_attributes: CFDictionaryRef,
            pixel_buffer_out: *mut CVPixelBufferRef,
        ) -> CVReturn,
        CVPixelBufferPoolCreatePixelBuffer: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            pixel_buffer_pool: CVPixelBufferPoolRef,
            pixel_buffer_out: *mut CVPixelBufferRef,
        ) -> CVReturn,
        CVPixelBufferLockBaseAddress:
            unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef, lock_flags: u64) -> CVReturn,
        CVPixelBufferUnlockBaseAddress:
            unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef, unlock_flags: u64) -> CVReturn,
        CVPixelBufferGetBaseAddress:
            unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef) -> *mut c_void,
        CVPixelBufferGetBytesPerRow: unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef) -> usize,
        CVPixelBufferGetBaseAddressOfPlane:
            unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef, plane_index: usize) -> *mut c_void,
        CVPixelBufferGetBytesPerRowOfPlane:
            unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef, plane_index: usize) -> usize,
        CVPixelBufferGetWidth: unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef) -> usize,
        CVPixelBufferGetHeight: unsafe extern "C" fn(pixel_buffer: CVPixelBufferRef) -> usize,
        kCVPixelBufferPixelFormatTypeKey: CFStringRef,
        kCVPixelBufferWidthKey: CFStringRef,
        kCVPixelBufferHeightKey: CFStringRef,
        kCVPixelBufferIOSurfacePropertiesKey: CFStringRef,

        // CoreMedia
        CMSampleBufferGetFormatDescription:
            unsafe extern "C" fn(sbuf: CMSampleBufferRef) -> CMFormatDescriptionRef,
        CMSampleBufferGetDataBuffer:
            unsafe extern "C" fn(sbuf: CMSampleBufferRef) -> CMBlockBufferRef,
        CMSampleBufferGetSampleAttachmentsArray:
            unsafe extern "C" fn(sbuf: CMSampleBufferRef, create_if_necessary: u8) -> CFArrayRef,
        CMSampleBufferCreateReady: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            data_buffer: CMBlockBufferRef,
            format_description: CMFormatDescriptionRef,
            num_samples: CFIndex,
            num_sample_timing_entries: CFIndex,
            sample_timing_array: *const CMSampleTimingInfo,
            num_sample_size_entries: CFIndex,
            sample_size_array: *const usize,
            sample_buffer_out: *mut CMSampleBufferRef,
        ) -> OSStatus,
        CMBlockBufferGetDataPointer: unsafe extern "C" fn(
            the_buffer: CMBlockBufferRef,
            offset: usize,
            length_at_offset_out: *mut usize,
            total_length_out: *mut usize,
            data_pointer_out: *mut *mut c_char,
        ) -> OSStatus,
        CMBlockBufferCopyDataBytes: unsafe extern "C" fn(
            the_source_buffer: CMBlockBufferRef,
            offset_to_data: usize,
            data_length: usize,
            destination: *mut c_void,
        ) -> OSStatus,
        CMBlockBufferCreateWithMemoryBlock: unsafe extern "C" fn(
            structure_allocator: CFAllocatorRef,
            memory_block: *mut c_void,
            block_length: usize,
            block_allocator: CFAllocatorRef,
            custom_block_source: *const c_void,
            offset_to_data: usize,
            data_length: usize,
            flags: u32,
            block_buffer_out: *mut CMBlockBufferRef,
        ) -> OSStatus,
        CMVideoFormatDescriptionCreateFromH264ParameterSets: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            parameter_set_count: usize,
            parameter_set_pointers: *const *const u8,
            parameter_set_sizes: *const usize,
            nal_unit_header_length: c_int,
            format_description_out: *mut CMFormatDescriptionRef,
        )
            -> OSStatus,
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex: unsafe extern "C" fn(
            video_desc: CMFormatDescriptionRef,
            parameter_set_index: usize,
            parameter_set_pointer_out: *mut *const u8,
            parameter_set_size_out: *mut usize,
            parameter_set_count_out: *mut usize,
            nal_unit_header_length_out: *mut c_int,
        )
            -> OSStatus,
        CMVideoFormatDescriptionCreateFromHEVCParameterSets: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            parameter_set_count: usize,
            parameter_set_pointers: *const *const u8,
            parameter_set_sizes: *const usize,
            nal_unit_header_length: c_int,
            extensions: CFDictionaryRef,
            format_description_out: *mut CMFormatDescriptionRef,
        )
            -> OSStatus,
        CMVideoFormatDescriptionGetHEVCParameterSetAtIndex: unsafe extern "C" fn(
            video_desc: CMFormatDescriptionRef,
            parameter_set_index: usize,
            parameter_set_pointer_out: *mut *const u8,
            parameter_set_size_out: *mut usize,
            parameter_set_count_out: *mut usize,
            nal_unit_header_length_out: *mut c_int,
        )
            -> OSStatus,
        kCMSampleAttachmentKey_NotSync: CFStringRef,

        // VideoToolbox
        VTCompressionSessionCreate: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            width: i32,
            height: i32,
            codec_type: OSType,
            encoder_specification: CFDictionaryRef,
            source_image_buffer_attributes: CFDictionaryRef,
            compressed_data_allocator: CFAllocatorRef,
            output_callback: Option<VTCompressionOutputCallback>,
            output_callback_ref_con: *mut c_void,
            compression_session_out: *mut VTCompressionSessionRef,
        ) -> OSStatus,
        VTCompressionSessionGetPixelBufferPool:
            unsafe extern "C" fn(session: VTCompressionSessionRef) -> CVPixelBufferPoolRef,
        VTCompressionSessionPrepareToEncodeFrames:
            unsafe extern "C" fn(session: VTCompressionSessionRef) -> OSStatus,
        VTCompressionSessionEncodeFrame: unsafe extern "C" fn(
            session: VTCompressionSessionRef,
            image_buffer: CVImageBufferRef,
            presentation_time_stamp: CMTime,
            duration: CMTime,
            frame_properties: CFDictionaryRef,
            source_frame_refcon: *mut c_void,
            info_flags_out: *mut u32,
        ) -> OSStatus,
        VTCompressionSessionCompleteFrames: unsafe extern "C" fn(
            session: VTCompressionSessionRef,
            complete_until_pts: CMTime,
        ) -> OSStatus,
        VTCompressionSessionInvalidate: unsafe extern "C" fn(session: VTCompressionSessionRef),
        VTSessionSetProperty: unsafe extern "C" fn(
            session: *mut c_void,
            property_key: CFStringRef,
            property_value: CFTypeRef,
        ) -> OSStatus,
        VTSessionCopyProperty: unsafe extern "C" fn(
            session: *mut c_void,
            property_key: CFStringRef,
            allocator: CFAllocatorRef,
            property_value_out: *mut CFTypeRef,
        ) -> OSStatus,
        VTDecompressionSessionCreate: unsafe extern "C" fn(
            allocator: CFAllocatorRef,
            video_format_description: CMFormatDescriptionRef,
            video_decoder_specification: CFDictionaryRef,
            destination_image_buffer_attributes: CFDictionaryRef,
            output_callback: *const VTDecompressionOutputCallbackRecord,
            decompression_session_out: *mut VTDecompressionSessionRef,
        ) -> OSStatus,
        VTDecompressionSessionDecodeFrame: unsafe extern "C" fn(
            session: VTDecompressionSessionRef,
            sample_buffer: CMSampleBufferRef,
            decode_flags: u32,
            source_frame_ref_con: *mut c_void,
            info_flags_out: *mut u32,
        ) -> OSStatus,
        VTDecompressionSessionWaitForAsynchronousFrames:
            unsafe extern "C" fn(session: VTDecompressionSessionRef) -> OSStatus,
        VTDecompressionSessionInvalidate: unsafe extern "C" fn(session: VTDecompressionSessionRef),

        kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: CFStringRef,
        kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder: CFStringRef,
        kVTCompressionPropertyKey_RealTime: CFStringRef,
        kVTCompressionPropertyKey_AllowFrameReordering: CFStringRef,
        kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality: Option<CFStringRef>,
        kVTCompressionPropertyKey_MaxAllowedFrameQP: Option<CFStringRef>,
        kVTCompressionPropertyKey_Quality: Option<CFStringRef>,
        kVTCompressionPropertyKey_AverageBitRate: CFStringRef,
        kVTCompressionPropertyKey_ExpectedFrameRate: CFStringRef,
        kVTCompressionPropertyKey_MaxKeyFrameInterval: CFStringRef,
        kVTCompressionPropertyKey_ProfileLevel: CFStringRef,
        kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel: Option<CFStringRef>,
        kVTProfileLevel_H264_Baseline_AutoLevel: CFStringRef,
        kVTProfileLevel_H264_Main_AutoLevel: Option<CFStringRef>,
        kVTProfileLevel_H264_High_AutoLevel: Option<CFStringRef>,
        kVTProfileLevel_HEVC_Main_AutoLevel: Option<CFStringRef>,
        kVTEncodeFrameOptionKey_ForceKeyFrame: CFStringRef,
        kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: CFStringRef,
        kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder: CFStringRef,
        kVTDecompressionPropertyKey_RealTime: CFStringRef,
    }

    // SAFETY: All function pointers and immutable CF constant pointers loaded from Apple's
    // system frameworks are thread-safe to read across threads for the lifetime of the process.
    unsafe impl Send for VtApi {}
    // SAFETY: All function pointers and immutable CF constant pointers are read-only.
    unsafe impl Sync for VtApi {}

    /// # Safety
    /// Caller ensures `T` matches the exact C ABI type of `name` in `lib`.
    unsafe fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
        // SAFETY: Caller ensures `T` matches the exact C ABI type of `name`.
        unsafe { lib.get::<T>(name) }
            .map(|s| *s)
            .map_err(|e| format!("missing symbol {}: {e}", String::from_utf8_lossy(name)))
    }

    /// # Safety
    /// `name` must name a valid exported `CFTypeRef` symbol in `lib`.
    unsafe fn cf_const(lib: &Library, name: &[u8]) -> Result<CFTypeRef, String> {
        // SAFETY: Exported CF constants are `*const c_void` globals in the framework binary.
        unsafe { lib.get::<*const CFTypeRef>(name) }
            .map(|s| {
                // SAFETY: Dereferencing the exported global pointer to read the CF constant.
                unsafe { **s }
            })
            .map_err(|e| format!("missing CF constant {}: {e}", String::from_utf8_lossy(name)))
    }

    /// # Safety
    /// If present, `name` must name an exported `CFTypeRef` symbol in `lib`.
    unsafe fn cf_const_opt(lib: &Library, name: &[u8]) -> Option<CFTypeRef> {
        // SAFETY: Optional macOS-version-gated CF constant lookup.
        unsafe { lib.get::<*const CFTypeRef>(name) }.ok().map(|s| {
            // SAFETY: Dereferencing the exported global pointer to read the CF constant.
            unsafe { **s }
        })
    }

    fn load_api() -> Result<&'static VtApi, String> {
        static API: OnceLock<Result<VtApi, String>> = OnceLock::new();
        API.get_or_init(|| {
            // SAFETY: Loading Apple's system frameworks and resolving their documented C API.
            unsafe {
                let cf = Library::new(
                    "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                )
                .map_err(|e| format!("CoreFoundation: {e}"))?;
                let cv = Library::new("/System/Library/Frameworks/CoreVideo.framework/CoreVideo")
                    .map_err(|e| format!("CoreVideo: {e}"))?;
                let cm = Library::new("/System/Library/Frameworks/CoreMedia.framework/CoreMedia")
                    .map_err(|e| format!("CoreMedia: {e}"))?;
                let vt =
                    Library::new("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox")
                        .map_err(|e| format!("VideoToolbox: {e}"))?;

                let dict_key_cbs = *cf
                    .get::<*const c_void>(b"kCFTypeDictionaryKeyCallBacks\0")
                    .map_err(|e| format!("kCFTypeDictionaryKeyCallBacks: {e}"))?;
                let dict_val_cbs = *cf
                    .get::<*const c_void>(b"kCFTypeDictionaryValueCallBacks\0")
                    .map_err(|e| format!("kCFTypeDictionaryValueCallBacks: {e}"))?;

                let api = VtApi {
                    CFRelease: sym(&cf, b"CFRelease\0")?,
                    CFDictionaryCreateMutable: sym(&cf, b"CFDictionaryCreateMutable\0")?,
                    CFDictionarySetValue: sym(&cf, b"CFDictionarySetValue\0")?,
                    CFDictionaryGetValue: sym(&cf, b"CFDictionaryGetValue\0")?,
                    CFNumberCreate: sym(&cf, b"CFNumberCreate\0")?,
                    CFArrayGetCount: sym(&cf, b"CFArrayGetCount\0")?,
                    CFArrayGetValueAtIndex: sym(&cf, b"CFArrayGetValueAtIndex\0")?,
                    CFBooleanGetValue: sym(&cf, b"CFBooleanGetValue\0")?,
                    kCFBooleanTrue: cf_const(&cf, b"kCFBooleanTrue\0")?,
                    kCFBooleanFalse: cf_const(&cf, b"kCFBooleanFalse\0")?,
                    kCFAllocatorNull: cf_const(&cf, b"kCFAllocatorNull\0")?,
                    kCFTypeDictionaryKeyCallBacks: dict_key_cbs,
                    kCFTypeDictionaryValueCallBacks: dict_val_cbs,

                    CVPixelBufferCreate: sym(&cv, b"CVPixelBufferCreate\0")?,
                    CVPixelBufferPoolCreatePixelBuffer: sym(
                        &cv,
                        b"CVPixelBufferPoolCreatePixelBuffer\0",
                    )?,
                    CVPixelBufferLockBaseAddress: sym(&cv, b"CVPixelBufferLockBaseAddress\0")?,
                    CVPixelBufferUnlockBaseAddress: sym(&cv, b"CVPixelBufferUnlockBaseAddress\0")?,
                    CVPixelBufferGetBaseAddress: sym(&cv, b"CVPixelBufferGetBaseAddress\0")?,
                    CVPixelBufferGetBytesPerRow: sym(&cv, b"CVPixelBufferGetBytesPerRow\0")?,
                    CVPixelBufferGetBaseAddressOfPlane: sym(
                        &cv,
                        b"CVPixelBufferGetBaseAddressOfPlane\0",
                    )?,
                    CVPixelBufferGetBytesPerRowOfPlane: sym(
                        &cv,
                        b"CVPixelBufferGetBytesPerRowOfPlane\0",
                    )?,
                    CVPixelBufferGetWidth: sym(&cv, b"CVPixelBufferGetWidth\0")?,
                    CVPixelBufferGetHeight: sym(&cv, b"CVPixelBufferGetHeight\0")?,
                    kCVPixelBufferPixelFormatTypeKey: cf_const(
                        &cv,
                        b"kCVPixelBufferPixelFormatTypeKey\0",
                    )?,
                    kCVPixelBufferWidthKey: cf_const(&cv, b"kCVPixelBufferWidthKey\0")?,
                    kCVPixelBufferHeightKey: cf_const(&cv, b"kCVPixelBufferHeightKey\0")?,
                    kCVPixelBufferIOSurfacePropertiesKey: cf_const(
                        &cv,
                        b"kCVPixelBufferIOSurfacePropertiesKey\0",
                    )?,

                    CMSampleBufferGetFormatDescription: sym(
                        &cm,
                        b"CMSampleBufferGetFormatDescription\0",
                    )?,
                    CMSampleBufferGetDataBuffer: sym(&cm, b"CMSampleBufferGetDataBuffer\0")?,
                    CMSampleBufferGetSampleAttachmentsArray: sym(
                        &cm,
                        b"CMSampleBufferGetSampleAttachmentsArray\0",
                    )?,
                    CMSampleBufferCreateReady: sym(&cm, b"CMSampleBufferCreateReady\0")?,
                    CMBlockBufferGetDataPointer: sym(&cm, b"CMBlockBufferGetDataPointer\0")?,
                    CMBlockBufferCopyDataBytes: sym(&cm, b"CMBlockBufferCopyDataBytes\0")?,
                    CMBlockBufferCreateWithMemoryBlock: sym(
                        &cm,
                        b"CMBlockBufferCreateWithMemoryBlock\0",
                    )?,
                    CMVideoFormatDescriptionCreateFromH264ParameterSets: sym(
                        &cm,
                        b"CMVideoFormatDescriptionCreateFromH264ParameterSets\0",
                    )?,
                    CMVideoFormatDescriptionGetH264ParameterSetAtIndex: sym(
                        &cm,
                        b"CMVideoFormatDescriptionGetH264ParameterSetAtIndex\0",
                    )?,
                    CMVideoFormatDescriptionCreateFromHEVCParameterSets: sym(
                        &cm,
                        b"CMVideoFormatDescriptionCreateFromHEVCParameterSets\0",
                    )?,
                    CMVideoFormatDescriptionGetHEVCParameterSetAtIndex: sym(
                        &cm,
                        b"CMVideoFormatDescriptionGetHEVCParameterSetAtIndex\0",
                    )?,
                    kCMSampleAttachmentKey_NotSync: cf_const(
                        &cm,
                        b"kCMSampleAttachmentKey_NotSync\0",
                    )?,

                    VTCompressionSessionCreate: sym(&vt, b"VTCompressionSessionCreate\0")?,
                    VTCompressionSessionGetPixelBufferPool: sym(
                        &vt,
                        b"VTCompressionSessionGetPixelBufferPool\0",
                    )?,
                    VTCompressionSessionPrepareToEncodeFrames: sym(
                        &vt,
                        b"VTCompressionSessionPrepareToEncodeFrames\0",
                    )?,
                    VTCompressionSessionEncodeFrame: sym(
                        &vt,
                        b"VTCompressionSessionEncodeFrame\0",
                    )?,
                    VTCompressionSessionCompleteFrames: sym(
                        &vt,
                        b"VTCompressionSessionCompleteFrames\0",
                    )?,
                    VTCompressionSessionInvalidate: sym(&vt, b"VTCompressionSessionInvalidate\0")?,
                    VTSessionSetProperty: sym(&vt, b"VTSessionSetProperty\0")?,
                    VTSessionCopyProperty: sym(&vt, b"VTSessionCopyProperty\0")?,
                    VTDecompressionSessionCreate: sym(&vt, b"VTDecompressionSessionCreate\0")?,
                    VTDecompressionSessionDecodeFrame: sym(
                        &vt,
                        b"VTDecompressionSessionDecodeFrame\0",
                    )?,
                    VTDecompressionSessionWaitForAsynchronousFrames: sym(
                        &vt,
                        b"VTDecompressionSessionWaitForAsynchronousFrames\0",
                    )?,
                    VTDecompressionSessionInvalidate: sym(
                        &vt,
                        b"VTDecompressionSessionInvalidate\0",
                    )?,

                    kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: cf_const(
                        &vt,
                        b"kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder\0",
                    )?,
                    kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder\0",
                    )?,
                    kVTCompressionPropertyKey_RealTime: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_RealTime\0",
                    )?,
                    kVTCompressionPropertyKey_AllowFrameReordering: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_AllowFrameReordering\0",
                    )?,
                    kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality: cf_const_opt(
                        &vt,
                        b"kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality\0",
                    ),
                    kVTCompressionPropertyKey_MaxAllowedFrameQP: cf_const_opt(
                        &vt,
                        b"kVTCompressionPropertyKey_MaxAllowedFrameQP\0",
                    ),
                    kVTCompressionPropertyKey_Quality: cf_const_opt(
                        &vt,
                        b"kVTCompressionPropertyKey_Quality\0",
                    ),
                    kVTCompressionPropertyKey_AverageBitRate: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_AverageBitRate\0",
                    )?,
                    kVTCompressionPropertyKey_ExpectedFrameRate: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_ExpectedFrameRate\0",
                    )?,
                    kVTCompressionPropertyKey_MaxKeyFrameInterval: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_MaxKeyFrameInterval\0",
                    )?,
                    kVTCompressionPropertyKey_ProfileLevel: cf_const(
                        &vt,
                        b"kVTCompressionPropertyKey_ProfileLevel\0",
                    )?,
                    kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel: cf_const_opt(
                        &vt,
                        b"kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel\0",
                    ),
                    kVTProfileLevel_H264_Baseline_AutoLevel: cf_const(
                        &vt,
                        b"kVTProfileLevel_H264_Baseline_AutoLevel\0",
                    )?,
                    kVTProfileLevel_H264_Main_AutoLevel: cf_const_opt(
                        &vt,
                        b"kVTProfileLevel_H264_Main_AutoLevel\0",
                    ),
                    kVTProfileLevel_H264_High_AutoLevel: cf_const_opt(
                        &vt,
                        b"kVTProfileLevel_H264_High_AutoLevel\0",
                    ),
                    kVTProfileLevel_HEVC_Main_AutoLevel: cf_const_opt(
                        &vt,
                        b"kVTProfileLevel_HEVC_Main_AutoLevel\0",
                    ),
                    kVTEncodeFrameOptionKey_ForceKeyFrame: cf_const(
                        &vt,
                        b"kVTEncodeFrameOptionKey_ForceKeyFrame\0",
                    )?,
                    kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: cf_const(
                        &vt,
                        b"kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder\0",
                    )?,
                    kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder: cf_const(
                        &vt,
                        b"kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder\0",
                    )?,
                    kVTDecompressionPropertyKey_RealTime: cf_const(
                        &vt,
                        b"kVTDecompressionPropertyKey_RealTime\0",
                    )?,

                    _cf: cf,
                    _cv: cv,
                    _cm: cm,
                    _vt: vt,
                };
                Ok(api)
            }
        })
        .as_ref()
        .map_err(|e| e.clone())
    }

    struct CfOwned {
        api: &'static VtApi,
        ptr: CFTypeRef,
    }

    impl CfOwned {
        fn new(api: &'static VtApi, ptr: CFTypeRef) -> Self {
            Self { api, ptr }
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `self.ptr` is an owned CoreFoundation object created with Create/Copy.
                unsafe { (self.api.CFRelease)(self.ptr) };
            }
        }
    }

    /// # Safety
    /// `api` must contain valid CoreFoundation dictionary symbols.
    unsafe fn make_dict(api: &'static VtApi, cap: CFIndex) -> CFMutableDictionaryRef {
        // SAFETY: Uses CoreFoundation's standard CFType key/value callbacks.
        unsafe {
            (api.CFDictionaryCreateMutable)(
                null(),
                cap,
                api.kCFTypeDictionaryKeyCallBacks,
                api.kCFTypeDictionaryValueCallBacks,
            )
        }
    }

    /// # Safety
    /// `api` must contain a valid `CFNumberCreate` function pointer.
    unsafe fn cf_i32(api: &'static VtApi, v: i32) -> CfOwned {
        // SAFETY: `v` lives across `CFNumberCreate`.
        let ptr = unsafe {
            (api.CFNumberCreate)(null(), K_CF_NUMBER_SINT32_TYPE, (&v as *const i32).cast())
        };
        CfOwned::new(api, ptr)
    }

    /// # Safety
    /// `api` must contain a valid `CFNumberCreate` function pointer.
    unsafe fn cf_f32(api: &'static VtApi, v: f32) -> CfOwned {
        // SAFETY: `v` lives across `CFNumberCreate`.
        let ptr = unsafe {
            (api.CFNumberCreate)(null(), K_CF_NUMBER_FLOAT32_TYPE, (&v as *const f32).cast())
        };
        CfOwned::new(api, ptr)
    }

    /// # Safety
    /// `api` must contain a valid `CFNumberCreate` function pointer.
    unsafe fn cf_f64(api: &'static VtApi, v: f64) -> CfOwned {
        // SAFETY: `v` lives across `CFNumberCreate`.
        let ptr = unsafe {
            (api.CFNumberCreate)(null(), K_CF_NUMBER_FLOAT64_TYPE, (&v as *const f64).cast())
        };
        CfOwned::new(api, ptr)
    }

    struct EncCallbackState {
        api: &'static VtApi,
        codec: VideoToolboxCodec,
        out: Option<Result<EncodedPicture, EncodeError>>,
    }

    /// # Safety
    /// Invoked by VideoToolbox with `ref_con` pointing to a live `Mutex<EncCallbackState>`.
    unsafe extern "C" fn encode_output_cb(
        ref_con: *mut c_void,
        source_frame_ref_con: *mut c_void,
        status: OSStatus,
        _info_flags: u32,
        sample_buffer: CMSampleBufferRef,
    ) {
        if ref_con.is_null() {
            return;
        }
        // SAFETY: `ref_con` is `&Mutex<EncCallbackState>` kept alive until after
        // `VTCompressionSessionInvalidate` in `Drop`.
        let mutex = unsafe { &*(ref_con as *const Mutex<EncCallbackState>) };
        let Ok(mut state) = mutex.lock() else {
            return;
        };
        let api = state.api;
        let source_index = source_frame_ref_con as usize as u64;

        if status != 0 {
            state.out = Some(Err(EncodeError::Failed(format!(
                "VideoToolbox encode callback OSStatus {status}"
            ))));
            return;
        }
        if sample_buffer.is_null() {
            // Frame dropped by rate control.
            state.out = None;
            return;
        }

        // SAFETY: `sample_buffer` is valid for the duration of this callback.
        unsafe {
            let mut keyframe = true;
            let attachments = (api.CMSampleBufferGetSampleAttachmentsArray)(sample_buffer, 0);
            if !attachments.is_null() && (api.CFArrayGetCount)(attachments) > 0 {
                let dict = (api.CFArrayGetValueAtIndex)(attachments, 0);
                if !dict.is_null() {
                    let not_sync =
                        (api.CFDictionaryGetValue)(dict, api.kCMSampleAttachmentKey_NotSync);
                    if !not_sync.is_null() && (api.CFBooleanGetValue)(not_sync) != 0 {
                        keyframe = false;
                    }
                }
            }

            let data_buf = (api.CMSampleBufferGetDataBuffer)(sample_buffer);
            if data_buf.is_null() {
                state.out = None;
                return;
            }
            let mut length_at_offset = 0usize;
            let mut total_len = 0usize;
            let mut data_ptr: *mut c_char = null_mut();
            let rc = (api.CMBlockBufferGetDataPointer)(
                data_buf,
                0,
                &mut length_at_offset,
                &mut total_len,
                &mut data_ptr,
            );
            if rc != 0 || total_len == 0 {
                state.out = Some(Err(EncodeError::Failed(format!(
                    "CMBlockBufferGetDataPointer failed: {rc}"
                ))));
                return;
            }
            let mut contiguous_copy: Vec<u8> = Vec::new();
            let raw: &[u8] = if !data_ptr.is_null() && length_at_offset >= total_len {
                std::slice::from_raw_parts(data_ptr.cast::<u8>(), total_len)
            } else {
                contiguous_copy.resize(total_len, 0);
                let cpy = (api.CMBlockBufferCopyDataBytes)(
                    data_buf,
                    0,
                    total_len,
                    contiguous_copy.as_mut_ptr().cast(),
                );
                if cpy != 0 {
                    state.out = Some(Err(EncodeError::Failed(format!(
                        "CMBlockBufferCopyDataBytes failed: {cpy}"
                    ))));
                    return;
                }
                &contiguous_copy
            };

            let mut annex_b = Vec::with_capacity(total_len + 128);
            let mut nal_len_size: usize = 4;

            if keyframe {
                let fmt_desc = (api.CMSampleBufferGetFormatDescription)(sample_buffer);
                if !fmt_desc.is_null() {
                    let mut ps_count = 0usize;
                    let mut nalu_hdr_len: c_int = 4;
                    let count_rc = match state.codec {
                        VideoToolboxCodec::H264 => (api
                            .CMVideoFormatDescriptionGetH264ParameterSetAtIndex)(
                            fmt_desc,
                            0,
                            null_mut(),
                            null_mut(),
                            &mut ps_count,
                            &mut nalu_hdr_len,
                        ),
                        VideoToolboxCodec::Hevc => (api
                            .CMVideoFormatDescriptionGetHEVCParameterSetAtIndex)(
                            fmt_desc,
                            0,
                            null_mut(),
                            null_mut(),
                            &mut ps_count,
                            &mut nalu_hdr_len,
                        ),
                    };
                    if count_rc == 0 {
                        if nalu_hdr_len == 1 || nalu_hdr_len == 2 || nalu_hdr_len == 4 {
                            nal_len_size = nalu_hdr_len as usize;
                        }
                        for idx in 0..ps_count {
                            let mut ps_ptr: *const u8 = null();
                            let mut ps_len = 0usize;
                            let ps_rc = match state.codec {
                                VideoToolboxCodec::H264 => (api
                                    .CMVideoFormatDescriptionGetH264ParameterSetAtIndex)(
                                    fmt_desc,
                                    idx,
                                    &mut ps_ptr,
                                    &mut ps_len,
                                    null_mut(),
                                    null_mut(),
                                ),
                                VideoToolboxCodec::Hevc => (api
                                    .CMVideoFormatDescriptionGetHEVCParameterSetAtIndex)(
                                    fmt_desc,
                                    idx,
                                    &mut ps_ptr,
                                    &mut ps_len,
                                    null_mut(),
                                    null_mut(),
                                ),
                            };
                            if ps_rc == 0 && !ps_ptr.is_null() && ps_len > 0 {
                                annex_b.extend_from_slice(&[0, 0, 0, 1]);
                                annex_b
                                    .extend_from_slice(std::slice::from_raw_parts(ps_ptr, ps_len));
                            }
                        }
                    }
                }
            }

            let mut offset = 0usize;
            while offset + nal_len_size <= raw.len() {
                let nalu_len = match nal_len_size {
                    4 => u32::from_be_bytes([
                        raw[offset],
                        raw[offset + 1],
                        raw[offset + 2],
                        raw[offset + 3],
                    ]) as usize,
                    2 => u16::from_be_bytes([raw[offset], raw[offset + 1]]) as usize,
                    1 => raw[offset] as usize,
                    _ => break,
                };
                offset += nal_len_size;
                if offset + nalu_len > raw.len() {
                    break;
                }
                annex_b.extend_from_slice(&[0, 0, 0, 1]);
                annex_b.extend_from_slice(&raw[offset..offset + nalu_len]);
                offset += nalu_len;
            }

            state.out = Some(Ok(EncodedPicture {
                data: annex_b,
                keyframe,
                temporal_id: 0,
                qp: None,
                source_index,
            }));
        }
    }

    /// Hardware-accelerated Apple VideoToolbox encoder (H.264 / HEVC, real-time Annex-B).
    pub struct VideoToolboxEncoder {
        api: &'static VtApi,
        codec: VideoToolboxCodec,
        input_format: VideoToolboxInputFormat,
        session: VTCompressionSessionRef,
        cb_state: Box<Mutex<EncCallbackState>>,
        force_kf_dict: CfOwned,
        width: u32,
        height: u32,
        fps: f64,
        frames_in: u64,
        pts_origin_us: Option<u64>,
        last_pts_us: i64,
        is_hw: bool,
    }

    // SAFETY: `VTCompressionSessionRef` is thread-safe when driven exclusively via `&mut self`.
    unsafe impl Send for VideoToolboxEncoder {}

    impl VideoToolboxEncoder {
        /// Creates a low-latency real-time VideoToolbox encoder expecting I420 input.
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidConfig`] when VideoToolbox cannot be loaded or refuses the
        /// codec/resolution configuration.
        pub fn new(
            codec: VideoToolboxCodec,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> Result<Self, EncodeError> {
            Self::with_input_format(
                codec,
                width,
                height,
                fps,
                bitrate_bps,
                VideoToolboxInputFormat::I420,
            )
        }

        /// Creates a low-latency real-time VideoToolbox encoder with an explicit input pixel
        /// format (`I420` or hardware-converted `Bgra`).
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidConfig`] when VideoToolbox cannot be loaded or refuses the
        /// configuration.
        pub fn with_input_format(
            codec: VideoToolboxCodec,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
            input_format: VideoToolboxInputFormat,
        ) -> Result<Self, EncodeError> {
            Self::with_config(
                VideoToolboxEncoderConfig::new(codec, width, height, fps, bitrate_bps)
                    .with_input_format(input_format),
            )
        }

        /// Creates a low-latency real-time VideoToolbox encoder from a full
        /// [`VideoToolboxEncoderConfig`], allowing H.264 profile selection (`ConstrainedBaseline`,
        /// `Main`, `High`) and quality-floor controls (`max_frame_qp`, `quality`,
        /// `prioritize_encoding_speed_over_quality`).
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidConfig`] when VideoToolbox cannot be loaded or refuses the
        /// configuration.
        pub fn with_config(cfg: VideoToolboxEncoderConfig) -> Result<Self, EncodeError> {
            let width = cfg.width;
            let height = cfg.height;
            let codec = cfg.codec;
            let input_format = cfg.input_format;
            if width == 0 || height == 0 {
                return Err(EncodeError::InvalidConfig("zero dimensions".into()));
            }
            let api = load_api().map_err(EncodeError::InvalidConfig)?;
            let codec_type = match codec {
                VideoToolboxCodec::H264 => K_CM_VIDEO_CODEC_H264,
                VideoToolboxCodec::Hevc => K_CM_VIDEO_CODEC_HEVC,
            };
            let pixel_fmt = match input_format {
                VideoToolboxInputFormat::I420 => K_CV_PIXEL_FORMAT_NV12,
                VideoToolboxInputFormat::Bgra => K_CV_PIXEL_FORMAT_BGRA,
            };

            let mut cb_state = Box::new(Mutex::new(EncCallbackState {
                api,
                codec,
                out: None,
            }));
            let cb_ptr: *mut c_void = (&mut *cb_state as *mut Mutex<EncCallbackState>).cast();

            // SAFETY: Valid CoreFoundation dictionaries and callback pointer outliving session.
            unsafe {
                let enc_spec = CfOwned::new(api, make_dict(api, 1));
                (api.CFDictionarySetValue)(
                    enc_spec.ptr as CFMutableDictionaryRef,
                    api.kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder,
                    api.kCFBooleanTrue,
                );

                let src_attrs = CfOwned::new(api, make_dict(api, 4));
                let cf_fmt = cf_i32(api, pixel_fmt as i32);
                let cf_w = cf_i32(api, width as i32);
                let cf_h = cf_i32(api, height as i32);
                let io_props = CfOwned::new(api, make_dict(api, 0));
                (api.CFDictionarySetValue)(
                    src_attrs.ptr as CFMutableDictionaryRef,
                    api.kCVPixelBufferPixelFormatTypeKey,
                    cf_fmt.ptr,
                );
                (api.CFDictionarySetValue)(
                    src_attrs.ptr as CFMutableDictionaryRef,
                    api.kCVPixelBufferWidthKey,
                    cf_w.ptr,
                );
                (api.CFDictionarySetValue)(
                    src_attrs.ptr as CFMutableDictionaryRef,
                    api.kCVPixelBufferHeightKey,
                    cf_h.ptr,
                );
                (api.CFDictionarySetValue)(
                    src_attrs.ptr as CFMutableDictionaryRef,
                    api.kCVPixelBufferIOSurfacePropertiesKey,
                    io_props.ptr,
                );

                let mut session: VTCompressionSessionRef = null_mut();
                let rc = (api.VTCompressionSessionCreate)(
                    null(),
                    width as i32,
                    height as i32,
                    codec_type,
                    enc_spec.ptr,
                    src_attrs.ptr,
                    null(),
                    Some(encode_output_cb),
                    cb_ptr,
                    &mut session,
                );
                if rc != 0 || session.is_null() {
                    return Err(EncodeError::InvalidConfig(format!(
                        "VTCompressionSessionCreate failed: OSStatus {rc}"
                    )));
                }

                let _ = (api.VTSessionSetProperty)(
                    session,
                    api.kVTCompressionPropertyKey_RealTime,
                    api.kCFBooleanTrue,
                );
                let _ = (api.VTSessionSetProperty)(
                    session,
                    api.kVTCompressionPropertyKey_AllowFrameReordering,
                    api.kCFBooleanFalse,
                );
                if let (Some(prioritize_speed), Some(key)) = (
                    cfg.prioritize_encoding_speed_over_quality,
                    api.kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality,
                ) {
                    let val = if prioritize_speed {
                        api.kCFBooleanTrue
                    } else {
                        api.kCFBooleanFalse
                    };
                    let _ = (api.VTSessionSetProperty)(session, key, val);
                }
                let profile = match codec {
                    VideoToolboxCodec::H264 => match cfg.h264_profile {
                        VideoToolboxH264Profile::ConstrainedBaseline => api
                            .kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel
                            .unwrap_or(api.kVTProfileLevel_H264_Baseline_AutoLevel),
                        VideoToolboxH264Profile::Main => api
                            .kVTProfileLevel_H264_Main_AutoLevel
                            .or(api.kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel)
                            .unwrap_or(api.kVTProfileLevel_H264_Baseline_AutoLevel),
                        VideoToolboxH264Profile::High => api
                            .kVTProfileLevel_H264_High_AutoLevel
                            .or(api.kVTProfileLevel_H264_Main_AutoLevel)
                            .unwrap_or(api.kVTProfileLevel_H264_Baseline_AutoLevel),
                    },
                    VideoToolboxCodec::Hevc => api
                        .kVTProfileLevel_HEVC_Main_AutoLevel
                        .unwrap_or(api.kVTProfileLevel_H264_Baseline_AutoLevel),
                };
                let _ = (api.VTSessionSetProperty)(
                    session,
                    api.kVTCompressionPropertyKey_ProfileLevel,
                    profile,
                );
                let kf_zero = cf_i32(api, 0);
                let _ = (api.VTSessionSetProperty)(
                    session,
                    api.kVTCompressionPropertyKey_MaxKeyFrameInterval,
                    kf_zero.ptr,
                );
                if let (Some(quality), Some(key)) =
                    (cfg.quality, api.kVTCompressionPropertyKey_Quality)
                    && quality.is_finite()
                {
                    let cf_q = cf_f32(api, quality.clamp(0.0, 1.0));
                    let _ = (api.VTSessionSetProperty)(session, key, cf_q.ptr);
                }

                let force_kf_dict = CfOwned::new(api, make_dict(api, 1));
                (api.CFDictionarySetValue)(
                    force_kf_dict.ptr as CFMutableDictionaryRef,
                    api.kVTEncodeFrameOptionKey_ForceKeyFrame,
                    api.kCFBooleanTrue,
                );

                let mut enc = Self {
                    api,
                    codec,
                    input_format,
                    session,
                    cb_state,
                    force_kf_dict,
                    width,
                    height,
                    fps: cfg.fps.max(1) as f64,
                    frames_in: 0,
                    pts_origin_us: None,
                    last_pts_us: 0,
                    is_hw: false,
                };
                enc.set_rates(cfg.bitrate_bps, cfg.fps.max(1) as f64);
                if let Some(max_qp) = cfg.max_frame_qp {
                    enc.set_max_frame_qp(max_qp);
                }

                let prep = (api.VTCompressionSessionPrepareToEncodeFrames)(session);
                if prep != 0 {
                    return Err(EncodeError::InvalidConfig(format!(
                        "VTCompressionSessionPrepareToEncodeFrames failed: OSStatus {prep}"
                    )));
                }

                let mut using_hw: CFTypeRef = null();
                if (api.VTSessionCopyProperty)(
                    session,
                    api.kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                    null(),
                    &mut using_hw,
                ) == 0
                    && !using_hw.is_null()
                {
                    let owned = CfOwned::new(api, using_hw);
                    enc.is_hw = (api.CFBooleanGetValue)(owned.ptr) != 0;
                }

                Ok(enc)
            }
        }

        /// Updates the maximum allowed encoded frame QP (`1..=51`) live via
        /// `kVTCompressionPropertyKey_MaxAllowedFrameQP` (no session restart).
        ///
        /// Values outside `1..=51` are clamped. No-op when the OS lacks the symbol (macOS < 12).
        pub fn set_max_frame_qp(&mut self, max_qp: u32) {
            if let Some(key) = self.api.kVTCompressionPropertyKey_MaxAllowedFrameQP {
                let qp = max_qp.clamp(1, 51) as i32;
                // SAFETY: Live VideoToolbox property update on a valid compression session.
                unsafe {
                    let cf_qp = cf_i32(self.api, qp);
                    let _ = (self.api.VTSessionSetProperty)(self.session, key, cf_qp.ptr);
                }
            }
        }

        /// Whether Apple's VideoToolbox selected the hardware accelerator for this session.
        #[must_use]
        pub fn is_hardware(&self) -> bool {
            self.is_hw
        }

        /// Encodes one 32-bit BGRA frame directly (requires [`VideoToolboxInputFormat::Bgra`]),
        /// letting VideoToolbox perform RGB→YUV conversion in hardware.
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidPicture`] if the session was not created for BGRA or dimensions
        /// mismatch; [`EncodeError::Failed`] on VideoToolbox error.
        pub fn encode_bgra(
            &mut self,
            bgra: &[u8],
            stride: usize,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            self.encode_bgra_inner(bgra, stride, None, keyframe)
        }

        /// Like [`Self::encode_bgra`], with an explicit capture timestamp in microseconds so
        /// VideoToolbox's rate controller observes true inter-frame gaps (e.g. idle screen-capture
        /// intervals) without reading any ambient clock.
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidPicture`] if the session was not created for BGRA or dimensions
        /// mismatch; [`EncodeError::Failed`] on VideoToolbox error.
        pub fn encode_bgra_with_pts(
            &mut self,
            bgra: &[u8],
            stride: usize,
            pts_micros: u64,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            self.encode_bgra_inner(bgra, stride, Some(pts_micros), keyframe)
        }

        fn encode_bgra_inner(
            &mut self,
            bgra: &[u8],
            stride: usize,
            pts_micros: Option<u64>,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            if self.input_format != VideoToolboxInputFormat::Bgra {
                return Err(EncodeError::InvalidPicture(
                    "encoder not configured for BGRA input".into(),
                ));
            }
            let row_bytes = (self.width as usize) * 4;
            let h = self.height as usize;
            if stride < row_bytes || bgra.len() < (h.saturating_sub(1)) * stride + row_bytes {
                return Err(EncodeError::InvalidPicture("BGRA buffer too short".into()));
            }
            let pb = self.acquire_pixel_buffer()?;
            // SAFETY: `pb` is a valid BGRA `CVPixelBufferRef` of size `width x height`.
            unsafe {
                let lock = (self.api.CVPixelBufferLockBaseAddress)(pb.ptr as CVPixelBufferRef, 0);
                if lock != 0 {
                    return Err(EncodeError::Failed(format!(
                        "CVPixelBufferLockBaseAddress failed: {lock}"
                    )));
                }
                let dst_base =
                    (self.api.CVPixelBufferGetBaseAddress)(pb.ptr as CVPixelBufferRef).cast::<u8>();
                let dst_stride = (self.api.CVPixelBufferGetBytesPerRow)(pb.ptr as CVPixelBufferRef);
                if !dst_base.is_null() && dst_stride >= row_bytes {
                    for r in 0..h {
                        std::ptr::copy_nonoverlapping(
                            bgra.as_ptr().add(r * stride),
                            dst_base.add(r * dst_stride),
                            row_bytes,
                        );
                    }
                }
                (self.api.CVPixelBufferUnlockBaseAddress)(pb.ptr as CVPixelBufferRef, 0);
            }
            self.submit_pixel_buffer(pb, pts_micros, keyframe)
        }

        fn acquire_pixel_buffer(&self) -> Result<CfOwned, EncodeError> {
            // SAFETY: Acquires a pooled IOSurface-backed pixel buffer or falls back to direct alloc.
            unsafe {
                let mut pb: CVPixelBufferRef = null_mut();
                let pool = (self.api.VTCompressionSessionGetPixelBufferPool)(self.session);
                let rc = if !pool.is_null() {
                    (self.api.CVPixelBufferPoolCreatePixelBuffer)(null(), pool, &mut pb)
                } else {
                    let fmt = match self.input_format {
                        VideoToolboxInputFormat::I420 => K_CV_PIXEL_FORMAT_NV12,
                        VideoToolboxInputFormat::Bgra => K_CV_PIXEL_FORMAT_BGRA,
                    };
                    (self.api.CVPixelBufferCreate)(
                        null(),
                        self.width as usize,
                        self.height as usize,
                        fmt,
                        null(),
                        &mut pb,
                    )
                };
                if rc != 0 || pb.is_null() {
                    return Err(EncodeError::Failed(format!(
                        "CVPixelBuffer allocation failed: {rc}"
                    )));
                }
                Ok(CfOwned::new(self.api, pb.cast()))
            }
        }

        fn submit_pixel_buffer(
            &mut self,
            pb: CfOwned,
            pts_micros: Option<u64>,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            let source_index = self.frames_in;
            self.frames_in += 1;
            let force = keyframe || source_index == 0;
            let frame_dur_us = (1_000_000.0 / self.fps.max(1.0)).round() as i64;
            let (pts_us, dur_us) = if let Some(ts) = pts_micros {
                let origin = *self.pts_origin_us.get_or_insert(ts);
                let rel = ts.saturating_sub(origin).min(i64::MAX as u64) as i64;
                let pts = if source_index == 0 {
                    0
                } else {
                    rel.max(self.last_pts_us + 1_000)
                };
                let dur = if source_index == 0 {
                    frame_dur_us
                } else {
                    (pts - self.last_pts_us).max(frame_dur_us)
                };
                (pts, dur)
            } else {
                let pts = (source_index as i64) * frame_dur_us;
                (pts, frame_dur_us)
            };
            self.last_pts_us = pts_us;
            let pts = CMTime::make(pts_us, 1_000_000);
            let dur = CMTime::make(dur_us, 1_000_000);

            if let Ok(mut st) = self.cb_state.lock() {
                st.out = None;
            }

            // SAFETY: `self.session` and `pb` are valid; `CompleteFrames` ensures the callback
            // finishes before we return.
            unsafe {
                let frame_props = if force {
                    self.force_kf_dict.ptr
                } else {
                    null()
                };
                let rc = (self.api.VTCompressionSessionEncodeFrame)(
                    self.session,
                    pb.ptr as CVImageBufferRef,
                    pts,
                    dur,
                    frame_props,
                    (source_index as usize) as *mut c_void,
                    null_mut(),
                );
                drop(pb);
                if rc != 0 {
                    return Err(EncodeError::Failed(format!(
                        "VTCompressionSessionEncodeFrame failed: OSStatus {rc}"
                    )));
                }
                let comp = (self.api.VTCompressionSessionCompleteFrames)(self.session, pts);
                if comp != 0 {
                    return Err(EncodeError::Failed(format!(
                        "VTCompressionSessionCompleteFrames failed: OSStatus {comp}"
                    )));
                }
            }

            let out = self
                .cb_state
                .lock()
                .map_err(|_| EncodeError::Failed("callback mutex poisoned".into()))?
                .out
                .take();
            match out {
                Some(Ok(pic)) => Ok(Some(pic)),
                Some(Err(e)) => Err(e),
                None => Ok(None),
            }
        }
    }

    impl VideoEncoder for VideoToolboxEncoder {
        fn encode(
            &mut self,
            picture: &I420<'_>,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            if self.input_format != VideoToolboxInputFormat::I420 {
                return Err(EncodeError::InvalidPicture(
                    "encoder configured for BGRA, not I420".into(),
                ));
            }
            if picture.width != self.width || picture.height != self.height || !picture.is_valid() {
                return Err(EncodeError::InvalidPicture(format!(
                    "{}x{} for a {}x{} VideoToolbox encoder",
                    picture.width, picture.height, self.width, self.height
                )));
            }
            let pb = self.acquire_pixel_buffer()?;
            let w = self.width as usize;
            let h = self.height as usize;
            let cw = picture.chroma_width() as usize;
            let ch = picture.chroma_height() as usize;

            // SAFETY: `pb` is a valid bi-planar NV12 (`420v`) `CVPixelBufferRef` with 2 planes:
            // plane 0 = Y, plane 1 = interleaved UV.
            unsafe {
                let lock = (self.api.CVPixelBufferLockBaseAddress)(pb.ptr as CVPixelBufferRef, 0);
                if lock != 0 {
                    return Err(EncodeError::Failed(format!(
                        "CVPixelBufferLockBaseAddress failed: {lock}"
                    )));
                }
                copy_plane_into_pb(
                    self.api,
                    pb.ptr as CVPixelBufferRef,
                    0,
                    picture.y,
                    picture.y_stride,
                    w,
                    h,
                );
                interleave_uv_into_pb(
                    self.api,
                    pb.ptr as CVPixelBufferRef,
                    picture.u,
                    picture.v,
                    picture.uv_stride,
                    cw,
                    ch,
                );
                (self.api.CVPixelBufferUnlockBaseAddress)(pb.ptr as CVPixelBufferRef, 0);
            }
            self.submit_pixel_buffer(pb, None, keyframe)
        }

        fn set_bitrate(&mut self, bitrate_bps: u32) {
            let bps = bitrate_bps.max(30_000) as i32;
            // SAFETY: Live VideoToolbox property updates require no session restart.
            // Use `AverageBitRate` without a tight `DataRateLimits` cap so VideoToolbox
            // never hard-drops forced keyframes during bitrate transitions.
            unsafe {
                let cf_bps = cf_i32(self.api, bps);
                let _ = (self.api.VTSessionSetProperty)(
                    self.session,
                    self.api.kVTCompressionPropertyKey_AverageBitRate,
                    cf_bps.ptr,
                );
            }
        }

        fn set_rates(&mut self, bitrate_bps: u32, framerate: f64) {
            self.fps = framerate.max(1.0);
            self.set_bitrate(bitrate_bps);
            // SAFETY: Live expected framerate update.
            unsafe {
                let cf_fps = cf_f64(self.api, self.fps);
                let _ = (self.api.VTSessionSetProperty)(
                    self.session,
                    self.api.kVTCompressionPropertyKey_ExpectedFrameRate,
                    cf_fps.ptr,
                );
            }
        }

        fn implementation_name(&self) -> &str {
            match (self.codec, self.is_hw) {
                (VideoToolboxCodec::H264, true) => "VideoToolbox H.264 (hardware)",
                (VideoToolboxCodec::H264, false) => "VideoToolbox H.264 (software)",
                (VideoToolboxCodec::Hevc, true) => "VideoToolbox HEVC (hardware)",
                (VideoToolboxCodec::Hevc, false) => "VideoToolbox HEVC (software)",
            }
        }
    }

    impl Drop for VideoToolboxEncoder {
        fn drop(&mut self) {
            if !self.session.is_null() {
                // SAFETY: Invalidate guarantees no further callbacks before releasing and
                // dropping `self.cb_state`.
                unsafe {
                    (self.api.VTCompressionSessionInvalidate)(self.session);
                    (self.api.CFRelease)(self.session.cast());
                }
                self.session = null_mut();
            }
        }
    }

    /// # Safety
    /// `pb` must be locked for writing and `src` must contain at least `h` rows of `src_stride`.
    unsafe fn copy_plane_into_pb(
        api: &'static VtApi,
        pb: CVPixelBufferRef,
        plane: usize,
        src: &[u8],
        src_stride: usize,
        w: usize,
        h: usize,
    ) {
        // SAFETY: Caller holds pixel buffer lock and validated `src` bounds.
        unsafe {
            let dst = (api.CVPixelBufferGetBaseAddressOfPlane)(pb, plane).cast::<u8>();
            let dst_stride = (api.CVPixelBufferGetBytesPerRowOfPlane)(pb, plane);
            if dst.is_null() || dst_stride < w {
                return;
            }
            if src_stride == dst_stride && src_stride == w {
                std::ptr::copy_nonoverlapping(src.as_ptr(), dst, w * h);
            } else {
                for r in 0..h {
                    std::ptr::copy_nonoverlapping(
                        src.as_ptr().add(r * src_stride),
                        dst.add(r * dst_stride),
                        w,
                    );
                }
            }
        }
    }

    /// # Safety
    /// `pb` must be locked for writing and `u`/`v` must contain at least `ch` rows of `uv_stride`.
    unsafe fn interleave_uv_into_pb(
        api: &'static VtApi,
        pb: CVPixelBufferRef,
        u: &[u8],
        v: &[u8],
        uv_stride: usize,
        cw: usize,
        ch: usize,
    ) {
        // SAFETY: Caller holds pixel buffer lock and validated `u`/`v` bounds.
        unsafe {
            let dst = (api.CVPixelBufferGetBaseAddressOfPlane)(pb, 1).cast::<u8>();
            let dst_stride = (api.CVPixelBufferGetBytesPerRowOfPlane)(pb, 1);
            if dst.is_null() || dst_stride < cw * 2 {
                return;
            }
            for r in 0..ch {
                let u_row = &u[r * uv_stride..r * uv_stride + cw];
                let v_row = &v[r * uv_stride..r * uv_stride + cw];
                let dst_row = std::slice::from_raw_parts_mut(dst.add(r * dst_stride), cw * 2);
                for c in 0..cw {
                    dst_row[c * 2] = u_row[c];
                    dst_row[c * 2 + 1] = v_row[c];
                }
            }
        }
    }

    struct DecCallbackState {
        api: &'static VtApi,
        last: I420Buffer,
        has_picture: bool,
        error: Option<DecodeError>,
    }

    /// # Safety
    /// Invoked by VideoToolbox with `ref_con` pointing to a live `Mutex<DecCallbackState>`.
    unsafe extern "C" fn decode_output_cb(
        ref_con: *mut c_void,
        _source_frame_ref_con: *mut c_void,
        status: OSStatus,
        _info_flags: u32,
        image_buffer: CVImageBufferRef,
        _pts: CMTime,
        _duration: CMTime,
    ) {
        if ref_con.is_null() {
            return;
        }
        // SAFETY: `ref_con` points to `Mutex<DecCallbackState>` kept alive past session invalidate.
        let mutex = unsafe { &*(ref_con as *const Mutex<DecCallbackState>) };
        let Ok(mut state) = mutex.lock() else {
            return;
        };
        if status != 0 || image_buffer.is_null() {
            state.has_picture = false;
            state.error = Some(DecodeError::Corrupt(format!(
                "VideoToolbox decode OSStatus {status}"
            )));
            return;
        }
        let api = state.api;
        // SAFETY: `image_buffer` is a valid planar I420 `CVPixelBufferRef` for this callback.
        unsafe {
            let lock =
                (api.CVPixelBufferLockBaseAddress)(image_buffer, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
            if lock != 0 {
                state.has_picture = false;
                state.error = Some(DecodeError::Corrupt(format!(
                    "CVPixelBufferLockBaseAddress failed: {lock}"
                )));
                return;
            }
            let w = (api.CVPixelBufferGetWidth)(image_buffer);
            let h = (api.CVPixelBufferGetHeight)(image_buffer);
            let y_ptr = (api.CVPixelBufferGetBaseAddressOfPlane)(image_buffer, 0).cast::<u8>();
            let uv_ptr = (api.CVPixelBufferGetBaseAddressOfPlane)(image_buffer, 1).cast::<u8>();
            let y_stride = (api.CVPixelBufferGetBytesPerRowOfPlane)(image_buffer, 0);
            let uv_stride = (api.CVPixelBufferGetBytesPerRowOfPlane)(image_buffer, 1);

            if !y_ptr.is_null() && !uv_ptr.is_null() && w > 0 && h > 0 {
                let cw = w.div_ceil(2);
                let ch = h.div_ceil(2);
                let y_len = w * h;
                let c_len = cw * ch;
                state.last.width = w as u32;
                state.last.height = h as u32;
                state.last.data.resize(y_len + 2 * c_len, 0);
                let (y_dst, rest) = state.last.data.split_at_mut(y_len);
                let (u_dst, v_dst) = rest.split_at_mut(c_len);

                if y_stride == w {
                    std::ptr::copy_nonoverlapping(y_ptr, y_dst.as_mut_ptr(), y_len);
                } else {
                    for r in 0..h {
                        std::ptr::copy_nonoverlapping(
                            y_ptr.add(r * y_stride),
                            y_dst.as_mut_ptr().add(r * w),
                            w,
                        );
                    }
                }
                for r in 0..ch {
                    let src_row = std::slice::from_raw_parts(uv_ptr.add(r * uv_stride), cw * 2);
                    let u_row = &mut u_dst[r * cw..(r + 1) * cw];
                    let v_row = &mut v_dst[r * cw..(r + 1) * cw];
                    for c in 0..cw {
                        u_row[c] = src_row[c * 2];
                        v_row[c] = src_row[c * 2 + 1];
                    }
                }
                state.has_picture = true;
                state.error = None;
            }
            (api.CVPixelBufferUnlockBaseAddress)(image_buffer, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
        }
    }

    /// Hardware-accelerated Apple VideoToolbox decoder (H.264 / HEVC, Annex-B input → I420).
    pub struct VideoToolboxDecoder {
        api: &'static VtApi,
        codec: VideoToolboxCodec,
        format_desc: CMFormatDescriptionRef,
        session: VTDecompressionSessionRef,
        cb_state: Box<Mutex<DecCallbackState>>,
        last_view: I420Buffer,
        has_picture: bool,
        vps: Vec<u8>,
        sps: Vec<u8>,
        pps: Vec<u8>,
        avcc_scratch: Vec<u8>,
        is_hw: bool,
    }

    // SAFETY: Driven exclusively through `&mut self`; session invalidated before drop.
    unsafe impl Send for VideoToolboxDecoder {}

    impl VideoToolboxDecoder {
        /// Creates a VideoToolbox decoder for `codec` (session initializes lazily on the first
        /// access unit carrying parameter sets).
        ///
        /// # Errors
        ///
        /// [`DecodeError::Corrupt`] if Apple's VideoToolbox frameworks cannot be loaded.
        pub fn new(codec: VideoToolboxCodec) -> Result<Self, DecodeError> {
            let api = load_api().map_err(DecodeError::Corrupt)?;
            Ok(Self {
                api,
                codec,
                format_desc: null(),
                session: null_mut(),
                cb_state: Box::new(Mutex::new(DecCallbackState {
                    api,
                    last: I420Buffer::default(),
                    has_picture: false,
                    error: None,
                })),
                last_view: I420Buffer::default(),
                has_picture: false,
                vps: Vec::new(),
                sps: Vec::new(),
                pps: Vec::new(),
                avcc_scratch: Vec::new(),
                is_hw: true,
            })
        }

        fn teardown_session(&mut self) {
            // SAFETY: Invalidates active session before releasing CoreMedia/VT objects.
            unsafe {
                if !self.session.is_null() {
                    (self.api.VTDecompressionSessionInvalidate)(self.session);
                    (self.api.CFRelease)(self.session.cast());
                    self.session = null_mut();
                }
                if !self.format_desc.is_null() {
                    (self.api.CFRelease)(self.format_desc);
                    self.format_desc = null();
                }
            }
        }

        fn rebuild_session(&mut self) -> Result<(), DecodeError> {
            self.teardown_session();
            let api = self.api;
            let cb_ptr: *mut c_void = (&mut *self.cb_state as *mut Mutex<DecCallbackState>).cast();

            // SAFETY: Valid parameter set pointers, CF dictionaries, and callback outliving session.
            unsafe {
                let mut fmt_desc: CMFormatDescriptionRef = null();
                let rc = match self.codec {
                    VideoToolboxCodec::H264 => {
                        let ptrs = [self.sps.as_ptr(), self.pps.as_ptr()];
                        let sizes = [self.sps.len(), self.pps.len()];
                        (api.CMVideoFormatDescriptionCreateFromH264ParameterSets)(
                            null(),
                            2,
                            ptrs.as_ptr(),
                            sizes.as_ptr(),
                            4,
                            &mut fmt_desc,
                        )
                    }
                    VideoToolboxCodec::Hevc => {
                        let ptrs = [self.vps.as_ptr(), self.sps.as_ptr(), self.pps.as_ptr()];
                        let sizes = [self.vps.len(), self.sps.len(), self.pps.len()];
                        (api.CMVideoFormatDescriptionCreateFromHEVCParameterSets)(
                            null(),
                            3,
                            ptrs.as_ptr(),
                            sizes.as_ptr(),
                            4,
                            null(),
                            &mut fmt_desc,
                        )
                    }
                };
                if rc != 0 || fmt_desc.is_null() {
                    return Err(DecodeError::Corrupt(format!(
                        "CMVideoFormatDescriptionCreate failed: OSStatus {rc}"
                    )));
                }
                self.format_desc = fmt_desc;

                let dec_spec = CfOwned::new(api, make_dict(api, 1));
                (api.CFDictionarySetValue)(
                    dec_spec.ptr as CFMutableDictionaryRef,
                    api.kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder,
                    api.kCFBooleanTrue,
                );

                let dst_attrs = CfOwned::new(api, make_dict(api, 2));
                let cf_fmt = cf_i32(api, K_CV_PIXEL_FORMAT_NV12 as i32);
                let io_props = CfOwned::new(api, make_dict(api, 0));
                (api.CFDictionarySetValue)(
                    dst_attrs.ptr as CFMutableDictionaryRef,
                    api.kCVPixelBufferPixelFormatTypeKey,
                    cf_fmt.ptr,
                );
                (api.CFDictionarySetValue)(
                    dst_attrs.ptr as CFMutableDictionaryRef,
                    api.kCVPixelBufferIOSurfacePropertiesKey,
                    io_props.ptr,
                );

                let cb_rec = VTDecompressionOutputCallbackRecord {
                    callback: Some(decode_output_cb),
                    ref_con: cb_ptr,
                };
                let mut session: VTDecompressionSessionRef = null_mut();
                let rc = (api.VTDecompressionSessionCreate)(
                    null(),
                    self.format_desc,
                    dec_spec.ptr,
                    dst_attrs.ptr,
                    &cb_rec,
                    &mut session,
                );
                if rc != 0 || session.is_null() {
                    return Err(DecodeError::Corrupt(format!(
                        "VTDecompressionSessionCreate failed: OSStatus {rc}"
                    )));
                }
                self.session = session;

                let _ = (api.VTSessionSetProperty)(
                    session,
                    api.kVTDecompressionPropertyKey_RealTime,
                    api.kCFBooleanTrue,
                );
                let mut using_hw: CFTypeRef = null();
                if (api.VTSessionCopyProperty)(
                    session,
                    api.kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,
                    null(),
                    &mut using_hw,
                ) == 0
                    && !using_hw.is_null()
                {
                    let owned = CfOwned::new(api, using_hw);
                    self.is_hw = (api.CFBooleanGetValue)(owned.ptr) != 0;
                }
                Ok(())
            }
        }

        /// Decodes one Annex-B access unit synchronously into an I420 picture.
        ///
        /// # Errors
        ///
        /// [`DecodeError::NeedKeyFrame`] before SPS/PPS arrive, or [`DecodeError::Corrupt`].
        pub fn decode_bytes(&mut self, data: &[u8]) -> Result<Option<DecodedPicture>, DecodeError> {
            self.avcc_scratch.clear();
            let mut ps_changed = false;

            for nalu in split_annex_b_nalus(data) {
                if nalu.is_empty() {
                    continue;
                }
                match self.codec {
                    VideoToolboxCodec::H264 => {
                        let nal_type = nalu[0] & 0x1F;
                        if nal_type == 7 {
                            if self.sps.as_slice() != nalu {
                                self.sps.clear();
                                self.sps.extend_from_slice(nalu);
                                ps_changed = true;
                            }
                            continue;
                        }
                        if nal_type == 8 {
                            if self.pps.as_slice() != nalu {
                                self.pps.clear();
                                self.pps.extend_from_slice(nalu);
                                ps_changed = true;
                            }
                            continue;
                        }
                    }
                    VideoToolboxCodec::Hevc => {
                        let nal_type = (nalu[0] >> 1) & 0x3F;
                        if nal_type == 32 {
                            if self.vps.as_slice() != nalu {
                                self.vps.clear();
                                self.vps.extend_from_slice(nalu);
                                ps_changed = true;
                            }
                            continue;
                        }
                        if nal_type == 33 {
                            if self.sps.as_slice() != nalu {
                                self.sps.clear();
                                self.sps.extend_from_slice(nalu);
                                ps_changed = true;
                            }
                            continue;
                        }
                        if nal_type == 34 {
                            if self.pps.as_slice() != nalu {
                                self.pps.clear();
                                self.pps.extend_from_slice(nalu);
                                ps_changed = true;
                            }
                            continue;
                        }
                    }
                }
                let len = u32::try_from(nalu.len())
                    .map_err(|_| DecodeError::Corrupt("NALU exceeds u32".into()))?;
                self.avcc_scratch.extend_from_slice(&len.to_be_bytes());
                self.avcc_scratch.extend_from_slice(nalu);
            }

            let have_ps = match self.codec {
                VideoToolboxCodec::H264 => !self.sps.is_empty() && !self.pps.is_empty(),
                VideoToolboxCodec::Hevc => {
                    !self.vps.is_empty() && !self.sps.is_empty() && !self.pps.is_empty()
                }
            };
            if !have_ps {
                return Err(DecodeError::NeedKeyFrame);
            }
            if ps_changed || self.session.is_null() {
                self.rebuild_session()?;
            }
            if self.avcc_scratch.is_empty() {
                return Ok(None);
            }

            if let Ok(mut st) = self.cb_state.lock() {
                st.has_picture = false;
                st.error = None;
            }

            // SAFETY: `self.avcc_scratch` remains borrowed and unmutated while `block_buf` and
            // `sample_buf` exist; `kCFAllocatorNull` ensures CoreMedia never frees our Vec.
            unsafe {
                let mut block_buf: CMBlockBufferRef = null_mut();
                let rc = (self.api.CMBlockBufferCreateWithMemoryBlock)(
                    null(),
                    self.avcc_scratch.as_mut_ptr().cast(),
                    self.avcc_scratch.len(),
                    self.api.kCFAllocatorNull,
                    null(),
                    0,
                    self.avcc_scratch.len(),
                    0,
                    &mut block_buf,
                );
                if rc != 0 || block_buf.is_null() {
                    return Err(DecodeError::Corrupt(format!(
                        "CMBlockBufferCreateWithMemoryBlock failed: {rc}"
                    )));
                }
                let _owned_block = CfOwned::new(self.api, block_buf.cast());

                let mut sample_buf: CMSampleBufferRef = null_mut();
                let sample_size = self.avcc_scratch.len();
                let rc = (self.api.CMSampleBufferCreateReady)(
                    null(),
                    block_buf,
                    self.format_desc,
                    1,
                    0,
                    null(),
                    1,
                    &sample_size,
                    &mut sample_buf,
                );
                if rc != 0 || sample_buf.is_null() {
                    return Err(DecodeError::Corrupt(format!(
                        "CMSampleBufferCreateReady failed: {rc}"
                    )));
                }
                let _owned_sample = CfOwned::new(self.api, sample_buf.cast());

                // decodeFlags = 0 => synchronous decode on calling thread.
                let rc = (self.api.VTDecompressionSessionDecodeFrame)(
                    self.session,
                    sample_buf,
                    0,
                    null_mut(),
                    null_mut(),
                );
                if rc != 0 {
                    return Err(DecodeError::Corrupt(format!(
                        "VTDecompressionSessionDecodeFrame failed: OSStatus {rc}"
                    )));
                }
                let _ = (self.api.VTDecompressionSessionWaitForAsynchronousFrames)(self.session);
            }

            let mut st = self
                .cb_state
                .lock()
                .map_err(|_| DecodeError::Corrupt("callback mutex poisoned".into()))?;
            if let Some(err) = st.error.take() {
                self.has_picture = false;
                return Err(err);
            }
            if st.has_picture {
                std::mem::swap(&mut self.last_view, &mut st.last);
                self.has_picture = true;
                Ok(Some(DecodedPicture {
                    width: self.last_view.width,
                    height: self.last_view.height,
                    qp: None,
                }))
            } else {
                Ok(None)
            }
        }
    }

    impl VideoDecoder for VideoToolboxDecoder {
        fn decode(&mut self, frame: &EncodedFrame) -> Result<Option<DecodedPicture>, DecodeError> {
            self.decode_bytes(frame.data())
        }

        fn picture(&self) -> Option<I420<'_>> {
            self.has_picture.then(|| self.last_view.view())
        }

        fn implementation_name(&self) -> &str {
            match (self.codec, self.is_hw) {
                (VideoToolboxCodec::H264, true) => "VideoToolbox H.264 (hardware)",
                (VideoToolboxCodec::H264, false) => "VideoToolbox H.264 (software)",
                (VideoToolboxCodec::Hevc, true) => "VideoToolbox HEVC (hardware)",
                (VideoToolboxCodec::Hevc, false) => "VideoToolbox HEVC (software)",
            }
        }

        fn is_hardware(&self) -> bool {
            self.is_hw
        }
    }

    impl Drop for VideoToolboxDecoder {
        fn drop(&mut self) {
            self.teardown_session();
        }
    }

    fn split_annex_b_nalus(data: &[u8]) -> Vec<&[u8]> {
        let mut nalus = Vec::new();
        let mut i = 0;
        let n = data.len();
        let mut start = None;
        while i < n {
            let sc_len = if i + 4 <= n
                && data[i] == 0
                && data[i + 1] == 0
                && data[i + 2] == 0
                && data[i + 3] == 1
            {
                4
            } else if i + 3 <= n && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
                3
            } else {
                0
            };
            if sc_len > 0 {
                if let Some(s) = start
                    && s < i
                {
                    nalus.push(&data[s..i]);
                }
                i += sc_len;
                start = Some(i);
            } else {
                i += 1;
            }
        }
        if let Some(s) = start
            && s < n
        {
            nalus.push(&data[s..n]);
        }
        nalus
    }
}

#[cfg(not(target_os = "macos"))]
mod stub {
    use super::{VideoToolboxCodec, VideoToolboxEncoderConfig, VideoToolboxInputFormat};
    use crate::decoder::{DecodeError, DecodedPicture, VideoDecoder};
    use crate::encoder::{EncodeError, EncodedPicture, VideoEncoder};
    use crate::frame::EncodedFrame;
    use crate::picture::I420;

    /// VideoToolbox encoder stub on non-macOS targets (always returns an error on construction).
    pub struct VideoToolboxEncoder {
        _private: (),
    }

    impl VideoToolboxEncoder {
        /// Unavailable on non-macOS targets.
        ///
        /// # Errors
        ///
        /// Always returns [`EncodeError::InvalidConfig`].
        pub fn new(
            _codec: VideoToolboxCodec,
            _width: u32,
            _height: u32,
            _fps: u32,
            _bitrate_bps: u32,
        ) -> Result<Self, EncodeError> {
            Err(EncodeError::InvalidConfig(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        /// Unavailable on non-macOS targets.
        ///
        /// # Errors
        ///
        /// Always returns [`EncodeError::InvalidConfig`].
        pub fn with_input_format(
            _codec: VideoToolboxCodec,
            _width: u32,
            _height: u32,
            _fps: u32,
            _bitrate_bps: u32,
            _input_format: VideoToolboxInputFormat,
        ) -> Result<Self, EncodeError> {
            Err(EncodeError::InvalidConfig(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        /// Unavailable on non-macOS targets.
        ///
        /// # Errors
        ///
        /// Always returns [`EncodeError::InvalidConfig`].
        pub fn with_config(_cfg: VideoToolboxEncoderConfig) -> Result<Self, EncodeError> {
            Err(EncodeError::InvalidConfig(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        /// No-op on non-macOS targets.
        pub fn set_max_frame_qp(&mut self, _max_qp: u32) {}

        /// Always false on non-macOS targets.
        #[must_use]
        pub fn is_hardware(&self) -> bool {
            false
        }

        /// Unavailable on non-macOS targets.
        pub fn encode_bgra(
            &mut self,
            _bgra: &[u8],
            _stride: usize,
            _keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            Err(EncodeError::Failed(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        /// Unavailable on non-macOS targets.
        pub fn encode_bgra_with_pts(
            &mut self,
            _bgra: &[u8],
            _stride: usize,
            _pts_micros: u64,
            _keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            Err(EncodeError::Failed(
                "VideoToolbox is only available on macOS".into(),
            ))
        }
    }

    impl VideoEncoder for VideoToolboxEncoder {
        fn encode(
            &mut self,
            _picture: &I420<'_>,
            _keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            Err(EncodeError::Failed(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        fn set_bitrate(&mut self, _bitrate_bps: u32) {}

        fn implementation_name(&self) -> &str {
            "VideoToolbox (unavailable)"
        }
    }

    /// VideoToolbox decoder stub on non-macOS targets (always returns an error on construction).
    pub struct VideoToolboxDecoder {
        _private: (),
    }

    impl VideoToolboxDecoder {
        /// Unavailable on non-macOS targets.
        pub fn new(_codec: VideoToolboxCodec) -> Result<Self, DecodeError> {
            Err(DecodeError::Corrupt(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        /// Unavailable on non-macOS targets.
        pub fn decode_bytes(
            &mut self,
            _data: &[u8],
        ) -> Result<Option<DecodedPicture>, DecodeError> {
            Err(DecodeError::Corrupt(
                "VideoToolbox is only available on macOS".into(),
            ))
        }
    }

    impl VideoDecoder for VideoToolboxDecoder {
        fn decode(&mut self, _frame: &EncodedFrame) -> Result<Option<DecodedPicture>, DecodeError> {
            Err(DecodeError::Corrupt(
                "VideoToolbox is only available on macOS".into(),
            ))
        }

        fn implementation_name(&self) -> &str {
            "VideoToolbox (unavailable)"
        }
    }
}

#[cfg(target_os = "macos")]
pub use mac::{VideoToolboxDecoder, VideoToolboxEncoder};
#[cfg(not(target_os = "macos"))]
pub use stub::{VideoToolboxDecoder, VideoToolboxEncoder};

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn config_defaults_and_clamping() {
        let def = VideoToolboxEncoderConfig::new(VideoToolboxCodec::H264, 1280, 720, 30, 1_500_000);
        assert_eq!(def.codec, VideoToolboxCodec::H264);
        assert_eq!(def.width, 1280);
        assert_eq!(def.height, 720);
        assert_eq!(def.fps, 30);
        assert_eq!(def.bitrate_bps, 1_500_000);
        assert_eq!(def.input_format, VideoToolboxInputFormat::I420);
        assert_eq!(
            def.h264_profile,
            VideoToolboxH264Profile::ConstrainedBaseline
        );
        assert_eq!(def.max_frame_qp, None);
        assert_eq!(def.quality, None);
        assert_eq!(def.prioritize_encoding_speed_over_quality, None);

        let tuned = def
            .with_input_format(VideoToolboxInputFormat::Bgra)
            .with_h264_profile(VideoToolboxH264Profile::High)
            .with_max_frame_qp(0)
            .with_quality(1.5)
            .with_prioritize_encoding_speed_over_quality(false);
        assert_eq!(tuned.input_format, VideoToolboxInputFormat::Bgra);
        assert_eq!(tuned.h264_profile, VideoToolboxH264Profile::High);
        assert_eq!(tuned.max_frame_qp, Some(1));
        assert_eq!(tuned.quality, Some(1.0));
        assert_eq!(tuned.prioritize_encoding_speed_over_quality, Some(false));

        let high_qp = def.with_max_frame_qp(99).with_quality(-0.5);
        assert_eq!(high_qp.max_frame_qp, Some(51));
        assert_eq!(high_qp.quality, Some(0.0));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::decoder::VideoDecoder;
    use crate::encoder::VideoEncoder;
    use crate::picture::{I420Buffer, psnr};

    /// Extracts `profile_idc` from the first H.264 SPS NALU (type 7) in an Annex-B bitstream.
    fn h264_sps_profile_idc(annex_b: &[u8]) -> Option<u8> {
        let mut i = 0;
        let n = annex_b.len();
        let mut start = None;
        let check_nalu = |nalu: &[u8]| -> Option<u8> {
            if nalu.len() >= 2 && (nalu[0] & 0x1F) == 7 {
                Some(nalu[1])
            } else {
                None
            }
        };
        while i < n {
            let sc_len = if i + 4 <= n
                && annex_b[i] == 0
                && annex_b[i + 1] == 0
                && annex_b[i + 2] == 0
                && annex_b[i + 3] == 1
            {
                4
            } else if i + 3 <= n && annex_b[i] == 0 && annex_b[i + 1] == 0 && annex_b[i + 2] == 1 {
                3
            } else {
                0
            };
            if sc_len > 0 {
                if let Some(s) = start
                    && s < i
                    && let Some(p) = check_nalu(&annex_b[s..i])
                {
                    return Some(p);
                }
                i += sc_len;
                start = Some(i);
            } else {
                i += 1;
            }
        }
        if let Some(s) = start
            && s < n
        {
            return check_nalu(&annex_b[s..n]);
        }
        None
    }

    /// Generates a 1280x720 high-contrast dark-theme screen-share BGRA frame with crisp 1-2 px
    /// white/colored glyph blocks, fine UI hairlines, and a moving highlight bar, plus a limited-
    /// range BT.601 luma reference buffer for PSNR and edge-sharpness comparisons.
    fn synthetic_text_grid_bgra(w: u32, h: u32, frame_idx: u32) -> (Vec<u8>, I420Buffer) {
        let stride = (w * 4) as usize;
        let mut bgra = vec![0u8; stride * h as usize];
        let mut ref_i420 = I420Buffer::new(w, h);
        let y_len = (w * h) as usize;

        for y in 0..h {
            let row = (y as usize) * stride;
            let y_row = (y as usize) * (w as usize);
            for x in 0..w {
                // Dark IDE-style background.
                let (mut r, mut g, mut b) = (20u8, 22u8, 28u8);

                // Crisp 1-2 px window grid borders.
                if x % 320 < 2 || y % 180 < 2 {
                    (r, g, b) = (180, 185, 195);
                }

                // Dense rows of crisp 1-2 px synthetic glyph strokes ("terminal text").
                let cell_x = x % 12;
                let cell_y = y % 18;
                let col = x / 12;
                let line = y / 18;
                let glyph_hash = col
                    .wrapping_mul(2_654_435_761)
                    .wrapping_add(line.wrapping_mul(224_682_251))
                    .wrapping_add((frame_idx / 4).wrapping_mul(326_648_991));
                if (1..=8).contains(&cell_x) && (2..=13).contains(&cell_y) {
                    let bit = ((cell_x - 1) / 2) + ((cell_y - 2) / 3) * 4;
                    let on = ((glyph_hash >> (bit & 31)) & 1) == 1;
                    // Draw 1-2 px vertical/horizontal glyph strokes.
                    let stroke = on && (cell_x % 2 == 1 || cell_y % 3 == 2);
                    if stroke {
                        match (line + col / 10) % 4 {
                            0 => (r, g, b) = (240, 240, 240), // crisp white text
                            1 => (r, g, b) = (120, 225, 245), // cyan syntax highlight
                            2 => (r, g, b) = (245, 200, 90),  // amber keyword
                            _ => (r, g, b) = (140, 235, 145), // green string literal
                        }
                    }
                }

                // Fine 1 px alternating vertical bars in the bottom strip (stress-tests aliasing).
                if y >= h - 48 && y < h - 16 && (x % 4 < 2) {
                    (r, g, b) = (235, 235, 235);
                }

                // Moving cursor / scrolling highlight bar so P-frames carry real motion deltas.
                let cursor_x = ((frame_idx * 37) % (w - 96)) + 32;
                let cursor_y = ((frame_idx * 23) % (h - 64)) + 16;
                if x >= cursor_x && x < cursor_x + 64 && y >= cursor_y && y < cursor_y + 24 {
                    if x < cursor_x + 2
                        || x >= cursor_x + 62
                        || y < cursor_y + 2
                        || y >= cursor_y + 22
                    {
                        (r, g, b) = (250, 250, 250);
                    } else {
                        (r, g, b) = (55, 110, 220);
                    }
                }

                let i = row + (x as usize) * 4;
                bgra[i] = b;
                bgra[i + 1] = g;
                bgra[i + 2] = r;
                bgra[i + 3] = 255;

                // BT.601 studio-range luma matching VideoToolbox BGRA -> NV12 conversion.
                let y_val =
                    16 + ((66 * u32::from(r) + 129 * u32::from(g) + 25 * u32::from(b) + 128) >> 8);
                ref_i420.data[y_row + x as usize] = y_val.min(255) as u8;
            }
        }
        // Neutral chroma in reference buffer (PSNR helper compares Y+U+V; we also compute Y-only).
        for px in &mut ref_i420.data[y_len..] {
            *px = 128;
        }
        (bgra, ref_i420)
    }

    fn luma_psnr(reference: &I420Buffer, decoded: &crate::picture::I420<'_>) -> f64 {
        let w = decoded.width as usize;
        let h = decoded.height as usize;
        let mut sq_err = 0.0f64;
        for row in 0..h {
            let ref_row = &reference.data[row * w..(row + 1) * w];
            let dec_row = &decoded.y[row * decoded.y_stride..row * decoded.y_stride + w];
            for (&a, &b) in ref_row.iter().zip(dec_row.iter()) {
                let d = f64::from(a) - f64::from(b);
                sq_err += d * d;
            }
        }
        let mse = sq_err / (w * h) as f64;
        if mse <= 1e-12 {
            99.0
        } else {
            10.0 * (255.0_f64 * 255.0 / mse).log10()
        }
    }

    /// Mean absolute horizontal + vertical luma gradient magnitude (edge sharpness proxy).
    fn luma_edge_sharpness(pic: &crate::picture::I420<'_>) -> f64 {
        let w = pic.width as usize;
        let h = pic.height as usize;
        let mut sum = 0u64;
        let mut count = 0u64;
        for r in 0..h - 1 {
            let row0 = &pic.y[r * pic.y_stride..r * pic.y_stride + w];
            let row1 = &pic.y[(r + 1) * pic.y_stride..(r + 1) * pic.y_stride + w];
            for c in 0..w - 1 {
                let dx = row0[c].abs_diff(row0[c + 1]) as u64;
                let dy = row0[c].abs_diff(row1[c]) as u64;
                sum += dx + dy;
                count += 1;
            }
        }
        sum as f64 / count.max(1) as f64
    }

    fn assert_non_blank_luma(pic: &crate::picture::I420<'_>, label: &str) {
        let w = pic.width as usize;
        let h = pic.height as usize;
        let mut min_y = u8::MAX;
        let mut max_y = 0u8;
        for r in 0..h {
            let row = &pic.y[r * pic.y_stride..r * pic.y_stride + w];
            for &v in row {
                min_y = min_y.min(v);
                max_y = max_y.max(v);
            }
        }
        assert!(
            max_y.saturating_sub(min_y) > 80,
            "{label}: decoded luma looks blank (min={min_y}, max={max_y})"
        );
    }

    #[test]
    fn videotoolbox_h264_roundtrip() {
        let mut enc = VideoToolboxEncoder::new(VideoToolboxCodec::H264, 320, 240, 30, 500_000)
            .expect("create VT H.264 encoder");
        let mut dec =
            VideoToolboxDecoder::new(VideoToolboxCodec::H264).expect("create VT H.264 decoder");

        let mut frame = I420Buffer::new(320, 240);
        for (i, px) in frame.data.iter_mut().take(320 * 240).enumerate() {
            *px = ((i % 320) * 200 / 320 + 20) as u8;
        }
        let encoded = enc
            .encode(&frame.view(), true)
            .expect("encode")
            .expect("keyframe emitted");
        assert!(encoded.keyframe);
        assert!(!encoded.data.is_empty());

        let decoded = dec
            .decode_bytes(&encoded.data)
            .expect("decode")
            .expect("picture decoded");
        assert_eq!((decoded.width, decoded.height), (320, 240));
        let pic = dec.picture().expect("decoded view");
        let q = psnr(&frame.view(), &pic).expect("psnr");
        assert!(q > 30.0, "expected PSNR > 30 dB, got {q:.1} dB");
    }

    #[test]
    fn videotoolbox_hevc_roundtrip() {
        let mut enc = VideoToolboxEncoder::new(VideoToolboxCodec::Hevc, 320, 240, 30, 500_000)
            .expect("create VT HEVC encoder");
        let mut dec =
            VideoToolboxDecoder::new(VideoToolboxCodec::Hevc).expect("create VT HEVC decoder");

        let mut frame = I420Buffer::new(320, 240);
        for (i, px) in frame.data.iter_mut().take(320 * 240).enumerate() {
            *px = ((i % 320) * 200 / 320 + 20) as u8;
        }
        let encoded = enc
            .encode(&frame.view(), true)
            .expect("encode")
            .expect("keyframe emitted");
        assert!(encoded.keyframe);

        let decoded = dec
            .decode_bytes(&encoded.data)
            .expect("decode")
            .expect("picture decoded");
        assert_eq!((decoded.width, decoded.height), (320, 240));
        let pic = dec.picture().expect("decoded view");
        let q = psnr(&frame.view(), &pic).expect("psnr");
        assert!(q > 30.0, "expected HEVC PSNR > 30 dB, got {q:.1} dB");
    }

    #[test]
    fn videotoolbox_h264_bgra_bitrate_ramp_preserves_keyframes() {
        let (w, h) = (640u32, 360u32);
        let stride = (w * 4) as usize;
        let mut enc = VideoToolboxEncoder::with_input_format(
            VideoToolboxCodec::H264,
            w,
            h,
            30,
            4_000_000,
            VideoToolboxInputFormat::Bgra,
        )
        .expect("create VT BGRA H.264 encoder");
        let mut dec =
            VideoToolboxDecoder::new(VideoToolboxCodec::H264).expect("create VT H.264 decoder");

        let mut bgra = vec![0u8; stride * h as usize];
        for frame_idx in 0..30u32 {
            if frame_idx == 1 {
                enc.set_bitrate(400_000);
            } else if frame_idx == 15 {
                enc.set_bitrate(2_000_000);
            }
            for y in 0..h {
                let row = (y as usize) * stride;
                for x in 0..w {
                    let i = row + (x as usize) * 4;
                    bgra[i] = ((x + frame_idx * 7) & 0xff) as u8;
                    bgra[i + 1] = ((y + frame_idx * 3) & 0xff) as u8;
                    bgra[i + 2] = (((x ^ y) + frame_idx) & 0xff) as u8;
                    bgra[i + 3] = 255;
                }
            }
            let force_kf = frame_idx == 0 || frame_idx == 10 || frame_idx == 20;
            let encoded = enc
                .encode_bgra(&bgra, stride, force_kf)
                .expect("encode BGRA")
                .expect("no frame dropped by rate control");
            if force_kf {
                assert!(encoded.keyframe, "forced keyframe at {frame_idx}");
            }
            let decoded = dec
                .decode_bytes(&encoded.data)
                .expect("decode")
                .expect("picture decoded");
            assert_eq!((decoded.width, decoded.height), (w, h));
        }
    }

    #[test]
    fn videotoolbox_h264_high_profile_qp_and_cross_decode() {
        let (w, h) = (1280u32, 720u32);
        let stride = (w * 4) as usize;
        let bitrate_bps = 1_500_000u32;
        let frames = 15u32;

        let high_cfg =
            VideoToolboxEncoderConfig::new(VideoToolboxCodec::H264, w, h, 30, bitrate_bps)
                .with_input_format(VideoToolboxInputFormat::Bgra)
                .with_h264_profile(VideoToolboxH264Profile::High)
                .with_max_frame_qp(28)
                .with_prioritize_encoding_speed_over_quality(false);

        let mut high_enc =
            VideoToolboxEncoder::with_config(high_cfg).expect("create VT H.264 High encoder");
        let mut base_enc = VideoToolboxEncoder::with_input_format(
            VideoToolboxCodec::H264,
            w,
            h,
            30,
            bitrate_bps,
            VideoToolboxInputFormat::Bgra,
        )
        .expect("create VT H.264 Baseline encoder");

        if base_enc.is_hardware() {
            assert!(
                high_enc.is_hardware(),
                "High profile + max_frame_qp should stay on hardware encoder"
            );
        }

        let mut vt_dec_high =
            VideoToolboxDecoder::new(VideoToolboxCodec::H264).expect("create VT H.264 decoder");
        let mut vt_dec_base =
            VideoToolboxDecoder::new(VideoToolboxCodec::H264).expect("create VT H.264 decoder");

        #[cfg(feature = "openh264")]
        let mut openh264_dec = std::env::var_os("OPENH264_LIBRARY").map(|lib| {
            crate::codec::openh264::H264Decoder::with_library(lib)
                .expect("load OpenH264 library from OPENH264_LIBRARY")
        });

        let mut high_pframes = 0u32;
        let mut high_bytes = 0usize;
        let mut base_bytes = 0usize;
        let mut high_psnr_sum = 0.0f64;
        let mut base_psnr_sum = 0.0f64;
        let mut high_sharp_sum = 0.0f64;
        let mut base_sharp_sum = 0.0f64;
        let mut ref_sharp_sum = 0.0f64;
        let mut high_decoded_count = 0u32;
        let mut base_decoded_count = 0u32;
        #[cfg(feature = "openh264")]
        let mut openh264_decoded_count = 0u32;

        for idx in 0..frames {
            let (bgra, ref_i420) = synthetic_text_grid_bgra(w, h, idx);
            ref_sharp_sum += luma_edge_sharpness(&ref_i420.view());
            let force_kf = idx == 0;

            let high_pic = high_enc
                .encode_bgra(&bgra, stride, force_kf)
                .expect("encode High BGRA")
                .expect("High profile frame emitted");
            high_bytes += high_pic.data.len();

            if idx == 0 {
                assert!(high_pic.keyframe, "frame 0 must be keyframe");
                let profile_idc = h264_sps_profile_idc(&high_pic.data)
                    .expect("High keyframe must contain Annex-B SPS");
                assert_eq!(
                    profile_idc, 100,
                    "expected High Profile (profile_idc=100), got {profile_idc}"
                );
            } else {
                assert!(!high_pic.keyframe, "frame {idx} should be a P-frame");
                high_pframes += 1;
            }

            let vt_high = vt_dec_high
                .decode_bytes(&high_pic.data)
                .expect("VT decode High")
                .expect("VT High decoded picture");
            assert_eq!((vt_high.width, vt_high.height), (w, h));
            let high_view = vt_dec_high.picture().expect("VT High decoded view");
            assert_non_blank_luma(&high_view, "VideoToolbox High");
            high_psnr_sum += luma_psnr(&ref_i420, &high_view);
            high_sharp_sum += luma_edge_sharpness(&high_view);
            high_decoded_count += 1;

            #[cfg(feature = "openh264")]
            if let Some(ref mut dec) = openh264_dec {
                let oh = dec
                    .decode_bytes(&high_pic.data)
                    .expect("OpenH264 decode High")
                    .expect("OpenH264 High decoded picture");
                assert_eq!((oh.width, oh.height), (w, h));
                let oh_view = dec.picture().expect("OpenH264 High decoded view");
                assert_non_blank_luma(&oh_view, "OpenH264 High");
                openh264_decoded_count += 1;
            }

            let base_pic = base_enc
                .encode_bgra(&bgra, stride, force_kf)
                .expect("encode Baseline BGRA")
                .expect("Baseline frame emitted");
            base_bytes += base_pic.data.len();

            if idx == 0 {
                let profile_idc = h264_sps_profile_idc(&base_pic.data)
                    .expect("Baseline keyframe must contain Annex-B SPS");
                assert_eq!(
                    profile_idc, 66,
                    "expected Constrained Baseline (profile_idc=66), got {profile_idc}"
                );
            }

            let vt_base = vt_dec_base
                .decode_bytes(&base_pic.data)
                .expect("VT decode Baseline")
                .expect("VT Baseline decoded picture");
            assert_eq!((vt_base.width, vt_base.height), (w, h));
            let base_view = vt_dec_base.picture().expect("VT Baseline decoded view");
            assert_non_blank_luma(&base_view, "VideoToolbox Baseline");
            base_psnr_sum += luma_psnr(&ref_i420, &base_view);
            base_sharp_sum += luma_edge_sharpness(&base_view);
            base_decoded_count += 1;
        }

        assert!(
            high_pframes >= frames - 1,
            "expected at least {} P-frames, got {high_pframes}",
            frames - 1
        );

        let high_psnr = high_psnr_sum / f64::from(high_decoded_count);
        let base_psnr = base_psnr_sum / f64::from(base_decoded_count);
        let high_sharp = high_sharp_sum / f64::from(high_decoded_count);
        let base_sharp = base_sharp_sum / f64::from(base_decoded_count);
        let ref_sharp = ref_sharp_sum / f64::from(frames);

        println!(
            "MEASURE VT H.264 1280x720@1.5Mbps (hw: high={}, base={}): \
             High+QP<=28 avg_Y_PSNR={high_psnr:.2} dB sharp={high_sharp:.2} (ref={ref_sharp:.2}) bytes={high_bytes} | \
             Baseline avg_Y_PSNR={base_psnr:.2} dB sharp={base_sharp:.2} bytes={base_bytes}",
            high_enc.is_hardware(),
            base_enc.is_hardware(),
        );
        #[cfg(feature = "openh264")]
        if openh264_dec.is_some() {
            println!(
                "MEASURE OpenH264 cross-decoded {openh264_decoded_count}/{frames} High Profile frames"
            );
            assert_eq!(openh264_decoded_count, frames);
        } else {
            println!("NOTE OPENH264_LIBRARY not set; skipped live OpenH264 cross-decode");
        }
    }

    #[test]
    fn videotoolbox_h264_main_profile_and_live_max_frame_qp() {
        let (w, h) = (640u32, 360u32);
        let stride = (w * 4) as usize;
        let cfg = VideoToolboxEncoderConfig::new(VideoToolboxCodec::H264, w, h, 30, 1_000_000)
            .with_input_format(VideoToolboxInputFormat::Bgra)
            .with_h264_profile(VideoToolboxH264Profile::Main)
            .with_max_frame_qp(36)
            .with_quality(0.75)
            .with_prioritize_encoding_speed_over_quality(false);

        let mut enc = VideoToolboxEncoder::with_config(cfg).expect("create VT H.264 Main encoder");
        let mut dec =
            VideoToolboxDecoder::new(VideoToolboxCodec::H264).expect("create VT H.264 decoder");

        for idx in 0..10u32 {
            if idx == 3 {
                enc.set_max_frame_qp(24);
            } else if idx == 6 {
                // Exercise clamping extremes (0 -> 1, 99 -> 51) and settle back to 30.
                enc.set_max_frame_qp(0);
                enc.set_max_frame_qp(99);
                enc.set_max_frame_qp(30);
            }
            let (bgra, _) = synthetic_text_grid_bgra(w, h, idx);
            let force_kf = idx == 0 || idx == 5;
            let encoded = enc
                .encode_bgra(&bgra, stride, force_kf)
                .expect("encode Main BGRA")
                .expect("Main frame emitted");
            if idx == 0 {
                assert!(encoded.keyframe);
                let profile_idc = h264_sps_profile_idc(&encoded.data)
                    .expect("Main keyframe must contain Annex-B SPS");
                assert_eq!(
                    profile_idc, 77,
                    "expected Main Profile (profile_idc=77), got {profile_idc}"
                );
            }
            let decoded = dec
                .decode_bytes(&encoded.data)
                .expect("decode Main")
                .expect("Main picture decoded");
            assert_eq!((decoded.width, decoded.height), (w, h));
            let view = dec.picture().expect("decoded Main view");
            assert_non_blank_luma(&view, "VideoToolbox Main");
        }
    }
}
