//! Linux VA-API hardware-accelerated H.264 encoder (feature `vaapi`).
//!
//! Loaded dynamically at runtime via `libloading` (`libva.so.2` + `libva-drm.so.2`) — zero
//! `libva-dev` headers and zero C compiler required at build time.
//!
//! Targets Intel (`iHD` / `i965`) and AMD (`radeonsi`) GPUs on Linux via `/dev/dri/renderD*`,
//! preferring the low-power fixed-function entrypoint (`VAEntrypointEncSliceLP`) with automatic
//! fallback to `VAEntrypointEncSlice`, encoding low-latency Constrained Baseline IPPP (zero
//! B-frames) Annex-B streams. On headless Linux systems without a DRM render node, creation
//! returns [`EncodeError::InvalidConfig`](crate::encoder::EncodeError::InvalidConfig) cleanly
//! so callers can fall back to a software codec.

/// Codec selected for [`VaApiEncoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VaApiCodec {
    /// H.264 / AVC Constrained Baseline (Annex-B output).
    H264,
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{c_char, c_int, c_uint, c_void};
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::ptr::null_mut;
    use std::sync::OnceLock;

    use libloading::Library;

    use super::VaApiCodec;
    use crate::encoder::{EncodeError, EncodedPicture, VideoEncoder};
    use crate::picture::I420;

    type VaDisplay = *mut c_void;
    type VaStatus = c_int;
    type VaConfigId = u32;
    type VaContextId = u32;
    type VaSurfaceId = u32;
    type VaBufferId = u32;
    type VaImageId = u32;

    const VA_STATUS_SUCCESS: VaStatus = 0;
    const VA_PROFILE_H264_CONSTRAINED_BASELINE: i32 = 13;
    const VA_ENTRYPOINT_ENC_SLICE: i32 = 6;
    const VA_ENTRYPOINT_ENC_SLICE_LP: i32 = 8;

    const VA_CONFIG_ATTRIB_RT_FORMAT: i32 = 0;
    const VA_CONFIG_ATTRIB_RATE_CONTROL: i32 = 5;
    const VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS: i32 = 10;

    const VA_RT_FORMAT_YUV420: u32 = 0x1;
    const VA_RC_CBR: u32 = 0x2;
    const VA_RC_CQP: u32 = 0x10;
    const VA_FOURCC_NV12: u32 = 0x3231_564E;
    const VA_PROGRESSIVE: i32 = 1;
    const VA_SURFACE_ATTRIB_PIXEL_FORMAT: i32 = 1;
    const VA_GENERIC_VALUE_TYPE_INTEGER: i32 = 1;

    const VA_ENC_PACKED_HEADER_SEQUENCE: u32 = 1;
    const VA_ENC_PACKED_HEADER_PICTURE: u32 = 2;

    const VA_ENC_CODED_BUFFER_TYPE: i32 = 21;
    const VA_ENC_SEQ_PARAM_BUFFER_TYPE: i32 = 22;
    const VA_ENC_PIC_PARAM_BUFFER_TYPE: i32 = 23;
    const VA_ENC_SLICE_PARAM_BUFFER_TYPE: i32 = 24;
    const VA_ENC_PACKED_HEADER_PARAM_BUFFER_TYPE: i32 = 25;
    const VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE: i32 = 26;
    const VA_ENC_MISC_PARAM_BUFFER_TYPE: i32 = 27;

    const VA_ENC_MISC_TYPE_FRAME_RATE: u32 = 0;
    const VA_ENC_MISC_TYPE_RATE_CONTROL: u32 = 1;
    const VA_ENC_MISC_TYPE_HRD: u32 = 5;

    const VA_PICTURE_H264_INVALID: u32 = 0x1;
    const VA_PICTURE_H264_SHORT_TERM_REFERENCE: u32 = 0x8;
    const VA_INVALID_SURFACE: u32 = 0xFFFF_FFFF;
    const VA_INVALID_ID: u32 = 0xFFFF_FFFF;

    // Bitfields verified against libva 2.20 va_enc_h264.h:
    // chroma_format_idc=1, frame_mbs_only_flag=1, direct_8x8_inference_flag=1,
    // log2_max_frame_num_minus4=0, pic_order_cnt_type=0, log2_max_pic_order_cnt_lsb_minus4=2
    const SEQ_FIELDS_VALUE: u32 = 0x0000_2025;
    // timing_info_present_flag=1, fixed_frame_rate_flag=1
    const VUI_FIELDS_VALUE: u32 = 0x0000_2002;
    // idr_pic_flag, reference_pic_flag, deblocking_filter_control_present_flag
    const PIC_FIELDS_IDR: u32 = 0x0000_0203;
    const PIC_FIELDS_P: u32 = 0x0000_0202;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VaConfigAttrib {
        attrib_type: i32,
        value: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VaSurfaceAttrib {
        attrib_type: i32,
        flags: u32,
        value_type: i32,
        _pad: u32,
        value_i64: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VaImageFormat {
        fourcc: u32,
        byte_order: u32,
        bits_per_pixel: u32,
        depth: u32,
        red_mask: u32,
        green_mask: u32,
        blue_mask: u32,
        alpha_mask: u32,
        va_reserved: [u32; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VaImage {
        image_id: VaImageId,
        format: VaImageFormat,
        buf: VaBufferId,
        width: u16,
        height: u16,
        data_size: u32,
        num_planes: u32,
        pitches: [u32; 3],
        offsets: [u32; 3],
        num_palette_entries: i32,
        entry_bytes: i32,
        component_order: [i8; 4],
        va_reserved: [u32; 4],
    }

    #[repr(C)]
    struct VaCodedBufferSegment {
        size: u32,
        bit_offset: u32,
        status: u32,
        reserved: u32,
        buf: *mut c_void,
        next: *mut VaCodedBufferSegment,
        va_reserved: [u32; 4],
    }

    /// 4-byte aligned raw ABI buffer for VA-API H.264 parameter structs.
    #[repr(C, align(4))]
    struct AbiBuf<const N: usize>([u8; N]);

    impl<const N: usize> AbiBuf<N> {
        fn zeroed() -> Self {
            Self([0u8; N])
        }
        fn as_mut_ptr(&mut self) -> *mut c_void {
            self.0.as_mut_ptr().cast()
        }
        fn write_u8(&mut self, off: usize, v: u8) {
            self.0[off] = v;
        }
        fn write_u16(&mut self, off: usize, v: u16) {
            self.0[off..off + 2].copy_from_slice(&v.to_ne_bytes());
        }
        fn write_u32(&mut self, off: usize, v: u32) {
            self.0[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        }
        fn write_i32(&mut self, off: usize, v: i32) {
            self.0[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        }
        fn write_va_pic(&mut self, off: usize, pic_id: u32, frame_idx: u32, flags: u32, poc: i32) {
            self.write_u32(off, pic_id);
            self.write_u32(off + 4, frame_idx);
            self.write_u32(off + 8, flags);
            self.write_i32(off + 12, poc);
            self.write_i32(off + 16, poc);
        }
    }

    type VaGetDisplayDrmFn = unsafe extern "C" fn(c_int) -> VaDisplay;
    type VaInitializeFn = unsafe extern "C" fn(VaDisplay, *mut c_int, *mut c_int) -> VaStatus;
    type VaTerminateFn = unsafe extern "C" fn(VaDisplay) -> VaStatus;
    type VaQueryConfigEntrypointsFn =
        unsafe extern "C" fn(VaDisplay, i32, *mut i32, *mut c_int) -> VaStatus;
    type VaGetConfigAttributesFn =
        unsafe extern "C" fn(VaDisplay, i32, i32, *mut VaConfigAttrib, c_int) -> VaStatus;
    type VaCreateConfigFn = unsafe extern "C" fn(
        VaDisplay,
        i32,
        i32,
        *mut VaConfigAttrib,
        c_int,
        *mut VaConfigId,
    ) -> VaStatus;
    type VaDestroyConfigFn = unsafe extern "C" fn(VaDisplay, VaConfigId) -> VaStatus;
    type VaCreateSurfacesFn = unsafe extern "C" fn(
        VaDisplay,
        c_uint,
        c_uint,
        c_uint,
        *mut VaSurfaceId,
        c_uint,
        *mut VaSurfaceAttrib,
        c_uint,
    ) -> VaStatus;
    type VaDestroySurfacesFn = unsafe extern "C" fn(VaDisplay, *mut VaSurfaceId, c_int) -> VaStatus;
    type VaCreateContextFn = unsafe extern "C" fn(
        VaDisplay,
        VaConfigId,
        c_int,
        c_int,
        c_int,
        *mut VaSurfaceId,
        c_int,
        *mut VaContextId,
    ) -> VaStatus;
    type VaDestroyContextFn = unsafe extern "C" fn(VaDisplay, VaContextId) -> VaStatus;
    type VaCreateBufferFn = unsafe extern "C" fn(
        VaDisplay,
        VaContextId,
        i32,
        c_uint,
        c_uint,
        *mut c_void,
        *mut VaBufferId,
    ) -> VaStatus;
    type VaDestroyBufferFn = unsafe extern "C" fn(VaDisplay, VaBufferId) -> VaStatus;
    type VaMapBufferFn = unsafe extern "C" fn(VaDisplay, VaBufferId, *mut *mut c_void) -> VaStatus;
    type VaUnmapBufferFn = unsafe extern "C" fn(VaDisplay, VaBufferId) -> VaStatus;
    type VaDeriveImageFn = unsafe extern "C" fn(VaDisplay, VaSurfaceId, *mut VaImage) -> VaStatus;
    type VaCreateImageFn =
        unsafe extern "C" fn(VaDisplay, *mut VaImageFormat, c_int, c_int, *mut VaImage) -> VaStatus;
    type VaPutImageFn = unsafe extern "C" fn(
        VaDisplay,
        VaSurfaceId,
        VaImageId,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_int,
        c_int,
        c_uint,
        c_uint,
    ) -> VaStatus;
    type VaDestroyImageFn = unsafe extern "C" fn(VaDisplay, VaImageId) -> VaStatus;
    type VaBeginPictureFn = unsafe extern "C" fn(VaDisplay, VaContextId, VaSurfaceId) -> VaStatus;
    type VaRenderPictureFn =
        unsafe extern "C" fn(VaDisplay, VaContextId, *mut VaBufferId, c_int) -> VaStatus;
    type VaEndPictureFn = unsafe extern "C" fn(VaDisplay, VaContextId) -> VaStatus;
    type VaSyncSurfaceFn = unsafe extern "C" fn(VaDisplay, VaSurfaceId) -> VaStatus;
    type VaErrorStrFn = unsafe extern "C" fn(VaStatus) -> *const c_char;

    struct VaApi {
        _libva: Library,
        _libva_drm: Library,
        get_display_drm: VaGetDisplayDrmFn,
        initialize: VaInitializeFn,
        terminate: VaTerminateFn,
        query_entrypoints: VaQueryConfigEntrypointsFn,
        get_config_attribs: VaGetConfigAttributesFn,
        create_config: VaCreateConfigFn,
        destroy_config: VaDestroyConfigFn,
        create_surfaces: VaCreateSurfacesFn,
        destroy_surfaces: VaDestroySurfacesFn,
        create_context: VaCreateContextFn,
        destroy_context: VaDestroyContextFn,
        create_buffer: VaCreateBufferFn,
        destroy_buffer: VaDestroyBufferFn,
        map_buffer: VaMapBufferFn,
        unmap_buffer: VaUnmapBufferFn,
        derive_image: VaDeriveImageFn,
        create_image: VaCreateImageFn,
        put_image: VaPutImageFn,
        destroy_image: VaDestroyImageFn,
        begin_picture: VaBeginPictureFn,
        render_picture: VaRenderPictureFn,
        end_picture: VaEndPictureFn,
        sync_surface: VaSyncSurfaceFn,
        _error_str: Option<VaErrorStrFn>,
    }

    // SAFETY: `VaApi` contains only immutable `libloading::Library` handles and function pointers.
    unsafe impl Send for VaApi {}
    // SAFETY: All fields are immutable function pointers safe to read concurrently.
    unsafe impl Sync for VaApi {}

    static VA_API: OnceLock<Result<VaApi, String>> = OnceLock::new();

    fn load_api() -> Result<&'static VaApi, String> {
        VA_API
            .get_or_init(|| {
                // SAFETY: Dynamically loads `libva.so.2` and `libva-drm.so.2` and resolves
                // documented VA-API 2.x symbols.
                unsafe {
                    let libva = Library::new("libva.so.2")
                        .or_else(|_| Library::new("libva.so"))
                        .map_err(|e| format!("libva.so.2 not found: {e}"))?;
                    let libva_drm = Library::new("libva-drm.so.2")
                        .or_else(|_| Library::new("libva-drm.so"))
                        .map_err(|e| format!("libva-drm.so.2 not found: {e}"))?;

                    macro_rules! sym {
                        ($lib:expr, $name:literal) => {
                            *$lib
                                .get($name)
                                .map_err(|e| format!("{}: {e}", stringify!($name)))?
                        };
                    }

                    let error_str = libva.get::<VaErrorStrFn>(b"vaErrorStr\0").ok().map(|s| *s);
                    Ok(VaApi {
                        get_display_drm: sym!(libva_drm, b"vaGetDisplayDRM\0"),
                        initialize: sym!(libva, b"vaInitialize\0"),
                        terminate: sym!(libva, b"vaTerminate\0"),
                        query_entrypoints: sym!(libva, b"vaQueryConfigEntrypoints\0"),
                        get_config_attribs: sym!(libva, b"vaGetConfigAttributes\0"),
                        create_config: sym!(libva, b"vaCreateConfig\0"),
                        destroy_config: sym!(libva, b"vaDestroyConfig\0"),
                        create_surfaces: sym!(libva, b"vaCreateSurfaces\0"),
                        destroy_surfaces: sym!(libva, b"vaDestroySurfaces\0"),
                        create_context: sym!(libva, b"vaCreateContext\0"),
                        destroy_context: sym!(libva, b"vaDestroyContext\0"),
                        create_buffer: sym!(libva, b"vaCreateBuffer\0"),
                        destroy_buffer: sym!(libva, b"vaDestroyBuffer\0"),
                        map_buffer: sym!(libva, b"vaMapBuffer\0"),
                        unmap_buffer: sym!(libva, b"vaUnmapBuffer\0"),
                        derive_image: sym!(libva, b"vaDeriveImage\0"),
                        create_image: sym!(libva, b"vaCreateImage\0"),
                        put_image: sym!(libva, b"vaPutImage\0"),
                        destroy_image: sym!(libva, b"vaDestroyImage\0"),
                        begin_picture: sym!(libva, b"vaBeginPicture\0"),
                        render_picture: sym!(libva, b"vaRenderPicture\0"),
                        end_picture: sym!(libva, b"vaEndPicture\0"),
                        sync_surface: sym!(libva, b"vaSyncSurface\0"),
                        _error_str: error_str,
                        _libva: libva,
                        _libva_drm: libva_drm,
                    })
                }
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    // ---- Minimal Exp-Golomb bit writer for packed H.264 Constrained Baseline SPS/PPS ----

    struct BitWriter {
        buf: Vec<u8>,
        bit_pos: usize,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                buf: Vec::with_capacity(64),
                bit_pos: 0,
            }
        }
        fn write_bit(&mut self, bit: bool) {
            if self.bit_pos.is_multiple_of(8) {
                self.buf.push(0);
            }
            if bit {
                let idx = self.buf.len() - 1;
                self.buf[idx] |= 1 << (7 - (self.bit_pos % 8));
            }
            self.bit_pos += 1;
        }
        fn write_bits(&mut self, val: u32, n: usize) {
            for i in (0..n).rev() {
                self.write_bit(((val >> i) & 1) != 0);
            }
        }
        fn write_ue(&mut self, val: u32) {
            let v = val + 1;
            let bits = 32 - v.leading_zeros() as usize;
            for _ in 0..(bits - 1) {
                self.write_bit(false);
            }
            self.write_bits(v, bits);
        }
        fn write_se(&mut self, val: i32) {
            let code = if val <= 0 {
                ((-val) as u32) * 2
            } else {
                (val as u32) * 2 - 1
            };
            self.write_ue(code);
        }
        fn rbsp_trailing(&mut self) {
            self.write_bit(true);
            while !self.bit_pos.is_multiple_of(8) {
                self.write_bit(false);
            }
        }
        fn finish_annex_b(mut self, nal_header: u8) -> (Vec<u8>, u32) {
            self.rbsp_trailing();
            let mut out = Vec::with_capacity(self.buf.len() + 8);
            out.extend_from_slice(&[0, 0, 0, 1, nal_header]);
            let mut zeros = 0u32;
            for b in self.buf {
                if zeros == 2 && b <= 3 {
                    out.push(3); // emulation prevention byte
                    zeros = 0;
                }
                out.push(b);
                zeros = if b == 0 { zeros + 1 } else { 0 };
            }
            let bits = (out.len() * 8) as u32;
            (out, bits)
        }
    }

    fn build_sps_nal(width: u32, height: u32, fps: u32, level_idc: u8) -> (Vec<u8>, u32) {
        let mb_w = width.div_ceil(16);
        let mb_h = height.div_ceil(16);
        let crop_r = (mb_w * 16 - width) / 2;
        let crop_b = (mb_h * 16 - height) / 2;
        let mut bw = BitWriter::new();
        bw.write_bits(66, 8); // profile_idc = Baseline
        bw.write_bits(0x40, 8); // constraint_set1_flag = 1 (Constrained Baseline)
        bw.write_bits(level_idc as u32, 8);
        bw.write_ue(0); // seq_parameter_set_id
        bw.write_ue(0); // log2_max_frame_num_minus4 (max=16)
        bw.write_ue(0); // pic_order_cnt_type
        bw.write_ue(2); // log2_max_pic_order_cnt_lsb_minus4 (max=64)
        bw.write_ue(1); // max_num_ref_frames = 1
        bw.write_bit(false); // gaps_in_frame_num_value_allowed_flag
        bw.write_ue(mb_w - 1);
        bw.write_ue(mb_h - 1);
        bw.write_bit(true); // frame_mbs_only_flag
        bw.write_bit(true); // direct_8x8_inference_flag
        if crop_r > 0 || crop_b > 0 {
            bw.write_bit(true);
            bw.write_ue(0);
            bw.write_ue(crop_r);
            bw.write_ue(0);
            bw.write_ue(crop_b);
        } else {
            bw.write_bit(false);
        }
        // VUI parameters: timing info + max_num_reorder_frames = 0 (zero latency)
        bw.write_bit(true); // vui_parameters_present_flag
        bw.write_bit(false); // aspect_ratio_info_present_flag
        bw.write_bit(false); // overscan_info_present_flag
        bw.write_bit(false); // video_signal_type_present_flag
        bw.write_bit(false); // chroma_loc_info_present_flag
        bw.write_bit(true); // timing_info_present_flag
        bw.write_bits(1, 32); // num_units_in_tick
        bw.write_bits(fps.max(1) * 2, 32); // time_scale
        bw.write_bit(true); // fixed_frame_rate_flag
        bw.write_bit(false); // nal_hrd_parameters_present_flag
        bw.write_bit(false); // vcl_hrd_parameters_present_flag
        bw.write_bit(false); // pic_struct_present_flag
        bw.write_bit(true); // bitstream_restriction_flag
        bw.write_bit(true); // motion_vectors_over_pic_boundaries_flag
        bw.write_ue(0); // max_bytes_per_pic_denom
        bw.write_ue(0); // max_bits_per_mb_denom
        bw.write_ue(16); // log2_max_mv_length_horizontal
        bw.write_ue(16); // log2_max_mv_length_vertical
        bw.write_ue(0); // max_num_reorder_frames = 0
        bw.write_ue(1); // max_dec_frame_buffering = 1
        bw.finish_annex_b(0x67)
    }

    fn build_pps_nal() -> (Vec<u8>, u32) {
        let mut bw = BitWriter::new();
        bw.write_ue(0); // pic_parameter_set_id
        bw.write_ue(0); // seq_parameter_set_id
        bw.write_bit(false); // entropy_coding_mode_flag (CAVLC for Constrained Baseline)
        bw.write_bit(false); // bottom_field_pic_order_in_frame_present_flag
        bw.write_ue(0); // num_slice_groups_minus1
        bw.write_ue(0); // num_ref_idx_l0_default_active_minus1
        bw.write_ue(0); // num_ref_idx_l1_default_active_minus1
        bw.write_bit(false); // weighted_pred_flag
        bw.write_bits(0, 2); // weighted_bipred_idc
        bw.write_se(0); // pic_init_qp_minus26
        bw.write_se(0); // pic_init_qs_minus26
        bw.write_se(0); // chroma_qp_index_offset
        bw.write_bit(true); // deblocking_filter_control_present_flag
        bw.write_bit(false); // constrained_intra_pred_flag
        bw.write_bit(false); // redundant_pic_cnt_present_flag
        bw.finish_annex_b(0x68)
    }

    fn choose_level_idc(width: u32, height: u32, fps: u32) -> u8 {
        let mbs = width.div_ceil(16) * height.div_ceil(16);
        let mbps = mbs.saturating_mul(fps.max(1));
        if mbs <= 3600 && mbps <= 108_000 {
            31
        } else if mbs <= 8192 && mbps <= 245_760 {
            40
        } else if mbs <= 8704 && mbps <= 522_240 {
            42
        } else {
            51
        }
    }

    /// Linux VA-API hardware H.264 encoder (Intel iHD/i965 and AMD Mesa `radeonsi`).
    pub struct VaApiEncoder {
        api: &'static VaApi,
        _drm_file: File,
        dpy: VaDisplay,
        config_id: VaConfigId,
        context_id: VaContextId,
        input_surface: VaSurfaceId,
        recon_surfaces: [VaSurfaceId; 2],
        coded_buf: VaBufferId,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_bps: u32,
        bitrate_dirty: bool,
        use_cbr: bool,
        packed_headers: u32,
        low_power: bool,
        level_idc: u8,
        frames_in: u64,
        frame_num: u16,
        idr_pic_id: u16,
        last_ref_idx: usize,
        has_ref: bool,
    }

    // SAFETY: `VaApiEncoder` exclusively owns its DRM fd, VADisplay, VA surfaces, context,
    // and buffers; VA-API allows moving a display/context across threads when externally synchronized.
    unsafe impl Send for VaApiEncoder {}

    impl VaApiEncoder {
        /// Creates a Linux VA-API hardware H.264 encoder by opening the first DRM render node
        /// (`/dev/dri/renderD128`..`renderD135`) that exposes H.264 hardware encoding.
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidConfig`] when `libva.so.2` is absent, no DRM render node is
        /// accessible, or the GPU driver does not support H.264 VA-API encoding.
        pub fn new(
            _codec: VaApiCodec,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> Result<Self, EncodeError> {
            if width == 0 || height == 0 {
                return Err(EncodeError::InvalidConfig("zero dimensions".into()));
            }
            let api = load_api().map_err(EncodeError::InvalidConfig)?;
            let fps = fps.max(1);
            let bitrate_bps = bitrate_bps.max(100_000);

            let mut last_err = "no /dev/dri/renderD* GPU node available".to_string();
            for node in 128u32..136u32 {
                let path = format!("/dev/dri/renderD{node}");
                let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
                    continue;
                };
                match Self::try_open_node(api, file, width, height, fps, bitrate_bps) {
                    Ok(enc) => return Ok(enc),
                    Err(e) => last_err = format!("{path}: {e}"),
                }
            }
            Err(EncodeError::InvalidConfig(last_err))
        }

        fn try_open_node(
            api: &'static VaApi,
            drm_file: File,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> Result<Self, String> {
            // SAFETY: Initializes a VADisplay from the open DRM render-node fd, checks H.264
            // encode entrypoints, allocates NV12 surfaces, context, and coded bitstream buffer.
            unsafe {
                let dpy = (api.get_display_drm)(drm_file.as_raw_fd());
                if dpy.is_null() {
                    return Err("vaGetDisplayDRM returned null".into());
                }
                let mut major = 0;
                let mut minor = 0;
                if (api.initialize)(dpy, &mut major, &mut minor) != VA_STATUS_SUCCESS {
                    let _ = (api.terminate)(dpy);
                    return Err("vaInitialize failed".into());
                }

                let mut eps = [0i32; 16];
                let mut num_eps = 0;
                let st = (api.query_entrypoints)(
                    dpy,
                    VA_PROFILE_H264_CONSTRAINED_BASELINE,
                    eps.as_mut_ptr(),
                    &mut num_eps,
                );
                if st != VA_STATUS_SUCCESS || num_eps <= 0 {
                    let _ = (api.terminate)(dpy);
                    return Err("H.264 Constrained Baseline encode unsupported".into());
                }
                let ep_slice = &eps[..(num_eps as usize).min(eps.len())];
                let (entrypoint, low_power) = if ep_slice.contains(&VA_ENTRYPOINT_ENC_SLICE_LP) {
                    (VA_ENTRYPOINT_ENC_SLICE_LP, true)
                } else if ep_slice.contains(&VA_ENTRYPOINT_ENC_SLICE) {
                    (VA_ENTRYPOINT_ENC_SLICE, false)
                } else {
                    let _ = (api.terminate)(dpy);
                    return Err("no H.264 EncSlice entrypoint".into());
                };

                let mut q_attribs = [
                    VaConfigAttrib {
                        attrib_type: VA_CONFIG_ATTRIB_RATE_CONTROL,
                        value: 0,
                    },
                    VaConfigAttrib {
                        attrib_type: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
                        value: 0,
                    },
                ];
                let _ = (api.get_config_attribs)(
                    dpy,
                    VA_PROFILE_H264_CONSTRAINED_BASELINE,
                    entrypoint,
                    q_attribs.as_mut_ptr(),
                    q_attribs.len() as c_int,
                );
                let rc_caps = q_attribs[0].value;
                let use_cbr = (rc_caps & VA_RC_CBR) != 0;
                let rc_mode = if use_cbr { VA_RC_CBR } else { VA_RC_CQP };
                let packed_caps = q_attribs[1].value;
                let packed_headers =
                    packed_caps & (VA_ENC_PACKED_HEADER_SEQUENCE | VA_ENC_PACKED_HEADER_PICTURE);

                let mut cfg_attribs = vec![
                    VaConfigAttrib {
                        attrib_type: VA_CONFIG_ATTRIB_RT_FORMAT,
                        value: VA_RT_FORMAT_YUV420,
                    },
                    VaConfigAttrib {
                        attrib_type: VA_CONFIG_ATTRIB_RATE_CONTROL,
                        value: rc_mode,
                    },
                ];
                if packed_headers != 0 {
                    cfg_attribs.push(VaConfigAttrib {
                        attrib_type: VA_CONFIG_ATTRIB_ENC_PACKED_HEADERS,
                        value: packed_headers,
                    });
                }

                let mut config_id: VaConfigId = VA_INVALID_ID;
                let st = (api.create_config)(
                    dpy,
                    VA_PROFILE_H264_CONSTRAINED_BASELINE,
                    entrypoint,
                    cfg_attribs.as_mut_ptr(),
                    cfg_attribs.len() as c_int,
                    &mut config_id,
                );
                if st != VA_STATUS_SUCCESS {
                    let _ = (api.terminate)(dpy);
                    return Err(format!("vaCreateConfig failed: {st}"));
                }

                let mut surf_attrib = VaSurfaceAttrib {
                    attrib_type: VA_SURFACE_ATTRIB_PIXEL_FORMAT,
                    flags: 2, // VA_SURFACE_ATTRIB_SETTABLE
                    value_type: VA_GENERIC_VALUE_TYPE_INTEGER,
                    _pad: 0,
                    value_i64: VA_FOURCC_NV12 as i64,
                };
                let mut surfaces = [VA_INVALID_SURFACE; 3];
                let st = (api.create_surfaces)(
                    dpy,
                    VA_RT_FORMAT_YUV420,
                    width,
                    height,
                    surfaces.as_mut_ptr(),
                    3,
                    &mut surf_attrib,
                    1,
                );
                if st != VA_STATUS_SUCCESS {
                    let _ = (api.destroy_config)(dpy, config_id);
                    let _ = (api.terminate)(dpy);
                    return Err(format!("vaCreateSurfaces failed: {st}"));
                }

                let mut context_id: VaContextId = VA_INVALID_ID;
                let st = (api.create_context)(
                    dpy,
                    config_id,
                    width as c_int,
                    height as c_int,
                    VA_PROGRESSIVE,
                    surfaces.as_mut_ptr(),
                    3,
                    &mut context_id,
                );
                if st != VA_STATUS_SUCCESS {
                    let _ = (api.destroy_surfaces)(dpy, surfaces.as_mut_ptr(), 3);
                    let _ = (api.destroy_config)(dpy, config_id);
                    let _ = (api.terminate)(dpy);
                    return Err(format!("vaCreateContext failed: {st}"));
                }

                let coded_size = (width * height * 3 / 2).max(512 * 1024);
                let mut coded_buf: VaBufferId = VA_INVALID_ID;
                let st = (api.create_buffer)(
                    dpy,
                    context_id,
                    VA_ENC_CODED_BUFFER_TYPE,
                    coded_size,
                    1,
                    null_mut(),
                    &mut coded_buf,
                );
                if st != VA_STATUS_SUCCESS {
                    let _ = (api.destroy_context)(dpy, context_id);
                    let _ = (api.destroy_surfaces)(dpy, surfaces.as_mut_ptr(), 3);
                    let _ = (api.destroy_config)(dpy, config_id);
                    let _ = (api.terminate)(dpy);
                    return Err(format!("vaCreateBuffer(coded) failed: {st}"));
                }

                Ok(Self {
                    api,
                    _drm_file: drm_file,
                    dpy,
                    config_id,
                    context_id,
                    input_surface: surfaces[0],
                    recon_surfaces: [surfaces[1], surfaces[2]],
                    coded_buf,
                    width,
                    height,
                    fps,
                    bitrate_bps,
                    bitrate_dirty: true,
                    use_cbr,
                    packed_headers,
                    low_power,
                    level_idc: choose_level_idc(width, height, fps),
                    frames_in: 0,
                    frame_num: 0,
                    idr_pic_id: 0,
                    last_ref_idx: 0,
                    has_ref: false,
                })
            }
        }

        fn upload_i420_to_nv12(&self, picture: &I420<'_>) -> Result<(), EncodeError> {
            // SAFETY: Uploads the I420 planes into `self.input_surface` via `vaDeriveImage`
            // (fast zero-copy path) or `vaCreateImage` + `vaPutImage` fallback.
            unsafe {
                let mut img = VaImage::default();
                let derived = (self.api.derive_image)(self.dpy, self.input_surface, &mut img)
                    == VA_STATUS_SUCCESS
                    && img.format.fourcc == VA_FOURCC_NV12;
                if !derived {
                    if img.image_id != 0 {
                        let _ = (self.api.destroy_image)(self.dpy, img.image_id);
                        img = VaImage::default();
                    }
                    let mut fmt = VaImageFormat {
                        fourcc: VA_FOURCC_NV12,
                        ..Default::default()
                    };
                    let st = (self.api.create_image)(
                        self.dpy,
                        &mut fmt,
                        self.width as c_int,
                        self.height as c_int,
                        &mut img,
                    );
                    if st != VA_STATUS_SUCCESS {
                        return Err(EncodeError::Failed(format!("vaCreateImage failed: {st}")));
                    }
                }

                let mut raw: *mut c_void = null_mut();
                let st = (self.api.map_buffer)(self.dpy, img.buf, &mut raw);
                if st != VA_STATUS_SUCCESS || raw.is_null() {
                    let _ = (self.api.destroy_image)(self.dpy, img.image_id);
                    return Err(EncodeError::Failed(format!(
                        "vaMapBuffer(img) failed: {st}"
                    )));
                }

                let dst = raw.cast::<u8>();
                let w = self.width as usize;
                let h = self.height as usize;
                let cw = picture.chroma_width() as usize;
                let ch = picture.chroma_height() as usize;
                let y_off = img.offsets[0] as usize;
                let y_pitch = (img.pitches[0] as usize).max(w);
                let uv_off = img.offsets[1] as usize;
                let uv_pitch = (img.pitches[1] as usize).max(cw * 2);

                let dst_y = std::slice::from_raw_parts_mut(dst.add(y_off), y_pitch * h);
                for r in 0..h {
                    dst_y[r * y_pitch..r * y_pitch + w].copy_from_slice(
                        &picture.y[r * picture.y_stride..r * picture.y_stride + w],
                    );
                }
                let dst_uv = std::slice::from_raw_parts_mut(dst.add(uv_off), uv_pitch * ch);
                for r in 0..ch {
                    let u_row = &picture.u[r * picture.uv_stride..r * picture.uv_stride + cw];
                    let v_row = &picture.v[r * picture.uv_stride..r * picture.uv_stride + cw];
                    let row = &mut dst_uv[r * uv_pitch..r * uv_pitch + cw * 2];
                    for c in 0..cw {
                        row[c * 2] = u_row[c];
                        row[c * 2 + 1] = v_row[c];
                    }
                }

                let _ = (self.api.unmap_buffer)(self.dpy, img.buf);
                if !derived {
                    let st = (self.api.put_image)(
                        self.dpy,
                        self.input_surface,
                        img.image_id,
                        0,
                        0,
                        self.width,
                        self.height,
                        0,
                        0,
                        self.width,
                        self.height,
                    );
                    let _ = (self.api.destroy_image)(self.dpy, img.image_id);
                    if st != VA_STATUS_SUCCESS {
                        return Err(EncodeError::Failed(format!("vaPutImage failed: {st}")));
                    }
                } else {
                    let _ = (self.api.destroy_image)(self.dpy, img.image_id);
                }
                Ok(())
            }
        }
    }

    impl VideoEncoder for VaApiEncoder {
        fn encode(
            &mut self,
            picture: &I420<'_>,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            if picture.width != self.width || picture.height != self.height || !picture.is_valid() {
                return Err(EncodeError::InvalidPicture("dimension mismatch".into()));
            }
            self.upload_i420_to_nv12(picture)?;

            let source_index = self.frames_in;
            self.frames_in += 1;
            let is_idr = keyframe || source_index == 0 || !self.has_ref;
            if is_idr {
                self.frame_num = 0;
            }
            let curr_ref_idx = if self.has_ref {
                1 - self.last_ref_idx
            } else {
                0
            };
            let curr_recon = self.recon_surfaces[curr_ref_idx];
            let prev_recon = self.recon_surfaces[self.last_ref_idx];
            let poc = ((self.frame_num as i32) * 2) & 63;

            let mb_w = self.width.div_ceil(16);
            let mb_h = self.height.div_ceil(16);

            // SAFETY: Submits VA-API parameter buffers (verified against libva 2.20 ABI),
            // executes hardware encode, syncs, maps coded bitstream segments, and cleans up
            // all per-frame VA buffers.
            unsafe {
                let mut bufs: Vec<VaBufferId> = Vec::with_capacity(10);
                let api = self.api;
                let dpy = self.dpy;
                let ctx_id = self.context_id;
                let push_buf = |bufs: &mut Vec<VaBufferId>,
                                btype: i32,
                                size: u32,
                                data: *mut c_void|
                 -> Result<(), EncodeError> {
                    let mut id: VaBufferId = VA_INVALID_ID;
                    let st = (api.create_buffer)(dpy, ctx_id, btype, size, 1, data, &mut id);
                    if st != VA_STATUS_SUCCESS {
                        return Err(EncodeError::Failed(format!(
                            "vaCreateBuffer({btype}) failed: {st}"
                        )));
                    }
                    bufs.push(id);
                    Ok(())
                };

                let res = (|| -> Result<Option<EncodedPicture>, EncodeError> {
                    if is_idr || self.bitrate_dirty {
                        let mut seq = AbiBuf::<1132>::zeroed();
                        seq.write_u8(0, 0); // seq_parameter_set_id
                        seq.write_u8(1, self.level_idc);
                        seq.write_u32(4, 0x7FFF_FFFF); // intra_period
                        seq.write_u32(8, 0x7FFF_FFFF); // intra_idr_period
                        seq.write_u32(12, 1); // ip_period = 1 (IPPP)
                        seq.write_u32(16, self.bitrate_bps);
                        seq.write_u32(20, 1); // max_num_ref_frames
                        seq.write_u16(24, mb_w as u16);
                        seq.write_u16(26, mb_h as u16);
                        seq.write_u32(28, SEQ_FIELDS_VALUE);
                        let crop_r = (mb_w * 16 - self.width) / 2;
                        let crop_b = (mb_h * 16 - self.height) / 2;
                        if crop_r > 0 || crop_b > 0 {
                            seq.write_u8(1068, 1);
                            seq.write_u32(1076, crop_r);
                            seq.write_u32(1084, crop_b);
                        }
                        seq.write_u8(1088, 1); // vui_parameters_present_flag
                        seq.write_u32(1092, VUI_FIELDS_VALUE);
                        seq.write_u32(1108, 1);
                        seq.write_u32(1112, self.fps * 2);
                        push_buf(
                            &mut bufs,
                            VA_ENC_SEQ_PARAM_BUFFER_TYPE,
                            1132,
                            seq.as_mut_ptr(),
                        )?;

                        if self.use_cbr {
                            // VAEncMiscParameterBuffer header (4 bytes) + RateControl (60 bytes)
                            let mut rc = AbiBuf::<64>::zeroed();
                            rc.write_u32(0, VA_ENC_MISC_TYPE_RATE_CONTROL);
                            rc.write_u32(4, self.bitrate_bps);
                            rc.write_u32(8, 100); // target_percentage
                            rc.write_u32(12, 500); // window_size ms
                            rc.write_u32(16, 26); // initial_qp
                            rc.write_u32(20, 16); // min_qp
                            push_buf(
                                &mut bufs,
                                VA_ENC_MISC_PARAM_BUFFER_TYPE,
                                64,
                                rc.as_mut_ptr(),
                            )?;

                            let mut fr = AbiBuf::<28>::zeroed();
                            fr.write_u32(0, VA_ENC_MISC_TYPE_FRAME_RATE);
                            fr.write_u32(4, self.fps);
                            push_buf(
                                &mut bufs,
                                VA_ENC_MISC_PARAM_BUFFER_TYPE,
                                28,
                                fr.as_mut_ptr(),
                            )?;

                            let mut hrd = AbiBuf::<28>::zeroed();
                            hrd.write_u32(0, VA_ENC_MISC_TYPE_HRD);
                            hrd.write_u32(4, self.bitrate_bps / 2);
                            hrd.write_u32(8, self.bitrate_bps);
                            push_buf(
                                &mut bufs,
                                VA_ENC_MISC_PARAM_BUFFER_TYPE,
                                28,
                                hrd.as_mut_ptr(),
                            )?;
                        }
                        self.bitrate_dirty = false;
                    }

                    if is_idr {
                        if (self.packed_headers & VA_ENC_PACKED_HEADER_SEQUENCE) != 0 {
                            let (mut sps, sps_bits) =
                                build_sps_nal(self.width, self.height, self.fps, self.level_idc);
                            let mut hdr = AbiBuf::<28>::zeroed();
                            hdr.write_u32(0, VA_ENC_PACKED_HEADER_SEQUENCE);
                            hdr.write_u32(4, sps_bits);
                            hdr.write_u32(8, 1); // has_emulation_bytes
                            push_buf(
                                &mut bufs,
                                VA_ENC_PACKED_HEADER_PARAM_BUFFER_TYPE,
                                28,
                                hdr.as_mut_ptr(),
                            )?;
                            push_buf(
                                &mut bufs,
                                VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE,
                                sps.len() as u32,
                                sps.as_mut_ptr().cast(),
                            )?;
                        }
                        if (self.packed_headers & VA_ENC_PACKED_HEADER_PICTURE) != 0 {
                            let (mut pps, pps_bits) = build_pps_nal();
                            let mut hdr = AbiBuf::<28>::zeroed();
                            hdr.write_u32(0, VA_ENC_PACKED_HEADER_PICTURE);
                            hdr.write_u32(4, pps_bits);
                            hdr.write_u32(8, 1);
                            push_buf(
                                &mut bufs,
                                VA_ENC_PACKED_HEADER_PARAM_BUFFER_TYPE,
                                28,
                                hdr.as_mut_ptr(),
                            )?;
                            push_buf(
                                &mut bufs,
                                VA_ENC_PACKED_HEADER_DATA_BUFFER_TYPE,
                                pps.len() as u32,
                                pps.as_mut_ptr().cast(),
                            )?;
                        }
                    }

                    let mut pic = AbiBuf::<648>::zeroed();
                    pic.write_va_pic(0, curr_recon, self.frame_num as u32, 0, poc);
                    for i in 0..16 {
                        pic.write_va_pic(
                            36 + i * 36,
                            VA_INVALID_SURFACE,
                            0,
                            VA_PICTURE_H264_INVALID,
                            0,
                        );
                    }
                    if !is_idr {
                        let prev_fn = self.frame_num.wrapping_sub(1) & 15;
                        let prev_poc = ((prev_fn as i32) * 2) & 63;
                        pic.write_va_pic(
                            36,
                            prev_recon,
                            prev_fn as u32,
                            VA_PICTURE_H264_SHORT_TERM_REFERENCE,
                            prev_poc,
                        );
                    }
                    pic.write_u32(612, self.coded_buf);
                    pic.write_u8(616, 0); // pic_parameter_set_id
                    pic.write_u8(617, 0); // seq_parameter_set_id
                    pic.write_u16(620, self.frame_num);
                    pic.write_u8(622, 26); // pic_init_qp
                    pic.write_u8(623, 0); // num_ref_idx_l0_active_minus1
                    pic.write_u8(624, 0); // num_ref_idx_l1_active_minus1
                    pic.write_u32(628, if is_idr { PIC_FIELDS_IDR } else { PIC_FIELDS_P });
                    push_buf(
                        &mut bufs,
                        VA_ENC_PIC_PARAM_BUFFER_TYPE,
                        648,
                        pic.as_mut_ptr(),
                    )?;

                    let mut slice = AbiBuf::<3140>::zeroed();
                    slice.write_u32(0, 0); // macroblock_address
                    slice.write_u32(4, mb_w * mb_h);
                    slice.write_u32(8, VA_INVALID_ID); // macroblock_info
                    slice.write_u8(12, if is_idr { 2 } else { 0 }); // slice_type: 2=I, 0=P
                    slice.write_u8(13, 0); // pic_parameter_set_id
                    slice.write_u16(14, self.idr_pic_id);
                    slice.write_u16(16, poc as u16);
                    for i in 0..32 {
                        slice.write_va_pic(
                            36 + i * 36,
                            VA_INVALID_SURFACE,
                            0,
                            VA_PICTURE_H264_INVALID,
                            0,
                        );
                        slice.write_va_pic(
                            1188 + i * 36,
                            VA_INVALID_SURFACE,
                            0,
                            VA_PICTURE_H264_INVALID,
                            0,
                        );
                    }
                    if !is_idr {
                        let prev_fn = self.frame_num.wrapping_sub(1) & 15;
                        let prev_poc = ((prev_fn as i32) * 2) & 63;
                        slice.write_va_pic(
                            36,
                            prev_recon,
                            prev_fn as u32,
                            VA_PICTURE_H264_SHORT_TERM_REFERENCE,
                            prev_poc,
                        );
                    }
                    slice.write_u8(3119, 0); // slice_qp_delta
                    slice.write_u8(3120, 0); // disable_deblocking_filter_idc
                    push_buf(
                        &mut bufs,
                        VA_ENC_SLICE_PARAM_BUFFER_TYPE,
                        3140,
                        slice.as_mut_ptr(),
                    )?;

                    let st =
                        (self.api.begin_picture)(self.dpy, self.context_id, self.input_surface);
                    if st != VA_STATUS_SUCCESS {
                        return Err(EncodeError::Failed(format!("vaBeginPicture failed: {st}")));
                    }
                    let st = (self.api.render_picture)(
                        self.dpy,
                        self.context_id,
                        bufs.as_mut_ptr(),
                        bufs.len() as c_int,
                    );
                    if st != VA_STATUS_SUCCESS {
                        let _ = (self.api.end_picture)(self.dpy, self.context_id);
                        return Err(EncodeError::Failed(format!("vaRenderPicture failed: {st}")));
                    }
                    let st = (self.api.end_picture)(self.dpy, self.context_id);
                    if st != VA_STATUS_SUCCESS {
                        return Err(EncodeError::Failed(format!("vaEndPicture failed: {st}")));
                    }
                    let st = (self.api.sync_surface)(self.dpy, self.input_surface);
                    if st != VA_STATUS_SUCCESS {
                        return Err(EncodeError::Failed(format!("vaSyncSurface failed: {st}")));
                    }

                    let mut seg_ptr: *mut c_void = null_mut();
                    let st = (self.api.map_buffer)(self.dpy, self.coded_buf, &mut seg_ptr);
                    if st != VA_STATUS_SUCCESS || seg_ptr.is_null() {
                        return Err(EncodeError::Failed(format!(
                            "vaMapBuffer(coded) failed: {st}"
                        )));
                    }
                    let mut out = Vec::with_capacity(64 * 1024);
                    let mut cur = seg_ptr.cast::<VaCodedBufferSegment>();
                    while !cur.is_null() {
                        let seg = &*cur;
                        if !seg.buf.is_null() && seg.size > 0 {
                            out.extend_from_slice(std::slice::from_raw_parts(
                                seg.buf.cast::<u8>(),
                                seg.size as usize,
                            ));
                        }
                        cur = seg.next;
                    }
                    let _ = (self.api.unmap_buffer)(self.dpy, self.coded_buf);

                    self.last_ref_idx = curr_ref_idx;
                    self.has_ref = true;
                    self.frame_num = (self.frame_num + 1) & 15;
                    if is_idr {
                        self.idr_pic_id = self.idr_pic_id.wrapping_add(1);
                    }

                    if out.is_empty() {
                        return Ok(None);
                    }
                    Ok(Some(EncodedPicture {
                        data: out,
                        keyframe: is_idr,
                        temporal_id: 0,
                        qp: None,
                        source_index,
                    }))
                })();

                for id in bufs {
                    let _ = (self.api.destroy_buffer)(self.dpy, id);
                }
                res
            }
        }

        fn set_bitrate(&mut self, bitrate_bps: u32) {
            let clamped = bitrate_bps.max(100_000);
            if clamped != self.bitrate_bps {
                self.bitrate_bps = clamped;
                self.bitrate_dirty = true;
            }
        }

        fn implementation_name(&self) -> &str {
            if self.low_power {
                "VA-API H.264 (HW Low-Power)"
            } else {
                "VA-API H.264 (HW)"
            }
        }
    }

    impl Drop for VaApiEncoder {
        fn drop(&mut self) {
            // SAFETY: Releases VA coded buffer, context, surfaces, config, and terminates display.
            unsafe {
                let _ = (self.api.destroy_buffer)(self.dpy, self.coded_buf);
                let _ = (self.api.destroy_context)(self.dpy, self.context_id);
                let mut surfs = [
                    self.input_surface,
                    self.recon_surfaces[0],
                    self.recon_surfaces[1],
                ];
                let _ = (self.api.destroy_surfaces)(self.dpy, surfs.as_mut_ptr(), 3);
                let _ = (self.api.destroy_config)(self.dpy, self.config_id);
                let _ = (self.api.terminate)(self.dpy);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod stub {
    use super::VaApiCodec;
    use crate::encoder::{EncodeError, EncodedPicture, VideoEncoder};
    use crate::picture::I420;

    /// Linux VA-API encoder stub on non-Linux targets.
    pub struct VaApiEncoder {
        _private: (),
    }

    impl VaApiEncoder {
        /// Unavailable on non-Linux targets.
        ///
        /// # Errors
        ///
        /// Always returns [`EncodeError::InvalidConfig`].
        pub fn new(
            _codec: VaApiCodec,
            _width: u32,
            _height: u32,
            _fps: u32,
            _bitrate_bps: u32,
        ) -> Result<Self, EncodeError> {
            Err(EncodeError::InvalidConfig(
                "VA-API is only available on Linux".into(),
            ))
        }
    }

    impl VideoEncoder for VaApiEncoder {
        fn encode(
            &mut self,
            _picture: &I420<'_>,
            _keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            Err(EncodeError::Failed("VA-API unavailable".into()))
        }

        fn set_bitrate(&mut self, _bitrate_bps: u32) {}

        fn implementation_name(&self) -> &str {
            "VA-API (unavailable)"
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::VaApiEncoder;
#[cfg(not(target_os = "linux"))]
pub use stub::VaApiEncoder;
