//! Hardware-accelerated H.264 and HEVC (H.265) encoding and decoding via **Windows Media
//! Foundation** (`mfplat.dll` + `ole32.dll`, feature `mediafoundation`), loaded dynamically at
//! run time via `libloading`.
//!
//! Building with `--features mediafoundation` requires zero C compiler and zero Windows SDK
//! headers, compiles on all platforms (MSRV `1.89`), and on Windows automatically selects
//! vendor hardware MFTs (Intel Quick Sync, AMD AMF, NVIDIA NVENC, Qualcomm) via `MFTEnumEx`
//! with automatic fallback to Windows' built-in Media Foundation MFTs.

/// Video codec supported by [`MediaFoundationEncoder`] and [`MediaFoundationDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MediaFoundationCodec {
    /// H.264 / AVC (Annex-B wire format).
    H264,
    /// H.265 / HEVC (Annex-B wire format).
    Hevc,
}

#[cfg(target_os = "windows")]
mod win {
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;

    use libloading::Library;

    use super::MediaFoundationCodec;
    use crate::decoder::{DecodeError, DecodedPicture, VideoDecoder};
    use crate::encoder::{EncodeError, EncodedPicture, VideoEncoder};
    use crate::frame::EncodedFrame;
    use crate::picture::{I420, I420Buffer};

    type HRESULT = i32;

    const S_OK: HRESULT = 0;
    const S_FALSE: HRESULT = 1;
    const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106u32 as i32;
    const MF_E_TRANSFORM_NEED_MORE_INPUT: HRESULT = 0xC00D_6D72u32 as i32;
    const MF_E_TRANSFORM_STREAM_CHANGE: HRESULT = 0xC00D_6D61u32 as i32;
    const MF_E_NO_MORE_TYPES: HRESULT = 0xC00D_36B9u32 as i32;

    const COINIT_MULTITHREADED: u32 = 0x0;
    const MF_VERSION: u32 = 0x0002_0070;
    const MFSTARTUP_LITE: u32 = 1;

    const MFT_ENUM_FLAG_SYNCMFT: u32 = 0x0000_0001;
    const MFT_ENUM_FLAG_ASYNCMFT: u32 = 0x0000_0002;
    const MFT_ENUM_FLAG_HARDWARE: u32 = 0x0000_0004;
    const MFT_ENUM_FLAG_SORTANDFILTER: u32 = 0x0000_0040;

    const MFT_MESSAGE_COMMAND_FLUSH: u32 = 0x0000_0000;
    const MFT_MESSAGE_NOTIFY_BEGIN_STREAMING: u32 = 0x1000_0000;
    const MFT_MESSAGE_NOTIFY_END_STREAMING: u32 = 0x1000_0001;
    const MFT_MESSAGE_NOTIFY_START_OF_STREAM: u32 = 0x1000_0003;

    const MFT_OUTPUT_STREAM_PROVIDES_SAMPLES: u32 = 0x0000_0100;
    const MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES: u32 = 0x0000_0200;

    const ME_TRANSFORM_NEED_INPUT: u32 = 601;
    const ME_TRANSFORM_HAVE_OUTPUT: u32 = 602;
    const ME_TRANSFORM_DRAIN_COMPLETE: u32 = 603;

    const VT_BOOL: u16 = 11;
    const VT_UI4: u16 = 19;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const fn guid(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
        Guid {
            data1,
            data2,
            data3,
            data4,
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MftRegisterTypeInfo {
        major_type: Guid,
        subtype: Guid,
    }

    #[repr(C)]
    struct MftOutputStreamInfo {
        flags: u32,
        cb_size: u32,
        cb_alignment: u32,
    }

    #[repr(C)]
    struct MftOutputDataBuffer {
        stream_id: u32,
        sample: *mut c_void,
        status: u32,
        events: *mut c_void,
    }

    /// 24-byte `VARIANT` layout on 64-bit Windows (`vt` + 6 reserved bytes + 16-byte payload).
    #[repr(C)]
    struct Variant {
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        val: u64,
        pad: u64,
    }

    impl Variant {
        fn u32(v: u32) -> Self {
            Self {
                vt: VT_UI4,
                reserved1: 0,
                reserved2: 0,
                reserved3: 0,
                val: v as u64,
                pad: 0,
            }
        }
        fn bool(v: bool) -> Self {
            Self {
                vt: VT_BOOL,
                reserved1: 0,
                reserved2: 0,
                reserved3: 0,
                val: if v { 0xFFFF } else { 0 },
                pad: 0,
            }
        }
    }

    // Standard Media Foundation GUIDs (from mfapi.h / mftransform.h / codecapi.h)
    const IID_IMF_TRANSFORM: Guid = guid(
        0xBF94_C121,
        0x5B05,
        0x4E6F,
        [0x80, 0x00, 0xBA, 0x59, 0x89, 0x61, 0x41, 0x4D],
    );
    const IID_IMF_MEDIA_EVENT_GENERATOR: Guid = guid(
        0x2CD0_BD52,
        0xBCD5,
        0x4B89,
        [0xB6, 0x2C, 0xEA, 0xDC, 0x0C, 0x03, 0x1E, 0x7D],
    );
    const IID_ICODEC_API: Guid = guid(
        0x901D_B4C7,
        0x31CE,
        0x41A2,
        [0x85, 0xDC, 0x8F, 0xA0, 0xBF, 0x41, 0xB8, 0xDA],
    );

    const MFT_CATEGORY_VIDEO_ENCODER: Guid = guid(
        0xF79E_AC7D,
        0xE545,
        0x4387,
        [0xBD, 0xEE, 0xD6, 0x47, 0xD7, 0xBD, 0xE4, 0x2A],
    );
    const MFT_CATEGORY_VIDEO_DECODER: Guid = guid(
        0xD6C0_2D4B,
        0x6833,
        0x45B4,
        [0x97, 0x1A, 0x05, 0xA4, 0xB0, 0x4B, 0xAB, 0x91],
    );

    const MF_MEDIA_TYPE_VIDEO: Guid = guid(
        0x7364_6976,
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    );
    const MF_VIDEO_FORMAT_NV12: Guid = guid(
        0x3231_564E,
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    );
    const MF_VIDEO_FORMAT_H264: Guid = guid(
        0x3436_3248,
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    );
    const MF_VIDEO_FORMAT_HEVC: Guid = guid(
        0x4356_4548,
        0x0000,
        0x0010,
        [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
    );

    const MF_MT_MAJOR_TYPE: Guid = guid(
        0x48EB_A18E,
        0xF8C9,
        0x4687,
        [0xBF, 0x11, 0x0A, 0x74, 0xC9, 0xF9, 0x6A, 0x8F],
    );
    const MF_MT_SUBTYPE: Guid = guid(
        0xF7E3_4C9A,
        0x42E8,
        0x4714,
        [0xB7, 0x4B, 0xCB, 0x29, 0xD7, 0x2C, 0x35, 0xE5],
    );
    const MF_MT_AVG_BITRATE: Guid = guid(
        0x2033_2624,
        0xFB0D,
        0x4D9E,
        [0xBD, 0x0D, 0xCB, 0xF6, 0x78, 0x6C, 0x10, 0x2E],
    );
    const MF_MT_INTERLACE_MODE: Guid = guid(
        0xE272_4BB8,
        0xE676,
        0x4806,
        [0xB4, 0xB2, 0xA8, 0xD6, 0xEF, 0xB4, 0x4C, 0xCD],
    );
    const MF_MT_FRAME_SIZE: Guid = guid(
        0x1652_C33D,
        0xD6B2,
        0x4012,
        [0xB8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xA3, 0x7D],
    );
    const MF_MT_FRAME_RATE: Guid = guid(
        0xC459_A2E8,
        0x3D2C,
        0x4E44,
        [0xB1, 0x32, 0xFE, 0xE5, 0x15, 0x6C, 0x7B, 0xB0],
    );
    const MF_MT_MPEG2_PROFILE: Guid = guid(
        0xAD76_A80B,
        0x2D5C,
        0x4E0B,
        [0xB3, 0x75, 0x64, 0xE5, 0x20, 0x13, 0x70, 0x36],
    );
    const MF_MT_DEFAULT_STRIDE: Guid = guid(
        0x644B_4E48,
        0x1E02,
        0x4516,
        [0xB0, 0xEB, 0xC0, 0x1C, 0xA9, 0xD4, 0x9A, 0xC6],
    );
    const MF_MT_PIXEL_ASPECT_RATIO: Guid = guid(
        0xC637_6A1E,
        0x8D0A,
        0x4027,
        [0xBE, 0x45, 0x6D, 0x9A, 0x0A, 0xD3, 0x9B, 0xB6],
    );
    const MF_MT_ALL_SAMPLES_INDEPENDENT: Guid = guid(
        0xC917_3739,
        0x5E56,
        0x461C,
        [0xB7, 0x13, 0x46, 0xFB, 0x99, 0x5C, 0xB9, 0x5F],
    );
    const MF_MT_FIXED_SIZE_SAMPLES: Guid = guid(
        0xB8EB_EFAF,
        0xB718,
        0x4E04,
        [0xB0, 0xA9, 0x11, 0x67, 0x75, 0xE3, 0x32, 0x1B],
    );
    const MF_MT_SAMPLE_SIZE: Guid = guid(
        0xDAD3_AB78,
        0x1990,
        0x408B,
        [0xBC, 0xE2, 0xEB, 0xA6, 0x73, 0xDA, 0xCC, 0x10],
    );
    const MF_MT_MINIMUM_DISPLAY_APERTURE: Guid = guid(
        0xD738_8766,
        0x18FE,
        0x48C6,
        [0xA1, 0x77, 0xEE, 0x89, 0x48, 0x67, 0xC8, 0xC4],
    );
    const MF_MT_GEOMETRIC_APERTURE: Guid = guid(
        0x6675_8743,
        0x7E5F,
        0x400D,
        [0x98, 0x0A, 0xAA, 0x85, 0x96, 0xC8, 0x56, 0x96],
    );
    const MF_TRANSFORM_ASYNC: Guid = guid(
        0xF81A_699A,
        0x649A,
        0x497D,
        [0x8C, 0x73, 0x29, 0xF8, 0xFE, 0xD6, 0xAD, 0x7A],
    );
    const MF_TRANSFORM_ASYNC_UNLOCK: Guid = guid(
        0xE566_6D6B,
        0x3422,
        0x4EB6,
        [0xA4, 0x21, 0xDA, 0x7D, 0xB1, 0xF8, 0xE2, 0x07],
    );
    const MF_SAMPLE_EXT_CLEAN_POINT: Guid = guid(
        0x9CDF_01D8,
        0xA0F0,
        0x43BA,
        [0xB0, 0x77, 0xEA, 0xA0, 0x6C, 0xBD, 0x72, 0x8A],
    );
    const MF_LOW_LATENCY: Guid = guid(
        0x9C27_891A,
        0xED7A,
        0x40E1,
        [0x88, 0xE8, 0xB2, 0x27, 0x27, 0xA0, 0x24, 0xEE],
    );

    const CODECAPI_AV_LOW_LATENCY_MODE: Guid = MF_LOW_LATENCY;
    const CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE: Guid = guid(
        0x1C06_08E9,
        0x370C,
        0x4710,
        [0x8A, 0x58, 0xCB, 0x61, 0x81, 0xC4, 0x24, 0x23],
    );
    const CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE: Guid = guid(
        0xF722_2374,
        0x2144,
        0x4815,
        [0xB5, 0x50, 0xA3, 0x7F, 0x8E, 0x12, 0xEE, 0x52],
    );
    const CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT: Guid = guid(
        0x8D39_0AAC,
        0xDC5C,
        0x4200,
        [0xB5, 0x7F, 0x81, 0x4D, 0x04, 0xBA, 0xBA, 0xB2],
    );
    const CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME: Guid = guid(
        0x398C_1B98,
        0x8353,
        0x475A,
        [0x9E, 0xF2, 0x8F, 0x26, 0x5D, 0x26, 0x03, 0x45],
    );
    const CODECAPI_AV_ENC_MPV_GOP_SIZE: Guid = guid(
        0x95F3_1B26,
        0x95A4,
        0x41AA,
        [0x93, 0x03, 0x24, 0x6A, 0x7F, 0xC6, 0xEE, 0xF1],
    );

    const MF_VIDEO_INTERLACE_PROGRESSIVE: u32 = 2;
    const E_AV_ENC_H264_VPROFILE_BASE: u32 = 66;
    const E_AV_ENC_COMMON_RC_CBR: u32 = 0;

    #[allow(non_snake_case)]
    struct MfApi {
        _ole32: Library,
        _mfplat: Library,
        CoInitializeEx: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
        CoTaskMemFree: unsafe extern "system" fn(*mut c_void),
        MFStartup: unsafe extern "system" fn(u32, u32) -> HRESULT,
        MFTEnumEx: unsafe extern "system" fn(
            Guid,
            u32,
            *const MftRegisterTypeInfo,
            *const MftRegisterTypeInfo,
            *mut *mut *mut c_void,
            *mut u32,
        ) -> HRESULT,
        MFCreateMediaType: unsafe extern "system" fn(*mut *mut c_void) -> HRESULT,
        MFCreateSample: unsafe extern "system" fn(*mut *mut c_void) -> HRESULT,
        MFCreateMemoryBuffer: unsafe extern "system" fn(u32, *mut *mut c_void) -> HRESULT,
    }

    // SAFETY: Exported Win32/MF DLL function pointers live for the entire process.
    unsafe impl Send for MfApi {}
    // SAFETY: Exported Win32/MF DLL function pointers are immutable for the process lifetime.
    unsafe impl Sync for MfApi {}

    /// # Safety
    /// Caller ensures `T` matches the exact Win32 ABI of `name` in `lib`.
    unsafe fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
        // SAFETY: Caller ensures `T` matches exact Win32 ABI.
        unsafe { lib.get::<T>(name) }
            .map(|s| *s)
            .map_err(|e| format!("missing {}: {e}", String::from_utf8_lossy(name)))
    }

    fn load_api() -> Result<&'static MfApi, String> {
        static API: OnceLock<Result<MfApi, String>> = OnceLock::new();
        API.get_or_init(|| {
            // SAFETY: Loads Windows system DLLs (`ole32.dll`, `mfplat.dll`), resolves documented
            // entry points, and initializes COM (MTA) + Media Foundation once per process.
            unsafe {
                let ole32 = Library::new("ole32.dll").map_err(|e| format!("ole32.dll: {e}"))?;
                let mfplat = Library::new("mfplat.dll").map_err(|e| format!("mfplat.dll: {e}"))?;
                let api = MfApi {
                    CoInitializeEx: sym(&ole32, b"CoInitializeEx\0")?,
                    CoTaskMemFree: sym(&ole32, b"CoTaskMemFree\0")?,
                    MFStartup: sym(&mfplat, b"MFStartup\0")?,
                    MFTEnumEx: sym(&mfplat, b"MFTEnumEx\0")?,
                    MFCreateMediaType: sym(&mfplat, b"MFCreateMediaType\0")?,
                    MFCreateSample: sym(&mfplat, b"MFCreateSample\0")?,
                    MFCreateMemoryBuffer: sym(&mfplat, b"MFCreateMemoryBuffer\0")?,
                    _ole32: ole32,
                    _mfplat: mfplat,
                };
                let hr_co = (api.CoInitializeEx)(null_mut(), COINIT_MULTITHREADED);
                if hr_co != S_OK && hr_co != S_FALSE && hr_co != RPC_E_CHANGED_MODE {
                    return Err(format!("CoInitializeEx failed: 0x{:08X}", hr_co as u32));
                }
                let hr_mf = (api.MFStartup)(MF_VERSION, MFSTARTUP_LITE);
                if hr_mf < 0 {
                    return Err(format!("MFStartup failed: 0x{:08X}", hr_mf as u32));
                }
                Ok(api)
            }
        })
        .as_ref()
        .map_err(|e| e.clone())
    }

    /// # Safety
    /// `obj` must be a valid COM interface pointer whose vtable has a method matching `T` at `slot`.
    #[inline]
    unsafe fn vtable_fn<T: Copy>(obj: *mut c_void, slot: usize) -> T {
        // SAFETY: Standard COM interface layout: `*obj` is pointer to vtable array.
        unsafe {
            let vtbl = *(obj as *const *const *const c_void);
            let fp = *vtbl.add(slot);
            std::mem::transmute_copy(&fp)
        }
    }

    struct ComPtr(*mut c_void);

    impl ComPtr {
        fn new(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() { None } else { Some(Self(ptr)) }
        }
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
        fn query_interface(&self, iid: &Guid) -> Option<ComPtr> {
            let mut out: *mut c_void = null_mut();
            // SAFETY: `self.0` is a valid non-null `IUnknown`; slot 0 is `QueryInterface`.
            let hr = unsafe {
                let f: unsafe extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *mut *mut c_void,
                ) -> HRESULT = vtable_fn(self.0, 0);
                f(self.0, iid, &mut out)
            };
            if hr >= 0 { ComPtr::new(out) } else { None }
        }
    }

    // SAFETY: Driven exclusively through `&mut self` on a MTA-initialized COM apartment.
    unsafe impl Send for ComPtr {}

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned `IUnknown`; slot 2 is `Release`.
                unsafe {
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        vtable_fn(self.0, 2);
                    release(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    // IMFAttributes helpers
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_get_u32(obj: *mut c_void, key: &Guid) -> Option<u32> {
        let mut val = 0u32;
        // SAFETY: `IMFAttributes::GetUINT32` is vtable slot 7.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u32) -> HRESULT =
                vtable_fn(obj, 7);
            f(obj, key, &mut val)
        };
        if hr >= 0 { Some(val) } else { None }
    }
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_get_u64(obj: *mut c_void, key: &Guid) -> Option<u64> {
        let mut val = 0u64;
        // SAFETY: `IMFAttributes::GetUINT64` is vtable slot 8.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut u64) -> HRESULT =
                vtable_fn(obj, 8);
            f(obj, key, &mut val)
        };
        if hr >= 0 { Some(val) } else { None }
    }
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_get_guid(obj: *mut c_void, key: &Guid) -> Option<Guid> {
        let mut val = guid(0, 0, 0, [0; 8]);
        // SAFETY: `IMFAttributes::GetGUID` is vtable slot 10.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, *mut Guid) -> HRESULT =
                vtable_fn(obj, 10);
            f(obj, key, &mut val)
        };
        if hr >= 0 { Some(val) } else { None }
    }
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_get_video_area(obj: *mut c_void, key: &Guid) -> Option<(u32, u32)> {
        let mut raw = [0u8; 16];
        let mut got = 0u32;
        // SAFETY: `IMFAttributes::GetBlob` is vtable slot 15; `raw` is 16 bytes (`MFVideoArea`).
        let hr = unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                *mut u8,
                u32,
                *mut u32,
            ) -> HRESULT = vtable_fn(obj, 15);
            f(obj, key, raw.as_mut_ptr(), 16, &mut got)
        };
        if hr >= 0 && got >= 16 {
            let cx = i32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let cy = i32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]);
            if cx > 0 && cy > 0 {
                return Some((cx as u32, cy as u32));
            }
        }
        None
    }
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_set_u32(obj: *mut c_void, key: &Guid, val: u32) -> HRESULT {
        // SAFETY: `IMFAttributes::SetUINT32` is vtable slot 21.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, u32) -> HRESULT =
                vtable_fn(obj, 21);
            f(obj, key, val)
        }
    }
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_set_u64(obj: *mut c_void, key: &Guid, val: u64) -> HRESULT {
        // SAFETY: `IMFAttributes::SetUINT64` is vtable slot 22.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, u64) -> HRESULT =
                vtable_fn(obj, 22);
            f(obj, key, val)
        }
    }
    /// # Safety
    /// `obj` must be a valid `IMFAttributes` COM interface pointer.
    unsafe fn attr_set_guid(obj: *mut c_void, key: &Guid, val: &Guid) -> HRESULT {
        // SAFETY: `IMFAttributes::SetGUID` is vtable slot 24.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const Guid) -> HRESULT =
                vtable_fn(obj, 24);
            f(obj, key, val)
        }
    }

    // IMFTransform helpers
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_get_output_stream_info(mft: *mut c_void) -> Result<MftOutputStreamInfo, HRESULT> {
        let mut info = MftOutputStreamInfo {
            flags: 0,
            cb_size: 0,
            cb_alignment: 0,
        };
        // SAFETY: `IMFTransform::GetOutputStreamInfo` is vtable slot 7.
        let hr = unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut MftOutputStreamInfo,
            ) -> HRESULT = vtable_fn(mft, 7);
            f(mft, 0, &mut info)
        };
        if hr >= 0 { Ok(info) } else { Err(hr) }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_get_attributes(mft: *mut c_void) -> Option<ComPtr> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `IMFTransform::GetAttributes` is vtable slot 8.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                vtable_fn(mft, 8);
            f(mft, &mut out)
        };
        if hr >= 0 { ComPtr::new(out) } else { None }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_get_input_available_type(mft: *mut c_void, idx: u32) -> Result<ComPtr, HRESULT> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `IMFTransform::GetInputAvailableType` is vtable slot 13.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HRESULT =
                vtable_fn(mft, 13);
            f(mft, 0, idx, &mut out)
        };
        if hr >= 0 {
            ComPtr::new(out).ok_or(hr)
        } else {
            Err(hr)
        }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_get_output_available_type(mft: *mut c_void, idx: u32) -> Result<ComPtr, HRESULT> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `IMFTransform::GetOutputAvailableType` is vtable slot 14.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HRESULT =
                vtable_fn(mft, 14);
            f(mft, 0, idx, &mut out)
        };
        if hr >= 0 {
            ComPtr::new(out).ok_or(hr)
        } else {
            Err(hr)
        }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` and `mt` a valid `IMFMediaType`.
    unsafe fn mft_set_input_type(mft: *mut c_void, mt: *mut c_void) -> HRESULT {
        // SAFETY: `IMFTransform::SetInputType` is vtable slot 15.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HRESULT =
                vtable_fn(mft, 15);
            f(mft, 0, mt, 0)
        }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` and `mt` a valid `IMFMediaType`.
    unsafe fn mft_set_output_type(mft: *mut c_void, mt: *mut c_void) -> HRESULT {
        // SAFETY: `IMFTransform::SetOutputType` is vtable slot 16.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HRESULT =
                vtable_fn(mft, 16);
            f(mft, 0, mt, 0)
        }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_get_output_current_type(mft: *mut c_void) -> Option<ComPtr> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `IMFTransform::GetOutputCurrentType` is vtable slot 18.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT =
                vtable_fn(mft, 18);
            f(mft, 0, &mut out)
        };
        if hr >= 0 { ComPtr::new(out) } else { None }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_process_message(mft: *mut c_void, msg: u32) -> HRESULT {
        // SAFETY: `IMFTransform::ProcessMessage` is vtable slot 23.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, usize) -> HRESULT =
                vtable_fn(mft, 23);
            f(mft, msg, 0)
        }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` and `sample` a valid `IMFSample`.
    unsafe fn mft_process_input(mft: *mut c_void, sample: *mut c_void) -> HRESULT {
        // SAFETY: `IMFTransform::ProcessInput` is vtable slot 24.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> HRESULT =
                vtable_fn(mft, 24);
            f(mft, 0, sample, 0)
        }
    }
    /// # Safety
    /// `mft` must be a valid `IMFTransform` COM interface pointer.
    unsafe fn mft_process_output(
        mft: *mut c_void,
        buf: &mut MftOutputDataBuffer,
        status: &mut u32,
    ) -> HRESULT {
        // SAFETY: `IMFTransform::ProcessOutput` is vtable slot 25.
        unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                u32,
                u32,
                *mut MftOutputDataBuffer,
                *mut u32,
            ) -> HRESULT = vtable_fn(mft, 25);
            f(
                mft,
                0,
                1,
                buf as *mut MftOutputDataBuffer,
                status as *mut u32,
            )
        }
    }

    /// # Safety
    /// `codec_api` must be a valid `ICodecAPI` COM interface pointer.
    unsafe fn codec_api_set(codec_api: *mut c_void, key: &Guid, var: &Variant) -> HRESULT {
        // SAFETY: `ICodecAPI::SetValue` is vtable slot 9.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *const Guid, *const Variant) -> HRESULT =
                vtable_fn(codec_api, 9);
            f(codec_api, key, var)
        }
    }

    /// # Safety
    /// `evgen` must be a valid `IMFMediaEventGenerator` COM interface pointer.
    unsafe fn event_gen_get_event(evgen: *mut c_void) -> Result<ComPtr, HRESULT> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `IMFMediaEventGenerator::GetEvent` is vtable slot 3.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT =
                vtable_fn(evgen, 3);
            f(evgen, 0, &mut out)
        };
        if hr >= 0 {
            ComPtr::new(out).ok_or(hr)
        } else {
            Err(hr)
        }
    }
    /// # Safety
    /// `ev` must be a valid `IMFMediaEvent` COM interface pointer.
    unsafe fn media_event_get_type(ev: *mut c_void) -> u32 {
        let mut t = 0u32;
        // SAFETY: `IMFMediaEvent::GetType` is vtable slot 33.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT = vtable_fn(ev, 33);
            let _ = f(ev, &mut t);
        }
        t
    }

    /// # Safety
    /// `sample` must be a valid `IMFSample` COM interface pointer.
    unsafe fn sample_get_time(sample: *mut c_void) -> Option<i64> {
        let mut t = 0i64;
        // SAFETY: `IMFSample::GetSampleTime` is vtable slot 35.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i64) -> HRESULT =
                vtable_fn(sample, 35);
            f(sample, &mut t)
        };
        if hr >= 0 { Some(t) } else { None }
    }
    /// # Safety
    /// `sample` must be a valid `IMFSample` COM interface pointer.
    unsafe fn sample_set_time_and_dur(sample: *mut c_void, time_100ns: i64, dur_100ns: i64) {
        // SAFETY: `IMFSample::SetSampleTime` (slot 36) and `SetSampleDuration` (slot 38).
        unsafe {
            let set_time: unsafe extern "system" fn(*mut c_void, i64) -> HRESULT =
                vtable_fn(sample, 36);
            let set_dur: unsafe extern "system" fn(*mut c_void, i64) -> HRESULT =
                vtable_fn(sample, 38);
            let _ = set_time(sample, time_100ns);
            let _ = set_dur(sample, dur_100ns);
        }
    }
    /// # Safety
    /// `sample` must be a valid `IMFSample` and `buf` a valid `IMFMediaBuffer`.
    unsafe fn sample_add_buffer(sample: *mut c_void, buf: *mut c_void) -> HRESULT {
        // SAFETY: `IMFSample::AddBuffer` is vtable slot 42.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT =
                vtable_fn(sample, 42);
            f(sample, buf)
        }
    }
    /// # Safety
    /// `sample` must be a valid `IMFSample` COM interface pointer.
    unsafe fn sample_convert_contiguous(sample: *mut c_void) -> Result<ComPtr, HRESULT> {
        let mut out: *mut c_void = null_mut();
        // SAFETY: `IMFSample::ConvertToContiguousBuffer` is vtable slot 41.
        let hr = unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
                vtable_fn(sample, 41);
            f(sample, &mut out)
        };
        if hr >= 0 {
            ComPtr::new(out).ok_or(hr)
        } else {
            Err(hr)
        }
    }
    /// # Safety
    /// `buf` must be a valid `IMFMediaBuffer` COM interface pointer.
    unsafe fn buffer_lock(buf: *mut c_void) -> Result<(*mut u8, u32), HRESULT> {
        let mut ptr: *mut u8 = null_mut();
        let mut max_len = 0u32;
        let mut cur_len = 0u32;
        // SAFETY: `IMFMediaBuffer::Lock` is vtable slot 3.
        let hr = unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                *mut *mut u8,
                *mut u32,
                *mut u32,
            ) -> HRESULT = vtable_fn(buf, 3);
            f(buf, &mut ptr, &mut max_len, &mut cur_len)
        };
        if hr >= 0 && !ptr.is_null() {
            Ok((ptr, cur_len))
        } else {
            Err(hr)
        }
    }
    /// # Safety
    /// `buf` must be a currently locked `IMFMediaBuffer` COM interface pointer.
    unsafe fn buffer_unlock(buf: *mut c_void) {
        // SAFETY: `IMFMediaBuffer::Unlock` is vtable slot 4.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void) -> HRESULT = vtable_fn(buf, 4);
            let _ = f(buf);
        }
    }
    /// # Safety
    /// `buf` must be a valid `IMFMediaBuffer` with capacity `>= len`.
    unsafe fn buffer_set_current_length(buf: *mut c_void, len: u32) -> HRESULT {
        // SAFETY: `IMFMediaBuffer::SetCurrentLength` is vtable slot 6.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT = vtable_fn(buf, 6);
            f(buf, len)
        }
    }

    fn pack_u64(hi: u32, lo: u32) -> u64 {
        ((hi as u64) << 32) | (lo as u64)
    }

    /// Enumerates and activates all matching MFTs (hardware first, then software fallback).
    ///
    /// # Safety
    /// Media Foundation must be initialized via `load_api()`.
    unsafe fn enumerate_mfts(
        api: &'static MfApi,
        category: Guid,
        in_type: Option<MftRegisterTypeInfo>,
        out_type: Option<MftRegisterTypeInfo>,
    ) -> Vec<(ComPtr, bool)> {
        let mut results = Vec::new();
        let passes = [
            (MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER, true),
            (
                MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                false,
            ),
        ];
        for (flags, is_hw) in passes {
            let mut activates: *mut *mut c_void = null_mut();
            let mut count = 0u32;
            // SAFETY: Calls `MFTEnumEx`, activates each returned `IMFActivate` (vtable slot 33),
            // releases each activate handle (slot 2), and frees the task-memory array.
            unsafe {
                let hr = (api.MFTEnumEx)(
                    category,
                    flags,
                    in_type.as_ref().map_or(null(), |t| t as *const _),
                    out_type.as_ref().map_or(null(), |t| t as *const _),
                    &mut activates,
                    &mut count,
                );
                if hr < 0 || activates.is_null() || count == 0 {
                    if !activates.is_null() {
                        (api.CoTaskMemFree)(activates.cast());
                    }
                    continue;
                }
                let slice = std::slice::from_raw_parts(activates, count as usize);
                for &act in slice {
                    if !act.is_null() {
                        let mut mft_ptr: *mut c_void = null_mut();
                        let activate: unsafe extern "system" fn(
                            *mut c_void,
                            *const Guid,
                            *mut *mut c_void,
                        )
                            -> HRESULT = vtable_fn(act, 33);
                        if activate(act, &IID_IMF_TRANSFORM, &mut mft_ptr) >= 0
                            && let Some(mft) = ComPtr::new(mft_ptr)
                        {
                            results.push((mft, is_hw));
                        }
                        let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                            vtable_fn(act, 2);
                        release(act);
                    }
                }
                (api.CoTaskMemFree)(activates.cast());
            }
        }
        results
    }

    /// Enumerates and activates the first working MFT (hardware first, then software fallback).
    ///
    /// # Safety
    /// Media Foundation must be initialized via `load_api()`.
    unsafe fn activate_mft(
        api: &'static MfApi,
        category: Guid,
        in_type: Option<MftRegisterTypeInfo>,
        out_type: Option<MftRegisterTypeInfo>,
    ) -> Result<(ComPtr, bool), String> {
        // SAFETY: Delegates to `enumerate_mfts` under the same MF initialization contract.
        unsafe { enumerate_mfts(api, category, in_type, out_type) }
            .into_iter()
            .next()
            .ok_or_else(|| "no matching Windows Media Foundation MFT found".into())
    }

    /// # Safety
    /// Media Foundation must be initialized via `load_api()`.
    unsafe fn make_sample_with_bytes(
        api: &'static MfApi,
        bytes: &[u8],
        time_100ns: i64,
        dur_100ns: i64,
    ) -> Result<ComPtr, String> {
        // SAFETY: Allocates an `IMFSample` and `IMFMediaBuffer` sized to `bytes.len()`, copies
        // `bytes` while locked, attaches the buffer, and timestamps the sample.
        unsafe {
            let mut s_ptr: *mut c_void = null_mut();
            let hr = (api.MFCreateSample)(&mut s_ptr);
            let sample = ComPtr::new(s_ptr)
                .filter(|_| hr >= 0)
                .ok_or_else(|| format!("MFCreateSample: 0x{:08X}", hr as u32))?;
            let mut b_ptr: *mut c_void = null_mut();
            let hr = (api.MFCreateMemoryBuffer)(bytes.len() as u32, &mut b_ptr);
            let buf = ComPtr::new(b_ptr)
                .filter(|_| hr >= 0)
                .ok_or_else(|| format!("MFCreateMemoryBuffer: 0x{:08X}", hr as u32))?;
            let (dst, _) = buffer_lock(buf.as_ptr())
                .map_err(|e| format!("IMFMediaBuffer::Lock: 0x{:08X}", e as u32))?;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            buffer_unlock(buf.as_ptr());
            let _ = buffer_set_current_length(buf.as_ptr(), bytes.len() as u32);
            let _ = sample_add_buffer(sample.as_ptr(), buf.as_ptr());
            sample_set_time_and_dur(sample.as_ptr(), time_100ns, dur_100ns);
            Ok(sample)
        }
    }

    /// # Safety
    /// Media Foundation must be initialized via `load_api()`.
    unsafe fn alloc_output_sample(api: &'static MfApi, size: u32) -> Result<ComPtr, String> {
        // SAFETY: Allocates an output `IMFSample` backed by a contiguous `IMFMediaBuffer`.
        unsafe {
            let mut s_ptr: *mut c_void = null_mut();
            let hr = (api.MFCreateSample)(&mut s_ptr);
            let sample = ComPtr::new(s_ptr)
                .filter(|_| hr >= 0)
                .ok_or_else(|| format!("MFCreateSample: 0x{:08X}", hr as u32))?;
            let mut b_ptr: *mut c_void = null_mut();
            let hr = (api.MFCreateMemoryBuffer)(size.max(65536), &mut b_ptr);
            let buf = ComPtr::new(b_ptr)
                .filter(|_| hr >= 0)
                .ok_or_else(|| format!("MFCreateMemoryBuffer: 0x{:08X}", hr as u32))?;
            let _ = sample_add_buffer(sample.as_ptr(), buf.as_ptr());
            Ok(sample)
        }
    }

    /// Hardware-accelerated Windows Media Foundation encoder (H.264 / HEVC, Annex-B output).
    pub struct MediaFoundationEncoder {
        api: &'static MfApi,
        codec: MediaFoundationCodec,
        mft: ComPtr,
        codec_api: Option<ComPtr>,
        evgen: Option<ComPtr>,
        provides_samples: bool,
        out_buf_size: u32,
        width: u32,
        height: u32,
        fps: u32,
        frames_in: u64,
        frames_out: u64,
        pending_need_input: usize,
        pending_outputs: VecDeque<EncodedPicture>,
        nv12_scratch: Vec<u8>,
        is_hw: bool,
    }

    impl MediaFoundationEncoder {
        /// Creates a low-latency Windows Media Foundation encoder (hardware MFT preferred,
        /// with automatic fallback to Windows' built-in MFT).
        ///
        /// # Errors
        ///
        /// [`EncodeError::InvalidConfig`] when Media Foundation or no matching MFT is available.
        pub fn new(
            codec: MediaFoundationCodec,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> Result<Self, EncodeError> {
            if width == 0 || height == 0 {
                return Err(EncodeError::InvalidConfig("zero dimensions".into()));
            }
            let api = load_api().map_err(EncodeError::InvalidConfig)?;
            let out_sub = match codec {
                MediaFoundationCodec::H264 => MF_VIDEO_FORMAT_H264,
                MediaFoundationCodec::Hevc => MF_VIDEO_FORMAT_HEVC,
            };
            let out_info = MftRegisterTypeInfo {
                major_type: MF_MEDIA_TYPE_VIDEO,
                subtype: out_sub,
            };

            // SAFETY: Enumerates and configures Windows Media Foundation encoder MFTs.
            unsafe {
                let candidates =
                    enumerate_mfts(api, MFT_CATEGORY_VIDEO_ENCODER, None, Some(out_info));
                if candidates.is_empty() {
                    return Err(EncodeError::InvalidConfig(
                        "no matching Windows Media Foundation encoder MFT found".into(),
                    ));
                }
                let mut errors = Vec::new();
                for (mft, is_hw) in candidates {
                    match Self::init_mft(
                        api,
                        codec,
                        mft,
                        is_hw,
                        out_sub,
                        width,
                        height,
                        fps,
                        bitrate_bps,
                    ) {
                        Ok(enc) => return Ok(enc),
                        Err(e) => errors.push(format!("hw={is_hw}: {e}")),
                    }
                }
                Err(EncodeError::InvalidConfig(errors.join("; ")))
            }
        }

        /// # Safety
        /// `mft` must be a freshly activated video encoder `IMFTransform` and `api` initialized.
        #[allow(clippy::too_many_arguments)]
        unsafe fn init_mft(
            api: &'static MfApi,
            codec: MediaFoundationCodec,
            mft: ComPtr,
            is_hw: bool,
            out_sub: Guid,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> Result<Self, String> {
            // SAFETY: Unlocks async MFT if needed, sets low-latency CodecAPI properties,
            // negotiates H.264/HEVC output and NV12 input media types, and starts streaming.
            unsafe {
                let mut evgen = None;
                if let Some(attrs) = mft_get_attributes(mft.as_ptr()) {
                    if attr_get_u32(attrs.as_ptr(), &MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                        let _ = attr_set_u32(attrs.as_ptr(), &MF_TRANSFORM_ASYNC_UNLOCK, 1);
                        evgen = mft.query_interface(&IID_IMF_MEDIA_EVENT_GENERATOR);
                    }
                    let _ = attr_set_u32(attrs.as_ptr(), &MF_LOW_LATENCY, 1);
                }
                if let Some(ca) = mft.query_interface(&IID_ICODEC_API) {
                    let _ = codec_api_set(
                        ca.as_ptr(),
                        &CODECAPI_AV_LOW_LATENCY_MODE,
                        &Variant::bool(true),
                    );
                }

                let apply_codec_api = |ca: *mut c_void| {
                    let _ = codec_api_set(ca, &CODECAPI_AV_LOW_LATENCY_MODE, &Variant::bool(true));
                    let _ = codec_api_set(
                        ca,
                        &CODECAPI_AV_ENC_COMMON_RATE_CONTROL_MODE,
                        &Variant::u32(E_AV_ENC_COMMON_RC_CBR),
                    );
                    let _ = codec_api_set(
                        ca,
                        &CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE,
                        &Variant::u32(bitrate_bps.max(30_000)),
                    );
                    let _ = codec_api_set(
                        ca,
                        &CODECAPI_AV_ENC_MPV_DEFAULT_B_PICTURE_COUNT,
                        &Variant::u32(0),
                    );
                    let _ = codec_api_set(
                        ca,
                        &CODECAPI_AV_ENC_MPV_GOP_SIZE,
                        &Variant::u32(fps.max(1) * 2),
                    );
                };
                let codec_api = mft.query_interface(&IID_ICODEC_API);
                if let Some(ref ca) = codec_api {
                    apply_codec_api(ca.as_ptr());
                }

                // Configure output media type first (standard MF encoder order).
                let mut out_mt_ptr: *mut c_void = null_mut();
                let hr = (api.MFCreateMediaType)(&mut out_mt_ptr);
                let out_mt = ComPtr::new(out_mt_ptr)
                    .filter(|_| hr >= 0)
                    .ok_or_else(|| "MFCreateMediaType failed".to_string())?;
                let _ = attr_set_guid(out_mt.as_ptr(), &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
                let _ = attr_set_guid(out_mt.as_ptr(), &MF_MT_SUBTYPE, &out_sub);
                let _ = attr_set_u32(out_mt.as_ptr(), &MF_MT_AVG_BITRATE, bitrate_bps.max(30_000));
                let _ = attr_set_u32(
                    out_mt.as_ptr(),
                    &MF_MT_INTERLACE_MODE,
                    MF_VIDEO_INTERLACE_PROGRESSIVE,
                );
                let _ = attr_set_u64(out_mt.as_ptr(), &MF_MT_FRAME_SIZE, pack_u64(width, height));
                let _ = attr_set_u64(out_mt.as_ptr(), &MF_MT_FRAME_RATE, pack_u64(fps.max(1), 1));
                let _ = attr_set_u64(out_mt.as_ptr(), &MF_MT_PIXEL_ASPECT_RATIO, pack_u64(1, 1));
                if codec == MediaFoundationCodec::H264 {
                    let _ = attr_set_u32(
                        out_mt.as_ptr(),
                        &MF_MT_MPEG2_PROFILE,
                        E_AV_ENC_H264_VPROFILE_BASE,
                    );
                }
                let hr = mft_set_output_type(mft.as_ptr(), out_mt.as_ptr());
                if hr < 0 {
                    return Err(format!("SetOutputType failed: 0x{:08X}", hr as u32));
                }

                // Configure NV12 input media type (try MFT-advertised NV12 template first,
                // then fresh NV12 media type with full video attributes).
                let nv12_size = width * height * 3 / 2;
                let configure_in_mt = |mt: *mut c_void| {
                    let _ = attr_set_guid(mt, &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
                    let _ = attr_set_guid(mt, &MF_MT_SUBTYPE, &MF_VIDEO_FORMAT_NV12);
                    let _ = attr_set_u32(mt, &MF_MT_INTERLACE_MODE, MF_VIDEO_INTERLACE_PROGRESSIVE);
                    let _ = attr_set_u64(mt, &MF_MT_FRAME_SIZE, pack_u64(width, height));
                    let _ = attr_set_u64(mt, &MF_MT_FRAME_RATE, pack_u64(fps.max(1), 1));
                    let _ = attr_set_u64(mt, &MF_MT_PIXEL_ASPECT_RATIO, pack_u64(1, 1));
                    let _ = attr_set_u32(mt, &MF_MT_DEFAULT_STRIDE, width);
                    let _ = attr_set_u32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
                    let _ = attr_set_u32(mt, &MF_MT_FIXED_SIZE_SAMPLES, 1);
                    let _ = attr_set_u32(mt, &MF_MT_SAMPLE_SIZE, nv12_size);
                };

                let mut input_set = false;
                let mut avail_subtypes = Vec::new();
                let mut idx = 0u32;
                while let Ok(avail) = mft_get_input_available_type(mft.as_ptr(), idx) {
                    if let Some(sub) = attr_get_guid(avail.as_ptr(), &MF_MT_SUBTYPE) {
                        avail_subtypes.push(format!("{:08X}", sub.data1));
                        if sub == MF_VIDEO_FORMAT_NV12 {
                            configure_in_mt(avail.as_ptr());
                            if mft_set_input_type(mft.as_ptr(), avail.as_ptr()) >= 0 {
                                input_set = true;
                                break;
                            }
                        }
                    }
                    idx += 1;
                }
                if !input_set {
                    let mut in_mt_ptr: *mut c_void = null_mut();
                    let hr = (api.MFCreateMediaType)(&mut in_mt_ptr);
                    let in_mt = ComPtr::new(in_mt_ptr)
                        .filter(|_| hr >= 0)
                        .ok_or_else(|| "MFCreateMediaType failed".to_string())?;
                    configure_in_mt(in_mt.as_ptr());
                    let hr = mft_set_input_type(mft.as_ptr(), in_mt.as_ptr());
                    if hr < 0 {
                        return Err(format!(
                            "SetInputType(NV12) failed: 0x{:08X} (avail={:?})",
                            hr as u32, avail_subtypes
                        ));
                    }
                }

                if let Some(ref ca) = codec_api {
                    apply_codec_api(ca.as_ptr());
                }

                let stream_info =
                    mft_get_output_stream_info(mft.as_ptr()).unwrap_or(MftOutputStreamInfo {
                        flags: 0,
                        cb_size: 256 * 1024,
                        cb_alignment: 0,
                    });
                let provides_samples = (stream_info.flags
                    & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                    != 0;

                let _ = mft_process_message(mft.as_ptr(), MFT_MESSAGE_NOTIFY_BEGIN_STREAMING);
                let _ = mft_process_message(mft.as_ptr(), MFT_MESSAGE_NOTIFY_START_OF_STREAM);

                let cw = width.div_ceil(2) as usize;
                let ch = height.div_ceil(2) as usize;
                Ok(Self {
                    api,
                    codec,
                    mft,
                    codec_api,
                    evgen,
                    provides_samples,
                    out_buf_size: stream_info.cb_size.max(256 * 1024),
                    width,
                    height,
                    fps: fps.max(1),
                    frames_in: 0,
                    frames_out: 0,
                    pending_need_input: 0,
                    pending_outputs: VecDeque::new(),
                    nv12_scratch: vec![0u8; (width as usize) * (height as usize) + 2 * cw * ch],
                    is_hw,
                })
            }
        }

        /// Whether Windows activated a hardware MFT (Intel QSV / AMD AMF / NVIDIA / Qualcomm).
        #[must_use]
        pub fn is_hardware(&self) -> bool {
            self.is_hw
        }

        fn pull_output(&mut self) -> Result<Option<EncodedPicture>, EncodeError> {
            // SAFETY: Calls `ProcessOutput` on the configured encoder MFT, handles stream changes,
            // and copies encoded Annex-B bytes out of the locked contiguous buffer.
            unsafe {
                for _ in 0..3 {
                    let mut owned_out = if self.provides_samples {
                        None
                    } else {
                        Some(
                            alloc_output_sample(self.api, self.out_buf_size)
                                .map_err(EncodeError::Failed)?,
                        )
                    };
                    let mut out_buf = MftOutputDataBuffer {
                        stream_id: 0,
                        sample: owned_out.as_ref().map_or(null_mut(), ComPtr::as_ptr),
                        status: 0,
                        events: null_mut(),
                    };
                    let mut status = 0u32;
                    let hr = mft_process_output(self.mft.as_ptr(), &mut out_buf, &mut status);
                    if !out_buf.events.is_null() {
                        let _ = ComPtr::new(out_buf.events);
                    }
                    if hr == MF_E_TRANSFORM_STREAM_CHANGE {
                        if let Ok(mt) = mft_get_output_available_type(self.mft.as_ptr(), 0) {
                            let _ = mft_set_output_type(self.mft.as_ptr(), mt.as_ptr());
                        }
                        if let Ok(info) = mft_get_output_stream_info(self.mft.as_ptr()) {
                            self.provides_samples = (info.flags
                                & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES
                                    | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                                != 0;
                            self.out_buf_size = info.cb_size.max(256 * 1024);
                        }
                        // On async MFTs, one METransformHaveOutput authorizes exactly one
                        // ProcessOutput call; return to the event loop for the next event.
                        if self.evgen.is_some() {
                            return Ok(None);
                        }
                        continue;
                    }
                    if hr == MF_E_TRANSFORM_NEED_MORE_INPUT {
                        return Ok(None);
                    }
                    if hr < 0 {
                        return Err(EncodeError::Failed(format!(
                            "ProcessOutput failed: 0x{:08X}",
                            hr as u32
                        )));
                    }
                    let sample = if self.provides_samples {
                        ComPtr::new(out_buf.sample)
                    } else {
                        owned_out.take()
                    };
                    let Some(sample) = sample else {
                        return Ok(None);
                    };
                    let clean =
                        attr_get_u32(sample.as_ptr(), &MF_SAMPLE_EXT_CLEAN_POINT).unwrap_or(0) != 0;
                    let buf = sample_convert_contiguous(sample.as_ptr()).map_err(|e| {
                        EncodeError::Failed(format!(
                            "ConvertToContiguousBuffer: 0x{:08X}",
                            e as u32
                        ))
                    })?;
                    let (ptr, len) = buffer_lock(buf.as_ptr()).map_err(|e| {
                        EncodeError::Failed(format!("Lock output buffer: 0x{:08X}", e as u32))
                    })?;
                    let data = std::slice::from_raw_parts(ptr, len as usize).to_vec();
                    buffer_unlock(buf.as_ptr());
                    let dur = (10_000_000i64 / (self.fps as i64)).max(1);
                    let out_idx = sample_get_time(sample.as_ptr())
                        .filter(|&t| t >= 0)
                        .map(|t| ((t + dur / 2) / dur) as u64)
                        .unwrap_or(self.frames_out);
                    self.frames_out += 1;
                    return Ok(Some(EncodedPicture {
                        data,
                        keyframe: clean || out_idx == 0,
                        temporal_id: 0,
                        qp: None,
                        source_index: out_idx,
                    }));
                }
                Ok(None)
            }
        }
    }

    impl VideoEncoder for MediaFoundationEncoder {
        fn encode(
            &mut self,
            picture: &I420<'_>,
            keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            if picture.width != self.width || picture.height != self.height || !picture.is_valid() {
                return Err(EncodeError::InvalidPicture("dimension mismatch".into()));
            }
            let w = self.width as usize;
            let h = self.height as usize;
            let cw = picture.chroma_width() as usize;
            let ch = picture.chroma_height() as usize;
            let y_len = w * h;
            self.nv12_scratch.resize(y_len + 2 * cw * ch, 0);
            let (y_dst, uv_dst) = self.nv12_scratch.split_at_mut(y_len);
            for r in 0..h {
                y_dst[r * w..(r + 1) * w]
                    .copy_from_slice(&picture.y[r * picture.y_stride..r * picture.y_stride + w]);
            }
            for r in 0..ch {
                let u_row = &picture.u[r * picture.uv_stride..r * picture.uv_stride + cw];
                let v_row = &picture.v[r * picture.uv_stride..r * picture.uv_stride + cw];
                let dst_row = &mut uv_dst[r * cw * 2..(r + 1) * cw * 2];
                for c in 0..cw {
                    dst_row[c * 2] = u_row[c];
                    dst_row[c * 2 + 1] = v_row[c];
                }
            }

            let source_index = self.frames_in;
            self.frames_in += 1;
            let dur = 10_000_000i64 / (self.fps as i64);
            let time = (source_index as i64) * dur;

            // SAFETY: Submits the NV12 sample to the active encoder MFT (async event loop or sync)
            // and pulls any resulting encoded access unit.
            unsafe {
                if (keyframe || source_index == 0)
                    && let Some(ref ca) = self.codec_api
                {
                    let _ = codec_api_set(
                        ca.as_ptr(),
                        &CODECAPI_AV_ENC_VIDEO_FORCE_KEY_FRAME,
                        &Variant::u32(1),
                    );
                }
                let sample = make_sample_with_bytes(self.api, &self.nv12_scratch, time, dur)
                    .map_err(EncodeError::Failed)?;

                if let Some(evgen_ptr) = self.evgen.as_ref().map(ComPtr::as_ptr) {
                    // Async hardware MFT credit loop: preserve unused METransformNeedInput
                    // credits across calls so 1-frame pipeline startup never deadlocks.
                    let mut fed = false;
                    if self.pending_need_input > 0 {
                        self.pending_need_input -= 1;
                        let hr = mft_process_input(self.mft.as_ptr(), sample.as_ptr());
                        if hr < 0 {
                            return Err(EncodeError::Failed(format!(
                                "ProcessInput failed: 0x{:08X}",
                                hr as u32
                            )));
                        }
                        fed = true;
                    }
                    if fed && let Some(pic) = self.pending_outputs.pop_front() {
                        return Ok(Some(pic));
                    }
                    for _ in 0..32 {
                        let ev = event_gen_get_event(evgen_ptr).map_err(|e| {
                            EncodeError::Failed(format!("GetEvent failed: 0x{:08X}", e as u32))
                        })?;
                        match media_event_get_type(ev.as_ptr()) {
                            ME_TRANSFORM_NEED_INPUT if !fed => {
                                let hr = mft_process_input(self.mft.as_ptr(), sample.as_ptr());
                                if hr < 0 {
                                    return Err(EncodeError::Failed(format!(
                                        "ProcessInput failed: 0x{:08X}",
                                        hr as u32
                                    )));
                                }
                                fed = true;
                                if let Some(pic) = self.pending_outputs.pop_front() {
                                    return Ok(Some(pic));
                                }
                            }
                            ME_TRANSFORM_HAVE_OUTPUT => {
                                if let Some(pic) = self.pull_output()? {
                                    if fed && self.pending_outputs.is_empty() {
                                        return Ok(Some(pic));
                                    }
                                    self.pending_outputs.push_back(pic);
                                    if fed {
                                        return Ok(self.pending_outputs.pop_front());
                                    }
                                }
                            }
                            ME_TRANSFORM_NEED_INPUT => {
                                // Save the credit for the next `encode` call and return any queued output.
                                self.pending_need_input += 1;
                                return Ok(self.pending_outputs.pop_front());
                            }
                            ME_TRANSFORM_DRAIN_COMPLETE => break,
                            _ => {}
                        }
                    }
                    Ok(self.pending_outputs.pop_front())
                } else {
                    let hr = mft_process_input(self.mft.as_ptr(), sample.as_ptr());
                    if hr < 0 {
                        return Err(EncodeError::Failed(format!(
                            "ProcessInput failed: 0x{:08X}",
                            hr as u32
                        )));
                    }
                    self.pull_output()
                }
            }
        }

        fn set_bitrate(&mut self, bitrate_bps: u32) {
            if let Some(ref ca) = self.codec_api {
                // SAFETY: `ca` is a live `ICodecAPI` interface on `self.mft`.
                unsafe {
                    let _ = codec_api_set(
                        ca.as_ptr(),
                        &CODECAPI_AV_ENC_COMMON_MEAN_BIT_RATE,
                        &Variant::u32(bitrate_bps.max(30_000)),
                    );
                }
            }
        }

        fn implementation_name(&self) -> &str {
            match (self.codec, self.is_hw) {
                (MediaFoundationCodec::H264, true) => "MediaFoundation H.264 (hardware)",
                (MediaFoundationCodec::H264, false) => "MediaFoundation H.264 (software)",
                (MediaFoundationCodec::Hevc, true) => "MediaFoundation HEVC (hardware)",
                (MediaFoundationCodec::Hevc, false) => "MediaFoundation HEVC (software)",
            }
        }
    }

    impl Drop for MediaFoundationEncoder {
        fn drop(&mut self) {
            // SAFETY: Flushes and ends streaming on `self.mft` before `ComPtr::drop` releases it.
            unsafe {
                let _ = mft_process_message(self.mft.as_ptr(), MFT_MESSAGE_COMMAND_FLUSH);
                let _ = mft_process_message(self.mft.as_ptr(), MFT_MESSAGE_NOTIFY_END_STREAMING);
            }
        }
    }

    /// Hardware-accelerated Windows Media Foundation decoder (H.264 / HEVC Annex-B → I420).
    pub struct MediaFoundationDecoder {
        api: &'static MfApi,
        codec: MediaFoundationCodec,
        mft: ComPtr,
        evgen: Option<ComPtr>,
        provides_samples: bool,
        out_buf_size: u32,
        width: u32,
        height: u32,
        coded_height: u32,
        stride: usize,
        frames_in: u64,
        pending_need_input: usize,
        last: I420Buffer,
        has_picture: bool,
        is_hw: bool,
    }

    impl MediaFoundationDecoder {
        /// Creates a low-latency Windows Media Foundation decoder.
        ///
        /// # Errors
        ///
        /// [`DecodeError::Corrupt`] if Media Foundation or no matching MFT is available.
        pub fn new(codec: MediaFoundationCodec) -> Result<Self, DecodeError> {
            let api = load_api().map_err(DecodeError::Corrupt)?;
            let in_sub = match codec {
                MediaFoundationCodec::H264 => MF_VIDEO_FORMAT_H264,
                MediaFoundationCodec::Hevc => MF_VIDEO_FORMAT_HEVC,
            };
            let in_info = MftRegisterTypeInfo {
                major_type: MF_MEDIA_TYPE_VIDEO,
                subtype: in_sub,
            };
            // SAFETY: Activates and configures a Windows Media Foundation decoder MFT.
            unsafe {
                let (mft, is_hw) =
                    activate_mft(api, MFT_CATEGORY_VIDEO_DECODER, Some(in_info), None)
                        .map_err(DecodeError::Corrupt)?;
                let mut evgen = None;
                if let Some(attrs) = mft_get_attributes(mft.as_ptr()) {
                    if attr_get_u32(attrs.as_ptr(), &MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 {
                        let _ = attr_set_u32(attrs.as_ptr(), &MF_TRANSFORM_ASYNC_UNLOCK, 1);
                        evgen = mft.query_interface(&IID_IMF_MEDIA_EVENT_GENERATOR);
                    }
                    let _ = attr_set_u32(attrs.as_ptr(), &MF_LOW_LATENCY, 1);
                }
                if let Some(ca) = mft.query_interface(&IID_ICODEC_API) {
                    let _ = codec_api_set(
                        ca.as_ptr(),
                        &CODECAPI_AV_LOW_LATENCY_MODE,
                        &Variant::bool(true),
                    );
                }

                let mut in_mt_ptr: *mut c_void = null_mut();
                let hr = (api.MFCreateMediaType)(&mut in_mt_ptr);
                let in_mt = ComPtr::new(in_mt_ptr)
                    .filter(|_| hr >= 0)
                    .ok_or_else(|| DecodeError::Corrupt("MFCreateMediaType failed".into()))?;
                let _ = attr_set_guid(in_mt.as_ptr(), &MF_MT_MAJOR_TYPE, &MF_MEDIA_TYPE_VIDEO);
                let _ = attr_set_guid(in_mt.as_ptr(), &MF_MT_SUBTYPE, &in_sub);
                let hr = mft_set_input_type(mft.as_ptr(), in_mt.as_ptr());
                if hr < 0 {
                    return Err(DecodeError::Corrupt(format!(
                        "Decoder SetInputType failed: 0x{:08X}",
                        hr as u32
                    )));
                }

                let mut dec = Self {
                    api,
                    codec,
                    mft,
                    evgen,
                    provides_samples: false,
                    out_buf_size: 4 * 1024 * 1024,
                    width: 0,
                    height: 0,
                    coded_height: 0,
                    stride: 0,
                    frames_in: 0,
                    pending_need_input: 0,
                    last: I420Buffer::default(),
                    has_picture: false,
                    is_hw,
                };
                dec.negotiate_nv12_output()?;
                let _ = mft_process_message(dec.mft.as_ptr(), MFT_MESSAGE_NOTIFY_BEGIN_STREAMING);
                let _ = mft_process_message(dec.mft.as_ptr(), MFT_MESSAGE_NOTIFY_START_OF_STREAM);
                Ok(dec)
            }
        }

        /// Whether Windows activated a hardware decoder MFT.
        #[must_use]
        pub fn is_hardware(&self) -> bool {
            self.is_hw
        }

        fn negotiate_nv12_output(&mut self) -> Result<(), DecodeError> {
            // SAFETY: Iterates decoder output available types until NV12 is accepted.
            unsafe {
                let mut idx = 0u32;
                loop {
                    match mft_get_output_available_type(self.mft.as_ptr(), idx) {
                        Ok(mt) => {
                            if attr_get_guid(mt.as_ptr(), &MF_MT_SUBTYPE)
                                == Some(MF_VIDEO_FORMAT_NV12)
                                && mft_set_output_type(self.mft.as_ptr(), mt.as_ptr()) >= 0
                            {
                                self.refresh_output_geometry();
                                return Ok(());
                            }
                            idx += 1;
                        }
                        Err(hr) if hr == MF_E_NO_MORE_TYPES => {
                            return Err(DecodeError::Corrupt(
                                "decoder has no NV12 output type".into(),
                            ));
                        }
                        Err(hr) => {
                            return Err(DecodeError::Corrupt(format!(
                                "GetOutputAvailableType: 0x{:08X}",
                                hr as u32
                            )));
                        }
                    }
                }
            }
        }

        fn refresh_output_geometry(&mut self) {
            // SAFETY: Reads current output media type geometry, crop aperture, and stream info.
            unsafe {
                if let Some(mt) = mft_get_output_current_type(self.mft.as_ptr()) {
                    let mut coded_w = self.width;
                    let mut coded_h = self.coded_height;
                    if let Some(sz) = attr_get_u64(mt.as_ptr(), &MF_MT_FRAME_SIZE) {
                        coded_w = (sz >> 32) as u32;
                        coded_h = (sz & 0xFFFF_FFFF) as u32;
                    }
                    self.coded_height = coded_h;
                    if let Some((aw, ah)) =
                        attr_get_video_area(mt.as_ptr(), &MF_MT_MINIMUM_DISPLAY_APERTURE)
                            .or_else(|| attr_get_video_area(mt.as_ptr(), &MF_MT_GEOMETRIC_APERTURE))
                    {
                        self.width = aw;
                        self.height = ah;
                    } else {
                        self.width = coded_w;
                        self.height = coded_h;
                    }
                    let default_stride = attr_get_u32(mt.as_ptr(), &MF_MT_DEFAULT_STRIDE)
                        .map(|s| (s as i32).unsigned_abs() as usize)
                        .unwrap_or(coded_w as usize);
                    self.stride = default_stride.max(coded_w as usize);
                }
                if let Ok(info) = mft_get_output_stream_info(self.mft.as_ptr()) {
                    self.provides_samples = (info.flags
                        & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES
                            | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES))
                        != 0;
                    self.out_buf_size = info.cb_size.max(self.out_buf_size);
                }
            }
        }

        fn pull_decoded(&mut self) -> Result<Option<DecodedPicture>, DecodeError> {
            // SAFETY: Calls `ProcessOutput` on the decoder MFT and copies NV12 planes into `self.last`.
            unsafe {
                loop {
                    let mut owned = if self.provides_samples {
                        None
                    } else {
                        Some(
                            alloc_output_sample(self.api, self.out_buf_size)
                                .map_err(DecodeError::Corrupt)?,
                        )
                    };
                    let mut out_buf = MftOutputDataBuffer {
                        stream_id: 0,
                        sample: owned.as_ref().map_or(null_mut(), ComPtr::as_ptr),
                        status: 0,
                        events: null_mut(),
                    };
                    let mut status = 0u32;
                    let hr = mft_process_output(self.mft.as_ptr(), &mut out_buf, &mut status);
                    if !out_buf.events.is_null() {
                        let _ = ComPtr::new(out_buf.events);
                    }
                    if hr == MF_E_TRANSFORM_STREAM_CHANGE {
                        self.negotiate_nv12_output()?;
                        if self.evgen.is_some() {
                            return Ok(None);
                        }
                        continue;
                    }
                    if hr == MF_E_TRANSFORM_NEED_MORE_INPUT {
                        return Ok(None);
                    }
                    if hr < 0 {
                        return Err(DecodeError::Corrupt(format!(
                            "Decoder ProcessOutput: 0x{:08X}",
                            hr as u32
                        )));
                    }
                    let sample = if self.provides_samples {
                        ComPtr::new(out_buf.sample)
                    } else {
                        owned.take()
                    };
                    let Some(sample) = sample else {
                        return Ok(None);
                    };
                    let buf = sample_convert_contiguous(sample.as_ptr()).map_err(|e| {
                        DecodeError::Corrupt(format!(
                            "ConvertToContiguousBuffer: 0x{:08X}",
                            e as u32
                        ))
                    })?;
                    let (ptr, len) = buffer_lock(buf.as_ptr())
                        .map_err(|e| DecodeError::Corrupt(format!("Lock: 0x{:08X}", e as u32)))?;
                    let raw = std::slice::from_raw_parts(ptr, len as usize);
                    let w = self.width as usize;
                    let h = self.height as usize;
                    let coded_h = (self.coded_height as usize).max(h);
                    let stride = self.stride.max(w);
                    let cw = w.div_ceil(2);
                    let ch = h.div_ceil(2);
                    if w > 0 && h > 0 && raw.len() >= stride * coded_h + stride * ch {
                        self.last.width = self.width;
                        self.last.height = self.height;
                        self.last.data.resize(w * h + 2 * cw * ch, 0);
                        let (y_dst, rest) = self.last.data.split_at_mut(w * h);
                        let (u_dst, v_dst) = rest.split_at_mut(cw * ch);
                        for r in 0..h {
                            y_dst[r * w..(r + 1) * w]
                                .copy_from_slice(&raw[r * stride..r * stride + w]);
                        }
                        let uv_base = stride * coded_h;
                        for r in 0..ch {
                            let src_row = &raw[uv_base + r * stride..uv_base + r * stride + cw * 2];
                            let u_row = &mut u_dst[r * cw..(r + 1) * cw];
                            let v_row = &mut v_dst[r * cw..(r + 1) * cw];
                            for c in 0..cw {
                                u_row[c] = src_row[c * 2];
                                v_row[c] = src_row[c * 2 + 1];
                            }
                        }
                        self.has_picture = true;
                        buffer_unlock(buf.as_ptr());
                        return Ok(Some(DecodedPicture {
                            width: self.width,
                            height: self.height,
                            qp: None,
                        }));
                    }
                    buffer_unlock(buf.as_ptr());
                    return Ok(None);
                }
            }
        }

        /// Decodes one Annex-B access unit into an I420 picture.
        ///
        /// # Errors
        ///
        /// [`DecodeError::Corrupt`] on decoder failure.
        pub fn decode_bytes(&mut self, data: &[u8]) -> Result<Option<DecodedPicture>, DecodeError> {
            let idx = self.frames_in;
            self.frames_in += 1;
            let dur = 333_333i64;
            let time = (idx as i64) * dur;
            // SAFETY: Submits compressed Annex-B sample to the decoder MFT and pulls decoded output.
            unsafe {
                let sample = make_sample_with_bytes(self.api, data, time, dur)
                    .map_err(DecodeError::Corrupt)?;
                if let Some(evgen_ptr) = self.evgen.as_ref().map(ComPtr::as_ptr) {
                    let mut fed = false;
                    if self.pending_need_input > 0 {
                        self.pending_need_input -= 1;
                        let hr = mft_process_input(self.mft.as_ptr(), sample.as_ptr());
                        if hr < 0 {
                            return Err(DecodeError::Corrupt(format!(
                                "Decoder ProcessInput: 0x{:08X}",
                                hr as u32
                            )));
                        }
                        fed = true;
                    }
                    let mut latest = None;
                    for _ in 0..16 {
                        let ev = event_gen_get_event(evgen_ptr).map_err(|e| {
                            DecodeError::Corrupt(format!("GetEvent: 0x{:08X}", e as u32))
                        })?;
                        match media_event_get_type(ev.as_ptr()) {
                            ME_TRANSFORM_NEED_INPUT if !fed => {
                                let hr = mft_process_input(self.mft.as_ptr(), sample.as_ptr());
                                if hr < 0 {
                                    return Err(DecodeError::Corrupt(format!(
                                        "Decoder ProcessInput: 0x{:08X}",
                                        hr as u32
                                    )));
                                }
                                fed = true;
                            }
                            ME_TRANSFORM_HAVE_OUTPUT => {
                                if let Some(pic) = self.pull_decoded()? {
                                    latest = Some(pic);
                                    if fed {
                                        return Ok(latest);
                                    }
                                }
                            }
                            ME_TRANSFORM_NEED_INPUT => {
                                self.pending_need_input += 1;
                                return Ok(latest);
                            }
                            _ => {}
                        }
                    }
                    Ok(latest)
                } else {
                    let hr = mft_process_input(self.mft.as_ptr(), sample.as_ptr());
                    if hr < 0 {
                        return Err(DecodeError::Corrupt(format!(
                            "Decoder ProcessInput: 0x{:08X}",
                            hr as u32
                        )));
                    }
                    self.pull_decoded()
                }
            }
        }
    }

    impl VideoDecoder for MediaFoundationDecoder {
        fn decode(&mut self, frame: &EncodedFrame) -> Result<Option<DecodedPicture>, DecodeError> {
            self.decode_bytes(frame.data())
        }

        fn picture(&self) -> Option<I420<'_>> {
            self.has_picture.then(|| self.last.view())
        }

        fn implementation_name(&self) -> &str {
            match (self.codec, self.is_hw) {
                (MediaFoundationCodec::H264, true) => "MediaFoundation H.264 (hardware)",
                (MediaFoundationCodec::H264, false) => "MediaFoundation H.264 (software)",
                (MediaFoundationCodec::Hevc, true) => "MediaFoundation HEVC (hardware)",
                (MediaFoundationCodec::Hevc, false) => "MediaFoundation HEVC (software)",
            }
        }

        fn is_hardware(&self) -> bool {
            self.is_hw
        }
    }

    impl Drop for MediaFoundationDecoder {
        fn drop(&mut self) {
            // SAFETY: Flushes and ends streaming on `self.mft` before `ComPtr::drop` releases it.
            unsafe {
                let _ = mft_process_message(self.mft.as_ptr(), MFT_MESSAGE_COMMAND_FLUSH);
                let _ = mft_process_message(self.mft.as_ptr(), MFT_MESSAGE_NOTIFY_END_STREAMING);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod stub {
    use super::MediaFoundationCodec;
    use crate::decoder::{DecodeError, DecodedPicture, VideoDecoder};
    use crate::encoder::{EncodeError, EncodedPicture, VideoEncoder};
    use crate::frame::EncodedFrame;
    use crate::picture::I420;

    /// Windows Media Foundation encoder stub on non-Windows targets.
    pub struct MediaFoundationEncoder {
        _private: (),
    }

    impl MediaFoundationEncoder {
        /// Unavailable on non-Windows targets.
        pub fn new(
            _codec: MediaFoundationCodec,
            _width: u32,
            _height: u32,
            _fps: u32,
            _bitrate_bps: u32,
        ) -> Result<Self, EncodeError> {
            Err(EncodeError::InvalidConfig(
                "Windows Media Foundation is only available on Windows".into(),
            ))
        }

        /// Always false on non-Windows targets.
        #[must_use]
        pub fn is_hardware(&self) -> bool {
            false
        }
    }

    impl VideoEncoder for MediaFoundationEncoder {
        fn encode(
            &mut self,
            _picture: &I420<'_>,
            _keyframe: bool,
        ) -> Result<Option<EncodedPicture>, EncodeError> {
            Err(EncodeError::Failed(
                "Windows Media Foundation is only available on Windows".into(),
            ))
        }

        fn set_bitrate(&mut self, _bitrate_bps: u32) {}

        fn implementation_name(&self) -> &str {
            "MediaFoundation (unavailable)"
        }
    }

    /// Windows Media Foundation decoder stub on non-Windows targets.
    pub struct MediaFoundationDecoder {
        _private: (),
    }

    impl MediaFoundationDecoder {
        /// Unavailable on non-Windows targets.
        pub fn new(_codec: MediaFoundationCodec) -> Result<Self, DecodeError> {
            Err(DecodeError::Corrupt(
                "Windows Media Foundation is only available on Windows".into(),
            ))
        }

        /// Always `false` on non-Windows targets.
        #[must_use]
        pub fn is_hardware(&self) -> bool {
            false
        }

        /// Unavailable on non-Windows targets.
        pub fn decode_bytes(
            &mut self,
            _data: &[u8],
        ) -> Result<Option<DecodedPicture>, DecodeError> {
            Err(DecodeError::Corrupt(
                "Windows Media Foundation is only available on Windows".into(),
            ))
        }
    }

    impl VideoDecoder for MediaFoundationDecoder {
        fn decode(&mut self, _frame: &EncodedFrame) -> Result<Option<DecodedPicture>, DecodeError> {
            Err(DecodeError::Corrupt(
                "Windows Media Foundation is only available on Windows".into(),
            ))
        }

        fn implementation_name(&self) -> &str {
            "MediaFoundation (unavailable)"
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub use stub::{MediaFoundationDecoder, MediaFoundationEncoder};
#[cfg(target_os = "windows")]
pub use win::{MediaFoundationDecoder, MediaFoundationEncoder};

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    use crate::decoder::VideoDecoder;
    use crate::encoder::VideoEncoder;
    use crate::picture::{I420Buffer, psnr};

    #[test]
    fn mediafoundation_h264_roundtrip() {
        let mut enc =
            MediaFoundationEncoder::new(MediaFoundationCodec::H264, 640, 360, 30, 1_500_000)
                .expect("create MF H.264 encoder");
        let mut dec = MediaFoundationDecoder::new(MediaFoundationCodec::H264)
            .expect("create MF H.264 decoder");
        eprintln!(
            "MF H.264 enc={} (hw={}) dec={} (hw={})",
            enc.implementation_name(),
            enc.is_hardware(),
            dec.implementation_name(),
            dec.is_hardware()
        );

        let mut frames = Vec::new();
        for idx in 0..15usize {
            let mut frame = I420Buffer::new(640, 360);
            for r in 0..360usize {
                for c in 0..640usize {
                    frame.data[r * 640 + c] = (((c + idx * 8) * 180 / 640) + 30) as u8;
                }
            }
            frames.push(frame);
        }

        let mut decoded_ok = 0usize;
        let mut best_psnr = 0.0f64;
        for (i, frame) in frames.iter().enumerate() {
            if let Some(pkt) = enc.encode(&frame.view(), i == 0).expect("encode") {
                assert!(!pkt.data.is_empty());
                if let Some(info) = dec.decode_bytes(&pkt.data).expect("decode") {
                    assert_eq!((info.width, info.height), (640, 360));
                    if let Some(pic) = dec.picture() {
                        let src = &frames[(pkt.source_index as usize).min(frames.len() - 1)];
                        if let Some(q) = psnr(&src.view(), &pic) {
                            best_psnr = best_psnr.max(q);
                            decoded_ok += 1;
                        }
                    }
                }
            }
        }
        eprintln!("MF H.264 roundtrip: decoded_ok={decoded_ok}, best_psnr={best_psnr:.1} dB");
        assert!(decoded_ok > 0, "expected at least one decoded frame");
        assert!(
            best_psnr > 28.0,
            "expected PSNR > 28 dB, got {best_psnr:.1} dB"
        );
    }
}
