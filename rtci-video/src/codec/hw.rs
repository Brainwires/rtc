//! Runtime-probed hardware video codec backends (opt-in features `videotoolbox`, `vaapi`,
//! `nvcodec`, `mediafoundation`) and unified hardware-first encoder/decoder factories.
//!
//! Every hardware backend probes and loads its OS / driver shared library at runtime via
//! `libloading` (`dlopen` / `LoadLibrary`) so building with `--all-features` requires zero
//! proprietary SDK headers, zero C compiler, and preserves MSRV `1.89` across Linux, macOS,
//! and Windows.

use crate::decoder::{DecodeError, VideoDecoder};
use crate::encoder::{EncodeError, VideoEncoder};

/// Hardware video acceleration backend supported by `rtci-video`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HwBackend {
    /// Apple VideoToolbox (`VideoToolbox.framework` on macOS/iOS).
    VideoToolbox,
    /// Linux VA-API (`libva.so.2`).
    VaApi,
    /// NVIDIA NVENC / NVDEC (`libnvidia-encode.so.1` / `nvEncodeAPI64.dll`).
    NvCodec,
    /// Windows Media Foundation (`mfplat.dll`).
    MediaFoundation,
}

/// Video codec requested from [`open_hardware_encoder`] or [`open_hardware_decoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HwCodec {
    /// H.264 / AVC (Annex-B).
    H264,
    /// H.265 / HEVC (Annex-B).
    Hevc,
}

/// Result of runtime probing for a hardware video codec library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwProbeResult {
    /// Backend probed.
    pub backend: HwBackend,
    /// Whether the runtime shared library was successfully loaded.
    pub available: bool,
    /// Library path or soname that succeeded, if any.
    pub library: Option<&'static str>,
}

/// Probes all enabled hardware video codec backends at runtime without aborting or panicking
/// when a library is absent.
#[must_use]
#[allow(clippy::vec_init_then_push)]
pub fn probe_hardware_backends() -> Vec<HwProbeResult> {
    let mut results = Vec::new();
    #[cfg(feature = "videotoolbox")]
    results.push(probe_one(
        HwBackend::VideoToolbox,
        &["/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox"],
    ));
    #[cfg(feature = "vaapi")]
    results.push(probe_one(HwBackend::VaApi, &["libva.so.2", "libva.so"]));
    #[cfg(feature = "nvcodec")]
    results.push(probe_one(
        HwBackend::NvCodec,
        &[
            "libnvidia-encode.so.1",
            "nvEncodeAPI64.dll",
            "nvEncodeAPI.dll",
        ],
    ));
    #[cfg(feature = "mediafoundation")]
    results.push(probe_one(HwBackend::MediaFoundation, &["mfplat.dll"]));
    results
}

/// Opens the best available hardware-accelerated video encoder for the current platform,
/// trying compiled-in hardware backends in platform priority order:
///
/// - **macOS**: Apple VideoToolbox (`videotoolbox`)
/// - **Windows**: Windows Media Foundation (`mediafoundation`) → NVIDIA NVENC (`nvcodec`)
/// - **Linux**: NVIDIA NVENC (`nvcodec`) → VA-API (`vaapi`)
///
/// Returns `Ok((backend, encoder))` on success, or [`EncodeError::InvalidConfig`] when no
/// hardware accelerator is available (for example, on a headless VM), allowing the caller to
/// fall back seamlessly to a software encoder such as OpenH264 or libvpx.
///
/// # Errors
///
/// [`EncodeError::InvalidConfig`] if every enabled hardware backend is unavailable or rejects
/// the requested codec/dimensions.
#[allow(unused_variables, unused_mut)]
pub fn open_hardware_encoder(
    codec: HwCodec,
    width: u32,
    height: u32,
    fps: u32,
    bitrate_bps: u32,
) -> Result<(HwBackend, Box<dyn VideoEncoder>), EncodeError> {
    let mut errors: Vec<String> = Vec::new();

    #[cfg(all(target_os = "macos", feature = "videotoolbox"))]
    {
        let vt_codec = match codec {
            HwCodec::H264 => super::videotoolbox::VideoToolboxCodec::H264,
            HwCodec::Hevc => super::videotoolbox::VideoToolboxCodec::Hevc,
        };
        match super::videotoolbox::VideoToolboxEncoder::new(
            vt_codec,
            width,
            height,
            fps,
            bitrate_bps,
        ) {
            Ok(enc) => return Ok((HwBackend::VideoToolbox, Box::new(enc))),
            Err(e) => errors.push(format!("videotoolbox: {e}")),
        }
    }

    #[cfg(all(target_os = "windows", feature = "mediafoundation"))]
    {
        let mf_codec = match codec {
            HwCodec::H264 => super::mediafoundation::MediaFoundationCodec::H264,
            HwCodec::Hevc => super::mediafoundation::MediaFoundationCodec::Hevc,
        };
        match super::mediafoundation::MediaFoundationEncoder::new(
            mf_codec,
            width,
            height,
            fps,
            bitrate_bps,
        ) {
            Ok(enc) => return Ok((HwBackend::MediaFoundation, Box::new(enc))),
            Err(e) => errors.push(format!("mediafoundation: {e}")),
        }
    }

    #[cfg(all(any(target_os = "linux", target_os = "windows"), feature = "nvcodec"))]
    {
        let nv_codec = match codec {
            HwCodec::H264 => super::nvcodec::NvEncCodec::H264,
            HwCodec::Hevc => super::nvcodec::NvEncCodec::Hevc,
        };
        match super::nvcodec::NvEncEncoder::new(nv_codec, width, height, fps, bitrate_bps) {
            Ok(enc) => return Ok((HwBackend::NvCodec, Box::new(enc))),
            Err(e) => errors.push(format!("nvcodec: {e}")),
        }
    }

    #[cfg(all(target_os = "linux", feature = "vaapi"))]
    {
        if codec == HwCodec::H264 {
            match super::vaapi::VaApiEncoder::new(
                super::vaapi::VaApiCodec::H264,
                width,
                height,
                fps,
                bitrate_bps,
            ) {
                Ok(enc) => return Ok((HwBackend::VaApi, Box::new(enc))),
                Err(e) => errors.push(format!("vaapi: {e}")),
            }
        }
    }

    if errors.is_empty() {
        Err(EncodeError::InvalidConfig(
            "no hardware video encoder backend compiled for this platform".into(),
        ))
    } else {
        Err(EncodeError::InvalidConfig(errors.join("; ")))
    }
}

/// Opens the best available hardware-accelerated video decoder for the current platform:
///
/// - **macOS**: Apple VideoToolbox (`videotoolbox`)
/// - **Windows**: Windows Media Foundation (`mediafoundation`)
///
/// Returns `Ok((backend, decoder))` on success, or [`DecodeError::Corrupt`] when no hardware
/// decoder is available so the caller can fall back to a software decoder.
///
/// # Errors
///
/// [`DecodeError::Corrupt`] if no enabled hardware decoder is available for `codec`.
#[allow(unused_variables, unused_mut)]
pub fn open_hardware_decoder(
    codec: HwCodec,
) -> Result<(HwBackend, Box<dyn VideoDecoder>), DecodeError> {
    let mut errors: Vec<String> = Vec::new();

    #[cfg(all(target_os = "macos", feature = "videotoolbox"))]
    {
        let vt_codec = match codec {
            HwCodec::H264 => super::videotoolbox::VideoToolboxCodec::H264,
            HwCodec::Hevc => super::videotoolbox::VideoToolboxCodec::Hevc,
        };
        match super::videotoolbox::VideoToolboxDecoder::new(vt_codec) {
            Ok(dec) => return Ok((HwBackend::VideoToolbox, Box::new(dec))),
            Err(e) => errors.push(format!("videotoolbox: {e}")),
        }
    }

    #[cfg(all(target_os = "windows", feature = "mediafoundation"))]
    {
        let mf_codec = match codec {
            HwCodec::H264 => super::mediafoundation::MediaFoundationCodec::H264,
            HwCodec::Hevc => super::mediafoundation::MediaFoundationCodec::Hevc,
        };
        match super::mediafoundation::MediaFoundationDecoder::new(mf_codec) {
            Ok(dec) => return Ok((HwBackend::MediaFoundation, Box::new(dec))),
            Err(e) => errors.push(format!("mediafoundation: {e}")),
        }
    }

    if errors.is_empty() {
        Err(DecodeError::Corrupt(
            "no hardware video decoder backend compiled for this platform".into(),
        ))
    } else {
        Err(DecodeError::Corrupt(errors.join("; ")))
    }
}

fn probe_one(backend: HwBackend, candidates: &[&'static str]) -> HwProbeResult {
    for &name in candidates {
        // SAFETY: `libloading::Library::new` probes whether the platform shared library can be
        // loaded; the handle is immediately dropped if successful and no symbol is invoked.
        if unsafe { libloading::Library::new(name) }.is_ok() {
            return HwProbeResult {
                backend,
                available: true,
                library: Some(name),
            };
        }
    }
    HwProbeResult {
        backend,
        available: false,
        library: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_probe_never_panics() {
        let results = probe_hardware_backends();
        #[cfg(all(target_os = "macos", feature = "videotoolbox"))]
        {
            let vt = results
                .iter()
                .find(|r| r.backend == HwBackend::VideoToolbox)
                .unwrap();
            assert!(vt.available, "VideoToolbox.framework present on macOS");
        }
        let _ = results;
    }

    #[test]
    #[cfg(all(target_os = "macos", feature = "videotoolbox"))]
    fn open_hardware_h264_on_macos() {
        let (backend, _enc) =
            open_hardware_encoder(HwCodec::H264, 320, 240, 30, 500_000).expect("hw enc");
        assert_eq!(backend, HwBackend::VideoToolbox);
        let (dbackend, _dec) = open_hardware_decoder(HwCodec::H264).expect("hw dec");
        assert_eq!(dbackend, HwBackend::VideoToolbox);
    }
}
