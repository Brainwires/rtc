# Hardware vs. Software Video Codec Matrix (`rtci-video`)

Standalone benchmark crate and runner comparing `rtci-video`'s dynamically-loaded hardware video
codec backends against software baselines on identical deterministic synthetic I420 content
(zero external video files required).

## Synthetic Workloads

- **`screen`**: High-contrast IDE/terminal UI rendered with crisp 5×7 bitmap text glyphs,
  scrolling code viewport, syntax color bands, moving preview tile, and cursor crosshair
  (highlights H.264 High Profile + `max_frame_qp` sharpness).
- **`camera`**: Smooth multi-directional luma/chroma gradients, panning textured background,
  moving textured subjects, and deterministic sensor grain.

## Backends Benchmarked

- **Hardware**: Apple VideoToolbox H.264 (`ConstrainedBaseline`, `High`, `High + max_frame_qp(30)`),
  Linux VA-API H.264, NVIDIA NVENC H.264, Windows Media Foundation H.264 (auto-detected; unavailable
  backends report `status: "na"`).
- **Software**: `libvpx` VP8 & VP9, Cisco OpenH264 (via `OPENH264_LIB`), pure-Rust `vp8`,
  and pure-Rust `rav1e` AV1 (720p/1080p quick frames).

## Usage

```bash
# Quick smoke pass (all 3 resolutions: 720p30, 1080p60, 4K30 x 1500/4000/8000 kbps)
CARGO_BUILD_JOBS=2 python3 benchmarks/hw-video/run.py --quick --out ./hw-video-results

# Full pass
CARGO_BUILD_JOBS=2 python3 benchmarks/hw-video/run.py --out ./hw-video-results
```

Outputs `hw-video-results.json` and `hw-video-results.md`. Reproducible CI workflow:
`.github/workflows/bench-hw-video.yml`.
