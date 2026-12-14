//! Objective luma quality metrics (Y-PSNR and 8×8 windowed Y-SSIM), summary percentiles,
//! and process CPU/RSS measurement helpers.

use std::time::Duration;

use rtci_video::picture::I420;
use serde::Serialize;

/// Summary percentiles computed from a non-empty list of samples.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SummaryStats {
    pub samples: usize,
    pub min: f64,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl SummaryStats {
    pub fn from_values(mut values: Vec<f64>) -> Self {
        if values.is_empty() {
            return Self {
                samples: 0,
                min: 0.0,
                mean: 0.0,
                p50: 0.0,
                p95: 0.0,
                p99: 0.0,
                max: 0.0,
            };
        }
        values.sort_by(f64::total_cmp);
        let n = values.len();
        let sum: f64 = values.iter().sum();
        let pct = |p: f64| -> f64 {
            let idx = ((n - 1) as f64 * p).round() as usize;
            values[idx.min(n - 1)]
        };
        Self {
            samples: n,
            min: values[0],
            mean: sum / n as f64,
            p50: pct(0.50),
            p95: pct(0.95),
            p99: pct(0.99),
            max: values[n - 1],
        }
    }
}

/// Exact luma-plane (Y) Peak Signal-to-Noise Ratio in dB.
///
/// Returns `100.0` dB for identical luma planes and `None` when dimensions differ or are empty.
pub fn y_psnr(src: &I420<'_>, dec: &I420<'_>) -> Option<f64> {
    if src.width != dec.width || src.height != dec.height || src.width == 0 || src.height == 0 {
        return None;
    }
    let w = src.width as usize;
    let h = src.height as usize;
    let mut sse: u64 = 0;
    for row in 0..h {
        let a = &src.y[row * src.y_stride..row * src.y_stride + w];
        let b = &dec.y[row * dec.y_stride..row * dec.y_stride + w];
        for (&pa, &pb) in a.iter().zip(b.iter()) {
            let d = i32::from(pa) - i32::from(pb);
            sse += (d * d) as u64;
        }
    }
    if sse == 0 {
        return Some(100.0);
    }
    let mse = sse as f64 / (w as f64 * h as f64);
    Some(10.0 * ((255.0 * 255.0) / mse).log10())
}

/// Exact 8×8 windowed luma-plane (Y) Structural Similarity Index (Wang et al., 2004).
///
/// Evaluates non-overlapping 8×8 windows across the Y plane using standard 8-bit stability
/// constants `C1 = (0.01 * 255)^2 = 6.5025` and `C2 = (0.03 * 255)^2 = 58.5225`, returning
/// the mean SSIM in `[0.0, 1.0]` (`1.0` for identical pictures).
pub fn y_ssim(src: &I420<'_>, dec: &I420<'_>) -> Option<f64> {
    if src.width != dec.width || src.height != dec.height {
        return None;
    }
    let w = src.width as usize;
    let h = src.height as usize;
    let blocks_x = w / 8;
    let blocks_y = h / 8;
    if blocks_x == 0 || blocks_y == 0 {
        return None;
    }

    const C1: f64 = 6.5025; // (0.01 * 255)^2
    const C2: f64 = 58.5225; // (0.03 * 255)^2
    const N: f64 = 64.0;
    const N_MINUS_1: f64 = 63.0;

    let mut ssim_sum = 0.0f64;
    let mut blocks = 0usize;

    for by in 0..blocks_y {
        let y0 = by * 8;
        for bx in 0..blocks_x {
            let x0 = bx * 8;
            let mut sum_x: u64 = 0;
            let mut sum_y: u64 = 0;
            let mut sum_xx: u64 = 0;
            let mut sum_yy: u64 = 0;
            let mut sum_xy: u64 = 0;

            for dy in 0..8 {
                let ra = &src.y[(y0 + dy) * src.y_stride + x0..(y0 + dy) * src.y_stride + x0 + 8];
                let rb = &dec.y[(y0 + dy) * dec.y_stride + x0..(y0 + dy) * dec.y_stride + x0 + 8];
                for dx in 0..8 {
                    let vx = u64::from(ra[dx]);
                    let vy = u64::from(rb[dx]);
                    sum_x += vx;
                    sum_y += vy;
                    sum_xx += vx * vx;
                    sum_yy += vy * vy;
                    sum_xy += vx * vy;
                }
            }

            let sx = sum_x as f64;
            let sy = sum_y as f64;
            let mu_x = sx / N;
            let mu_y = sy / N;

            // Unbiased sample variance / covariance over the 8x8 window:
            // (sum(x^2) - (sum x)^2 / N) / (N - 1)
            let var_x = ((sum_xx as f64) - (sx * sx) / N).max(0.0) / N_MINUS_1;
            let var_y = ((sum_yy as f64) - (sy * sy) / N).max(0.0) / N_MINUS_1;
            let cov_xy = ((sum_xy as f64) - (sx * sy) / N) / N_MINUS_1;

            let num = (2.0 * mu_x * mu_y + C1) * (2.0 * cov_xy + C2);
            let den = (mu_x * mu_x + mu_y * mu_y + C1) * (var_x + var_y + C2);
            ssim_sum += num / den;
            blocks += 1;
        }
    }

    Some((ssim_sum / blocks as f64).clamp(0.0, 1.0))
}

/// Process CPU time (user + system) and peak RSS (bytes).
#[derive(Debug, Clone, Copy)]
pub struct ProcUsage {
    pub cpu: Duration,
    pub max_rss_bytes: u64,
}

#[cfg(unix)]
pub fn process_usage() -> ProcUsage {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `ru` is a valid writable `libc::rusage` pointer passed to `getrusage(RUSAGE_SELF)`.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
    if rc != 0 {
        return ProcUsage {
            cpu: Duration::ZERO,
            max_rss_bytes: 0,
        };
    }
    // SAFETY: `getrusage` succeeded and initialized `ru`.
    let ru = unsafe { ru.assume_init() };
    let user_us = (ru.ru_utime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ru.ru_utime.tv_usec as u64);
    let sys_us = (ru.ru_stime.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(ru.ru_stime.tv_usec as u64);
    // macOS reports ru_maxrss in bytes; Linux reports KiB.
    #[cfg(target_os = "macos")]
    let max_rss_bytes = ru.ru_maxrss as u64;
    #[cfg(not(target_os = "macos"))]
    let max_rss_bytes = (ru.ru_maxrss as u64).saturating_mul(1024);

    ProcUsage {
        cpu: Duration::from_micros(user_us.saturating_add(sys_us)),
        max_rss_bytes,
    }
}

#[cfg(not(unix))]
pub fn process_usage() -> ProcUsage {
    ProcUsage {
        cpu: Duration::ZERO,
        max_rss_bytes: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtci_video::picture::I420Buffer;

    #[test]
    fn identical_frames_give_ceiling_psnr_and_unit_ssim() {
        let mut a = I420Buffer::new(64, 64);
        for (i, px) in a.data[..64 * 64].iter_mut().enumerate() {
            *px = ((i * 7 + (i / 64) * 13) % 256) as u8;
        }
        assert_eq!(y_psnr(&a.view(), &a.view()), Some(100.0));
        let ssim = y_ssim(&a.view(), &a.view()).expect("ssim");
        assert!((ssim - 1.0).abs() < 1e-12, "expected 1.0, got {ssim}");
    }

    #[test]
    fn quality_decreases_monotonically_with_distortion() {
        let mut a = I420Buffer::new(64, 64);
        for y in 0..64 {
            for x in 0..64 {
                a.data[y * 64 + x] = ((x * 3 + y * 5) % 220 + 16) as u8;
            }
        }
        let mut mild = a.clone();
        let mut strong = a.clone();
        for (i, px) in mild.data[..64 * 64].iter_mut().enumerate() {
            *px = if i % 2 == 0 {
                px.saturating_add(4)
            } else {
                px.saturating_sub(4)
            };
        }
        for (i, px) in strong.data[..64 * 64].iter_mut().enumerate() {
            *px = if i % 2 == 0 {
                px.saturating_add(30)
            } else {
                px.saturating_sub(30)
            };
        }

        let psnr_mild = y_psnr(&a.view(), &mild.view()).unwrap();
        let psnr_strong = y_psnr(&a.view(), &strong.view()).unwrap();
        assert!(psnr_mild > psnr_strong && psnr_strong > 10.0);

        let ssim_mild = y_ssim(&a.view(), &mild.view()).unwrap();
        let ssim_strong = y_ssim(&a.view(), &strong.view()).unwrap();
        assert!(
            ssim_mild > ssim_strong && ssim_mild < 1.0 && ssim_strong > 0.0,
            "mild={ssim_mild}, strong={ssim_strong}"
        );
    }

    #[test]
    fn mismatched_dimensions_return_none() {
        let a = I420Buffer::new(64, 64);
        let b = I420Buffer::new(32, 32);
        assert_eq!(y_psnr(&a.view(), &b.view()), None);
        assert_eq!(y_ssim(&a.view(), &b.view()), None);
    }
}
