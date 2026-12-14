//! Deterministic synthetic test video generators (zero external media files required).
//!
//! Two complementary content profiles:
//! - [`ContentPattern::Screen`]: crisp high-contrast terminal/IDE UI with real 5×7 bitmap text
//!   glyphs, syntax-highlighted code lines, scrolling viewport, moving cursor caret, and a
//!   moving preview tile — the exact workload where H.264 High Profile + `max_frame_qp` excels.
//! - [`ContentPattern::Camera`]: smooth multi-directional luma/chroma gradients, panning textured
//!   background, moving high-texture blocks, and subtle deterministic sensor grain.

use rtci_video::picture::I420Buffer;

/// Synthetic workload pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentPattern {
    Screen,
    Camera,
}

impl ContentPattern {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Screen => "screen",
            Self::Camera => "camera",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "screen" | "screenshare" | "screen-share" => Some(Self::Screen),
            "camera" | "motion" => Some(Self::Camera),
            _ => None,
        }
    }
}

/// 5×7 bitmap glyphs (each byte is one row, low 5 bits = columns left-to-right) for a compact
/// set of code/terminal characters used to render razor-sharp text in the screen-share pattern.
const GLYPHS: &[[u8; 7]] = &[
    // 'f'
    [0x06, 0x09, 0x08, 0x1E, 0x08, 0x08, 0x08],
    // 'n'
    [0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11],
    // 'e'
    [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E],
    // 'c'
    [0x00, 0x00, 0x0E, 0x11, 0x10, 0x11, 0x0E],
    // 'o'
    [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E],
    // 'd'
    [0x01, 0x01, 0x0D, 0x13, 0x11, 0x13, 0x0D],
    // 'r'
    [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10],
    // 't'
    [0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06],
    // 'i'
    [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E],
    // 'v'
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04],
    // '0'
    [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
    // '1'
    [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
    // '8'
    [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
    // '('
    [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
    // ')'
    [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
    // '{'
    [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02],
    // '}'
    [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08],
    // '='
    [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
    // ';'
    [0x00, 0x04, 0x00, 0x00, 0x04, 0x04, 0x08],
    // ':'
    [0x00, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00],
];

/// Generates `count` deterministic I420 frames for `pattern` at `width` × `height`.
pub fn generate_frames(
    pattern: ContentPattern,
    width: u32,
    height: u32,
    count: usize,
) -> Vec<I420Buffer> {
    match pattern {
        ContentPattern::Screen => generate_screen_frames(width, height, count),
        ContentPattern::Camera => generate_camera_frames(width, height, count),
    }
}

fn generate_screen_frames(width: u32, height: u32, count: usize) -> Vec<I420Buffer> {
    let w = width as usize;
    let h = height as usize;
    let cw = width.div_ceil(2) as usize;
    let ch = height.div_ceil(2) as usize;
    let scale = if width >= 3000 { 2usize } else { 1usize };
    let cell_w = 7 * scale;
    let cell_h = 12 * scale;
    let top_h = 36 * scale;
    let sidebar_w = (w / 6).min(280 * scale);
    let editor_x0 = sidebar_w + 16 * scale;
    let editor_x1 = (w * 72 / 100).max(editor_x0 + 64);

    let mut frames = Vec::with_capacity(count);
    for f in 0..count {
        let mut buf = I420Buffer::new(width, height);
        let (y_plane, rest) = buf.data.split_at_mut(w * h);
        let (u_plane, v_plane) = rest.split_at_mut(cw * ch);

        // 1. Dark IDE background + subtle chrome panels.
        y_plane.fill(24);
        u_plane.fill(130);
        v_plane.fill(126);

        // Top toolbar
        for y in 0..top_h.min(h) {
            let row = &mut y_plane[y * w..(y + 1) * w];
            row.fill(44);
            if y >= 10 * scale && y < 26 * scale {
                for tab in 0..5 {
                    let tx0 = (16 + tab * 110) * scale;
                    let tx1 = (tx0 + 88 * scale).min(w);
                    if tx0 < tx1 {
                        let luma = if tab == (f / 8) % 5 { 215 } else { 72 };
                        row[tx0..tx1].fill(luma);
                    }
                }
            }
        }

        // Left sidebar with crisp file-tree entries
        for y in top_h..h {
            let row = &mut y_plane[y * w..(y + 1) * w];
            row[..sidebar_w.min(w)].fill(32);
            if sidebar_w < w {
                row[sidebar_w] = 68;
            }
        }
        let sidebar_rows = (h.saturating_sub(top_h + 16 * scale)) / cell_h;
        for r in 0..sidebar_rows {
            let y0 = top_h + 8 * scale + r * cell_h;
            let active = r == (f / 4) % sidebar_rows.max(1);
            if active {
                for dy in 0..cell_h.min(h - y0) {
                    y_plane[(y0 + dy) * w + 4 * scale..((y0 + dy) * w + sidebar_w - 4 * scale)]
                        .fill(56);
                }
            }
            let max_chars = sidebar_w.saturating_sub(20 * scale) / cell_w;
            for c in 0..max_chars.min(14) {
                let g = &GLYPHS[(r * 5 + c * 3) % GLYPHS.len()];
                draw_glyph(
                    y_plane,
                    w,
                    h,
                    12 * scale + c * cell_w,
                    y0 + 2 * scale,
                    scale,
                    g,
                    if active { 242 } else { 188 },
                );
            }
        }

        // 2. Scrolling crisp code editor region (real 5x7 glyphs with syntax-like contrast).
        let scroll_px = f * 3 * scale;
        let code_y0 = top_h + 10 * scale;
        let code_y1 = h.saturating_sub(28 * scale);
        let cols = editor_x1.saturating_sub(editor_x0) / cell_w;
        let first_line = scroll_px / cell_h;
        let sub_scroll = scroll_px % cell_h;
        let visible_lines = (code_y1.saturating_sub(code_y0)) / cell_h + 2;

        for li in 0..visible_lines {
            let line_no = first_line + li;
            let base_y = (code_y0 + li * cell_h).saturating_sub(sub_scroll);
            if base_y + 7 * scale >= code_y1 || base_y < code_y0 {
                continue;
            }
            let indent = (line_no % 4) * 2;
            let line_len = (18 + (line_no * 13) % 44).min(cols);
            for col in indent..line_len {
                if (col + line_no) % 9 == 0 {
                    continue; // word spaces
                }
                let g = &GLYPHS[(line_no * 7 + col * 3) % GLYPHS.len()];
                let luma = match (col / 6 + line_no) % 4 {
                    0 => 245, // bright identifier
                    1 => 212, // keyword
                    2 => 190, // type
                    _ => 232, // punctuation/literal
                };
                draw_glyph(
                    y_plane,
                    w,
                    h,
                    editor_x0 + col * cell_w,
                    base_y,
                    scale,
                    g,
                    luma,
                );
            }
        }

        // Syntax color tint on chroma planes over the code viewport
        for cy in (code_y0 / 2)..(code_y1 / 2).min(ch) {
            let band = ((cy * 2 + scroll_px) / cell_h) % 3;
            let (u_val, v_val) = match band {
                0 => (144u8, 118u8),
                1 => (120u8, 140u8),
                _ => (128u8, 128u8),
            };
            let x0 = (editor_x0 / 2).min(cw);
            let x1 = (editor_x1 / 2).min(cw);
            u_plane[cy * cw + x0..cy * cw + x1].fill(u_val);
            v_plane[cy * cw + x0..cy * cw + x1].fill(v_val);
        }

        // 3. Moving high-contrast terminal/preview widget on the right side.
        let right_x0 = editor_x1 + 16 * scale;
        let avail_w = w.saturating_sub(right_x0 + 16 * scale);
        let box_w = (avail_w * 3 / 4).max(64).min(avail_w);
        let box_h = (h / 4).max(64);
        if box_w > 16 && right_x0 + box_w < w && top_h + box_h + 32 < h {
            let max_dx = (w - right_x0 - box_w).max(1);
            let max_dy = (h - top_h - box_h - 32 * scale).max(1);
            let bx = right_x0 + (f * 7 * scale) % max_dx;
            let by = top_h + 16 * scale + (f * 5 * scale) % max_dy;
            for y in by..by + box_h {
                let row = &mut y_plane[y * w..(y + 1) * w];
                for (x, px) in row.iter_mut().enumerate().skip(bx).take(box_w) {
                    let border = x < bx + 2 * scale
                        || x + 2 * scale >= bx + box_w
                        || y < by + 2 * scale
                        || y + 2 * scale >= by + box_h;
                    *px = if border {
                        250
                    } else {
                        let lx = (x - bx) / scale;
                        let ly = (y - by) / scale;
                        (((lx + ly + f * 6) % 180) + 40) as u8
                    };
                }
            }
            for cy in (by / 2)..((by + box_h) / 2).min(ch) {
                let cx0 = (bx / 2).min(cw);
                let cx1 = ((bx + box_w) / 2).min(cw);
                u_plane[cy * cw + cx0..cy * cw + cx1].fill(164);
                v_plane[cy * cw + cx0..cy * cw + cx1].fill(102);
            }
        }

        // 4. Crisp moving cursor crosshair.
        let cx = (editor_x0 + (f * 19 * scale) % (w.saturating_sub(editor_x0 + 32 * scale)).max(1))
            .min(w - 1);
        let cy = (code_y0
            + (f * 13 * scale) % (code_y1.saturating_sub(code_y0 + 32 * scale)).max(1))
        .min(h - 1);
        for d in 0..(20 * scale) {
            if cy + d < h {
                y_plane[(cy + d) * w + cx] = 255;
            }
            if cx + d < w {
                y_plane[cy * w + (cx + d)] = 255;
            }
        }

        // Bottom status bar
        for y in code_y1..h {
            y_plane[y * w..(y + 1) * w].fill(52);
        }

        frames.push(buf);
    }
    frames
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn draw_glyph(
    y_plane: &mut [u8],
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    scale: usize,
    glyph: &[u8; 7],
    luma: u8,
) {
    for (gy, &bits) in glyph.iter().enumerate() {
        for gx in 0..5 {
            if (bits & (1 << (4 - gx))) != 0 {
                let py0 = y0 + gy * scale;
                let px0 = x0 + gx * scale;
                if py0 + scale <= h && px0 + scale <= w {
                    for sy in 0..scale {
                        let row = (py0 + sy) * w + px0;
                        y_plane[row..row + scale].fill(luma);
                    }
                }
            }
        }
    }
}

fn generate_camera_frames(width: u32, height: u32, count: usize) -> Vec<I420Buffer> {
    let w = width as usize;
    let h = height as usize;
    let cw = width.div_ceil(2) as usize;
    let ch = height.div_ceil(2) as usize;

    let mut frames = Vec::with_capacity(count);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;

    for f in 0..count {
        let mut buf = I420Buffer::new(width, height);
        let (y_plane, rest) = buf.data.split_at_mut(w * h);
        let (u_plane, v_plane) = rest.split_at_mut(cw * ch);

        let pan_x = f * 4;
        let pan_y = f * 2;

        // Smooth backdrop gradient + subtle panning organic stripes + deterministic sensor grain.
        for y in 0..h {
            let row = &mut y_plane[y * w..(y + 1) * w];
            let base_y = (y * 120 / h.max(1)) as u32;
            let py = y + pan_y;
            for (x, px) in row.iter_mut().enumerate() {
                let gx = (x * 70 / w.max(1)) as u32;
                let wave = (((x + pan_x) / 16 + py / 20) % 24) as u32 * 2;
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let grain = (rng & 3) as u32;
                *px = (28 + base_y + gx / 2 + wave / 2 + grain).min(235) as u8;
            }
        }

        // Three moving textured camera subjects (varying speeds & detail frequencies).
        let subjects: [(usize, usize, usize, usize, u8); 3] = [
            (7, 3, w / 5, h / 4, 210),
            (5, 6, w / 6, h / 5, 64),
            (11, 4, w / 8, h / 6, 175),
        ];
        for (idx, &(vx, vy, bw, bh, base_luma)) in subjects.iter().enumerate() {
            let bx = ((f * vx + idx * w / 3) % w.saturating_sub(bw).max(1)).min(w - 1);
            let by = ((f * vy + idx * h / 4) % h.saturating_sub(bh).max(1)).min(h - 1);
            let bx1 = (bx + bw).min(w);
            let by1 = (by + bh).min(h);
            for y in by..by1 {
                let row = &mut y_plane[y * w..(y + 1) * w];
                let ly = y - by;
                for (x, px) in row.iter_mut().enumerate().take(bx1).skip(bx) {
                    let lx = x - bx;
                    // Checker + diagonal texture inside the moving subject
                    let checker = if ((lx / 12) + (ly / 12)) % 2 == 0 {
                        22u8
                    } else {
                        0u8
                    };
                    let diag = (((lx + ly) / 4) % 16) as u8;
                    *px = base_luma.saturating_sub(24).saturating_add(checker + diag);
                }
            }
        }

        // Smooth moving chroma gradients
        for y in 0..ch {
            let u_row = &mut u_plane[y * cw..(y + 1) * cw];
            let v_row = &mut v_plane[y * cw..(y + 1) * cw];
            let vy = (96 + ((y + pan_y / 2) * 64 / ch.max(1)) % 64) as u8;
            for x in 0..cw {
                u_row[x] = (92 + ((x + pan_x / 2) * 68 / cw.max(1)) % 68) as u8;
                v_row[x] = vy;
            }
        }

        frames.push(buf);
    }
    frames
}
