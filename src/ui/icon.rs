//! Procedural 4x4-supersampled SDF application icon for `RustPass`:
//! the header keyhole mark (`#5bf3d4`, matching [`crate::ui::vectors::paint_logo`]) centered on
//! a Relay Dark rounded tile (`#0d221e`) with a subtle rim (`#30544c`).

use eframe::egui::IconData;

/// Relay Dark tile fill (`#0d221e`).
const TILE_FILL: [f32; 3] = [13.0, 34.0, 30.0];
/// Subtle tile border (`#30544c`), keeping the dark tile distinct on dark taskbars/desktops.
const TILE_RIM: [f32; 3] = [48.0, 84.0, 76.0];
/// Relay Dark mint keyhole mark (`#5bf3d4`).
const KEYHOLE_MINT: [f32; 3] = [91.0, 243.0, 212.0];

/// Generates a 64x64 RGBA window/taskbar icon for `eframe`.
#[must_use]
pub fn generate_app_icon() -> IconData {
    const SIZE: u32 = 64;
    IconData {
        rgba: render_icon_rgba(SIZE),
        width: SIZE,
        height: SIZE,
    }
}

/// Renders the `RustPass` keyhole icon at any target pixel dimension (`16..=512`)
/// using 4x4 premultiplied supersampling in the canonical `1024x1024` coordinate space
/// shared with `assets/icon.svg`.
#[must_use]
pub fn render_icon_rgba(size: u32) -> Vec<u8> {
    const SAMPLES: [f32; 4] = [0.125, 0.375, 0.625, 0.875];
    let size = size.max(1);
    let px_in_1024 = 1024.0_f32 / (size as f32);
    // Keep the 6-unit SVG rim softly visible even on small taskbar icons (16-32 px).
    let half_rim = 3.0_f32.max(0.35 * px_in_1024);

    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let mut sum_r = 0.0_f32;
            let mut sum_g = 0.0_f32;
            let mut sum_b = 0.0_f32;
            let mut sum_a = 0.0_f32;

            for sy in SAMPLES {
                let py = (y as f32 + sy) * px_in_1024;
                for sx in SAMPLES {
                    let px = (x as f32 + sx) * px_in_1024;
                    let (r, g, b, a) = sample_1024(px, py, half_rim);
                    sum_r += r * a;
                    sum_g += g * a;
                    sum_b += b * a;
                    sum_a += a;
                }
            }

            let idx = ((y * size + x) * 4) as usize;
            if sum_a > 0.0 {
                let inv_a = 1.0 / sum_a;
                rgba[idx] = (sum_r * inv_a).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 1] = (sum_g * inv_a).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 2] = (sum_b * inv_a).round().clamp(0.0, 255.0) as u8;
                rgba[idx + 3] = ((sum_a / 16.0) * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    rgba
}

/// Evaluates the icon at `(x, y)` in `[0, 1024] x [0, 1024]`, matching `assets/icon.svg`.
fn sample_1024(x: f32, y: f32, half_rim: f32) -> (f32, f32, f32, f32) {
    // 1. Rounded tile: rect(32, 32, 960, 960, rx=216) -> center (512, 512), half 480, radius 216.
    let dx = (x - 512.0).abs() - (480.0 - 216.0);
    let dy = (y - 512.0).abs() - (480.0 - 216.0);
    let d_tile = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 216.0;

    if d_tile > half_rim {
        return (0.0, 0.0, 0.0, 0.0);
    }

    if d_tile >= -half_rim {
        return (TILE_RIM[0], TILE_RIM[1], TILE_RIM[2], 1.0);
    }

    // 2. Keyhole mark: `transform="translate(172 175.4) scale(0.68)"` over `paint_logo` geometry.
    let u = (x - 172.0) / 0.68;
    let v = (y - 175.4) / 0.68;
    let in_outer = in_keyhole_silhouette(u, v, 350.0, 330.0, 220.0, 380.0, 970.0);
    let in_inner = in_keyhole_silhouette(u, v, 370.0, 145.0, 70.0, 115.0, 800.0);

    if in_outer && !in_inner {
        (KEYHOLE_MINT[0], KEYHOLE_MINT[1], KEYHOLE_MINT[2], 1.0)
    } else {
        (TILE_FILL[0], TILE_FILL[1], TILE_FILL[2], 1.0)
    }
}

fn in_keyhole_silhouette(
    u: f32,
    v: f32,
    cy: f32,
    radius: f32,
    half_top: f32,
    half_bottom: f32,
    bottom: f32,
) -> bool {
    let dx = u - 500.0;
    let dy = v - cy;
    if dx * dx + dy * dy <= radius * radius {
        return true;
    }
    if (cy..=bottom).contains(&v) {
        let t = (v - cy) / (bottom - cy);
        let half_w = half_top + (half_bottom - half_top) * t;
        return dx.abs() <= half_w;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(rgba: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y * size + x) * 4) as usize;
        [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
    }

    #[test]
    fn app_icon_matches_keyhole_tile_palette_and_cutout() {
        let icon = generate_app_icon();
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);

        // Outer corner outside the rounded tile must be fully transparent.
        assert_eq!(pixel(&icon.rgba, 64, 0, 0)[3], 0);

        // Tile interior away from the keyhole uses Relay Dark `#0d221e`.
        assert_eq!(pixel(&icon.rgba, 64, 10, 32), [13, 34, 30, 255]);

        // Upper keyhole ring (around u=500, v=110 -> x=512, y=250 -> ~32, 16) is mint `#5bf3d4`.
        assert_eq!(pixel(&icon.rgba, 64, 32, 16), [91, 243, 212, 255]);

        // Inner keyhole opening (around u=500, v=370 -> x=512, y=427 -> ~32, 27) cuts back to tile fill.
        assert_eq!(pixel(&icon.rgba, 64, 32, 27), [13, 34, 30, 255]);

        // Lower keyhole base (around u=500, v=900 -> x=512, y=787 -> ~32, 49) is mint `#5bf3d4`.
        assert_eq!(pixel(&icon.rgba, 64, 32, 49), [91, 243, 212, 255]);
    }
}
