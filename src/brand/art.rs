// SPDX-License-Identifier: AGPL-3.0-only
// 256² alpha mask sampled from the supplied RL artwork. Upper/lower case
// selects the leaping frog or wordmark; A–O encode 15 coverage levels.
const MASK: &[u8] = include_bytes!("logo.mask");
const SIDE: u32 = 256;
const _: () = assert!(MASK.len() >= (SIDE * SIDE) as usize);

pub(crate) fn pixel(x: u32, y: u32, size: u32) -> u32 {
    let (left, top) = (x * SIDE, y * SIDE);
    let (right, bottom) = (left + SIDE, top + SIDE);
    let mut colors = [0u32; 2];
    for row in top / size..bottom.div_ceil(size) {
        let h = bottom.min((row + 1) * size) - top.max(row * size);
        for col in left / size..right.div_ceil(size) {
            let code = MASK[(row * SIDE + col) as usize];
            if code != b'.' {
                let w = right.min((col + 1) * size) - left.max(col * size);
                colors[usize::from(code.is_ascii_lowercase())] += w * h * u32::from(code & 15);
            }
        }
    }
    let alpha = ((colors[0] + colors[1]) * 17 + 32768) / (SIDE * SIDE);
    if alpha == 0 { return 0; }
    let rgb = if colors[0] > colors[1] { 0x31cc96 } else { 0x10685b };
    (alpha << 24) | rgb
}
