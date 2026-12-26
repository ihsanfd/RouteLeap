// SPDX-License-Identifier: AGPL-3.0-only
// Build-time only. Setup, Explorer and the panel use the same artwork.
#[path = "../src/brand/art.rs"]
mod art;
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = std::io::BufWriter::new(std::fs::File::create("RouteLeap.ico")?);
    // ICO encodes 256 as zero in the one-byte width and height fields.
    let sizes = [16u32, 24, 32, 48, 64, 128, 256];
    out.write_all(&[0, 0, 1, 0, sizes.len() as u8, 0])?;
    let mut offset = 6 + sizes.len() as u32 * 16;
    for n in sizes {
        let bytes = 40 + n * (n * 4 + n.div_ceil(32) * 4);
        out.write_all(&[n as u8, n as u8, 0, 0, 1, 0, 32, 0])?;
        out.write_all(&bytes.to_le_bytes())?;
        out.write_all(&offset.to_le_bytes())?;
        offset += bytes;
    }
    for n in sizes {
        for word in [40, n, n * 2, 0x00200001, 0, n * n * 4, 0, 0, 0, 0] {
            out.write_all(&word.to_le_bytes())?;
        }
        let stride = n.div_ceil(32) * 4;
        let mut mask = vec![0; (stride * n) as usize];
        for row in 0..n {
            for x in 0..n {
                let p = art::pixel(x, n - row - 1, n);
                out.write_all(&p.to_le_bytes())?;
                if p == 0 {
                    mask[(row * stride + x / 8) as usize] |= 0x80 >> (x % 8);
                }
            }
        }
        out.write_all(&mask)?;
    }
    out.flush()
}
