// SPDX-License-Identifier: AGPL-3.0-only
#[path = "brand/art.rs"]
mod art;

#[cfg(windows)]
pub(crate) fn make_icon() -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
    const SIZE: usize = 64;
    let mut and = [0u8; SIZE * SIZE / 8];
    let mut pixels = [0u32; SIZE * SIZE];
    for y in 0..SIZE {
        for x in 0..SIZE {
            let p = art::pixel(x as u32, y as u32, SIZE as u32);
            // DrawIconEx uses premultiplied BGRA, unlike an ICO resource.
            let a = p >> 24;
            let channel = |shift: u32| ((((p >> shift) & 255) * a + 127) / 255) << shift;
            pixels[y * SIZE + x] = (a << 24) | channel(16) | channel(8) | channel(0);
            if p == 0 {
                and[y * (SIZE / 8) + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::CreateIcon(
            std::ptr::null_mut(),
            SIZE as i32,
            SIZE as i32,
            1,
            32,
            and.as_ptr(),
            pixels.as_ptr().cast(),
        )
    }
}
