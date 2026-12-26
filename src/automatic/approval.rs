// SPDX-License-Identifier: AGPL-3.0-only
//! Package pins and canonical identifiers for the authenticated session pipes.
use std::io;

pub(super) struct Pins {
    pub(super) image: [u8; 32],
    pub(super) signer: [u8; 32],
}

pub(super) fn digest(value: Option<&str>) -> io::Result<[u8; 32]> {
    let text = value
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let mut result = [0; 32];
    for (i, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::ErrorKind::InvalidData)?;
    }
    Ok(result)
}

impl Pins {
    pub(super) fn parse(image: Option<&str>, signer: Option<&str>) -> io::Result<Self> {
        Ok(Self {
            image: digest(image)?,
            signer: digest(signer)?,
        })
    }
}

pub(super) fn channel_id(text: &str) -> io::Result<u128> {
    if text.len() != 32 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    u128::from_str_radix(text, 16).map_err(|_| io::ErrorKind::InvalidInput.into())
}
