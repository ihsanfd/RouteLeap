// SPDX-License-Identifier: AGPL-3.0-only
//! Windows driver identity. Event history alone never proves current state.
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(super) use windows::{Service, verify};
#[cfg(all(windows, feature = "desktop"))]
pub(super) use windows::removal;

// Unknown inspection is a warning, never evidence that an owned driver is
// clear. Confirmed ownership remains a blocking error.
#[cfg(all(feature = "desktop", any(windows, test)))]
pub(super) fn removal_result(result: std::io::Result<()>) -> std::io::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::Other => Ok(false),
        Err(error) => Err(error),
    }
}


// A completely masked snapshot is distinct from a partial, failed or empty one.
pub(super) fn masked<T>(bases: &[*mut T]) -> bool {
    !bases.is_empty() && bases.iter().all(|base| base.is_null())
}

fn matches_hash(hashes: &str, pin: &[u8; 32]) -> bool {
    let mut seen = false;
    for entry in hashes.split(',') {
        let Some((algorithm, hex)) = entry.split_once('=') else {
            return false;
        };
        if algorithm.is_empty()
            || !algorithm.bytes().all(|c| c.is_ascii_alphanumeric())
            || hex.is_empty()
            || !hex.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return false;
        }
        if algorithm.eq_ignore_ascii_case("SHA256") {
            if seen
                || hex.len() != 64
                || !pin
                    .iter()
                    .enumerate()
                    .all(|(i, &b)| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) == Ok(b))
            {
                return false;
            }
            seen = true;
        }
    }
    seen
}

fn service_path(config: &str, expected: &str) -> bool {
    let path = config
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(config);
    path.strip_prefix(r"\??\")
        .unwrap_or(path)
        .eq_ignore_ascii_case(expected)
}

struct Loads<'a> {
    expected: &'a str,
    digest: &'a [u8; 32],
    boot: u64,
    now: u64,
    found: bool,
}

impl Loads<'_> {
    // FILETIME ticks. Require a recent, unambiguous event following this boot.
    const FRESH: u64 = 600 * 10_000_000;

    fn observe(
        &mut self,
        time: u64,
        path: &str,
        hashes: &str,
        signed: &str,
        status: &str,
    ) -> Option<()> {
        if time > self.now || path.is_empty() {
            return None;
        }
        if time <= self.boot
            || !path
                .rsplit(['\\', '/'])
                .next()?
                .eq_ignore_ascii_case("WinDivert64.sys")
        {
            return Some(());
        }
        if self.found
            || self.now - time > Self::FRESH
            || !path.eq_ignore_ascii_case(self.expected)
            || !signed.eq_ignore_ascii_case("true")
            || !status.eq_ignore_ascii_case("valid")
            || !matches_hash(hashes, self.digest)
        {
            return None;
        }
        self.found = true;
        Some(())
    }
}
