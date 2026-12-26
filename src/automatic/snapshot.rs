// SPDX-License-Identifier: AGPL-3.0-only
//! The owner tables have a DWORD count followed by DWORD-aligned fixed-size rows.
pub(super) fn rows(
    data: &[u32],
    bytes: usize,
    width: usize,
) -> Option<std::slice::ChunksExact<'_, u32>> {
    if bytes > size_of_val(data) || width == 0 || !width.is_multiple_of(4) {
        return None;
    }
    let (count, body) = data.get(..bytes / 4)?.split_first()?;
    let words = width / 4;
    Some(
        body.get(..(*count as usize).checked_mul(words)?)?
            .chunks_exact(words),
    )
}

pub(super) fn unique(slot: &mut Option<u32>, pid: u32) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(pid);
    Some(())
}
