// SPDX-License-Identifier: AGPL-3.0-only
use crate::client_hello::valid_name;

pub(crate) fn canonical(input: &str) -> Option<String> {
    valid_name(input.as_bytes()).then(|| input.to_ascii_lowercase())
}
