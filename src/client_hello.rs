// SPDX-License-Identifier: AGPL-3.0-only
//! Allocation-free TLS framing and host policy.
use core::net::IpAddr;

const HEADER: usize = 5;
const MAX_PLAINTEXT: usize = 1 << 14;

// A prefix alone is incomplete. Even the full message only describes the
// handshake framing, not the browser's certificate or application verdict.
pub fn server_hello_size(prefix: &[u8]) -> Option<usize> {
    let [22, 3, 1..=3, a, b, 2, 0, c, d, 3, 3, ..] = prefix else {
        return None;
    };
    let size = usize::from(u16::from_be_bytes([*a, *b]));
    let body = usize::from(u16::from_be_bytes([*c, *d]));
    (size <= MAX_PLAINTEXT && body >= 38 && body + 4 <= size).then_some(9 + body)
}

// A fragmented ClientHello must be forwarded without waiting for a reply.
pub fn single(record: &[u8]) -> bool {
    matches!(record, [22, 3, 1..=3, a, b, 1, 0, c, d, rest @ ..]
        if u16::from_be_bytes([*a, *b]) as usize == rest.len() + 4
            && u16::from_be_bytes([*c, *d]) as usize == rest.len())
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (field, rest) = buf.split_at_checked(n)?;
    *buf = rest;
    Some(field)
}

fn vector<'a>(buf: &mut &'a [u8], length_bytes: usize) -> Option<&'a [u8]> {
    let n = take(buf, length_bytes)?
        .iter()
        .fold(0, |n, &b| n * 256 + b as usize);
    take(buf, n)
}

// Parse only framed fields, never search opaque extension payloads.
fn parse(record: &[u8], strict: bool) -> Option<(&[u8], usize)> {
    let mut body = record.get(9..)?;
    if !single(record)
        || (strict && record.len() > HEADER + MAX_PLAINTEXT)
        || take(&mut body, 2)? != [3, 3]
    {
        return None;
    }
    take(&mut body, 32)?;
    if vector(&mut body, 1)?.len() > 32 {
        return None;
    }
    let suites = vector(&mut body, 2)?;
    if suites.is_empty() || suites.len() % 2 != 0 || vector(&mut body, 1)? != [0] {
        return None;
    }
    let mut extensions = vector(&mut body, 2)?;
    if !body.is_empty() {
        return None;
    }
    // Bound duplicate checks at dispatch level, even on hostile length fields.
    let mut seen = [0u16; 64];
    let mut count = 0;
    let mut result = None;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let [first, second] = kind else { return None };
        let mut value = vector(&mut extensions, 2)?;
        if kind == [0, 42] || (strict && (kind == [0xfe, 0x0d] || kind == [0xff, 0xce])) {
            return None;
        }
        if strict {
            // GREASE extension values may occur more than once.
            let grease = first == second && *first & 0x0f == 0x0a;
            let id = u16::from_be_bytes([*first, *second]);
            if !grease && seen.get(..count)?.contains(&id) {
                return None;
            }
            *seen.get_mut(count)? = id;
            count += 1;
            if kind == [0, 43] {
                let versions = vector(&mut value, 1)?;
                if !value.is_empty()
                    || versions.is_empty()
                    || versions.len() % 2 != 0
                    || !versions.as_chunks::<2>().0.iter().any(|v| matches!(v, [3, 3 | 4]))
                {
                    return None;
                }
                continue;
            }
        }
        if kind != [0, 0] {
            continue;
        }
        let mut names = vector(&mut value, 2)?;
        if result.is_some() || !value.is_empty() || take(&mut names, 1)? != [0] {
            return None;
        }
        let name = vector(&mut names, 2)?;
        if !names.is_empty() {
            return None;
        }
        let at = record.len() - extensions.len() - name.len() + name.len() / 2;
        result = Some((name, at));
    }
    result
}

#[cfg(all(windows, feature = "dev-live"))]
pub(crate) fn observed_outer_name(record: &[u8]) -> Option<&[u8]> {
    // Observation only: an ECH outer name (including GREASE) is not proof
    // of an inner destination and must never be used for a split decision.
    let (name, _) = parse(record, false)?;
    valid_name(name).then_some(name)
}

pub(crate) fn automatic(record: &[u8]) -> Option<(&[u8], usize)> {
    let (name, at) = parse(record, true)?;
    valid_name(name).then_some((name, at))
}

pub fn valid_name(input: &[u8]) -> bool {
    let mut labels = input.rsplit(|&b| b == b'.');
    let Some(suffix) = labels.next() else {
        return false;
    };
    if input.len() > 253 || suffix.len() == input.len() {
        return false;
    }
    if !core::iter::once(suffix).chain(labels).all(|label| {
        (1..=63).contains(&label.len())
            && label.first() != Some(&b'-')
            && label.last() != Some(&b'-')
            && label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    }) {
        return false;
    }
    if !suffix
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"xn--"))
        && (suffix.len() < 2 || !suffix.iter().all(u8::is_ascii_alphabetic))
    {
        return false;
    }
    ![
        b"localhost".as_slice(),
        b"local",
        b"localdomain",
        b"lan",
        b"internal",
        b"home",
        b"corp",
        b"arpa",
        b"alt",
        b"example",
        b"onion",
        b"test",
        b"invalid",
    ]
    .iter()
    .any(|reserved| suffix.eq_ignore_ascii_case(reserved))
}

pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_link_local()
                || ip.is_documentation()
                || matches!(
                    ip.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                ))
        }
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}
