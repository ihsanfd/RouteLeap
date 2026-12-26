// SPDX-License-Identifier: AGPL-3.0-only
//! Synchronous requests run only on the updater worker. WinHTTP never follows a
//! redirect itself: only GitHub's asset endpoint may hand off to its HTTPS CDN.
use crate::paths::{invalid, wide};
use std::{
    ffi::c_void,
    io::{self, Write},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::{Win32::Networking::WinHttp::*, core::w};

#[derive(Clone, Copy, Default)]
pub(super) struct Client {
}

struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

pub(super) struct Response {
    request: Handle,
    _connection: Handle,
    _session: Handle,
    status: u32,
    deadline: Instant,
}

impl Client {
    pub(super) fn releases(self, repo: &str, etag: Option<&str>) -> io::Result<Option<Response>> {
        let path = format!("/repos/{repo}/releases?per_page=100");
        let reply = self.get("api.github.com", &path, etag)?;
        match reply.status {
            200 => Ok(Some(reply)),
            304 if etag.is_some() => Ok(None),
            _ => Err(invalid("GitHub release check failed")),
        }
    }

    pub(super) fn asset(self, path: &str) -> io::Result<Response> {
        let mut reply = self.get("github.com", path, None)?;
        if matches!(reply.status, 301 | 302 | 303 | 307 | 308) {
            let location = reply
                .header(WINHTTP_QUERY_LOCATION)
                .ok_or_else(|| invalid("Missing redirect"))?;
            let path = location
                .strip_prefix("https://release-assets.githubusercontent.com")
                .filter(|s| {
                    s.starts_with("/github-production-release-asset/")
                        && s.bytes()
                            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#'))
                })
                .ok_or_else(|| invalid("Unexpected asset redirect"))?;
            drop(reply);
            reply = self.get("release-assets.githubusercontent.com", path, None)?;
        }
        if reply.status != 200 {
            return Err(invalid("GitHub asset download failed"));
        }
        Ok(reply)
    }

    fn get(self, host: &str, path: &str, etag: Option<&str>) -> io::Result<Response> {
        let target = (host, 443u16, WINHTTP_FLAG_SECURE);
        let (host, port, flags) = target;
        let host = wide(host.as_ref());
        let path = wide(path.as_ref());
        let headers = etag.map(|value| wide(format!("If-None-Match: {value}\r\n").as_ref()));
        let (headers_ptr, length) = headers
            .as_ref()
            .map_or((null(), 0), |h| (h.as_ptr(), u32::MAX));
        let disabled =
            WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS;
        let mut status = 0u32;
        let mut size = size_of::<u32>() as u32;
        let deadline = Instant::now() + Duration::from_secs(120);
        // No proxy discovery, client credentials, cookies or certificate exceptions.
        unsafe {
            let session = Handle::new(WinHttpOpen(
                w!("RouteLeap"),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                null(),
                null(),
                0,
            ))?;
            if WinHttpSetTimeouts(session.0, 5000, 8000, 8000, 15000) == 0 {
                return Err(io::Error::last_os_error());
            }
            let connection = Handle::new(WinHttpConnect(session.0, host.as_ptr(), port, 0))?;
            let request = Handle::new(WinHttpOpenRequest(
                connection.0,
                w!("GET"),
                path.as_ptr(),
                null(),
                null(),
                null(),
                flags,
            ))?;
            if WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&raw const disabled).cast(),
                size,
            ) == 0
                || WinHttpSendRequest(request.0, headers_ptr, length, null(), 0, 0, 0) == 0
                || WinHttpReceiveResponse(request.0, null_mut()) == 0
                || WinHttpQueryHeaders(
                    request.0,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    null(),
                    (&raw mut status).cast(),
                    &mut size,
                    null_mut(),
                ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Response {
                request,
                _connection: connection,
                _session: session,
                status,
                deadline,
            })
        }
    }
}

impl Response {
    fn header(&self, kind: u32) -> Option<String> {
        let mut value = [0u16; 8192];
        let mut size = size_of_val(&value) as u32;
        if unsafe {
            WinHttpQueryHeaders(
                self.request.0,
                kind,
                null(),
                value.as_mut_ptr().cast(),
                &mut size,
                null_mut(),
            )
        } == 0
        {
            return None;
        }
        String::from_utf16(&value[..size as usize / 2]).ok()
    }

    pub(super) fn etag(&self) -> Option<String> {
        self.header(WINHTTP_QUERY_ETAG).filter(|s| valid_etag(s))
    }

    pub(super) fn bytes(self, limit: usize) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        self.copy(&mut data, limit)?;
        Ok(data)
    }

    pub(super) fn copy(self, out: &mut impl Write, mut remaining: usize) -> io::Result<()> {
        let mut buf = [0u8; 32 * 1024];
        loop {
            if Instant::now() >= self.deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut read = 0;
            if unsafe {
                WinHttpReadData(
                    self.request.0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut read,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if read == 0 {
                return Ok(());
            }
            let count = read as usize;
            remaining = remaining
                .checked_sub(count)
                .ok_or_else(|| invalid("Update response too large"))?;
            out.write_all(&buf[..count])?;
        }
    }
}

// The persisted value also enters a request header. Only accept one quoted tag.
pub(super) fn valid_etag(value: &str) -> bool {
    let tag = value.strip_prefix("W/").unwrap_or(value);
    value.len() <= 256
        && tag
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
}
