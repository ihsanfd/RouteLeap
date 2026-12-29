// SPDX-License-Identifier: AGPL-3.0-only
//! First-use enrollment, in the unelevated controller. No account manager,
//! shared credentials, external executable or plaintext configuration file.
use super::secrets::{KeyBytes, Sensitive};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};
use std::{
    ffi::c_void,
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{Foundation::SYSTEMTIME, Networking::WinHttp::*, System::SystemInformation::GetSystemTime},
    core::w,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Store,
    Network,
    Http(u32),
    Incompatible,
    Canceled,
}
use Failure::{Incompatible, Network};

/// Call only for an explicit acceptance of Cloudflare's terms, never on login.
pub fn cloudflare(cancel: &AtomicBool) -> Result<u8, Failure> {
    super::profiles::create_first(cancel, || {
        let mut secret = Sensitive(super::session::random::<32>().map_err(|_| Failure::Store)?);
        // Canonical WireGuard private key representation.
        secret.0[0] &= 248;
        secret.0[31] = (secret.0[31] & 127) | 64;
        let key = PublicKey::from(&StaticSecret::from(secret.0));
        let public = STANDARD.encode(key.as_bytes());
        let now = unsafe {
            let mut utc = SYSTEMTIME::default();
            GetSystemTime(&mut utc);
            utc
        };
        let accepted = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds
        );
        let body = json!({
            "key": public, "key_type": "curve25519", "tunnel_type": "wireguard",
            "model": "Windows PC", "locale": "en_US", "tos": accepted,
            "fcm_token": "", "install_id": "", "serial_number": ""
        }).to_string();
        // Unofficial consumer API. Do not imitate a vendor client or retry a POST.
        let api = Api::open()?;
        if cancel.load(Ordering::SeqCst) { return Err(Failure::Canceled); }
        let mut device = api.request("/v0a5641/reg", Some(&body), None)?;
        if cancel.load(Ordering::SeqCst) { return Err(Failure::Canceled); }
        if device["config"].is_null() {
            let id = device["id"].as_str().filter(|s| identifier(s)).ok_or(Incompatible)?;
            let token = device["token"].as_str().filter(|s| identifier(s)).ok_or(Incompatible)?;
            let details = api.request(&format!("/v0a5641/reg/{id}"), None, Some(token))?;
            if cancel.load(Ordering::SeqCst) { return Err(Failure::Canceled); }
            if details["id"] != id {
                return Err(Incompatible);
            }
            device = details;
        }
        profile(&device, &public, &secret)
    })
}

fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn endpoint(data: &Value) -> Result<String, Failure> {
    if let Some((host, port)) = data["host"].as_str().and_then(|h| h.rsplit_once(':'))
        && host.ends_with(".cloudflareclient.com")
        && crate::client_hello::valid_name(host.as_bytes())
        && matches!(port, "2408" | "51820")
    {
        return Ok(format!("{host}:{port}"));
    }
    let address = data["v4"].as_str().ok_or(Incompatible)?;
    let (ip, port) = match address.parse::<SocketAddrV4>() {
        Ok(addr) => (*addr.ip(), addr.port()),
        Err(_) => (address.parse::<Ipv4Addr>().map_err(|_| Incompatible)?, 0),
    };
    if !crate::client_hello::public(ip.into()) || crate::automatic::known_block_page(ip.into()) {
        return Err(Incompatible);
    }
    let port = match port {
        2408 | 51820 => port,
        _ if data["ports"].is_null() && port == 0 => 2408,
        _ => data["ports"].as_array().ok_or(Incompatible)?.iter()
            .filter_map(Value::as_u64).find(|p| matches!(p, 2408 | 51820)).ok_or(Incompatible)? as u16,
    };
    Ok(format!("{ip}:{port}"))
}

fn profile(device: &Value, public: &str, secret: &KeyBytes) -> Result<Sensitive<Vec<u8>>, Failure> {
    if (!device["key"].is_null() && device["key"] != public)
        || (!device["tunnel_type"].is_null() && device["tunnel_type"] != "wireguard")
        || device["enabled"] == false
    {
        return Err(Incompatible);
    }
    let config = &device["config"];
    let ip = config["interface"]["addresses"]["v4"].as_str().ok_or(Incompatible)?;
    let ip: Ipv4Addr = ip.strip_suffix("/32").unwrap_or(ip).parse().map_err(|_| Incompatible)?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() {
        return Err(Incompatible);
    }
    let peer = &config["peers"][0];
    let key = peer["public_key"].as_str().ok_or(Incompatible)?;
    KeyBytes::decode(key).map_err(|_| Incompatible)?;
    if key == public {
        return Err(Incompatible);
    }
    let remote = endpoint(&peer["endpoint"])?;
    // Only canonical fields enter the profile. The API token and account details
    // are not part of the local profile. Avoid reallocating after writing the key.
    let mut result = Sensitive(Vec::with_capacity(320 + remote.len()));
    result.0.extend_from_slice(b"[Interface]\nPrivateKey = ");
    let start = result.0.len();
    result.0.resize(start + 44, 0);
    STANDARD.encode_slice(secret.0.as_slice(), &mut result.0[start..]).map_err(|_| Incompatible)?;
    write!(result.0, "\nAddress = {ip}/32\nMTU = 1280\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {remote}\nPersistentKeepalive = 25\n")
        .map_err(|_| Incompatible)?;
    Ok(result)
}

struct Handle(*mut c_void);
impl Handle {
    fn new(raw: *mut c_void) -> Result<Self, Failure> {
        if raw.is_null() { Err(Network) } else { Ok(Self(raw)) }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { WinHttpCloseHandle(self.0); }
    }
}

struct Api {
    connection: Handle,
    _session: Handle,
    deadline: Instant,
}
impl Api {
    fn open() -> Result<Self, Failure> {
        let deadline = Instant::now() + Duration::from_secs(15);
        // Synchronous WinHTTP on the enrollment thread, with normal Windows trust.
        unsafe {
            let session = Handle::new(WinHttpOpen(w!("RouteLeap"), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0))?;
            if WinHttpSetTimeouts(session.0, 3000, 4000, 4000, 5000) == 0 {
                return Err(Network);
            }
            let connection = Handle::new(WinHttpConnect(session.0, w!("api.cloudflareclient.com"), 443, 0))?;
            Ok(Self { connection, _session: session, deadline })
        }
    }

    fn request(&self, path: &str, body: Option<&str>, token: Option<&str>) -> Result<Value, Failure> {
        if Instant::now() >= self.deadline { return Err(Network); }
        let verb = if body.is_some() { w!("POST") } else { w!("GET") };
        let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        let mut headers = String::from("Content-Type: application/json\r\nAccept: application/json\r\n");
        if let Some(token) = token {
            headers.push_str("Authorization: Bearer ");
            headers.push_str(token);
            headers.push_str("\r\n");
        }
        let headers: Vec<u16> = headers.encode_utf16().chain(Some(0)).collect();
        let body = body.unwrap_or_default().as_bytes();
        let length = body.len() as u32;
        let data = if body.is_empty() { null() } else { body.as_ptr().cast() };
        let disabled = WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS;
        let mut status = 0u32;
        let mut size = size_of::<u32>() as u32;
        let mut bytes = Sensitive(vec![0u8; 64 * 1024 + 1]);
        let mut used = 0;
        // All handles and backing buffers stay live through the synchronous calls.
        unsafe {
            let request = Handle::new(WinHttpOpenRequest(self.connection.0, verb, path.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE))?;
            if WinHttpSetOption(request.0, WINHTTP_OPTION_DISABLE_FEATURE, (&raw const disabled).cast(), size) == 0
                || WinHttpSendRequest(request.0, headers.as_ptr(), u32::MAX, data, length, length, 0) == 0
                || WinHttpReceiveResponse(request.0, null_mut()) == 0
                || WinHttpQueryHeaders(request.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null(), (&raw mut status).cast(), &mut size, null_mut()) == 0
            {
                return Err(Network);
            }
            if !matches!(status, 200 | 201) { return Err(Failure::Http(status)); }
            loop {
                if Instant::now() >= self.deadline { return Err(Network); }
                let buf = &mut bytes.0[used..];
                if buf.is_empty() { return Err(Incompatible); }
                let mut read = 0;
                if WinHttpReadData(request.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut read) == 0 {
                    return Err(Network);
                }
                if read == 0 { break; }
                used += read as usize;
            }
        }
        serde_json::from_slice(&bytes.0[..used]).map_err(|_| Incompatible)
    }
}
