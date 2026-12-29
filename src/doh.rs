// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, BufRead};
use std::net::IpAddr;
#[cfg(all(windows, feature = "dev-live"))]
use std::time::{Duration, Instant};

const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_ANSWERS: usize = 64;
const MAX_ADDRESSES: usize = 16;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid resolver response")
}

// DoH JSON presents absolute DNS names with a final dot.
fn dns_name(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    crate::host::canonical(name)
}

pub(crate) struct Answer {
    pub(crate) addresses: Vec<IpAddr>,
    ttl: u32,
}

fn parse_answer(body: &[u8], name: &str, query_type: u16) -> io::Result<Answer> {
    let root: serde_json::Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    let status = root.get("Status").and_then(|v| v.as_u64());
    if !matches!(status, Some(0 | 3))
        || root.get("TC").and_then(|v| v.as_bool()) == Some(true)
    {
        return Err(invalid());
    }
    let questions = root
        .get("Question")
        .and_then(|v| v.as_array())
        .ok_or_else(invalid)?;
    if questions.len() != 1
        || questions[0]
            .get("name")
            .and_then(|v| v.as_str())
            .and_then(dns_name)
            .as_deref()
            != Some(name)
        || questions[0].get("type").and_then(|v| v.as_u64()) != Some(query_type as u64)
    {
        return Err(invalid());
    }
    if status == Some(3) {
        return Err(io::Error::new(io::ErrorKind::NotFound, "resolver name not found"));
    }
    let empty = Vec::new();
    let answers = match root.get("Answer") {
        None => &empty,
        Some(value) => value.as_array().ok_or_else(invalid)?,
    };
    if answers.len() > MAX_ANSWERS {
        return Err(invalid());
    }

    let mut current = name.to_owned();
    let mut visited = vec![current.clone()];
    let mut ttl = 60;
    loop {
        let mut target: Option<String> = None;
        let mut addresses = Vec::new();
        for answer in answers {
            let owner = answer
                .get("name")
                .and_then(|v| v.as_str())
                .and_then(dns_name)
                .ok_or_else(invalid)?;
            if owner != current {
                continue;
            }
            let kind = answer
                .get("type")
                .and_then(|v| v.as_u64())
                .ok_or_else(invalid)?;
            if kind == 5 || kind == u64::from(query_type) {
                let seconds = answer.get("TTL").and_then(|v| v.as_u64()).ok_or_else(invalid)?;
                ttl = ttl.min(seconds.min(60) as u32);
            }
            if kind == 5 {
                let next = answer
                    .get("data")
                    .and_then(|v| v.as_str())
                    .and_then(dns_name)
                    .ok_or_else(invalid)?;
                if target.is_some() {
                    return Err(invalid());
                }
                target = Some(next);
            } else if kind == query_type as u64 {
                let address: IpAddr = answer
                    .get("data")
                    .and_then(|v| v.as_str())
                    .ok_or_else(invalid)?
                    .parse()
                    .map_err(|_| invalid())?;
                if !matches!(
                    (query_type, address),
                    (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))
                ) || !crate::client_hello::public(address)
                {
                    return Err(invalid());
                }
                if !addresses.contains(&address) {
                    addresses.push(address);
                    if addresses.len() > MAX_ADDRESSES {
                        return Err(invalid());
                    }
                }
            }
        }
        match target {
            None => return Ok(Answer { addresses, ttl }),
            Some(next) => {
                if !addresses.is_empty() || visited.contains(&next) || visited.len() >= MAX_ANSWERS
                {
                    return Err(invalid());
                }
                visited.push(next.clone());
                current = next;
            }
        }
    }
}

fn line<R: BufRead>(reader: &mut R, budget: &mut usize) -> io::Result<Vec<u8>> {
    let mut result = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Err(invalid());
        }
        let count = available
            .iter()
            .position(|&b| b == b'\n')
            .map_or(available.len(), |i| i + 1);
        if count > *budget {
            return Err(invalid());
        }
        result.extend_from_slice(&available[..count]);
        let done = available[count - 1] == b'\n';
        reader.consume(count);
        *budget -= count;
        if done {
            if !result.ends_with(b"\r\n") {
                return Err(invalid());
            }
            result.truncate(result.len() - 2);
            return Ok(result);
        }
    }
}

fn http_body<R: BufRead>(reader: &mut R, content_type: &str) -> io::Result<Vec<u8>> {
    let mut budget = MAX_HEADERS;
    let status = line(reader, &mut budget)?;
    let status = std::str::from_utf8(&status).map_err(|_| invalid())?;
    if !(status.starts_with("HTTP/1.1 200 ")
        || status == "HTTP/1.1 200"
        || status.starts_with("HTTP/1.0 200 ")
        || status == "HTTP/1.0 200")
    {
        return Err(invalid());
    }
    let mut length = None;
    let mut chunked = false;
    let mut json = false;
    loop {
        let header = line(reader, &mut budget)?;
        if header.is_empty() {
            break;
        }
        let header = std::str::from_utf8(&header).map_err(|_| invalid())?;
        let (key, value) = header.split_once(':').ok_or_else(invalid)?;
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(invalid());
        }
        let value = value.trim();
        if key.eq_ignore_ascii_case("content-type") {
            let media = value.split(';').next().unwrap_or_default().trim();
            if json || !(media.eq_ignore_ascii_case(content_type)
                || (content_type == "application/dns-json" && media.eq_ignore_ascii_case("application/json"))) {
                return Err(invalid());
            }
            json = true;
        } else if key.eq_ignore_ascii_case("content-length") {
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let n: usize = value.parse().map_err(|_| invalid())?;
            if n > MAX_BODY {
                return Err(invalid());
            }
            length = Some(n);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(invalid());
            }
            chunked = true;
        } else if key.eq_ignore_ascii_case("content-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err(invalid());
        }
    }
    if !json || (chunked && length.is_some()) {
        return Err(invalid());
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let chunk_line = line(reader, &mut budget)?;
            let size = chunk_line
                .split(|&b| b == b';')
                .next()
                .ok_or_else(invalid)?;
            if size.is_empty() || !size.iter().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let size = usize::from_str_radix(std::str::from_utf8(size).map_err(|_| invalid())?, 16)
                .map_err(|_| invalid())?;
            if size > MAX_BODY - body.len() {
                return Err(invalid());
            }
            if size == 0 {
                loop {
                    let trailer = line(reader, &mut budget)?;
                    if trailer.is_empty() {
                        return Ok(body);
                    }
                    if !trailer.contains(&b':') {
                        return Err(invalid());
                    }
                }
            }
            let old = body.len();
            body.resize(old + size, 0);
            reader.read_exact(&mut body[old..])?;
            let mut end = [0; 2];
            reader.read_exact(&mut end)?;
            if end != *b"\r\n" {
                return Err(invalid());
            }
        }
    } else {
        let length = length.ok_or_else(invalid)?;
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
        Ok(body)
    }
}

#[cfg(all(windows, feature = "dev-live"))]
mod transport {
    use super::*;
    use std::io::{BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::{LazyLock, Mutex};

    type TlsStream = native_tls::TlsStream<DeadlineStream>;

    #[derive(Default)]
    struct Breaker {
        failures: u32,
        retry_at: Option<Instant>,
        probing: bool,
        revision: u64,
    }

    impl Breaker {
        fn enter(&mut self, now: Instant) -> bool {
            match self.retry_at {
                None => true,
                Some(until) if now >= until && !self.probing => {
                    self.probing = true;
                    true
                }
                Some(_) => false,
            }
        }

        fn success(&mut self) {
            let revision = self.revision.wrapping_add(1);
            *self = Self { revision, ..Self::default() };
        }

        fn failure(&mut self, now: Instant) {
            self.revision = self.revision.wrapping_add(1);
            self.failures = self.failures.saturating_add(1);
            let seconds = 1u64 << self.failures.saturating_sub(1).min(6);
            self.retry_at = Some(now + Duration::from_secs(seconds));
            self.probing = false;
        }
    }

    struct Warm {
        ip: IpAddr,
        stream: TlsStream,
        created: Instant,
    }

    #[derive(Default)]
    struct State {
        breakers: [Breaker; 3], // primary, independent fallback, optional custom URL
        warm: Option<Warm>,
        warming: bool,
        generation: u64,
    }

    fn state() -> &'static Mutex<State> {
        static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));
        &STATE
    }

    fn primary_addresses() -> io::Result<Vec<IpAddr>> {
        let [primary, alternate] = crate::automatic::DOH_V4;
        let override_ip = std::env::var("ROUTELEAP_DOH_PRIMARY_IP").ok()
            .map(|value| value.parse::<std::net::Ipv4Addr>().ok()
                .filter(|ip| crate::client_hello::public((*ip).into()))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid resolver address")))
            .transpose()?;
        Ok(match override_ip {
            Some(ip) => vec![ip.into()],
            None => vec![primary.into(), alternate.into()],
        })
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn prewarm() {
        {
            let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
            state.breakers = Default::default();
            state.warm = None;
            state.generation = state.generation.wrapping_add(1);
            if state.warming {
                return;
            }
            state.warming = true;
        }
        let spawn = std::thread::Builder::new().name("resolver-warm".into()).spawn(|| loop {
            let generation = state().lock().unwrap_or_else(|e| e.into_inner()).generation;
            let deadline = Instant::now() + Duration::from_millis(1100);
            let warm = primary_addresses().ok().and_then(|addresses| {
                addresses.into_iter().find_map(|ip| {
                    connect("cloudflare-dns.com", ip, deadline_slice(deadline, 550)).ok()
                        .map(|stream| Warm { ip, stream, created: Instant::now() })
                })
            });
            let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
            if generation != state.generation {
                // A newer network arrived while TLS was negotiating.
                continue;
            }
            state.warming = false;
            state.warm = warm;
            break;
        });
        if spawn.is_err() {
            state().lock().unwrap_or_else(|e| e.into_inner()).warming = false;
        }
    }

    struct DeadlineStream {
        stream: TcpStream,
        deadline: Instant,
    }
    impl DeadlineStream {
        fn remaining(&self) -> io::Result<Duration> {
            let left = self
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "resolver deadline exceeded")
                })?;
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "resolver deadline exceeded",
                ));
            }
            Ok(left.min(Duration::from_secs(3)))
        }
    }
    impl Read for DeadlineStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.stream.set_read_timeout(Some(self.remaining()?))?;
            self.stream.read(buf)
        }
    }
    impl Write for DeadlineStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stream.set_write_timeout(Some(self.remaining()?))?;
            self.stream.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    fn deadline_slice(deadline: Instant, millis: u64) -> Instant {
        deadline.min(Instant::now() + Duration::from_millis(millis))
    }

    fn connect(host: &str, ip: IpAddr, deadline: Instant) -> io::Result<native_tls::TlsStream<DeadlineStream>> {
        let remaining = deadline.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero()).ok_or(io::ErrorKind::TimedOut)?;
        let stream = TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), remaining)?;
        let connector = native_tls::TlsConnector::new()
            .map_err(|_| io::Error::other("resolver TLS setup failed"))?;
        connector.connect(host, DeadlineStream { stream, deadline })
            .map_err(|_| io::Error::other("resolver TLS handshake failed"))
    }

    fn json_query(name: &str, host: &str, path: &str, mut stream: TlsStream, deadline: Instant) -> io::Result<Answer> {
        stream.get_mut().deadline = deadline;
        write!(stream, "GET {path}?name={name}&type=1 HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")?;
        let body = http_body(&mut BufReader::new(stream), "application/dns-json")?;
        let answer = parse_answer(&body, name, 1)?;
        if answer.addresses.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "resolver returned no public addresses"));
        }
        Ok(answer)
    }

    // Recovery shares the caller's short deadline with an independent provider.
    // Ordinary five-second lookups retain their existing scheduling.
    fn recovery_cutoff(now: Instant, deadline: Instant) -> Instant {
        let left = deadline.saturating_duration_since(now);
        let reserve = Duration::from_millis(350).min(left);
        deadline.checked_sub(reserve).unwrap_or(now)
    }

    fn primary_attempts(
        addresses: &[IpAddr],
        warm: Option<IpAddr>,
        deadline: Instant,
        mut now: impl FnMut() -> Instant,
        mut attempt: impl FnMut(IpAddr, bool, Instant) -> io::Result<Answer>,
    ) -> io::Result<Answer> {
        let mut result = Err(io::Error::other("primary resolver failed"));
        for &ip in addresses {
            let current = now();
            if current >= deadline { break; }
            let attempt_deadline = deadline.min(current + Duration::from_millis(550));
            if warm == Some(ip) {
                result = attempt(ip, true, attempt_deadline);
                if result.is_ok() || result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                    break;
                }
            }
            if now() >= attempt_deadline { continue; }
            result = attempt(ip, false, attempt_deadline);
            if result.is_ok() || result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
                break;
            }
        }
        result
    }

    fn public_query(name: &str, deadline: Instant, recovery: bool) -> io::Result<Answer> {
        let started = Instant::now();
        let addresses = primary_addresses()?;
        let mut first_event = None;
        for provider in 0..2 {
            let cutoff = if recovery && provider == 0 {
                recovery_cutoff(Instant::now(), deadline)
            } else {
                deadline
            };
            if provider == 0 && Instant::now() >= cutoff {
                continue;
            }
            let (allowed, generation, revision, warm) = {
                let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
                let allowed = state.breakers[provider].enter(Instant::now());
                let generation = state.generation;
                let revision = state.breakers[provider].revision;
                let warm = if provider == 0 && allowed { state.warm.take() } else { None };
                (allowed, generation, revision, warm)
            };
            if !allowed {
                first_event.get_or_insert("skip");
                continue;
            }
            let result = if provider == 0 {
                let mut warm = warm.filter(|w| w.created.elapsed() < Duration::from_secs(20) && addresses.contains(&w.ip));
                let warm_ip = warm.as_ref().map(|w| w.ip);
                primary_attempts(&addresses, warm_ip, cutoff, Instant::now, |ip, is_warm, attempt_deadline| {
                    if is_warm {
                        json_query(name, "cloudflare-dns.com", "/dns-query", warm.take().unwrap().stream, attempt_deadline)
                    } else {
                        connect("cloudflare-dns.com", ip, attempt_deadline)
                            .and_then(|stream| json_query(name, "cloudflare-dns.com", "/dns-query", stream, attempt_deadline))
                    }
                })
            } else {
                connect("dns.google", std::net::Ipv4Addr::new(8, 8, 8, 8).into(), deadline)
                    .and_then(|stream| json_query(name, "dns.google", "/resolve", stream, deadline))
            };
            let healthy = result.is_ok() || result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
            {
                let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
                if state.generation == generation && state.breakers[provider].revision == revision {
                    if healthy {
                        state.breakers[provider].success();
                    } else if recovery && provider == 0 && Instant::now() >= cutoff {
                        // A shortened recovery slice is not evidence that the
                        // provider would fail with its ordinary budget.
                        state.breakers[provider].probing = false;
                    } else {
                        state.breakers[provider].failure(Instant::now());
                    }
                }
            }
            if provider == 1 || !healthy {
                let event = first_event.get_or_insert(if provider == 1 { "backup" } else { "failure" });
                println!("doh_event={} backup={} elapsed_ms={}", event, provider == 1, started.elapsed().as_millis());
            }
            if healthy {
                return result;
            }
        }
        if let Some(event) = first_event {
            println!("doh_event={} backup=false elapsed_ms={}", event, started.elapsed().as_millis());
        }
        Err(io::Error::other("all public resolvers failed"))
    }

    // Custom endpoints are HTTPS on port 443. The authority cannot contain
    // credentials or an explicit port; the request target cannot inject headers.
    fn endpoint(url: &str) -> io::Result<(&str, &str)> {
        let rest = url.strip_prefix("https://").ok_or(io::ErrorKind::InvalidInput)?;
        let (host, path) = rest.split_once('/').ok_or(io::ErrorKind::InvalidInput)?;
        if crate::host::canonical(host).as_deref() != Some(host)
            || !path.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid resolver endpoint"));
        }
        Ok((host, &rest[host.len()..]))
    }

    fn custom_query(name: &str, host: &str, path: &str, deadline: Instant, recovery: bool) -> io::Result<Answer> {
        // Bootstrap only through the fixed-address public resolvers: never ask
        // the system resolver, which might already be routed through us.
        let bootstrap = public_query(host, deadline_slice(deadline, 1300), recovery)?;
        let mut wire = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(&[0, 0, 1, 0, 1]);
        for ip in bootstrap.addresses {
            let result = (|| {
                let mut stream = connect(host, ip, deadline_slice(deadline, 900))?;
                write!(stream, "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", wire.len())?;
                stream.write_all(&wire)?;
                let body = http_body(&mut BufReader::new(stream), "application/dns-message")?;
                let (addresses, ttl) = crate::tunnel::doh_ipv4(&body, &wire).ok_or_else(invalid)?;
                if addresses.len() > MAX_ADDRESSES {
                    return Err(invalid());
                }
                Ok(Answer { addresses, ttl })
            })();
            if result.is_ok() {
                return result;
            }
        }
        Err(io::Error::other("custom resolver failed"))
    }

    fn resolve(name: &str, deadline: Instant, recovery: bool) -> io::Result<Answer> {
        if crate::host::canonical(name).as_deref() != Some(name) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid resolver hostname"));
        }
        if let Some(url) = std::env::var_os("ROUTELEAP_DOH_URL") {
            let url = url.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid resolver endpoint"))?;
            let (host, path) = endpoint(url)?;
            let (allowed, generation, revision) = {
                let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
                (state.breakers[2].enter(Instant::now()), state.generation, state.breakers[2].revision)
            };
            if allowed {
                let custom_deadline = if recovery { recovery_cutoff(Instant::now(), deadline) } else { deadline };
                let result = custom_query(name, host, path, deadline_slice(custom_deadline, 2400), recovery);
                let mut state = state().lock().unwrap_or_else(|e| e.into_inner());
                if generation == state.generation && revision == state.breakers[2].revision {
                    if result.is_ok() {
                        state.breakers[2].success();
                    } else {
                        state.breakers[2].failure(Instant::now());
                    }
                }
                if result.is_ok() {
                    return result;
                }
            }
        }
        public_query(name, deadline, recovery)
    }

    pub(crate) fn lookup_v4(name: &str) -> io::Result<Answer> {
        resolve(name, Instant::now() + Duration::from_secs(5), false)
    }

    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn fallback(name: &str, deadline: Instant) -> io::Result<Vec<(std::net::Ipv4Addr, u32)>> {
        let answer = resolve(name, deadline, true)?;
        Ok(answer.addresses.into_iter().filter_map(|ip| match ip {
            IpAddr::V4(ip) if !crate::automatic::known_block_page(ip.into()) => Some((ip, answer.ttl)),
            _ => None,
        }).collect())
    }

}
#[cfg(all(windows, feature = "dev-live"))]
pub(crate) use transport::lookup_v4;
#[cfg(all(windows, feature = "dev-live"))]
#[cfg_attr(test, allow(unused_imports))]
pub(crate) use transport::fallback;
#[cfg(all(windows, feature = "dev-live"))]
#[cfg_attr(test, allow(unused_imports))]
pub(crate) use transport::prewarm;
