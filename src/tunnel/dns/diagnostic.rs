// SPDX-License-Identifier: AGPL-3.0-only
//! A private question on the actual serving socket. No Windows resolver,
//! packet bridge, learned route, upstream server or Internet permission needed.
use super::{Listener, response};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};
#[cfg(feature = "desktop")]
use std::{
    hash::{BuildHasher, RandomState},
    sync::{Mutex, Weak},
};

const NAME: &[u8] = b"\x09routeleap\x07invalid\0";
const TIMEOUT: Duration = Duration::from_millis(400);

fn answer(query: &[u8]) -> Vec<u8> {
    response(query, NAME, 1, 0, &[(Ipv4Addr::LOCALHOST, 0)])
}

// Intercept every spelling, class and type for this exact reserved name,
// including TCP requests handed back to the UDP worker. Never fall through.
pub(super) fn handle(local: &UdpSocket, peer: SocketAddr, query: &[u8], wire: &[u8], kind: u16, class: u16) -> bool {
    if wire != NAME { return false; }
    if peer.ip().is_loopback() && class == 1 && kind == 1 {
        let _ = local.send_to(&answer(query), peer);
    }
    true
}

fn query() -> io::Result<[u8; 16 + NAME.len()]> {
    let mut query = [0; 16 + NAME.len()];
    query[..2].copy_from_slice(&crate::tunnel::session::random::<2>()?);
    query[2] = 1;
    query[5] = 1;
    query[12..12 + NAME.len()].copy_from_slice(NAME);
    query[12 + NAME.len()..].copy_from_slice(&[0, 1, 0, 1]);
    Ok(query)
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline.checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn exchange(owner: &UdpSocket, deadline: Instant) -> io::Result<bool> {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    client.connect(owner.local_addr()?)?;
    client.set_read_timeout(Some(remaining(deadline)?))?;
    let query = query()?;
    client.send(&query)?;
    let mut buf = [0; 512];
    let n = client.recv(&mut buf)?;
    Ok(buf[..n] == answer(&query))
}

fn exchange_tcp(owner: &TcpListener, deadline: Instant) -> io::Result<bool> {
    let mut stream = TcpStream::connect_timeout(&owner.local_addr()?, remaining(deadline)?)?;
    let query = query()?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    stream.write_all(&(query.len() as u16).to_be_bytes())?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    stream.write_all(&query)?;
    let mut length = [0; 2];
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    stream.read_exact(&mut length)?;
    let length = u16::from_be_bytes(length) as usize;
    let expected = answer(&query);
    if length != expected.len() { return Ok(false); }
    let mut packet = [0; 512];
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    stream.read_exact(&mut packet[..length])?;
    Ok(packet[..length] == expected)
}

struct Owner {
    udp: UdpSocket,
    tcp: TcpListener,
}

// Keep duplicates of both exclusive binds until rollback. Even if the serving
// thread dies, a diagnostic cannot be sent to a replacement DNS service.
pub(crate) struct Probe {
    owner: Arc<Owner>,
}

impl Probe {
    pub(crate) fn new(listener: &Listener) -> io::Result<Self> {
        let owner = Arc::new(Owner {
            udp: listener.udp.try_clone()?,
            tcp: listener.tcp.try_clone()?,
        });
        #[cfg(feature = "desktop")]
        {
            *ACTIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Active {
                owner: Arc::downgrade(&owner),
                keys: RandomState::new(),
                since: Instant::now(),
                records: Evidence::default(),
                first_answer: false,
            });
        }
        Ok(Self { owner })
    }

    pub(crate) fn ready(&self) -> io::Result<()> {
        let (udp, tcp) = pair(&self.owner);
        if udp? && tcp? {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }

    // No thread creation on the healthy idle path. Confirm an apparent
    // failure on both transports with the same budget used for admission.
    pub(crate) fn heartbeat(&self) -> io::Result<()> {
        if exchange(&self.owner.udp, Instant::now() + TIMEOUT / 2).unwrap_or(false)
            && exchange_tcp(&self.owner.tcp, Instant::now() + TIMEOUT / 2).unwrap_or(false)
        {
            return Ok(());
        }
        self.ready()
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn reset_evidence(&self) {
        let mut state = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = state.as_mut()
            && active.owner.ptr_eq(&Arc::downgrade(&self.owner))
        {
            active.since = Instant::now();
            active.records = Evidence::default();
        }
    }
}

// One absolute deadline. A stalled UDP receive cannot starve TCP, or vice versa.
fn pair(owner: &Owner) -> (io::Result<bool>, io::Result<bool>) {
    let deadline = Instant::now() + TIMEOUT;
    std::thread::scope(|scope| {
        let udp =
            std::thread::Builder::new().spawn_scoped(scope, || exchange(&owner.udp, deadline));
        let tcp = exchange_tcp(&owner.tcp, deadline);
        let udp = udp.and_then(|job| {
            job.join()
                .map_err(|_| io::Error::other("DNS probe stopped"))?
        });
        (udp, tcp)
    })
}

#[cfg(feature = "desktop")]
struct Active {
    owner: Weak<Owner>,
    keys: RandomState,
    since: Instant,
    records: Evidence,
    first_answer: bool,
}

#[cfg(feature = "desktop")]
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

#[cfg(feature = "desktop")]
impl Drop for Probe {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if active.as_ref().is_some_and(|state| state.owner.ptr_eq(&Arc::downgrade(&self.owner))) {
            *active = None;
        }
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn diagnostic_pair() -> (io::Result<Option<bool>>, io::Result<Option<bool>>) {
    let owner = || ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).as_ref()?.owner.upgrade();
    let Some(socket) = owner() else { return (Ok(None), Ok(None)) };
    let (udp, tcp) = pair(&socket);
    if owner().is_some_and(|current| Arc::ptr_eq(&current, &socket)) {
        (udp.map(Some), tcp.map(Some))
    } else {
        (Ok(None), Ok(None))
    }
}

// No name, record, address or stable identifier is kept. Failed requests
// for a single name (including retries) are not a resolver-wide failure.
#[cfg(feature = "desktop")]
#[derive(Clone, Copy, Default)]
pub(super) struct Failures {
    recent: [Option<(u64, Instant)>; 3],
    success: Option<Instant>,
}

#[cfg(feature = "desktop")]
fn fresh(at: Instant, start: Instant, now: Instant) -> bool {
    at >= start && at <= now && now.duration_since(at) < Duration::from_secs(6)
}

#[cfg(feature = "desktop")]
impl Failures {
    pub(super) fn count(&self, start: Instant, now: Instant) -> usize {
        self.recent
            .iter()
            .flatten()
            .filter(|(_, at)| fresh(*at, start, now))
            .count()
    }

    pub(super) fn failed(&mut self, key: u64, now: Instant) {
        let index = self
            .recent
            .iter()
            .position(|e| e.is_some_and(|(prior, _)| prior == key))
            .unwrap_or_else(|| {
                self.recent
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.map(|(_, at)| at))
                    .unwrap()
                    .0
            });
        self.recent[index] = Some((key, now));
    }
}

#[cfg(feature = "desktop")]
#[derive(Clone, Copy, Default)]
struct Evidence {
    // QTYPE (not server family) × physical UDP/TCP. No persistent names.
    paths: [[Failures; 2]; 2],
    via_v6: bool,
}

#[cfg(feature = "desktop")]
impl Evidence {
    fn outage(
        &self,
        start: Instant,
        now: Instant,
        decide: impl FnOnce(usize, bool, &dyn Fn(Instant) -> bool) -> bool,
    ) -> bool {
        let counts = self.paths.each_ref().map(|family| {
            family
                .iter()
                .map(|path| path.count(start, now))
                .max()
                .unwrap_or(0)
        });
        let Some(failed) = counts.iter().position(|&n| n >= 2) else {
            return false;
        };
        let other = 1 - failed;
        // Neither diagnostic answers nor a previous success on the failing
        // family may erase physical failures. Only a working other path vetoes.
        if counts[other] >= 2 {
            return true;
        }
        let recent = |at| fresh(at, start, now);
        if self.paths[other]
            .iter()
            .any(|p| p.success.is_some_and(recent))
        {
            return false;
        }
        decide(failed, counts[failed] == 3, &recent)
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn failures_since(
    start: Instant,
    decide: impl FnOnce(usize, bool, &dyn Fn(Instant) -> bool) -> bool,
) -> bool {
    // Do not hold the resolver mutex while reading external or UI state.
    let records = ACTIVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|a| a.records);
    records.is_some_and(|e| e.outage(start, Instant::now(), decide))
}

#[cfg(feature = "desktop")]
pub(crate) fn dns_v6_seen() -> bool {
    ACTIVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|s| s.records.via_v6)
}

#[cfg(feature = "desktop")]
pub(super) struct Observer(Weak<Owner>);

#[cfg(feature = "desktop")]
impl Observer {
    pub(super) fn for_socket(local: &UdpSocket) -> Self {
        let state = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        let owner = state.as_ref().and_then(|a| a.owner.upgrade()).filter(|o| {
            o.udp
                .local_addr()
                .is_ok_and(|addr| local.local_addr().ok() == Some(addr))
        });
        Self(owner.as_ref().map_or_else(Weak::new, Arc::downgrade))
    }

    // Only actual physical outcomes arrive here. An old serving loop must
    // not publish results into a new session even if the port was reused.
    pub(super) fn physical(
        &self,
        admitted: Instant,
        wire: &[u8],
        kind: u16,
        tcp: bool,
        success_v6: Option<bool>,
    ) {
        let mut state = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = state
            .as_mut()
            .filter(|a| a.owner.ptr_eq(&self.0) && admitted >= a.since)
        else {
            return;
        };
        let path = &mut active.records.paths[usize::from(kind == 28)][usize::from(tcp)];
        let now = Instant::now();
        if let Some(v6) = success_v6 {
            active.records.via_v6 |= v6;
            *path = Failures {
                success: Some(now),
                ..Default::default()
            };
        } else {
            path.failed(active.keys.hash_one(wire), now);
        }
    }
}

#[cfg(feature = "desktop")]
pub(super) fn delivered(packet: &[u8]) {
    if packet[2] & 2 != 0 || packet[3] & 15 != 0 || packet[6..8] == [0, 0] { return; }
    let first = {
        let mut state = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = state.as_mut() else { return };
        // First delivered answer is a timeline event, never evidence of
        // physical DNS health: it may be a cached or synthetic tunnel reply.
        !std::mem::replace(&mut active.first_answer, true)
    };
    if first {
        crate::tunnel::events::current(crate::tunnel::events::Event::DnsAnswer, 1);
    }
}
