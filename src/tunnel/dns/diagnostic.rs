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
                failures: Failures::default(),
                first_answer: false,
            });
        }
        Ok(Self { owner })
    }

    pub(crate) fn ready(&self) -> io::Result<()> {
        let deadline = Instant::now() + TIMEOUT;
        if exchange(&self.owner.udp, deadline)? && exchange_tcp(&self.owner.tcp, deadline)? {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }
}

#[cfg(feature = "desktop")]
struct Active {
    owner: Weak<Owner>,
    keys: RandomState,
    failures: Failures,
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
    let udp = exchange(&socket.udp, Instant::now() + TIMEOUT);
    if !owner().is_some_and(|current| Arc::ptr_eq(&current, &socket)) {
        return (Ok(None), Ok(None));
    }
    let tcp = exchange_tcp(&socket.tcp, Instant::now() + TIMEOUT);
    if owner().is_some_and(|current| Arc::ptr_eq(&current, &socket)) {
        (udp.map(Some), tcp.map(Some))
    } else {
        (Ok(None), Ok(None))
    }
}

// No name, record, address or stable identifier is kept. Failed requests
// for a single name (including retries) are not a resolver-wide failure.
#[cfg(feature = "desktop")]
#[derive(Default)]
pub(super) struct Failures {
    first: Option<(u64, Instant)>,
    several: bool,
}

#[cfg(feature = "desktop")]
impl Failures {
    pub(super) fn several_since(&self, start: Instant, now: Instant) -> bool {
        self.several && self.first.is_some_and(|(_, at)| {
            at >= start && now.duration_since(at) < Duration::from_secs(6)
        })
    }

    pub(super) fn failed(&mut self, key: u64, now: Instant) {
        match self.first {
            Some((prior, at)) if now.duration_since(at) < Duration::from_secs(6) => self.several |= key != prior,
            _ => { self.first = Some((key, now)); self.several = false; }
        }
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn failures_since(start: Instant) -> bool {
    ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|active| {
        active.failures.several_since(start, Instant::now())
    })
}

#[cfg(feature = "desktop")]
pub(super) fn failed(wire: &[u8]) {
    if let Some(active) = ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        active.failures.failed(active.keys.hash_one(wire), Instant::now());
    }
}

#[cfg(feature = "desktop")]
pub(super) fn delivered(packet: &[u8]) {
    if packet[2] & 2 != 0 || packet[3] & 15 != 0 || packet[6..8] == [0, 0] { return; }
    let first = {
        let mut state = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        let Some(active) = state.as_mut() else { return };
        active.failures = Failures::default();
        !std::mem::replace(&mut active.first_answer, true)
    };
    if first {
        crate::tunnel::events::current(crate::tunnel::events::Event::DnsAnswer, 1);
    }
}
