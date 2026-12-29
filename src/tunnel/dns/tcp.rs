// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    sync::{Arc, atomic::{AtomicBool, AtomicU16, Ordering}},
    thread,
    time::Duration,
};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, task::JoinSet, time::timeout};

use super::{Listener, MAX_PACKET, WAIT};

const CLIENT_DEADLINE: Duration = Duration::from_secs(3);
const CLIENTS: usize = 8;

pub(super) struct Halt<'a>(pub &'a AtomicBool);

impl Drop for Halt<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) fn with_listener(
    listener: Listener,
    stop: &AtomicBool,
    serve: impl FnOnce(UdpSocket, &[AtomicU16]) -> io::Result<()>,
) -> io::Result<()> {
    listener.tcp.set_nonblocking(true)?;
    let udp_addr = listener.udp.local_addr()?;
    let done = AtomicBool::new(false);
    let ports = Arc::new([const { AtomicU16::new(0) }; CLIENTS]);
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let result = accept(listener.tcp, stop, &done, &ports, udp_addr);
            if result.is_err() {
                stop.store(true, Ordering::Release);
            }
            result
        });
        let guard = Halt(&done);
        let result = serve(listener.udp, ports.as_slice());
        drop(guard);
        let tcp_result = worker
            .join()
            .map_err(|_| io::Error::other("DNS TCP worker panicked"))?;
        result.and(tcp_result)
    })
}

// Withdraw the enlarged response allowance before releasing the socket,
// including cancellation, malformed frames and per-client timeouts.
struct Port<'a>(&'a AtomicU16);
impl Drop for Port<'_> {
    fn drop(&mut self) { self.0.store(0, Ordering::Release); }
}

async fn client(
    mut stream: tokio::net::TcpStream,
    port: &AtomicU16,
    udp_addr: SocketAddr,
) -> io::Result<()> {
    let mut packet = [0; MAX_PACKET];
    loop {
        let len = usize::from(stream.read_u16().await?);
        if !(12..=MAX_PACKET).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        stream.read_exact(&mut packet[..len]).await?;
        let size = {
            let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            socket.connect(udp_addr).await?;
            let _lease = Port(port);
            port.store(socket.local_addr()?.port(), Ordering::Release);
            socket.send(&packet[..len]).await?;
            let id = [packet[0], packet[1]];
            loop {
                let n = socket.recv(&mut packet).await?;
                if n >= 12 && packet[..2] == id && packet[2] & 0x80 != 0 {
                    break n;
                }
            }
        };
        stream.write_u16(size as u16).await?;
        stream.write_all(&packet[..size]).await?;
    }
}

fn accept(
    listener: TcpListener,
    stop: &AtomicBool,
    done: &AtomicBool,
    ports: &Arc<[AtomicU16; CLIENTS]>,
    udp_addr: SocketAddr,
) -> io::Result<()> {
    // A client waiting for a length prefix or an upstream reply must not
    // serialize the readiness probe. All clients share one bounded worker.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let mut clients = JoinSet::<usize>::new();
        let mut busy = [false; CLIENTS];
        while !stop.load(Ordering::Acquire) && !done.load(Ordering::Acquire) {
            let accepted = timeout(WAIT, listener.accept()).await;
            while let Some(result) = clients.try_join_next() {
                busy[result.map_err(io::Error::other)?] = false;
            }
            let (stream, peer) = match accepted {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
                _ => continue,
            };
            if !peer.ip().is_loopback() { continue; }
            let Some(index) = busy.iter().position(|&used| !used) else { continue };
            busy[index] = true;
            let ports = Arc::clone(ports);
            clients.spawn(async move {
                let _ = timeout(CLIENT_DEADLINE, client(stream, &ports[index], udp_addr)).await;
                index
            });
        }
        clients.shutdown().await;
        Ok(())
    })
}
