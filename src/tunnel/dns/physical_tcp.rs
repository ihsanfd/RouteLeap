// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    io,
    net::Ipv4Addr,
    os::windows::io::AsRawSocket,
    sync::atomic::{AtomicBool, Ordering},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::Networking::WinSock::{IPPROTO_IP, IP_UNICAST_IF, WSAGetLastError, setsockopt};

use super::MAX_PACKET;

pub(super) struct Job {
    pub server: (u32, Ipv4Addr),
    pub query: Vec<u8>,
    pub deadline: Instant,
    pub reply: SyncSender<io::Result<Vec<u8>>>,
}

pub(super) fn with_worker<T>(stop: &AtomicBool, run: impl FnOnce(&SyncSender<Job>) -> T) -> T {
    let (tx, rx) = mpsc::sync_channel(16);
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let worker = scope.spawn(|| worker(rx, stop, &done));
        let guard = super::tcp::Halt(&done);
        let result = run(&tx);
        drop(guard);
        drop(tx);
        let _ = worker.join();
        result
    })
}

fn worker(rx: Receiver<Job>, stop: &AtomicBool, done: &AtomicBool) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
    while !stop.load(Ordering::Acquire) && !done.load(Ordering::Acquire) {
        let job = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(job) => job,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let remaining = job.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { continue; }
        let result = runtime.block_on(async {
            tokio::time::timeout(remaining, exchange(job.server, &job.query)).await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        });
        let _ = job.reply.try_send(result);
    }
}

async fn exchange((index, ip): (u32, Ipv4Addr), query: &[u8]) -> io::Result<Vec<u8>> {
    if index == 0 { return Err(io::ErrorKind::InvalidInput.into()); }
    let socket = tokio::net::TcpSocket::new_v4()?;
    let index = index.to_be();
    if unsafe { setsockopt(socket.as_raw_socket() as _, IPPROTO_IP, IP_UNICAST_IF, (&index as *const u32).cast(), 4) } != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    socket.bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
    let mut stream = socket.connect((ip, 53).into()).await?;
    stream.write_all(&(query.len() as u16).to_be_bytes()).await?;
    stream.write_all(query).await?;
    let size = stream.read_u16().await? as usize;
    if !(12..=MAX_PACKET).contains(&size) { return Err(io::ErrorKind::InvalidData.into()); }
    let mut answer = vec![0; size];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}
