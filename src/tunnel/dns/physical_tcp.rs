// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    io,
    sync::Arc,
    sync::atomic::{AtomicBool, Ordering},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use super::{MAX_PACKET, physical::Server};

pub(super) struct Job {
    pub server: Server,
    pub query: Vec<u8>,
    pub deadline: Instant,
    pub started: Arc<AtomicBool>,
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
    runtime.block_on(async {
        let mut jobs = tokio::task::JoinSet::new();
        while !stop.load(Ordering::Acquire) && !done.load(Ordering::Acquire) {
            let job = if jobs.is_empty() {
                match rx.recv_timeout(super::WAIT) {
                    Ok(job) => job,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            } else if jobs.len() < 8
                && let Ok(job) = rx.try_recv()
            {
                job
            } else {
                let _ = tokio::time::timeout(Duration::from_millis(5), jobs.join_next()).await;
                continue;
            };
            if job.deadline <= Instant::now() {
                continue;
            }
            jobs.spawn(async move {
                let current = || {
                    if Instant::now() >= job.deadline {
                        return false;
                    }
                    job.started.store(true, Ordering::Release);
                    true
                };
                let result = tokio::time::timeout_at(
                    job.deadline.into(),
                    exchange(job.server, &job.query, current),
                )
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                let _ = job.reply.try_send(result);
            });
        }
        jobs.shutdown().await;
    });
}

pub(super) async fn exchange(
    server: Server,
    query: &[u8],
    current: impl Fn() -> bool,
) -> io::Result<Vec<u8>> {
    let socket = if server.endpoint.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    server.pin(&socket)?;
    socket.bind(server.bind_addr())?;
    if !current() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let mut stream = socket.connect(server.endpoint).await?;
    if !current() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await?;
    if !current() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    stream.write_all(query).await?;
    let size = stream.read_u16().await? as usize;
    if !(12..=MAX_PACKET).contains(&size) { return Err(io::ErrorKind::InvalidData.into()); }
    let mut answer = vec![0; size];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}
