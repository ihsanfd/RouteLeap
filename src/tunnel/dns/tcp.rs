// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    sync::atomic::{AtomicBool, AtomicU16, Ordering},
    thread,
    time::{Duration, Instant},
};

use super::{Listener, MAX_PACKET, WAIT};

const CLIENT_DEADLINE: Duration = Duration::from_secs(3);

pub(super) struct Halt<'a>(pub &'a AtomicBool);

impl Drop for Halt<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) fn with_listener(
    listener: Listener,
    stop: &AtomicBool,
    serve: impl FnOnce(UdpSocket, &AtomicU16) -> io::Result<()>,
) -> io::Result<()> {
    listener.tcp.set_nonblocking(true)?;
    let done = AtomicBool::new(false);
    let tcp_port = AtomicU16::new(0);
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let result = accept(listener.tcp, stop, &done, &tcp_port);
            if result.is_err() {
                stop.store(true, Ordering::Release);
            }
            result
        });
        let guard = Halt(&done);
        let result = serve(listener.udp, &tcp_port);
        drop(guard);
        let tcp_result = worker
            .join()
            .map_err(|_| io::Error::other("DNS TCP worker panicked"))?;
        result.and(tcp_result)
    })
}

fn stopped(stop: &AtomicBool, done: &AtomicBool, deadline: Instant) -> bool {
    stop.load(Ordering::Acquire) || done.load(Ordering::Acquire) || Instant::now() >= deadline
}

fn read_frame(
    stream: &mut TcpStream,
    data: &mut [u8],
    stop: &AtomicBool,
    done: &AtomicBool,
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < data.len() && !stopped(stop, done, deadline) {
        match stream.read(&mut data[offset..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => offset += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    if offset == data.len() {
        Ok(())
    } else {
        Err(io::ErrorKind::TimedOut.into())
    }
}

fn client(
    mut stream: TcpStream,
    stop: &AtomicBool,
    done: &AtomicBool,
    tcp_port: &AtomicU16,
) -> io::Result<()> {
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    // Bound the lifetime of even a persistent or slow client; no thread is spawned per query.
    let deadline = Instant::now() + CLIENT_DEADLINE;
    while !stopped(stop, done, deadline) {
        let mut length = [0; 2];
        read_frame(&mut stream, &mut length, stop, done, deadline)?;
        let len = u16::from_be_bytes(length) as usize;
        if !(12..=MAX_PACKET).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut packet = [0; MAX_PACKET];
        read_frame(&mut stream, &mut packet[..len], stop, done, deadline)?;
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect((Ipv4Addr::LOCALHOST, 53))?;
        socket.set_read_timeout(Some(WAIT))?;
        tcp_port.store(socket.local_addr()?.port(), Ordering::Release);
        socket.send(&packet[..len])?;
        let id = [packet[0], packet[1]];
        let size = loop {
            if stopped(stop, done, deadline) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match socket.recv(&mut packet) {
                Ok(n) if n >= 12 && packet[..2] == id && packet[2] & 0x80 != 0 => break n,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        };
        tcp_port.store(0, Ordering::Release);
        stream.write_all(&(size as u16).to_be_bytes())?;
        stream.write_all(&packet[..size])?;
    }
    Ok(())
}

fn accept(
    listener: TcpListener,
    stop: &AtomicBool,
    done: &AtomicBool,
    tcp_port: &AtomicU16,
) -> io::Result<()> {
    while !stop.load(Ordering::Acquire) && !done.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer)) if peer.ip().is_loopback() => {
                let _ = client(stream, stop, done, tcp_port);
                tcp_port.store(0, Ordering::Release);
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(WAIT),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
