# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded first verified connection. No DNS, HTTP or shared per-IP state."""
import errno
import selectors
import socket
import ssl

# A second handshake is useful only if the preferred address is slow.
WIDTH = 2
STAGGER = .120
CONNECT_DELAY = .070


def order(answers):
    """Keep resolver order except that the second slot can try the other family."""
    peers = list(dict.fromkeys(answers))
    if peers:
        for pos, ip in enumerate(peers[1:], 1):
            if (":" in ip) != (":" in peers[0]):
                peers.insert(1, peers.pop(pos))
                break
    return peers


def first(host, addresses, ctx, mark, end, cancel, clock):
    """Race public literals with SNI and normal certificate verification.

    The owning observation worker runs all sockets. No detached threads or
    pending I/O survive the return, even when an interface or policy changes.
    A local selector or mark failure raises rather than blaming the site.
    """
    peers = order(addresses)
    active = {}
    wake = 0
    with selectors.DefaultSelector() as selector:
        def finish(ip):
            sock, _, _ = active.pop(ip)
            selector.unregister(sock)
            sock.close()

        def start(ip, until):
            sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setblocking(False)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
                rc = sock.connect_ex((ip, 443))
                if rc not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
                    return False
                selector.register(sock, selectors.EVENT_WRITE, ip)
                active[ip] = sock, until, False
                return True
            finally:
                if ip not in active:
                    sock.close()

        def progress(ip):
            sock, until, wrapped = active[ip]
            if not wrapped:
                if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                    return False
                # wrap_socket takes ownership of the descriptor. Unregister
                # first, so a failed wrap cannot corrupt a reused fd slot.
                finish_raw = active.pop(ip)[0]
                selector.unregister(finish_raw)
                try:
                    sock = ctx.wrap_socket(finish_raw, server_hostname=host,
                                           do_handshake_on_connect=False)
                except OSError:
                    finish_raw.close()
                    return False
                try:
                    selector.register(sock, selectors.EVENT_READ, ip)
                except BaseException:
                    sock.close()
                    raise
                active[ip] = sock, until, True
            try:
                sock.do_handshake()
                return bool(sock.version())
            except ssl.SSLWantReadError:
                selector.modify(sock, selectors.EVENT_READ, ip)
            except ssl.SSLWantWriteError:
                selector.modify(sock, selectors.EVENT_WRITE, ip)
            except OSError:
                return False
            return None

        try:
            while (peers or active) and not cancel.is_set():
                now = clock()
                if now >= end:
                    break
                for ip, (_, until, _) in list(active.items()):
                    if until <= now:
                        finish(ip)
                        wake = now
                if peers and len(active) < WIDTH and (not active or now >= wake):
                    waves = (len(peers) + WIDTH - 1) // WIDTH
                    span = min(2.0, (end - now) / waves)
                    ip = peers.pop(0)
                    if not start(ip, now + span):
                        wake = now
                        continue
                    wake = now + min(span * .75, CONNECT_DELAY)
                    stagger = now + min(span * .875, STAGGER)
                if not active:
                    continue
                due = min(entry[1] for entry in active.values())
                if peers and len(active) < WIDTH:
                    due = min(due, wake)
                for key, _ in selector.select(max(0, min(.05, due - clock()))):
                    ip = key.data
                    until = active[ip][1]
                    result = progress(ip) if clock() < until and not cancel.is_set() else False
                    if result is True and clock() < until and not cancel.is_set():
                        return ip
                    if result is not None:
                        if ip in active:
                            finish(ip)
                        wake = 0
                if (len(active) == 1 and wake and clock() >= wake and
                        next(iter(active.values()))[2]):
                    # Give established TCP a longer TLS allowance.
                    wake = stagger
        finally:
            for sock, _, _ in active.values():
                sock.close()
    return None
