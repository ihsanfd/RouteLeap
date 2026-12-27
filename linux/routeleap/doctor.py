# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit TLS/HTTP checks on a selected name. No cookies or redirects."""
import http.client
import socket
import ssl

from . import engine, race
from .filters import public_name, protected
from .network import DIRECT_MARK, TUNNEL_MARK, IFACE


def probe(host, addr, mark, deadline):
    def remaining():
        left = deadline - engine.lease_time()
        if left <= 0:
            raise TimeoutError()
        return min(2, left)

    ctx = engine._tls_context()
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if mark == TUNNEL_MARK:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode() + b"\0")
        try:
            sock.settimeout(remaining())
            sock.connect((addr, 443))
            sock.settimeout(remaining())
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.settimeout(remaining())
                tls.sendall(("HEAD / HTTP/1.1\r\nHost: " + host +
                             "\r\nConnection: close\r\nUser-Agent: RouteLeap\r\n\r\n").encode("ascii"))
                # Read a bounded status line. Never store body or headers.
                buf = b""
                while b"\n" not in buf and len(buf) < 1024:
                    tls.settimeout(remaining())
                    part = tls.recv(256)
                    if not part:
                        break
                    buf += part
                status = buf.split(b"\n", 1)[0].split()
                if len(status) < 2 or not status[0].startswith(b"HTTP/1.") or not status[1].isdigit():
                    return "no-http"
                code = int(status[1])
                if 200 <= code < 400:
                    return "ok"
                if code in (403, 429, 451):
                    return "denied"
                return "http-" + str(code) if 400 <= code < 600 else "no-http"
        except ssl.SSLError:
            return "tls"
        except (TimeoutError, socket.timeout):
            return "timeout"
        except (OSError, http.client.HTTPException):
            return "no-return"


def check(host, net, tunnel_only=False):
    if not public_name(host) or protected(host):
        raise ValueError("Choose an eligible public site.")
    end = engine.lease_time() + 12
    ips = race.order(engine.candidates(host, net.profile, net.endpoints))
    if not ips:
        return dict(direct="dns", tunnel="dns", proof=False)

    def path(mark, deadline):
        errors = []
        if mark == TUNNEL_MARK and not all(engine.allowed_target(ip, net.profile) for ip in ips):
            return "profile"
        for index, ip in enumerate(ips):
            now = engine.lease_time()
            if now >= deadline:
                return "mixed" if index else "timeout"
            # Leave a slice for each remaining address even under silence.
            until = now + (deadline - now) / (len(ips) - index)
            result = probe(host, ip, mark, until)
            if engine.lease_time() >= until:
                result = "timeout"
            if result != "ok":
                errors.append(result)
            elif mark == DIRECT_MARK:
                # One direct success is enough to veto a repair.
                return "ok"
        if not errors:
            return "ok"
        return errors[0] if len(set(errors)) == 1 and len(errors) == len(ips) else "mixed"

    now = engine.lease_time()
    if now >= end:
        return dict(direct="timeout", tunnel="timeout", proof=False)
    direct = "skipped" if tunnel_only else path(DIRECT_MARK, now + (end - now) / 2)
    tunnel = path(TUNNEL_MARK, end)
    return dict(direct=direct, tunnel=tunnel,
                proof=direct in ("tls", "timeout", "no-return") and tunnel == "ok")
