# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit TLS/HTTP checks on a selected name. No cookies or redirects."""
import http.client
import ipaddress
import socket
import ssl
import time

from . import engine
from .filters import public_name, protected
from .network import DIRECT_MARK, TUNNEL_MARK, IFACE


def probe(host, addr, mark, deadline):
    try:
        ctx = ssl.create_default_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(max(.05, min(2, deadline - time.monotonic())))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            if mark == TUNNEL_MARK:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode() + b"\0")
            sock.connect((addr, 443))
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(("HEAD / HTTP/1.1\r\nHost: " + host +
                             "\r\nConnection: close\r\nUser-Agent: RouteLeap\r\n\r\n").encode("ascii"))
                # Read a bounded status line. Never store body or headers.
                buf = b""
                while b"\n" not in buf and len(buf) < 1024:
                    if time.monotonic() >= deadline:
                        return "timeout"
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
    ips = engine.addresses(host)
    if not ips or any(not ipaddress.IPv4Address(a).is_global or ipaddress.IPv4Address(a).is_multicast
                      or a in net.endpoints or a == net.profile.address for a in ips):
        return dict(direct="dns", tunnel="dns", proof=False)
    end = time.monotonic() + 12
    def path(mark):
        errors = []
        for ip in ips:
            if time.monotonic() >= end:
                return "timeout"
            if mark == TUNNEL_MARK and not any(ipaddress.IPv4Address(ip) in n for n in net.profile.allowed):
                return "profile"
            result = probe(host, ip, mark, end)
            if result != "ok":
                errors.append(result)
        if not errors:
            return "ok"
        return errors[0] if len(set(errors)) == 1 and len(errors) == len(ips) else "mixed"
    direct = "skipped" if tunnel_only else path(DIRECT_MARK)
    tunnel = path(TUNNEL_MARK)
    return dict(direct=direct, tunnel=tunnel,
                proof=direct in ("tls", "timeout", "no-return") and tunnel == "ok")
