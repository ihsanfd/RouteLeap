# SPDX-License-Identifier: AGPL-3.0-only
"""One explicit public HTTPS check, on the user's current IPv4 route."""
import http.client
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit

TARGETS = {
    "discord": ("discord.com", "/api/v10/gateway", "application/json", 8192),
    "roblox": ("www.roblox.com", "/", "text/html", 512 * 1024),
}
CODES = ("ok", "dns", "timeout", "tls", "network", "content", "denied", "redirect", "http", "error")


class _HomePage(HTMLParser):
    """Look for both an actual title and an independent Roblox page marker."""
    def __init__(self):
        super().__init__()
        self.title = ""
        self.reading = self.marker = False

    def handle_starttag(self, tag, attrs):
        items = dict(attrs)
        if tag == "title":
            self.reading = True
        elif tag == "meta" and items.get("property") == "og:site_name":
            self.marker |= (items.get("content") or "").lower() == "roblox"
        elif tag in ("link", "script"):
            value = items.get("href" if tag == "link" else "src") or ""
            url = urlsplit(value)
            if url.scheme in ("", "https") and url.hostname and url.username is None:
                self.marker |= (url.hostname == "www.roblox.com" or
                                url.hostname.endswith((".rbxcdn.com", ".roblox.com")))

    def handle_endtag(self, tag):
        if tag == "title":
            self.reading = False

    def handle_data(self, data):
        if self.reading:
            self.title += data[:256]


def _matches(key, data):
    try:
        if key == "discord":
            # Compare the URL as data. Never follow it or create a WebSocket.
            obj = json.loads(data.decode("utf-8"), object_pairs_hook=lambda items: items)
            return (len(obj) == 1 and isinstance(obj[0], tuple) and obj[0][0] == "url"
                    and obj[0][1] in ("wss://gateway.discord.gg", "wss://gateway.discord.gg/"))
        if key == "roblox":
            doc = _HomePage()
            doc.feed(data.decode("utf-8"))
            doc.close()
            return bool(doc.marker and re.match(r"(?i)^roblox(?:$|[\s:|–-])", doc.title.strip()))
    except (ValueError, TypeError, RecursionError, AssertionError):
        return False
    return False


def _check_response(key, response):
    _, _, mime, limit = TARGETS[key]
    if response.status in (401, 403, 429, 451):
        return "denied"
    if 300 <= response.status < 400:
        return "redirect"
    if response.status != 200:
        return "http"
    if (response.getheader("Content-Type", "").lower().split(";", 1)[0].strip() != mime
            or response.getheader("Content-Encoding", "identity").lower() != "identity"
            or (response.length is not None and response.length > limit)):
        return "content"
    data = response.read(limit + 1)
    if len(data) > limit or response.length not in (0, None):
        return "content"
    return "ok" if _matches(key, data) else "content"


def check(key):
    """Never accept a URL, a profile, cookies or credentials from the caller."""
    if key not in TARGETS:
        raise ValueError("Unknown service")
    host, path, mime, _ = TARGETS[key]
    end = time.monotonic() + 11
    try:
        # Resolve once and dial that same public address. Never re-resolve on
        # connect or forward the request to proxy settings from the environment.
        answers = socket.getaddrinfo(host + ".", 443, socket.AF_INET, socket.SOCK_STREAM)
        addresses = [ipaddress.IPv4Address(row[4][0]) for row in answers]
        if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in addresses):
            return "dns"
        context = ssl.create_default_context()
        peers = list(dict.fromkeys(map(str, addresses)))[:4]
        # Try alternate TCP/TLS handshakes only. After sendall starts, never
        # repeat the single GET the user approved, even on an incomplete reply.
        for index, addr in enumerate(peers):
            now = time.monotonic()
            if now >= end:
                return "timeout"
            until = now + (end - now) / (len(peers) - index)
            sent = False
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                    raw.settimeout(min(5, until - now))
                    raw.connect((addr, 443))
                    left = until - time.monotonic()
                    if left <= 0:
                        raise TimeoutError()
                    raw.settimeout(min(5, left))
                    with context.wrap_socket(raw, server_hostname=host) as tls:
                        if time.monotonic() >= until:
                            raise TimeoutError()
                        tls.settimeout(max(.001, min(5, end - time.monotonic())))
                        sent = True
                        tls.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {mime}\r\n"
                                     "Accept-Encoding: identity\r\nUser-Agent: RouteLeap\r\n"
                                     "Connection: close\r\n\r\n").encode("ascii"))
                        with http.client.HTTPResponse(tls) as response:
                            response.begin()
                            result = _check_response(key, response)
                            return result if time.monotonic() < end else "timeout"
            except OSError:
                if sent or index + 1 == len(peers):
                    raise
    except socket.gaierror:
        return "dns"
    except ssl.SSLError:
        return "tls"
    except TimeoutError:
        return "timeout"
    except (OSError, http.client.HTTPException):
        return "network"
    except (ValueError, TypeError, OverflowError):
        return "content"


def main(argv):
    if (len(argv) != 2 or argv[0] != "--public-get" or argv[1] not in TARGETS
            or not os.getuid() or os.getuid() != os.geteuid()):
        return 2
    # A dedicated unprivileged child bounds DNS, TLS and response time together.
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8")
    signal.alarm(12)
    try:
        result = check(argv[1])
    except Exception:
        result = "error"
    finally:
        signal.alarm(0)
    print(result)
    return 0 if result == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
