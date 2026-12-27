# SPDX-License-Identifier: AGPL-3.0-only
"""Optional, user-confirmed WARP registration, mirroring the public Windows flow."""
import datetime
import http.client
import ipaddress
import json
import re
import ssl
import subprocess
import time

from .profile import parse_profile, _hostname, _key

TERMS = "https://www.cloudflare.com/application/terms/"
HOST = "api.cloudflareclient.com"
API = "/v0a5641/reg"


class RegistrationError(ValueError):
    """Public-safe failure classification. Never forward the provider's body."""
    def __init__(self, kind, status=None):
        super().__init__("WARP registration unavailable or response incompatible.")
        self.kind, self.status = kind, status


def _unique(entries):
    data = dict(entries)
    if len(data) != len(entries):
        raise ValueError()
    return data


def _request(path, deadline, payload=None, token=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError()
    conn = http.client.HTTPSConnection(HOST, timeout=min(6, remaining), context=ssl.create_default_context())
    try:
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "RouteLeap-Linux"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        conn.request("POST" if payload else "GET", path, json.dumps(payload) if payload else None, headers)
        response = conn.getresponse()
        if response.status not in (200, 201):
            if type(response.status) is int and 100 <= response.status <= 599:
                raise RegistrationError("http", response.status) from None
            raise ValueError()
        data = bytearray()
        # Avoid HTTPResponse.read(n) waiting for the entire body while a
        # slow peer resets the socket timeout. Check every received chunk.
        while len(data) <= 65536:
            if time.monotonic() >= deadline:
                raise TimeoutError()
            chunk = response.read1(65537 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        if time.monotonic() >= deadline:
            raise TimeoutError()
        if len(data) > 65536 or (response.length is not None and response.length != 0):
            raise ValueError()
        return json.loads(data, object_pairs_hook=_unique)
    finally:
        conn.close()


def _pair():
    def wg(command, data=b""):
        return subprocess.run(["/usr/bin/wg", command], input=data, timeout=4, check=True,
                              capture_output=True).stdout.strip()
    raw = wg("genkey")
    return raw.decode(), wg("pubkey", raw + b"\n").decode()


def _endpoint(endpoint):
    raw = endpoint.get("host")
    if isinstance(raw, str):
        host, _, port = raw.rpartition(":")
        if host.endswith(".cloudflareclient.com") and port in ("2408", "51820"):
            try:
                return _hostname(host) + ":" + port
            except ValueError:
                pass  # Try only the same peer's separately validated IPv4 value.
    address, sep, port = endpoint["v4"].partition(":")
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError()
    if sep and (not re.fullmatch("[0-9]{1,5}", port) or int(port) > 65535):
        raise ValueError()
    if port not in ("2408", "51820"):
        ports = endpoint.get("ports")
        if ports is None and not int(port or 0):
            port = "2408"
        elif isinstance(ports, list):
            port = next(str(x) for x in ports if type(x) is int and x in (2408, 51820))
        else:
            raise ValueError()
    return f"{ip}:{port}"


def register(*, accepted=False):
    if accepted is not True:
        raise ValueError("Review the provider terms before registering.")
    try:
        private, public = _pair()
        if _key(private) == _key(public):
            raise ValueError()
    except Exception:
        raise RegistrationError("local") from None
    try:
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        deadline = time.monotonic() + 15
        device = _request(API, deadline, {"key": public, "key_type": "curve25519",
            "tunnel_type": "wireguard", "model": "Linux PC", "locale": "en_US",
            "tos": stamp, "install_id": "", "serial_number": "", "fcm_token": ""})
        if device.get("config") is None:
            identifier, token = device["id"], device["token"]
            if not all(re.fullmatch("[a-zA-Z0-9-]{1,128}", x) for x in (identifier, token)):
                raise ValueError()
            device = _request(API + "/" + identifier, deadline, token=token)
            if device["id"] != identifier:
                raise ValueError()
        if (device.get("key") not in (None, public) or device.get("enabled", True) is not True
                or device.get("tunnel_type") not in (None, "wireguard")):
            raise ValueError()
        cfg = device["config"]
        address = ipaddress.IPv4Address(cfg["interface"]["addresses"]["v4"].removesuffix("/32"))
        if address.is_link_local:
            raise ValueError()
        peer = cfg["peers"][0]
        key = peer["public_key"]
        _key(key)
        if key in (public, private):
            raise ValueError()
        extra_address = extra_route = ""
        v6 = cfg["interface"]["addresses"].get("v6")
        if v6:
            from .ipv6 import public as public6
            if not isinstance(v6, str) or not public6(v6.removesuffix("/128")):
                raise ValueError()
            extra_address = f", {ipaddress.IPv6Address(v6.removesuffix('/128'))}/128"
            extra_route = ", ::/0"
        text = (f"[Interface]\nPrivateKey={private}\nAddress={address}/32{extra_address}\nMTU=1280\n"
                f"[Peer]\nPublicKey={key}\nAllowedIPs=0.0.0.0/0{extra_route}\n"
                f"Endpoint={_endpoint(peer['endpoint'])}\nPersistentKeepalive=25\n")
        parse_profile(text)
        return text
    except RegistrationError:
        raise
    except (OSError, http.client.HTTPException):
        raise RegistrationError("network") from None
    except Exception:
        raise RegistrationError("profile") from None
