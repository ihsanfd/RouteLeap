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
            raise ValueError()
        data = response.read(65537)
        if len(data) > 65536 or time.monotonic() > deadline:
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
    host, _, port = endpoint.get("host", "").rpartition(":")
    if host.endswith(".cloudflareclient.com") and port in ("2408", "51820"):
        return _hostname(host) + ":" + port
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
        text = (f"[Interface]\nPrivateKey={private}\nAddress={address}/32\nMTU=1280\n"
                f"[Peer]\nPublicKey={key}\nAllowedIPs=0.0.0.0/0\n"
                f"Endpoint={_endpoint(peer['endpoint'])}\nPersistentKeepalive=25\n")
        parse_profile(text)
        return text
    except Exception:
        raise ValueError("WARP registration unavailable or response incompatible.") from None
