# SPDX-License-Identifier: AGPL-3.0-only
"""Strict, single-peer WireGuard client profile import.

One IPv4 source is required. A usable IPv6 source also needs ::/0 and
an MTU of at least 1280. Profile DNS settings are parsed and ignored.
Never give the input file to wg-quick. Only config() output goes to wg setconf.
"""
import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass

MAX_PROFILE_BYTES = 65536
_FIELDS = {
    "interface": {"address", "privatekey", "mtu", "dns"},
    "peer": {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"},
}
_LIST_FIELDS = {"address", "dns", "allowedips"}
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _fields(text: str) -> dict[str, list[str]]:
    if not isinstance(text, str) or len(text) > MAX_PROFILE_BYTES:
        raise ValueError("Invalid profile size")
    try:
        if len(text.encode("utf-8")) > MAX_PROFILE_BYTES:
            raise ValueError("Invalid profile size")
    except UnicodeEncodeError:
        raise ValueError("Invalid profile text") from None
    text = text.removeprefix("\ufeff").replace("\r\n", "\n")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]", text):
        raise ValueError("Invalid profile control character")
    fields: dict[str, list[str]] = {}
    section = ""
    for line in text.split("\n"):
        line = line.partition("#")[0].strip(" \t")
        if not line or line.startswith(";"):
            continue
        if not line.isascii():
            raise ValueError("Use ASCII or punycode in profile settings")
        if line.lower() == "[interface]" and section == "":
            section = "interface"
            continue
        if line.lower() == "[peer]" and section == "interface":
            section = "peer"
            continue
        if not section or line.startswith("["):
            raise ValueError("Expected one Interface followed by one Peer")
        name, sep, value = line.partition("=")
        name = name.strip().lower()
        value = value.strip()
        if not sep or not value or name not in _FIELDS[section]:
            raise ValueError("Malformed or unsupported WireGuard setting")
        if name in _LIST_FIELDS:
            values = fields.setdefault(name, [])
            entries = [item.strip() for item in value.split(",")]
            if not all(entries) or len(values) + len(entries) > 256:
                raise ValueError("Invalid address or prefix list")
            values.extend(entries)
        elif name in fields:
            raise ValueError("Duplicate WireGuard setting")
        else:
            fields[name] = [value]
    required = {"address", "privatekey", "publickey", "endpoint", "allowedips"}
    if not required.issubset(fields):
        raise ValueError("Incomplete WireGuard client profile")
    return fields


def _key(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Invalid WireGuard key") from None
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode() != value:
        raise ValueError("Invalid WireGuard key")
    return decoded


def _number(text: str, low: int, high: int) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", text) or not low <= int(text) <= high:
        raise ValueError("WireGuard parameter out of range")
    return int(text)


def _unicast(address: ipaddress.IPv4Address) -> str:
    if address.is_multicast or address.is_reserved or address.is_loopback or address.packed[0] == 0:
        raise ValueError("Expected a unicast IPv4 address")
    return str(address)


def _hostname(name: str) -> str:
    normalized = name.lower().removesuffix(".")
    labels = normalized.split(".")
    if not 1 <= len(normalized) <= 253 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("Invalid WireGuard hostname")
    # Reject ambiguous numeric host syntax including legacy inet_aton forms.
    if not labels[-1][0].isalpha():
        raise ValueError("Invalid WireGuard hostname")
    return name.lower()


def _endpoint(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not host or ":" in host:
        raise ValueError("Endpoint must be IPv4 or hostname with a port")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        host = _hostname(host)
    else:
        host = _unicast(ip)
    return host, _number(port, 1, 65535)


@dataclass(frozen=True, slots=True, repr=False)
class Profile:
    address: str
    mtu: int
    endpoint_host: str
    endpoint_port: int
    allowed: tuple[ipaddress.IPv4Network, ...]
    _private: bytes
    _public: bytes
    _shared: bytes | None
    _keepalive: int
    address6: str | None = None

    def config(self, endpoint_ipv4: str) -> str:
        """Produce a secret-bearing string for wg's configuration pipe only."""
        if not isinstance(endpoint_ipv4, str):
            raise ValueError("Invalid resolved endpoint")
        try:
            endpoint = _unicast(ipaddress.IPv4Address(endpoint_ipv4))
        except ValueError:
            raise ValueError("Invalid resolved endpoint") from None
        # _hostname rejects numeric final labels, so only a literal can end in one.
        if self.endpoint_host.rsplit(".", 1)[-1].isdigit() and endpoint != self.endpoint_host:
            raise ValueError("Endpoint does not match the profile")
        if endpoint == self.address:
            raise ValueError("Endpoint conflicts with the tunnel address")
        lines = [
            "[Interface]",
            "PrivateKey = " + base64.b64encode(self._private).decode(),
            "[Peer]",
            "PublicKey = " + base64.b64encode(self._public).decode(),
        ]
        if self._shared is not None:
            lines.append("PresharedKey = " + base64.b64encode(self._shared).decode())
        lines.extend([
            f"Endpoint = {endpoint}:{self.endpoint_port}",
            "AllowedIPs = " + ", ".join(map(str, self.allowed)) + (", ::/0" if self.address6 else ""),
            f"PersistentKeepalive = {self._keepalive}",
        ])
        return "\n".join(lines) + "\n"


def parse_profile(text: str) -> Profile:
    fields = _fields(text)
    host, port = _endpoint(fields["endpoint"][0])
    mtu = _number(fields.get("mtu", ["1420"])[0], 576, 9000)
    value = fields.get("persistentkeepalive", ["0"])[0]
    keepalive = 0 if value.lower() == "off" else _number(value, 0, 65535)
    address6 = None
    default6 = False
    addresses = []
    allowed = []
    try:
        for item in fields["address"] + fields["allowedips"]:
            _, slash, prefix_length = item.partition("/")
            if "%" in item or (slash and not re.fullmatch(r"[0-9]{1,3}", prefix_length)):
                raise ValueError
        for item in fields["address"]:
            address = ipaddress.ip_interface(item)
            if address.version == 4:
                addresses.append(_unicast(address.ip))
            elif (not address6 and not address.ip.is_unspecified and not address.ip.is_loopback
                  and not address.ip.is_multicast and not address.ip.is_link_local
                  and address.ip.ipv4_mapped is None):
                address6 = str(address.ip)
        for item in fields["allowedips"]:
            prefix = ipaddress.ip_network(item, strict=True)
            if isinstance(prefix, ipaddress.IPv4Network) and prefix not in allowed:
                allowed.append(prefix)
            elif prefix.version == 6 and prefix.prefixlen == 0:
                default6 = True
        for item in fields.get("dns", []):
            if "%" in item:
                raise ValueError
            try:
                ipaddress.ip_address(item)
            except ValueError:
                _hostname(item)
    except ValueError:
        raise ValueError("Invalid profile address, network or DNS entry") from None
    if len(addresses) != 1 or not allowed:
        raise ValueError("One IPv4 address and at least one IPv4 allowed prefix required")
    if addresses[0] == host:
        raise ValueError("Endpoint conflicts with the tunnel address")
    return Profile(
        addresses[0], mtu, host, port, tuple(allowed),
        _key(fields["privatekey"][0]), _key(fields["publickey"][0]),
        _key(fields["presharedkey"][0]) if "presharedkey" in fields else None,
        keepalive, address6 if default6 and mtu >= 1280 else None,
    )
