# SPDX-License-Identifier: AGPL-3.0-only
"""IPv6 destination eligibility shared by the GUI, helper and DNS observer."""
import ipaddress
import subprocess

import dns.flags
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from .filters import protected, public_name


def public(address):
    """Mirror src/client_hello.rs, including the exclusions for transition prefixes."""
    if not isinstance(address, str) or "%" in address:
        return False
    try:
        value = ipaddress.IPv6Address(address)
    except ValueError:
        return False
    first, second = int(value) >> 112, int(value) >> 96 & 65535
    return (0x2000 <= first <= 0x3fff and first != 0x2002
            and not (first == 0x2001 and (second <= 0x1ff or second == 0xdb8))
            and not (first == 0x3fff and second <= 0xfff))


def addresses(name):
    """Bound system AAAA resolution. getent also emits mapped IPv4 rows."""
    if not public_name(name):
        return []
    try:
        result = subprocess.run(["/usr/bin/getent", "ahostsv6", name],
                                capture_output=True, timeout=3, text=True)
        if result.returncode:
            return []
        ips = {}
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            ip = ipaddress.IPv6Address(line.split()[0])
            if ip.ipv4_mapped is not None:
                continue
            if not public(str(ip)):
                return []
            ips[str(ip)] = None
            if len(ips) > 16:
                return []
        return list(ips)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []


def observation(question, reply):
    """Use only the queried AAAA chain and its shortest remaining lifetime."""
    if (reply.rcode() != dns.rcode.NOERROR or reply.flags & dns.flags.TC
            or question.rdtype != dns.rdatatype.AAAA or question.rdclass != dns.rdataclass.IN):
        return None
    name = question.name
    original = name.to_text(omit_final_dot=True).lower()
    ttl = 300
    for _ in range(9):
        label = name.to_text(omit_final_dot=True).lower()
        if not public_name(label) or protected(label):
            return None
        rrsets = [s for s in reply.answer if s.name == name and s.rdclass == dns.rdataclass.IN
                  and s.rdtype in (dns.rdatatype.AAAA, dns.rdatatype.CNAME)]
        if len(rrsets) != 1:
            return None
        records = rrsets[0]
        ttl = min(ttl, records.ttl)
        if ttl <= 0 or not 1 <= len(records) <= 16:
            return None
        if records.rdtype == dns.rdatatype.CNAME:
            if len(records) != 1:
                return None
            name = records[0].target
            continue
        ips = tuple(record.address for record in records)
        return (original, ips, ttl) if all(map(public, ips)) else None
    return None
