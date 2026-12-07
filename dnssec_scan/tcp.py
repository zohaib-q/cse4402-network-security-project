"""SOA over TCP to one name server IP.

DNS over TCP is required (RFC 7766): large DNSSEC answers are truncated over UDP
and resolvers must retry them over TCP. A server that can't answer over TCP breaks
validation for any answer that doesn't fit in a UDP reply.
"""

from __future__ import annotations

from dataclasses import dataclass

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype

from .dnssec import find_rrset
from .query import QueryEngine

T = dns.rdatatype


@dataclass
class TcpCheck:
    ok: bool
    note: str | None = None  # why it failed
    queries: int = 0


async def check_tcp(engine: QueryEngine, zone: dns.name.Name, ip: str) -> TcpCheck:
    """Ask `ip` for the zone's SOA over TCP; ok if it gives an authoritative SOA answer."""
    res = await engine.query(zone, T.SOA, ip, tcp=True)
    out = TcpCheck(ok=False, queries=res.sent)
    if res.response is None:
        out.note = f"{ip}: SOA over TCP failed ({res.error})"
        return out
    msg = res.response
    if msg.rcode() != dns.rcode.NOERROR:
        out.note = f"{ip}: SOA over TCP answered {dns.rcode.to_text(msg.rcode())}"
        return out
    if not msg.flags & dns.flags.AA or find_rrset(msg, "answer", zone, T.SOA) is None:
        out.note = f"{ip}: SOA over TCP gave no authoritative SOA"
        return out
    out.ok = True
    return out
