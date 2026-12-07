"""SOA over TCP to one name server IP.

DNS over TCP is required (RFC 7766): large DNSSEC answers are truncated over UDP
and resolvers must retry them over TCP. A server that can't answer over TCP breaks
validation for any answer that doesn't fit in a UDP reply.
"""

from __future__ import annotations

import asyncio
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


class TcpCache:
    """Remembers the name-server IPs that answered over TCP during a run.

    TCP support belongs to the server, and one IP of a large provider serves
    thousands of domains. A new TCP connection to it for every domain trips the
    provider's per-client connection limits, and the refused connections would be
    reported as TCP failures that aren't real. So each IP is tested until it
    answers once, and its other domains reuse that success. Failures are not
    reused: every domain on a failing IP tests it again.
    """

    def __init__(self) -> None:
        self._ok: set[str] = set()
        self._pending: dict[str, asyncio.Future[TcpCheck]] = {}

    def __contains__(self, ip: str) -> bool:
        return ip in self._ok

    async def check(self, engine: QueryEngine, zone: dns.name.Name, ip: str) -> TcpCheck:
        if ip in self._ok:
            return TcpCheck(ok=True)
        pending = self._pending.get(ip)
        if pending is not None:  # another domain is testing this IP: wait for its answer
            if (await asyncio.shield(pending)).ok:
                return TcpCheck(ok=True)
            res = await check_tcp(engine, zone, ip)
            if res.ok:
                self._ok.add(ip)
            return res
        fut: asyncio.Future[TcpCheck] = asyncio.get_running_loop().create_future()
        self._pending[ip] = fut
        res = TcpCheck(ok=False)
        try:
            res = await check_tcp(engine, zone, ip)
        finally:
            del self._pending[ip]
            if res.ok:
                self._ok.add(ip)
            fut.set_result(res)
        return res
