"""A fake network: implements query.Transport over in-process fake servers."""

from __future__ import annotations

import asyncio
from collections import Counter

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdatatype

from .server import FakeAuthServer
from .zone import Zone

T = dns.rdatatype


class FakeNetwork:
    """Routes queries to fake servers by IP. Unknown IPs time out, like unroutable addresses.

    Every message goes through wire format both ways, so encoding bugs show up,
    and UDP replies larger than the client's EDNS payload come back truncated.
    """

    def __init__(self) -> None:
        self.servers: dict[str, FakeAuthServer] = {}
        self.log: list[tuple[str, str, str, str]] = []  # (ip, proto, qname, qtype)
        self.per_ip: Counter[str] = Counter()

    def add(self, ip: str, server: FakeAuthServer) -> None:
        self.servers[ip] = server

    async def udp(self, msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
        return await self._exchange(msg, ip, "udp")

    async def tcp(self, msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
        server = self.servers.get(ip)
        if server is not None and not server.tcp:
            self._note(msg, ip, "tcp")
            raise ConnectionRefusedError(f"{ip}: TCP refused")
        return await self._exchange(msg, ip, "tcp")

    def _note(self, msg, ip, proto) -> None:
        q = msg.question[0]
        self.log.append((ip, proto, q.name.to_text(), T.to_text(q.rdtype)))
        self.per_ip[ip] += 1

    async def _exchange(self, msg: dns.message.Message, ip: str, proto: str) -> dns.message.Message:
        await asyncio.sleep(0)
        self._note(msg, ip, proto)
        server = self.servers.get(ip)
        if server is None:
            raise dns.exception.Timeout()
        query = dns.message.from_wire(msg.to_wire())
        resp = server.handle(query, proto)
        if resp is None:
            raise dns.exception.Timeout()
        wire = resp.to_wire(max_size=65535)
        if proto == "udp":
            limit = server.udp_limit or (query.payload if query.edns >= 0 else 512)
            if len(wire) > limit:
                small = dns.message.make_response(query)
                small.flags |= dns.flags.TC
                small.flags = (small.flags & ~dns.flags.AA) | (resp.flags & dns.flags.AA)
                wire = small.to_wire()
        return dns.message.from_wire(wire)

    def count(self, ip: str | None = None, qname: str | None = None, qtype: str | None = None) -> int:
        return sum(
            1
            for (i, _, n, t) in self.log
            if (ip is None or i == ip) and (qname is None or n == qname) and (qtype is None or t == qtype)
        )


class FakeRecursive:
    """Stands in for a recursive resolver: answers A/AAAA from the world's zone data."""

    def __init__(self, zones: list[Zone]) -> None:
        self.zones = zones
        self.lookups: Counter[tuple[str, str]] = Counter()
        self.fail: set[str] = set()  # names that should fail (SERVFAIL-like)

    async def lookup(self, name: dns.name.Name, rdtype: int) -> list[str]:
        await asyncio.sleep(0)
        self.lookups[(name.to_text(), T.to_text(rdtype))] += 1
        if name.to_text() in self.fail:
            return []
        best = None
        for z in self.zones:
            if name.is_subdomain(z.origin) and z.cut_above(name) in (None,):
                if best is None or len(z.origin) > len(best.origin):
                    best = z
        if best is None:
            return []
        rr = best.get(name, rdtype)
        return [rd.address for rd in rr] if rr is not None else []
