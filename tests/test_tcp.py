"""Tests for tcp.py: SOA over TCP against the fake servers."""

from __future__ import annotations

import asyncio

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import pytest

from conftest import SCAN_TIME
from dnssec_scan.query import QueryEngine
from dnssec_scan.tcp import check_tcp
from fakedns.world import cached_world

N = dns.name.from_text


async def _no_sleep(_seconds: float) -> None:
    await asyncio.sleep(0)


@pytest.fixture(scope="module")
def world():
    return cached_world(SCAN_TIME)


def engine(transport, **kw) -> QueryEngine:
    kw.setdefault("retries", 1)
    return QueryEngine(transport, qps_per_ip=1e9, burst=1e9, timeout=0.01, sleep=_no_sleep, **kw)


def check(world, domain: str, index: int):
    ip = world.ns_ips(domain)[index]
    return asyncio.run(check_tcp(engine(world.network), N(domain), ip)), ip


@pytest.mark.parametrize("domain,index,ok,why", [
    ("secure.test.", 0, True, None),
    ("secure.test.", 1, True, None),
    ("unsigned.test.", 0, True, None),
    ("bigkeys.test.", 0, True, None),
    ("notcp.test.", 0, False, "failed (network)"),  # connection refused
    ("notcp.test.", 1, False, "failed (network)"),
    ("partialtcp.test.", 0, True, None),
    ("partialtcp.test.", 1, False, "failed (network)"),
    ("alldown.test.", 0, False, "failed (timeout)"),
    ("refused.test.", 0, False, "answered REFUSED"),
    ("servfail.test.", 0, False, "answered SERVFAIL"),
    ("lame.test.", 1, False, "no authoritative SOA"),
])
def test_tcp_check_on_fake_servers(world, domain, index, ok, why):
    res, ip = check(world, domain, index)
    assert res.ok is ok
    if ok:
        assert res.note is None
    else:
        assert res.note.startswith(f"{ip}: ") and why in res.note, res.note
    assert res.queries >= 1


def test_tcp_check_sends_only_tcp(world):
    ip = world.ns_ips("secure.test.")[0]
    before = len(world.network.log)
    asyncio.run(check_tcp(engine(world.network), N("secure.test."), ip))
    new = world.network.log[before:]
    assert new == [(ip, "tcp", "secure.test.", "SOA")]


class Scripted:
    """A transport whose TCP side returns one built reply; UDP must not be used."""

    def __init__(self, build):
        self.build = build

    async def udp(self, msg, ip, timeout):
        raise AssertionError("UDP used")

    async def tcp(self, msg, ip, timeout):
        return self.build(msg)


def soa_reply(q, *, aa=True, name="example.", rcode=dns.rcode.NOERROR):
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    if aa:
        r.flags |= dns.flags.AA
    if name:
        r.answer.append(dns.rrset.from_text(name, 300, "IN", "SOA", "ns. host. 1 2 3 4 5"))
    return r


@pytest.mark.parametrize("build,ok", [
    (lambda q: soa_reply(q), True),
    (lambda q: soa_reply(q, aa=False), False),  # not authoritative
    (lambda q: soa_reply(q, name=None), False),  # NODATA
    (lambda q: soa_reply(q, name="other."), False),  # SOA for another zone
    (lambda q: soa_reply(q, rcode=dns.rcode.NXDOMAIN, name=None), False),
])
def test_tcp_check_needs_an_authoritative_soa_for_the_zone(build, ok):
    res = asyncio.run(check_tcp(engine(Scripted(build)), N("example."), "192.0.2.1"))
    assert res.ok is ok and res.queries == 1


def test_tcp_timeouts_are_retried():
    calls = []

    class Slow:
        async def udp(self, msg, ip, timeout):
            raise AssertionError("UDP used")

        async def tcp(self, msg, ip, timeout):
            calls.append(1)
            if len(calls) < 3:
                raise dns.exception.Timeout()
            return soa_reply(msg)

    res = asyncio.run(check_tcp(engine(Slow(), retries=2), N("example."), "192.0.2.1"))
    assert res.ok and res.queries == 3
