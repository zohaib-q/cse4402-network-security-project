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
from dnssec_scan.tcp import TcpCache, check_tcp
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


class Counting:
    """TCP side answers per `script[ip]`: "ok", "refuse" (connection refused) or "flaky"
    (refused the first time, then ok). Records every TCP query."""

    def __init__(self, script, delay=0.0):
        self.script, self.delay, self.sent, self.seen = script, delay, [], set()

    async def udp(self, msg, ip, timeout):
        raise AssertionError("UDP used")

    async def tcp(self, msg, ip, timeout):
        self.sent.append((ip, msg.question[0].name.to_text()))
        await asyncio.sleep(self.delay)
        mode = self.script[ip]
        if mode == "refuse" or (mode == "flaky" and ip not in self.seen):
            self.seen.add(ip)
            raise ConnectionRefusedError()
        zone = msg.question[0].name.to_text()
        return soa_reply(msg, name=zone)


def run_checks(cache, transport, pairs, **kw):
    eng = engine(transport, retries=0, **kw)

    async def go():
        return await asyncio.gather(*(cache.check(eng, N(z), ip) for z, ip in pairs))

    return asyncio.run(go())


def test_tcp_cache_tests_a_shared_ip_once_after_it_answers():
    t = Counting({"192.0.2.1": "ok"})
    cache = TcpCache()
    first = run_checks(cache, t, [("a.example.", "192.0.2.1")])
    later = run_checks(cache, t, [(f"d{i}.example.", "192.0.2.1") for i in range(20)])
    assert [r.ok for r in first + later] == [True] * 21
    assert t.sent == [("192.0.2.1", "a.example.")]  # one TCP query for all 21 domains
    assert first[0].queries == 1 and all(r.queries == 0 and r.note is None for r in later)
    assert "192.0.2.1" in cache and "192.0.2.2" not in cache


def test_tcp_cache_concurrent_domains_wait_for_the_first_test():
    t = Counting({"192.0.2.1": "ok"}, delay=0.01)
    res = run_checks(TcpCache(), t, [(f"d{i}.example.", "192.0.2.1") for i in range(10)])
    assert all(r.ok for r in res) and len(t.sent) == 1


def test_tcp_cache_never_reuses_a_failure():
    t = Counting({"192.0.2.9": "refuse"})
    cache = TcpCache()
    res = run_checks(cache, t, [(f"d{i}.example.", "192.0.2.9") for i in range(3)])
    res += run_checks(cache, t, [("e.example.", "192.0.2.9")])
    assert not any(r.ok for r in res)
    assert all(r.note == "192.0.2.9: SOA over TCP failed (network)" for r in res)
    assert len(t.sent) == 4  # every domain tested the failing IP itself
    assert "192.0.2.9" not in cache


def test_tcp_cache_concurrent_waiters_retest_after_a_failed_first_test():
    t = Counting({"192.0.2.5": "flaky"}, delay=0.01)
    cache = TcpCache()
    res = run_checks(cache, t, [(f"d{i}.example.", "192.0.2.5") for i in range(4)])
    assert [r.ok for r in res] == [False, True, True, True]  # a real answer, not the first failure
    assert "192.0.2.5" in cache


def test_tcp_cache_keeps_ips_apart():
    t = Counting({"192.0.2.1": "ok", "192.0.2.9": "refuse"})
    cache = TcpCache()
    res = run_checks(cache, t, [("a.example.", "192.0.2.1"), ("a.example.", "192.0.2.9"),
                                ("b.example.", "192.0.2.1"), ("b.example.", "192.0.2.9")])
    assert [r.ok for r in res] == [True, False, True, False]


def test_tcp_cache_cancelled_test_does_not_mark_the_ip():
    t = Counting({"192.0.2.1": "ok"}, delay=10)
    cache = TcpCache()
    eng = engine(t, retries=0)

    async def go():
        task = asyncio.ensure_future(cache.check(eng, N("a.example."), "192.0.2.1"))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert "192.0.2.1" not in cache and not cache._pending
