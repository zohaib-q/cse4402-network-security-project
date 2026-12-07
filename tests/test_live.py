"""Live checks against the real DNS. Not part of the normal run:

    python -m pytest -m live -q

They send a few hundred queries in total, to the root servers, a few TLDs and
the name servers of the domains below.
"""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import pytest

from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.classify import classify
from dnssec_scan.constants import Delegation, Problem, Status
from dnssec_scan.delegation import ROOT_SERVERS, AddressCache, DelegationResolver, RecursiveLookup
from dnssec_scan.dnssec import load_trust_anchors
from dnssec_scan.domains import DomainEntry
from dnssec_scan.query import QueryEngine
from dnssec_scan.scan import ScanConfig, ScanContext, scan_domain

pytestmark = pytest.mark.live

ANCHORS = Path(__file__).parent / "fixtures" / "root-anchors.xml"
REG = AlgorithmRegistry()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ipv6() -> bool:
    from dnssec_scan.check_network import ipv6_available

    return ipv6_available(timeout=2.0)


def scan(domains: list[str]) -> dict:
    ipv6 = _ipv6()

    async def run():
        engine = QueryEngine(qps_per_ip=10, timeout=3.0, retries=2)
        resolver = DelegationResolver(engine, [ip for _, ip in ROOT_SERVERS], load_trust_anchors(ANCHORS), _now,
                                      ipv6=ipv6, addresses=AddressCache(RecursiveLookup()))
        ctx = ScanContext(engine=engine, resolver=resolver, scan_time=_now(), algs=REG, clock=_now,
                          config=ScanConfig(ipv6=ipv6))
        return await asyncio.gather(*(scan_domain(DomainEntry(i, d), ctx) for i, d in enumerate(domains, 1)))

    out = {}
    for rec in asyncio.run(run()):
        rec.status, rec.problems = classify(rec, REG)
        out[rec.domain] = rec
    return out


@pytest.fixture(scope="module")
def records():
    return scan(["cloudflare.com", "isc.org", "dnssec-failed.org", "google.com", "example.com",
                 "this-name-does-not-exist-4402.com"])


def test_root_server_addresses_are_current():
    for name in sorted({n for n, _ in ROOT_SERVERS}):
        listed = {ip for n, ip in ROOT_SERVERS if n == name}
        live = {rd.address for rd in dns.resolver.resolve(name, "A")}
        live6 = {rd.address for rd in dns.resolver.resolve(name, "AAAA")}
        assert {ip for ip in listed if ipaddress.ip_address(ip).version == 4} == live, name
        assert {ip for ip in listed if ipaddress.ip_address(ip).version == 6} == live6, name


def test_secure_domains(records):
    for d in ("cloudflare.com", "isc.org", "example.com"):
        rec = records[d]
        assert rec.error is None and rec.status == Status.SECURE, (d, rec.problems, rec.servers[:1])
        assert rec.parent_secure and rec.ds and rec.ds_rrsig_valid is True
        responsive = [s for s in rec.servers if s.responsive]
        assert responsive and all(s.chain_valid for s in responsive)
        assert all(s.denial is not None for s in responsive)


def test_cloudflare_uses_compact_denial(records):
    denials = [s.denial for s in records["cloudflare.com"].servers if s.responsive]
    assert denials and all(d.kind == "NSEC" and d.compact for d in denials)


def test_deliberately_broken_domain(records):
    rec = records["dnssec-failed.org"]
    assert rec.status == Status.BROKEN, (rec.problems, [s.notes for s in rec.servers])
    assert Problem.DS_NO_MATCHING_KEY in rec.problems


def test_unsigned_domain(records):
    rec = records["google.com"]
    assert rec.status == Status.UNSIGNED and rec.ds == []
    assert all(s.denial is None for s in rec.servers)  # A and NX probes skipped


def test_nonexistent_domain(records):
    rec = records["this-name-does-not-exist-4402.com"]
    assert rec.delegation == Delegation.NXDOMAIN and rec.status == Status.UNREACHABLE


def test_status_agrees_with_a_validating_resolver(records):
    """1.1.1.1 sets AD for secure answers and SERVFAILs bogus ones."""
    for d, rec in records.items():
        if rec.status not in (Status.SECURE, Status.BROKEN):
            continue
        q = dns.message.make_query(d, "SOA", want_dnssec=True)
        q.flags |= dns.flags.AD
        r = dns.query.udp(q, "1.1.1.1", timeout=5)
        if rec.status == Status.SECURE:
            assert r.flags & dns.flags.AD, d
        else:
            assert r.rcode() == dns.rcode.SERVFAIL, d


