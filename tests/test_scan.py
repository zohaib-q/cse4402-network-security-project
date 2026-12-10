"""Tests for scan.py: the whole pipeline against the fake signed hierarchy.

Each scenario domain in tests/fakedns/world.py has an expected status and exact
problem set. The scan runs the real query engine, delegation, dnssec, denial and
tcp code over the fake network, then the real classify, and must match them all.
"""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta

import dns.exception
import dns.name
import dns.rcode
import dns.rdatatype
import pytest

from conftest import SCAN_TIME
from dnssec_scan import scan as S
from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.asnmap import AsnInfo
from dnssec_scan.classify import classify
from dnssec_scan.constants import Delegation, Problem, ServerError, Status
from dnssec_scan.delegation import AddressCache, DelegationResolver
from dnssec_scan.domains import DomainEntry
from dnssec_scan.query import QueryEngine
from dnssec_scan.record import DomainRecord
from dnssec_scan.store import Store
from fakedns.probe import parent_ds
from fakedns.world import build_world

N = dns.name.from_text
REG = AlgorithmRegistry()


async def _no_sleep(_seconds: float) -> None:
    await asyncio.sleep(0)


class FakeAsn:
    def __init__(self):
        self.calls = []

    def lookup(self, ip: str) -> AsnInfo:
        self.calls.append(ip)
        return AsnInfo(64500 + len(ip), f"{ip}/32", f"Org of {ip}")


@pytest.fixture(scope="module")
def world():
    return build_world(SCAN_TIME)


@pytest.fixture
def healthy(world):
    modes = {ip: s.mode for ip, s in world.network.servers.items()}
    yield world
    for ip, mode in modes.items():
        world.network.servers[ip].mode = mode


def context(world, *, ipv6: bool = False, asn=None, tcp: bool = True, **cfg) -> S.ScanContext:
    engine = QueryEngine(world.network, qps_per_ip=1e9, burst=1e9, timeout=0.01, retries=1, sleep=_no_sleep)
    resolver = DelegationResolver(engine, [ip for _, ip in world.root_hints], world.trust_anchor, SCAN_TIME,
                                  ipv6=ipv6, addresses=AddressCache(world.recursive))
    config = S.ScanConfig(ipv6=ipv6, tcp=tcp, **cfg)
    return S.ScanContext(engine=engine, resolver=resolver, scan_time=SCAN_TIME, algs=REG, asn=asn,
                         config=config, nx_label=lambda: "nx-probe0123")


def scan_one(world, domain: str, **kw) -> DomainRecord:
    ctx = context(world, **kw)
    rec = asyncio.run(S.scan_domain(DomainEntry(1, domain), ctx))
    rec.status, rec.problems = classify(rec, REG)
    return rec


@pytest.fixture(scope="module")
def all_records(world):
    """Every scenario domain, scanned together (IPv6 off, like Zohaib's Mac)."""
    ctx = context(world)

    async def run():
        return await asyncio.gather(*(S.scan_domain(DomainEntry(i, d), ctx)
                                      for i, d in enumerate(sorted(world.expect), 1)))

    recs = {r.domain: r for r in asyncio.run(run())}
    for r in recs.values():
        r.status, r.problems = classify(r, REG)
    return recs


# ---- every scenario: status and exact problems ----------------------------------------------


def _scenarios():
    from fakedns.world import cached_world
    return sorted(cached_world(SCAN_TIME).expect)


@pytest.mark.parametrize("domain", _scenarios())
def test_scenario(world, all_records, domain):
    exp = world.expect[domain]
    rec = all_records[domain]
    assert rec.error is None, rec.error
    assert (rec.status, set(rec.problems)) == (exp.status, set(exp.problems)), (
        domain, [(s.ip, s.error, s.problems, s.notes) for s in rec.servers], rec.domain_problems)


def test_v6only_is_secure_with_ipv6(world):
    rec = scan_one(world, "v6only.test", ipv6=True)
    assert rec.status == Status.SECURE and rec.problems == []
    assert [(s.ip, s.ip_version, s.probed, s.responsive) for s in rec.servers] == [("fd00:4::1", 6, True, True)]


def test_ipv6_servers_listed_but_not_probed_when_off(all_records):
    rec = all_records["hosted1.test"]
    v6 = [s for s in rec.servers if s.ip_version == 6]
    assert [(s.ns_name, s.ip, s.probed, s.responsive) for s in v6] == [("ns2.provider.test", "fd00:3::2", False, False)]
    assert v6[0].notes == ["IPv6 not probed: no IPv6 connectivity"]
    assert rec.status == Status.SECURE and Problem.NS_UNREACHABLE not in rec.problems


def test_ipv6_on_probes_ipv6_servers(world):
    rec = scan_one(world, "hosted1.test", ipv6=True)
    v6 = next(s for s in rec.servers if s.ip_version == 6)
    assert v6.probed and v6.responsive and v6.chain_valid is True
    assert rec.status == Status.SECURE


# ---- the evidence, field by field -------------------------------------------------------------


def test_secure_record_fields(world, all_records):
    rec = all_records["secure.test"]
    z = world.zone("secure.test.")
    assert rec.delegation == Delegation.OK and rec.parent_zone == "test" and rec.parent_secure is True
    assert rec.parent_ns == ["ns1.secure.test", "ns2.secure.test"]
    assert {(d.key_tag, d.algorithm, d.digest_type) for d in rec.ds} == {
        (int(d.key_tag), int(d.algorithm), int(d.digest_type)) for d in parent_ds(world, "secure.test")}
    assert rec.ds_rrsig_valid is True
    T = dns.rdatatype
    assert rec.ttls == {"NS": z.get(N("secure.test."), T.NS).ttl, "DNSKEY": z.get(N("secure.test."), T.DNSKEY).ttl,
                        "DS": world.zone("test.").get(N("secure.test."), T.DS).ttl}
    assert [(s.ns_name, s.ip) for s in rec.servers] == [("ns1.secure.test", world.ns_ips("secure.test")[0]),
                                                       ("ns2.secure.test", world.ns_ips("secure.test")[1])]
    serial = z.get(N("secure.test."), T.SOA)[0].serial
    for s in rec.servers:
        assert s.probed and s.responsive and s.error is None and s.ip_version == 4
        assert s.soa_serial == serial and s.ns_set == ["ns1.secure.test", "ns2.secure.test"]
        assert s.has_dnskey and s.chain_valid is True and s.self_valid is None
        assert s.problems == [] and s.notes == [] and s.tcp_ok is True
        assert s.rrsig_algorithms == [13] and s.dnskey_algorithms == [13]
        assert s.denial.kind == "NSEC" and not s.denial.compact and not s.denial.wildcard
        assert s.earliest_expiration == world.expiration.replace(microsecond=0)
    assert len({s.dnskey_fingerprint for s in rec.servers}) == 1
    assert rec.query_count > 0


def test_record_round_trips_through_json(all_records):
    for rec in all_records.values():
        back = DomainRecord.from_json(rec.to_json())
        assert back == rec, rec.domain
        json.loads(rec.to_json())


@pytest.mark.parametrize("domain,kind,opt_out,iterations,salt_length,compact,wildcard", [
    ("secure.test", "NSEC", None, None, None, False, False),
    ("secure-nsec3.test", "NSEC3", False, 0, 0, False, False),
    ("optout.test", "NSEC3", True, 0, 0, False, False),
    ("nsec3iter.test", "NSEC3", False, 10, 4, False, False),
    ("compact.test", "NSEC", None, None, None, True, False),
    ("wildcard.test", "NSEC", None, None, None, False, True),
    ("wildcard3.test", "NSEC3", False, 0, 0, False, True),
    ("wildcname.test", "NSEC", None, None, None, False, True),
    ("wildcname3.test", "NSEC3", False, 0, 0, False, True),
])
def test_denial_details(all_records, domain, kind, opt_out, iterations, salt_length, compact, wildcard):
    for s in all_records[domain].servers:
        d = s.denial
        assert (d.kind, d.opt_out, d.iterations, d.salt_length, d.compact, d.wildcard) == (
            kind, opt_out, iterations, salt_length, compact, wildcard), domain


@pytest.mark.parametrize("domain,algs", [
    ("ed25519.test", [15]), ("p384.test", [14]), ("rsasha256.test", [8]), ("rsasha1.test", [5]),
])
def test_algorithms_recorded(all_records, domain, algs):
    for s in all_records[domain].servers:
        assert s.rrsig_algorithms == algs and s.dnskey_algorithms == algs


@pytest.mark.parametrize("domain,error", [
    ("alldown.test", ServerError.TIMEOUT),
    ("refused.test", ServerError.REFUSED),
    ("servfail.test", ServerError.SERVFAIL),
    ("alllame.test", ServerError.LAME),
])
def test_server_errors(all_records, domain, error):
    rec = all_records[domain]
    assert rec.delegation == Delegation.OK
    for s in rec.servers:
        assert s.probed and not s.responsive and s.error == error, (s.ip, s.error)
        assert s.chain_valid is None and s.tcp_ok is None and s.soa_serial is None and s.udp_ok is None


def test_one_server_down(all_records):
    s0, s1 = all_records["onedown.test"].servers
    assert s0.responsive and s0.chain_valid is True
    assert not s1.responsive and s1.error == ServerError.TIMEOUT


def test_dnskey_timeout_is_unreachable_not_missing_keys(all_records):
    s0, s1 = all_records["keytimeout.test"].servers
    assert s0.responsive and s0.chain_valid is True
    assert not s1.responsive and s1.error == ServerError.TIMEOUT and s1.chain_valid is None
    assert Problem.DNSKEY_MISSING not in s1.problems
    assert any("DNSKEY query failed" in n for n in s1.notes)


def test_synthesized_cname_at_the_probe_name_is_checked_not_denied(all_records):
    for s in all_records["synthcname.test"].servers:
        assert s.chain_valid is True and not s.problems
        # The probe name exists, so the denial comes from the apex NODATA probe.
        assert s.denial is not None and s.denial.kind == "NSEC" and not s.denial.compact


class Rewrite:
    """Wraps the fake network: `edit(msg, ip)` may raise or change each reply."""

    def __init__(self, network, edit):
        self.network, self.edit = network, edit

    async def udp(self, msg, ip, timeout):
        return self.edit(msg, ip, await self.network.udp(msg, ip, timeout))

    async def tcp(self, msg, ip, timeout):
        return self.edit(msg, ip, await self.network.tcp(msg, ip, timeout))


def scan_through(world, domain, edit):
    ctx = context(world)
    ctx.engine.transport = Rewrite(world.network, edit)
    ctx.resolver.engine.transport = ctx.engine.transport
    rec = asyncio.run(S.scan_domain(DomainEntry(1, domain), ctx))
    rec.status, rec.problems = classify(rec, REG)
    return rec


def _qtype(msg):
    return dns.rdatatype.to_text(msg.question[0].rdtype)


def test_nodata_probe_only_when_the_nx_probe_proves_nothing(world):
    for domain, expected in (("secure.test", 0), ("secure-nsec3.test", 0), ("wildcard3.test", 0), ("compact.test", 0),
                             ("wildcard.test", 0), ("synthcname.test", 1)):
        ctx = context(world)
        world.network.log.clear()
        asyncio.run(S.scan_domain(DomainEntry(1, domain), ctx))
        for ip in world.ns_ips(domain + "."):
            asked = [(qn, qt) for i, _p, qn, qt in world.network.log if i == ip and qt == "NULL"]
            assert asked == [(domain + ".", "NULL")] * expected, (domain, asked)


def test_failed_nx_query_is_noted_and_the_apex_proof_used(world):
    def drop_nx(msg, ip, reply):
        if msg.question[0].name.labels[0].startswith(b"nx-"):
            raise dns.exception.Timeout()
        return reply

    rec = scan_through(world, "secure.test", drop_nx)
    assert rec.status == Status.SECURE
    for s in rec.servers:
        assert s.chain_valid is True and not s.problems
        assert s.denial is not None and s.denial.kind == "NSEC"
        assert f"{s.ip}: nonexistent-name query failed (timeout)" in s.notes


def test_failed_nx_query_on_nsec3_zone_still_records_nsec3_parameters(world):
    def drop_nx(msg, ip, reply):
        if msg.question[0].name.labels[0].startswith(b"nx-"):
            raise dns.exception.Timeout()
        return reply

    rec = scan_through(world, "nsec3iter.test", drop_nx)
    normal = scan_one(world, "nsec3iter.test")
    assert rec.status == normal.status == Status.SECURE
    assert [s.denial.kind for s in rec.servers] == ["NSEC3"] * len(rec.servers)
    assert {(s.denial.iterations, s.denial.salt_length) for s in rec.servers} == {(10, 4)}
    assert Problem.NSEC3_PARAMS_NOT_RECOMMENDED in rec.problems
    assert ([(s.denial.iterations, s.denial.salt_length, s.denial.opt_out) for s in rec.servers]
            == [(s.denial.iterations, s.denial.salt_length, s.denial.opt_out) for s in normal.servers])


def test_apex_nodata_without_a_proof_is_reported(world):
    def strip(msg, ip, reply):
        if _qtype(msg) == "NULL":
            reply.authority = [rr for rr in reply.authority if rr.rdtype == dns.rdatatype.SOA]
        return reply

    rec = scan_through(world, "synthcname.test", strip)
    assert rec.status == Status.BROKEN
    assert Problem.DENIAL_MISSING in rec.problems
    assert all(s.chain_valid is False for s in rec.servers)


def test_apex_nodata_probe_skipped_when_the_server_refuses_it(world):
    def refuse(msg, ip, reply):
        if _qtype(msg) == "NULL":
            reply.set_rcode(dns.rcode.NOTIMP)
            reply.authority = []
        return reply

    rec = scan_through(world, "synthcname.test", refuse)
    assert rec.status == Status.SECURE and all(s.denial is None for s in rec.servers)


def test_bad_signature_on_a_synthesized_cname_is_reported(world):
    from dnssec_scan.denial import check_nonexistent
    import dns.message
    import dns.rrset
    z = world.zone("synthcname.test")
    qname = N("nx-probe0123.synthcname.test.")
    msg = dns.message.make_response(dns.message.make_query(qname, "A"))
    rr = dns.rrset.from_text(qname, 300, "IN", "CNAME", "target.example.")
    msg.answer.append(rr)
    msg.answer.append(z.sign_rrset(rr, store=False))
    good = check_nonexistent(msg, qname, z.origin, z.get(z.origin, dns.rdatatype.DNSKEY), SCAN_TIME)
    assert good.ok and not good.problems
    msg.answer[0] = dns.rrset.from_text(qname, 300, "IN", "CNAME", "evil.example.")
    bad = check_nonexistent(msg, qname, z.origin, z.get(z.origin, dns.rdatatype.DNSKEY), SCAN_TIME)
    assert not bad.ok and Problem.RRSIG_INVALID in bad.problems


def test_zone_on_its_parents_servers_is_a_cut(all_records):
    rec = all_records["agency.gov.test"]
    assert rec.parent_zone == "gov.test" and rec.ds_rrsig_valid is True and rec.parent_secure
    rec = all_records["samehost.test"]
    assert rec.delegation == Delegation.OK and rec.parent_zone == "test" and rec.ds


@pytest.mark.parametrize("domain,expected", [("notcp.test", [False, False]), ("partialtcp.test", [True, False]),
                                             ("secure.test", [True, True])])
def test_tcp_recorded(all_records, domain, expected):
    assert [s.tcp_ok for s in all_records[domain].servers] == expected


def test_tcp_check_can_be_turned_off(world):
    rec = scan_one(world, "notcp.test", tcp=False)
    assert all(s.tcp_ok is None for s in rec.servers)
    assert rec.status == Status.SECURE and rec.problems == []


def test_island_validates_against_its_own_keys(all_records):
    for s in all_records["island.test"].servers:
        assert s.chain_valid is None and s.self_valid is True and s.has_dnskey


def test_unreachable_delegations_have_no_servers(all_records):
    for domain, status in (("nonexistent.test", Delegation.NXDOMAIN), ("inzone.test", Delegation.NO_ZONE_CUT)):
        rec = all_records[domain]
        assert rec.delegation == status and rec.servers == [] and rec.ds == []


# ---- the unsigned shortcut -------------------------------------------------------------------


def test_unsigned_domains_skip_the_a_and_nx_probes(world):
    ctx = context(world)
    world.network.log.clear()
    rec = asyncio.run(S.scan_domain(DomainEntry(1, "unsigned.test"), ctx))
    to_child = [(qn, qt, proto) for ip, proto, qn, qt in world.network.log if ip in world.ns_ips("unsigned.test")]
    assert sorted(to_child) == sorted([("unsigned.test.", qt, "udp") for qt in ("SOA", "DNSKEY", "NS")] * 2
                                      + [("unsigned.test.", "SOA", "tcp")] * 2)
    assert all(s.denial is None for s in rec.servers)


def test_signed_domains_get_every_probe(world):
    ctx = context(world)
    world.network.log.clear()
    asyncio.run(S.scan_domain(DomainEntry(1, "secure.test"), ctx))
    ip = world.ns_ips("secure.test")[0]
    asked = sorted((qn, qt, proto) for i, proto, qn, qt in world.network.log if i == ip)
    assert asked == sorted([("secure.test.", "SOA", "udp"), ("secure.test.", "DNSKEY", "udp"),
                            ("secure.test.", "NS", "udp"), ("secure.test.", "A", "udp"),
                            ("nx-probe0123.secure.test.", "A", "udp"), ("secure.test.", "SOA", "tcp")])


def test_query_count_matches_the_network(world):
    ctx = context(world)
    asyncio.run(S.scan_domain(DomainEntry(1, "kskzsk.test"), ctx))  # warm the root and test. cuts
    world.network.log.clear()
    rec = asyncio.run(S.scan_domain(DomainEntry(1, "secure.test"), ctx))
    assert rec.query_count == len(world.network.log)


# ---- shared IPs, ASNs ---------------------------------------------------------------------------


def test_each_ip_probed_once_even_when_names_share_it(world, monkeypatch):
    ctx = context(world)
    ip = world.ns_ips("secure.test")[0]

    async def shared(_info):
        return [(N("ns1.secure.test."), [ip], []), (N("ns2.secure.test."), [ip], [])]

    monkeypatch.setattr(ctx.resolver, "ns_addresses", shared)
    world.network.log.clear()
    rec = asyncio.run(S.scan_domain(DomainEntry(1, "secure.test"), ctx))
    assert world.network.count(ip=ip, qname="secure.test.", qtype="DNSKEY") == 1
    assert [(s.ns_name, s.ip) for s in rec.servers] == [("ns1.secure.test", ip), ("ns2.secure.test", ip)]
    assert rec.servers[0].dnskey_fingerprint == rec.servers[1].dnskey_fingerprint
    assert classify(rec, REG)[0] == Status.SECURE


def test_asn_fields_filled_from_the_mapper(world):
    asn = FakeAsn()
    rec = scan_one(world, "secure.test", asn=asn)
    for s in rec.servers:
        info = FakeAsn().lookup(s.ip)
        assert (s.asn, s.prefix, s.org) == (info.asn, info.prefix, info.org)
    assert sorted(asn.calls) == sorted(world.ns_ips("secure.test"))


def test_no_asn_mapper_leaves_fields_blank(all_records):
    for s in all_records["secure.test"].servers:
        assert s.asn is None and s.prefix is None and s.org is None


def test_name_server_with_no_address_is_no_ns(world):
    world.recursive.fail.update({"ns1.provider.test.", "ns2.provider.test."})
    try:
        rec = scan_one(world, "hosted1.test")
    finally:
        world.recursive.fail.clear()
    assert rec.delegation == Delegation.NO_NS and rec.servers == []
    assert rec.status == Status.UNREACHABLE


# ---- errors ------------------------------------------------------------------------------------


def test_unexpected_exception_is_recorded_not_raised(world, monkeypatch):
    ctx = context(world)

    async def boom(_domain):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(ctx.resolver, "get_delegation", boom)
    rec = asyncio.run(S.scan_domain(DomainEntry(7, "secure.test"), ctx))
    assert rec.error == "RuntimeError: kaboom" and rec.rank == 7 and rec.delegation == Delegation.ERROR
    assert classify(rec, REG)[0] == Status.UNREACHABLE


def test_slow_domain_is_abandoned(world, monkeypatch):
    ctx = context(world, domain_timeout=0.05)

    async def slow(_domain):
        await asyncio.sleep(5)

    monkeypatch.setattr(ctx.resolver, "get_delegation", slow)
    rec = asyncio.run(S.scan_domain(DomainEntry(1, "secure.test"), ctx))
    assert rec.error == "domain scan took longer than 0s"


# ---- scan_all ------------------------------------------------------------------------------------


def test_scan_all_classifies_saves_and_resumes(world, tmp_path):
    names = ["secure.test", "unsigned.test", "expired.test", "nonexistent.test", "island.test"]
    entries = [DomainEntry(i, d) for i, d in enumerate(names, 1)]
    store = Store(tmp_path / "scan.sqlite")
    summary = asyncio.run(S.scan_all(entries + [DomainEntry(9, "secure.test")], context(world, concurrency=3), store))
    # The repeated secure.test counts as skipped: each domain is scanned once.
    assert summary.scanned == 5 and summary.skipped == 1 and summary.errors == 0 and not summary.stopped
    saved = {r.domain: r for r in store.iter_records()}
    assert set(saved) == set(names)
    for d in names:
        assert saved[d].status == world.expect[d].status
        assert set(saved[d].problems) == set(world.expect[d].problems)
    assert summary.statuses == {Status.SECURE: 1, Status.UNSIGNED: 1, Status.BROKEN: 1,
                                Status.UNREACHABLE: 1, Status.SIGNED_NOT_ANCHORED: 1}

    world.network.log.clear()
    again = asyncio.run(S.scan_all(entries + [DomainEntry(6, "kskzsk.test")], context(world), store))
    assert again.skipped == 5 and again.scanned == 1
    assert not any(qn.endswith("secure.test.") for _, _, qn, _ in world.network.log)
    assert store.count() == 6
    store.close()


def test_scan_all_stops_when_asked(world, tmp_path, monkeypatch):
    names = [d for d in sorted(world.expect) if d.endswith(".test")][:20]
    ctx = context(world, concurrency=2)
    ctx.stop = asyncio.Event()
    store = Store(tmp_path / "scan.sqlite")
    real = S.scan_domain
    seen = []

    async def counting(entry, c):
        seen.append(entry.domain)
        if len(seen) == 3:
            c.stop.set()
        return await real(entry, c)

    monkeypatch.setattr(S, "scan_domain", counting)
    summary = asyncio.run(S.scan_all([DomainEntry(i, d) for i, d in enumerate(names, 1)], ctx, store))
    assert summary.stopped and summary.scanned == len(seen) < len(names)
    assert store.count() == summary.scanned  # every started domain was finished and saved
    store.close()


def test_scan_all_with_nothing_to_do(world, tmp_path):
    store = Store(tmp_path / "scan.sqlite")
    summary = asyncio.run(S.scan_all([], context(world), store))
    assert summary.scanned == 0 and summary.skipped == 0
    store.close()


def test_signatures_expiring_soon_are_reported_in_the_record(world):
    rec = scan_one(world, "secure.test")
    soonest = min(s.earliest_expiration for s in rec.servers)
    assert timedelta(days=13) < soonest - SCAN_TIME <= timedelta(days=14)


def test_signatures_are_checked_against_the_clock(world):
    later = SCAN_TIME + timedelta(days=20)  # past the fake world's signature expiration
    ctx = context(world)
    ctx.clock = lambda: later
    rec = asyncio.run(S.scan_domain(DomainEntry(1, "secure.test"), ctx))
    assert rec.scan_time == later
    assert all(Problem.RRSIG_EXPIRED in s.problems for s in rec.servers)
    assert classify(rec, REG)[0] == Status.BROKEN



def test_tcp_forced_by_truncation(all_records):
    servers = all_records["truncall.test"].servers
    assert [(s.responsive, s.udp_ok, s.tcp_ok) for s in servers] == [(True, True, True), (True, False, True)]
    assert any("forcing TCP" in n for n in servers[1].notes)
    # A signed SOA too big for UDP is normal: the plain SOA fits, so TCP isn't forced.
    assert all(s.udp_ok is True for s in all_records["bigkeys.test"].servers)
    assert all(s.udp_ok is True for s in all_records["secure.test"].servers)


def test_dnskey_sizes_recorded(all_records):
    keys = all_records["rsasha1.test"].servers[0].dnskeys
    assert keys and {(k.algorithm, k.bits) for k in keys} == {(5, 1024)}
    keys = all_records["secure.test"].servers[0].dnskeys
    assert keys and all(k.algorithm == 13 and k.bits == 256 and k.flags in (256, 257) for k in keys)
