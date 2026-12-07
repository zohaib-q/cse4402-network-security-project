"""Tests for delegation.py: walking down from the root, parent NS/DS, NS addresses.

Every test runs against the fake signed hierarchy in tests/fakedns (root -> TLDs ->
domains, served by fake authoritative servers). Expected values come from the
world's own zone data, and query counts come from the fake network's log.
"""

from __future__ import annotations

import asyncio
import ipaddress

import dns.message
import dns.name
import dns.rdatatype
import pytest

from conftest import SCAN_TIME
from dnssec_scan import delegation as DL
from dnssec_scan.constants import Delegation as Deleg
from dnssec_scan.constants import Problem as P
from dnssec_scan.query import QueryEngine
from fakedns.probe import parent_ds
from fakedns.world import build_world
from fakedns.zone import bogus_ds, make_key

T = dns.rdatatype
N = dns.name.from_text


async def _no_sleep(_seconds: float) -> None:
    await asyncio.sleep(0)


@pytest.fixture(scope="module")
def world():
    return build_world(SCAN_TIME)


@pytest.fixture
def net(world):
    """The world's network with the log cleared and every server healthy again afterwards."""
    world.network.log.clear()
    world.network.per_ip.clear()
    world.recursive.lookups.clear()
    world.recursive.fail.clear()
    modes = {ip: s.mode for ip, s in world.network.servers.items()}
    yield world.network
    for ip, mode in modes.items():
        world.network.servers[ip].mode = mode
    world.recursive.fail.clear()


def resolver(world, *, ipv6: bool = True, anchor=None, **kw) -> DL.DelegationResolver:
    engine = QueryEngine(world.network, qps_per_ip=1e9, burst=1e9, timeout=0.01, retries=1, sleep=_no_sleep)
    return DL.DelegationResolver(engine, [ip for _, ip in world.root_hints],
                                 anchor if anchor is not None else world.trust_anchor, SCAN_TIME,
                                 ipv6=ipv6, addresses=DL.AddressCache(world.recursive), **kw)


def run(coro):
    return asyncio.run(coro)


def delegation(world, name: str, **kw) -> tuple[DL.DelegationInfo, DL.DelegationResolver]:
    r = resolver(world, **kw)
    return run(r.get_delegation(N(name))), r


def ds_texts(rdatas) -> set[str]:
    return {rd.to_text() for rd in rdatas}


# ---- one secure domain, checked against the zone data -------------------------------------


def test_secure_domain(world, net):
    info, r = delegation(world, "secure.test.")
    assert info.status == Deleg.OK and info.problems == []
    assert info.parent.name == N("test.") and info.parent.secure and not info.parent.bogus
    assert r.parent_secure(info)
    parent_ns = world.zone("test.").get(N("secure.test."), T.NS)
    assert info.ns_names == sorted(rd.target for rd in parent_ns)
    assert info.ns_ttl == parent_ns.ttl
    ips = world.ns_ips("secure.test.")
    assert info.glue == {N("ns1.secure.test."): [ips[0]], N("ns2.secure.test."): [ips[1]]}
    assert ds_texts(info.ds) == ds_texts(parent_ds(world, "secure.test."))
    assert info.ds_ttl == world.zone("test.").get(N("secure.test."), T.DS).ttl
    assert info.ds_rrsig_valid is True
    assert info.notes == []


def test_validated_keys_are_the_zone_keys(world, net):
    info, r = delegation(world, "secure.test.")
    assert r.zones[dns.name.root].secure
    assert r.zones[N("test.")].dnskeys == world.zone("test.").get(N("test."), T.DNSKEY)
    assert r.zones[dns.name.root].dnskeys == world.zone(".").get(dns.name.root, T.DNSKEY)


def test_query_count_is_counted_and_matches_the_network(world, net):
    r = resolver(world)
    run(r.get_delegation(N("secure.test.")))  # warms the root and test. cuts
    net.log.clear()
    info = run(r.get_delegation(N("kskzsk.test.")))
    assert info.queries == 2 == len(net.log)  # the parent's NS and DS answers only
    assert {(qn, qt) for _, _, qn, qt in net.log} == {("kskzsk.test.", "NS"), ("kskzsk.test.", "DS")}
    assert all(ip in ("10.1.0.1", "10.1.0.2") for ip, *_ in net.log)


@pytest.mark.parametrize("name", ["multids.test.", "p384.test.", "sha1ds.test.", "rsasha1.test."])
def test_every_ds_record_is_returned(world, net, name):
    info, _ = delegation(world, name)
    assert info.status == Deleg.OK and info.ds_rrsig_valid is True
    assert ds_texts(info.ds) == ds_texts(parent_ds(world, name))
    assert len(info.ds) == len(parent_ds(world, name)) >= 1


def test_unsigned_child_of_a_secure_parent(world, net):
    info, r = delegation(world, "unsigned.test.")
    assert info.status == Deleg.OK and info.ds == [] and info.ds_ttl is None
    assert info.ds_rrsig_valid is None and info.problems == []
    assert r.parent_secure(info)


# ---- zone cuts ---------------------------------------------------------------------------------


def test_each_tld_is_discovered_once_for_many_concurrent_domains(world, net):
    names = [d + "." for d in world.expect if d.endswith(".test") and d.count(".") == 1
             and d not in ("nonexistent.test", "inzone.test")]
    assert len(names) > 40
    r = resolver(world)

    async def all_of_them():
        return await asyncio.gather(*(r.get_delegation(N(n)) for n in names))

    infos = run(all_of_them())
    assert all(i.status == Deleg.OK for i in infos)
    assert net.count(qname=".", qtype="DNSKEY") == 1
    assert net.count(qname="test.", qtype="NS") == 1
    assert net.count(qname="test.", qtype="DNSKEY") == 1
    # After that, each domain costs exactly its own NS and DS questions.
    for n in names:
        assert net.count(qname=n, qtype="NS") == 1 and net.count(qname=n, qtype="DS") == 1, n


def test_zone_cut_below_a_tld(world, net):
    info, r = delegation(world, "shop.co.test.")
    assert info.status == Deleg.OK and info.parent.name == N("co.test.") and info.parent.secure
    assert ds_texts(info.ds) == ds_texts(parent_ds(world, "shop.co.test."))
    assert info.ds_rrsig_valid is True
    assert N("co.test.") in r.zones


def test_a_label_that_is_not_a_cut_is_walked_through(world, net):
    info, r = delegation(world, "uni.ac.test.")
    assert info.status == Deleg.OK and info.parent.name == N("test.")
    assert N("ac.test.") in r.not_cut and N("ac.test.") not in r.zones
    assert ds_texts(info.ds) == ds_texts(parent_ds(world, "uni.ac.test."))
    net.log.clear()
    run(r.get_delegation(N("uni.ac.test.")))
    assert net.count(qname="ac.test.") == 0  # the non-cut is remembered


def test_nxdomain(world, net):
    info, _ = delegation(world, "nonexistent.test.")
    assert info.status == Deleg.NXDOMAIN and info.problems == [P.NXDOMAIN]
    assert info.ns_names == [] and info.ds == []


def test_nxdomain_at_the_tld(world, net):
    info, r = delegation(world, "foo.nosuchtld.")
    assert info.status == Deleg.NXDOMAIN and info.problems == [P.NXDOMAIN]
    assert info.parent.name == dns.name.root
    assert N("nosuchtld.") not in r.zones


def test_no_zone_cut(world, net):
    info, _ = delegation(world, "inzone.test.")
    assert info.status == Deleg.NO_ZONE_CUT and info.problems == [P.NO_ZONE_CUT]
    assert info.ns_names == [] and info.ds == []


def test_parent_ns_set_is_the_parents_not_the_childs(world, net):
    info, _ = delegation(world, "childns.test.")
    assert info.ns_names == [N("ns1.childns.test."), N("ns2.childns.test.")]  # the child also has ns3


# ---- parent security -----------------------------------------------------------------------------


def test_unsigned_parent(world, net):
    info, r = delegation(world, "foo.unsig.")
    assert info.status == Deleg.OK and info.parent.name == N("unsig.")
    assert info.parent.secure is False and not info.parent.bogus
    assert not r.parent_secure(info) and info.problems == []
    assert info.ds == [] and info.ds_rrsig_valid is None


def test_parent_with_a_broken_chain(world, net):
    info, r = delegation(world, "foo.brokentld.")
    assert info.status == Deleg.OK and info.parent.name == N("brokentld.")
    assert info.parent.secure is False and info.parent.bogus
    assert P.DS_NO_MATCHING_KEY in info.parent.note
    assert info.problems == [P.PARENT_CHAIN_INVALID] and not r.parent_secure(info)
    assert ds_texts(info.ds) == ds_texts(parent_ds(world, "foo.brokentld."))
    assert info.ds_rrsig_valid is None  # the parent's keys aren't trusted, so nothing to check with


def test_bad_ds_signature_at_the_parent(world, net):
    info, _ = delegation(world, "dsrrsig.test.")
    assert info.status == Deleg.OK and info.ds_rrsig_valid is False
    assert info.problems == [P.DS_RRSIG_INVALID]
    assert ds_texts(info.ds) == ds_texts(parent_ds(world, "dsrrsig.test."))


def test_wrong_trust_anchor_makes_every_parent_invalid(world, net):
    wrong = [bogus_ds(make_key(13, ksk=True, slot=99))]
    r = resolver(world, anchor=wrong)
    info = run(r.get_delegation(N("secure.test.")))
    assert r.zones[dns.name.root].bogus and not r.zones[dns.name.root].secure
    assert info.status == Deleg.OK and info.parent.bogus
    assert info.problems == [P.PARENT_CHAIN_INVALID] and not r.parent_secure(info)


def test_unsupported_ds_algorithm_at_a_tld_is_insecure_not_bogus(world, net):
    # A trust anchor that uses only an unsupported algorithm behaves like no anchor.
    anchor = [a.replace(algorithm=12) for a in world.trust_anchor]
    r = resolver(world, anchor=anchor)
    info = run(r.get_delegation(N("secure.test.")))
    root = r.zones[dns.name.root]
    assert root.secure is False and not root.bogus
    assert info.problems == [] and not r.parent_secure(info)


# ---- failover and errors ------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["timeout", "refused", "servfail", "lame"])
def test_parent_server_failover(world, net, mode):
    net.servers["10.1.0.1"].mode = mode
    for seed in range(6):  # whichever server is tried first
        r = resolver(world, rng=__import__("random").Random(seed))
        info = run(r.get_delegation(N("secure.test.")))
        assert info.status == Deleg.OK and info.ds_rrsig_valid is True, seed
        assert r.parent_secure(info)


@pytest.mark.parametrize("mode", ["timeout", "refused", "servfail", "lame"])
def test_every_parent_server_failing_is_an_error(world, net, mode):
    for ip in ("10.1.0.1", "10.1.0.2"):
        net.servers[ip].mode = mode
    info, r = delegation(world, "secure.test.")
    assert info.status == Deleg.ERROR and info.ns_names == [] and info.ds == []
    assert any("no server of test. answered" in n for n in info.notes)


def test_root_servers_failing_is_an_error(world, net):
    for ip in ("10.0.0.1", "10.0.0.2"):
        net.servers[ip].mode = "timeout"
    info, _ = delegation(world, "secure.test.", ipv6=False)
    assert info.status == Deleg.ERROR


def test_max_servers_tried_limits_failover(world, net):
    net.servers["10.1.0.1"].mode = "timeout"
    net.servers["10.1.0.2"].mode = "timeout"
    r = resolver(world, max_servers_tried=1)
    run(r.find_parent(N("secure.test.")))
    net.log.clear()
    run(r.get_delegation(N("secure.test.")))
    asked = {ip for ip, *_ in net.log}
    assert len(asked) == 1


# ---- addresses -----------------------------------------------------------------------------------


def test_in_zone_name_servers_use_glue_without_a_lookup(world, net):
    info, r = delegation(world, "secure.test.")
    addrs = run(r.ns_addresses(info))
    ips = world.ns_ips("secure.test.")
    assert addrs == [(N("ns1.secure.test."), [ips[0]], []), (N("ns2.secure.test."), [ips[1]], [])]
    assert not any(name.endswith("secure.test.") for name, _ in world.recursive.lookups)


def test_shared_provider_name_servers_are_looked_up_once(world, net):
    r = resolver(world)

    async def both():
        infos = await asyncio.gather(r.get_delegation(N("hosted1.test.")), r.get_delegation(N("hosted2.test.")))
        return infos, await asyncio.gather(*(r.ns_addresses(i) for i in infos))

    infos, addrs = run(both())
    expected = [(N("ns1.provider.test."), ["10.3.0.1"], []), (N("ns2.provider.test."), ["10.3.0.2"], ["fd00:3::2"])]
    assert addrs[0] == addrs[1] == expected
    for host in ("ns1.provider.test.", "ns2.provider.test."):
        assert world.recursive.lookups[(host, "A")] == 1 and world.recursive.lookups[(host, "AAAA")] == 1
    assert r.addresses.lookups == 2


def test_ipv6_addresses_are_listed_even_without_ipv6(world, net):
    info, r = delegation(world, "v6only.test.", ipv6=False)
    assert info.status == Deleg.OK
    assert run(r.ns_addresses(info)) == [(N("ns1.v6only.test."), [], ["fd00:4::1"])]


def test_ipv6_off_never_sends_to_ipv6_servers(world, net):
    r = resolver(world, ipv6=False)
    assert "fd00::2" not in r.zones[dns.name.root].servers
    run(r.get_delegation(N("hosted1.test.")))
    assert all(":" not in ip for ip, *_ in net.log)
    assert all(":" not in ip for z in r.zones.values() for ip in z.servers)


def test_ipv6_on_uses_ipv6_servers(world, net):
    for ip in ("10.0.0.1", "10.0.0.2"):
        net.servers[ip].mode = "timeout"
    r = resolver(world, ipv6=True)
    assert "fd00::2" in r.zones[dns.name.root].servers
    info = run(r.get_delegation(N("secure.test.")))
    assert info.status == Deleg.OK and r.parent_secure(info)  # only the IPv6 root server answered
    assert net.count(ip="fd00::2") >= 2


def test_name_server_without_addresses(world, net):
    world.recursive.fail.add("ns1.provider.test.")
    info, r = delegation(world, "hosted1.test.")
    addrs = run(r.ns_addresses(info))
    assert addrs[0] == (N("ns1.provider.test."), [], [])
    assert addrs[1][1] == ["10.3.0.2"]


def reply(flags: str, rcode: str, authority: str = "") -> dns.message.Message:
    return dns.message.from_text(f"id 1\nflags QR {flags}\nrcode {rcode}\n;QUESTION\nwww.x.test. IN NS\n"
                                 f";AUTHORITY\n{authority}")


@pytest.mark.parametrize("msg,usable", [
    (reply("AA", "NOERROR"), True),  # authoritative NODATA
    (reply("AA", "NXDOMAIN"), True),
    (reply("", "NOERROR", "x.test. 300 IN NS ns.x.test.\n"), True),  # referral down toward the name
    (reply("", "NOERROR", "www.x.test. 300 IN NS ns.x.test.\n"), True),
    (reply("", "NOERROR", ". 300 IN NS a.root-servers.test.\n"), False),  # upward referral: lame
    (reply("", "NOERROR", "test. 300 IN NS ns.test.\n"), False),  # the asked zone itself: lame
    (reply("", "NOERROR", "other.test. 300 IN NS ns.other.test.\n"), False),  # sideways
    (reply("", "NOERROR"), False),  # empty non-authoritative
    (reply("", "NXDOMAIN"), False),
    (reply("AA", "SERVFAIL"), False),
    (reply("AA", "REFUSED"), False),
])
def test_usable_answers(msg, usable):
    assert DL._usable(msg, N("test."), N("www.x.test.")) is usable


def test_glue_only_for_the_named_hosts():
    msg = dns.message.from_text(
        "id 1\nflags QR\n;QUESTION\nx.test. IN NS\n;ADDITIONAL\n"
        "ns1.x.test. 300 IN A 192.0.2.1\nns1.x.test. 300 IN AAAA 2001:db8::1\n"
        "other.test. 300 IN A 192.0.2.9\nns1.x.test. 300 IN TXT \"no\"\n")
    glue = DL._glue(msg, [N("ns1.x.test."), N("ns2.x.test.")])
    assert glue == {N("ns1.x.test."): ["192.0.2.1", "2001:db8::1"]}


# ---- AddressCache ---------------------------------------------------------------------------------


class SlowLookup:
    def __init__(self, answers=None, error: Exception | None = None):
        self.answers = answers or {}
        self.error = error
        self.calls: list[tuple[str, int]] = []

    async def lookup(self, name, rdtype):
        self.calls.append((name.to_text(), rdtype))
        for _ in range(3):
            await asyncio.sleep(0)
        if self.error is not None:
            raise self.error
        return list(self.answers.get((name.to_text(), rdtype), []))


def test_address_cache_single_flight_under_concurrency():
    backend = SlowLookup({("ns.x.", T.A): ["192.0.2.2", "192.0.2.1", "192.0.2.1"], ("ns.x.", T.AAAA): ["2001:db8::1"]})
    cache = DL.AddressCache(backend)

    async def many():
        return await asyncio.gather(*(cache.addresses(N("ns.x.")) for _ in range(100)))

    results = run(many())
    assert all(r == (["192.0.2.1", "192.0.2.2"], ["2001:db8::1"]) for r in results)  # sorted, deduped
    assert sorted(backend.calls) == [("ns.x.", T.A), ("ns.x.", T.AAAA)]
    assert cache.lookups == 1


def test_address_cache_caches_empty_answers():
    backend = SlowLookup()
    cache = DL.AddressCache(backend)

    async def twice():
        return await cache.addresses(N("gone.x.")), await cache.addresses(N("gone.x."))

    assert run(twice()) == (([], []), ([], []))
    assert len(backend.calls) == 2  # A and AAAA, once


def test_address_cache_errors_reach_every_waiter_and_are_not_cached():
    backend = SlowLookup(error=RuntimeError("resolver down"))
    cache = DL.AddressCache(backend)

    async def many():
        return await asyncio.gather(*(cache.addresses(N("ns.x.")) for _ in range(5)), return_exceptions=True)

    results = run(many())
    assert all(isinstance(r, RuntimeError) for r in results)
    assert N("ns.x.") not in cache.cache and cache._pending == {}
    backend.error = None
    assert run(cache.addresses(N("ns.x."))) == ([], [])


# ---- the whole world ----------------------------------------------------------------------------


def test_every_scenario_domain(world, net):
    r = resolver(world)
    names = sorted(world.expect)

    async def all_of_them():
        return await asyncio.gather(*(r.get_delegation(N(n + ".")) for n in names))

    infos = dict(zip(names, run(all_of_them())))
    for name, info in infos.items():
        if name == "nonexistent.test":
            assert info.status == Deleg.NXDOMAIN
            continue
        if name == "inzone.test":
            assert info.status == Deleg.NO_ZONE_CUT
            continue
        assert info.status == Deleg.OK, name
        assert ds_texts(info.ds) == ds_texts(parent_ds(world, name)), name
        spec = world.specs[name + "."]
        assert info.parent.name == N(spec.parent), name
        insecure_parent = spec.parent in ("unsig.", "brokentld.")
        assert r.parent_secure(info) is not insecure_parent, name
        if info.ds and not insecure_parent:
            assert info.ds_rrsig_valid is (name != "dsrrsig.test"), name


def test_resolver_accepts_a_clock(world, net):
    times = []

    def clock():
        times.append(1)
        return SCAN_TIME

    engine = QueryEngine(world.network, qps_per_ip=1e9, burst=1e9, timeout=0.01, retries=1, sleep=_no_sleep)
    r = DL.DelegationResolver(engine, [ip for _, ip in world.root_hints], world.trust_anchor, clock,
                              addresses=DL.AddressCache(world.recursive))
    info = run(r.get_delegation(N("secure.test.")))
    assert info.ds_rrsig_valid is True and r.parent_secure(info) and times


def test_root_server_list_is_complete():
    names = {name for name, _ in DL.ROOT_SERVERS}
    assert names == {f"{c}.root-servers.net" for c in "abcdefghijklm"}

    v4 = [ip for _, ip in DL.ROOT_SERVERS if ipaddress.ip_address(ip).version == 4]
    v6 = [ip for _, ip in DL.ROOT_SERVERS if ipaddress.ip_address(ip).version == 6]
    assert len(v4) == len(v6) == 13 and len(set(v4 + v6)) == 26
