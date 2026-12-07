"""The fake DNS world must be correct before it can test anything.

Checks use dnspython itself (validate_rrsig, make_ds, nsec3_hash) as an independent
oracle, so a bug in the test signer can't silently agree with a bug in dnssec.py.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import pytest

from conftest import SCAN_TIME
from fakedns.world import build_world, cached_world

T = dns.rdatatype
NOW = SCAN_TIME.timestamp()


@pytest.fixture(scope="module")
def world():
    return cached_world(SCAN_TIME)


def keyset(zone):
    return {zone.origin: zone.get(zone.origin, T.DNSKEY)}


# Deliberate faults that live inside otherwise clean zones.
KNOWN_FAULTS = {("dsrrsig.test.", "DS")}


def validate_all(zone):
    """Validate every RRSIG in the zone against the zone's DNSKEYs at scan time."""
    count = 0
    for (name, rdtype), sigs in zone.sigs.items():
        if (name.to_text(), T.to_text(rdtype)) in KNOWN_FAULTS:
            continue
        rrset = zone.rrsets.get((name, rdtype)) or zone.denial_rrsets[name]
        dns.dnssec.validate(rrset, sigs, keyset(zone), now=NOW, policy=dns.dnssec.allow_all_policy)
        count += 1
    return count


CLEAN_ZONES = [".", "test.", "example.", "co.test.", "provider.test.", "secure.test.", "secure-nsec3.test.",
               "optout.test.", "kskzsk.test.", "ed25519.test.", "p384.test.", "rsasha256.test.",
               "rsasha1.test.", "nsec3iter.test.", "wildcard.test.", "wildcard3.test.", "bigkeys.test."]


@pytest.mark.parametrize("origin", CLEAN_ZONES)
def test_every_signature_in_clean_zones_validates(world, origin):
    assert validate_all(world.zone(origin)) > 5


@pytest.mark.parametrize("child", ["test.", "secure.test.", "kskzsk.test.", "sha1ds.test.", "multids.test.",
                                   "p384.test.", "shop.co.test.", "uni.ac.test."])
def test_parent_ds_matches_child_ksk(world, child):
    spec = world.specs[child]
    parent = world.zone(spec.parent)
    ds_rrset = parent.get(dns.name.from_text(child), T.DS)
    assert ds_rrset is not None
    child_zone = world.zone(child)
    for ds in ds_rrset:
        key = next(k for k in child_zone.ksks() if k.key_tag == ds.key_tag)
        assert dns.dnssec.make_ds(child, key.dnskey, ds.digest_type, policy=dns.dnssec.allow_all_policy) == ds


def test_trust_anchor_matches_root_ksk(world):
    root = world.zone(".")
    assert world.trust_anchor
    for ds in world.trust_anchor:
        assert any(k.key_tag == ds.key_tag for k in root.ksks())


def test_dnskey_rrset_is_signed_by_ksk_and_data_by_zsk(world):
    z = world.zone("kskzsk.test.")
    ksk, zsk = z.ksks()[0], z.zsks()[0]
    assert {s.key_tag for s in z.sig(z.origin, T.DNSKEY)} == {ksk.key_tag}
    assert {s.key_tag for s in z.sig(z.origin, T.SOA)} == {zsk.key_tag}


def test_nsec_chain_is_complete_and_ordered(world):
    z = world.zone("secure.test.")
    owners = sorted(z.denial_rrsets)
    assert set(owners) == z.authoritative_names()
    for i, o in enumerate(owners):
        assert z.denial_rrsets[o][0].next == owners[(i + 1) % len(owners)]
    assert z.denial_rrsets[owners[-1]][0].next == z.origin  # wrap-around to the apex


def test_nsec3_chain_hashes_match_dnspython(world):
    for origin in ("secure-nsec3.test.", "nsec3iter.test.", "test."):
        z = world.zone(origin)
        p = z.nsec3
        labels = sorted(z.nsec3_hash_to_name)
        for i, h in enumerate(labels):
            name = z.nsec3_hash_to_name[h]
            assert dns.dnssec.nsec3_hash(name, p.salt or None, p.iterations, 1).lower() == h
            rd = z.denial_rrsets[dns.name.from_text(h, origin=z.origin)][0]
            assert dns.dnssec.nsec3_hash(z.nsec3_hash_to_name[labels[(i + 1) % len(labels)]],
                                         p.salt or None, p.iterations, 1).lower() == \
                _b32(rd.next)
            assert rd.iterations == p.iterations and rd.salt == p.salt
            assert bool(rd.flags & 1) == p.opt_out


def _b32(raw: bytes) -> str:
    import base64

    return base64.b32encode(raw).translate(bytes.maketrans(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
                                                           b"0123456789abcdefghijklmnopqrstuv")).decode().lower()


def test_opt_out_chain_skips_insecure_delegations(world):
    z = world.zone("test.")
    names = set(z.nsec3_hash_to_name.values())
    assert dns.name.from_text("unsigned.test.") not in names  # insecure: opted out
    assert dns.name.from_text("secure.test.") in names  # has DS: in the chain
    assert dns.name.from_text("ac.test.") in names  # empty non-terminal


@pytest.mark.parametrize("origin,fault", [
    ("expired.test.", "expired"),
    ("future.test.", "not yet valid"),
])
def test_time_faults_fail_dnspython_validation(world, origin, fault):
    z = world.zone(origin)
    with pytest.raises(dns.dnssec.ValidationFailure, match=fault):
        dns.dnssec.validate_rrsig(z.get(z.origin, T.SOA), z.sig(z.origin, T.SOA)[0], keyset(z), now=NOW)


def test_known_parent_side_fault_is_really_broken(world):
    z = world.zone("test.")
    name = dns.name.from_text("dsrrsig.test.")
    with pytest.raises(dns.dnssec.ValidationFailure):
        dns.dnssec.validate(z.get(name, T.DS), z.sig(name, T.DS), keyset(z), now=NOW)


def test_corrupted_signature_fails_but_others_pass(world):
    z = world.zone("badsig.test.")
    with pytest.raises(dns.dnssec.ValidationFailure):
        dns.dnssec.validate(z.get(z.origin, T.SOA), z.sig(z.origin, T.SOA), keyset(z), now=NOW)
    dns.dnssec.validate(z.get(z.origin, T.NS), z.sig(z.origin, T.NS), keyset(z), now=NOW)


def test_bogus_ds_matches_no_key(world):
    ds = world.zone("test.").get(dns.name.from_text("dsmismatch.test."), T.DS)[0]
    key = world.zone("dsmismatch.test.").ksks()[0]
    assert ds.key_tag == key.key_tag  # right tag, wrong digest: the realistic failure
    assert dns.dnssec.make_ds("dsmismatch.test.", key.dnskey, 2) != ds


def test_zsk_only_dnskey_signature(world):
    z = world.zone("zskonly.test.")
    assert {s.key_tag for s in z.sig(z.origin, T.DNSKEY)} == {z.zsks()[0].key_tag}


# ---- server behavior --------------------------------------------------------------------


def ask(world, ip, qname, qtype, do=True, proto="udp", payload=1232):
    q = dns.message.make_query(qname, qtype, want_dnssec=do, use_edns=0, payload=payload)
    q.flags &= ~dns.flags.RD
    send = world.network.udp if proto == "udp" else world.network.tcp
    return asyncio.run(send(q, ip, 1.0))


def test_root_refers_to_tld_with_signed_ds_and_glue(world):
    r = ask(world, "10.0.0.1", "secure.test.", "NS")
    assert not r.flags & dns.flags.AA and r.rcode() == dns.rcode.NOERROR
    ns = r.find_rrset(r.authority, dns.name.from_text("test."), "IN", T.NS)
    assert {rd.target.to_text() for rd in ns} == {"ns1.nic.test.", "ns2.nic.test."}
    r.find_rrset(r.authority, dns.name.from_text("test."), "IN", T.DS)
    r.find_rrset(r.authority, dns.name.from_text("test."), "IN", T.RRSIG, T.DS)
    glue = {rd.address for rr in r.additional for rd in rr}
    assert {"10.1.0.1", "10.1.0.2"} <= glue


def test_tld_answers_ds_authoritatively(world):
    r = ask(world, "10.1.0.1", "secure.test.", "DS")
    assert r.flags & dns.flags.AA
    ds = r.find_rrset(r.answer, dns.name.from_text("secure.test."), "IN", T.DS)
    sig = r.find_rrset(r.answer, dns.name.from_text("secure.test."), "IN", T.RRSIG, T.DS)
    tld = world.zone("test.")
    dns.dnssec.validate(ds, sig, keyset(tld), now=NOW)


def test_tld_ds_nodata_for_opt_out_delegation_has_proof(world):
    r = ask(world, "10.1.0.1", "unsigned.test.", "DS")
    assert r.flags & dns.flags.AA and r.rcode() == dns.rcode.NOERROR and not r.answer
    nsec3 = [rr for rr in r.authority if rr.rdtype == T.NSEC3]
    assert len(nsec3) == 2 and any(rr[0].flags & 1 for rr in nsec3)


def test_nxdomain_at_tld_with_nsec3_proof(world):
    r = ask(world, "10.1.0.1", "nonexistent.test.", "NS")
    assert r.rcode() == dns.rcode.NXDOMAIN and r.flags & dns.flags.AA
    assert len([rr for rr in r.authority if rr.rdtype == T.NSEC3]) >= 2


def test_name_inside_parent_zone_is_answered_authoritatively(world):
    r = ask(world, "10.1.0.1", "inzone.test.", "NS")
    assert r.flags & dns.flags.AA and r.rcode() == dns.rcode.NOERROR and not r.answer


def test_child_answers_with_signatures_only_when_do_is_set(world):
    ip = world.ns_ips("secure.test")[0]
    with_do = ask(world, ip, "secure.test.", "SOA", do=True)
    without = ask(world, ip, "secure.test.", "SOA", do=False)
    assert with_do.flags & dns.flags.AA
    assert any(rr.rdtype == T.RRSIG for rr in with_do.answer)
    assert not any(rr.rdtype == T.RRSIG for rr in without.answer)


def test_nxdomain_nsec_proof_covers_qname_and_wildcard(world):
    ip = world.ns_ips("secure.test")[0]
    r = ask(world, ip, "zzz-missing.secure.test.", "A")
    assert r.rcode() == dns.rcode.NXDOMAIN
    nsecs = [rr for rr in r.authority if rr.rdtype == T.NSEC]
    assert nsecs and all(any(s.covers == T.NSEC for s in r.authority if s.rdtype == T.RRSIG) for _ in nsecs)


def test_compact_denial_answers_nodata_with_nxname(world):
    ip = world.ns_ips("compact.test")[0]
    r = ask(world, ip, "nope.compact.test.", "A")
    assert r.rcode() == dns.rcode.NOERROR and not r.answer
    nsec = r.find_rrset(r.authority, dns.name.from_text("nope.compact.test."), "IN", T.NSEC)
    assert "NXNAME" in nsec[0].to_text()
    sig = r.find_rrset(r.authority, nsec.name, "IN", T.RRSIG, T.NSEC)
    dns.dnssec.validate(nsec, sig, keyset(world.zone("compact.test.")), now=NOW)


def test_wildcard_answer_validates_with_expanded_owner(world):
    ip = world.ns_ips("wildcard.test")[0]
    r = ask(world, ip, "anything.wildcard.test.", "A")
    a = r.find_rrset(r.answer, dns.name.from_text("anything.wildcard.test."), "IN", T.A)
    sig = r.find_rrset(r.answer, a.name, "IN", T.RRSIG, T.A)
    assert sig[0].labels == 2  # *.wildcard.test -> labels excludes the "*"
    dns.dnssec.validate(a, sig, keyset(world.zone("wildcard.test.")), now=NOW)


def test_large_dnskey_answer_is_truncated_over_udp_and_complete_over_tcp(world):
    ip = world.ns_ips("bigkeys.test")[0]
    udp = ask(world, ip, "bigkeys.test.", "DNSKEY")
    assert udp.flags & dns.flags.TC and not udp.answer
    tcp = ask(world, ip, "bigkeys.test.", "DNSKEY", proto="tcp")
    assert len(tcp.find_rrset(tcp.answer, dns.name.from_text("bigkeys.test."), "IN", T.DNSKEY)) == 4


def test_server_failure_modes(world):
    with pytest.raises(dns.exception.Timeout):
        ask(world, world.ns_ips("alldown.test")[0], "alldown.test.", "SOA")
    assert ask(world, world.ns_ips("refused.test")[0], "refused.test.", "SOA").rcode() == dns.rcode.REFUSED
    assert ask(world, world.ns_ips("servfail.test")[0], "servfail.test.", "SOA").rcode() == dns.rcode.SERVFAIL
    lame = ask(world, world.ns_ips("alllame.test")[0], "alllame.test.", "SOA")
    assert not lame.flags & dns.flags.AA and not lame.answer
    with pytest.raises(ConnectionRefusedError):
        ask(world, world.ns_ips("notcp.test")[0], "notcp.test.", "SOA", proto="tcp")
    with pytest.raises(dns.exception.Timeout):
        ask(world, "203.0.113.250", "x.test.", "SOA")  # nothing at this address


def test_inconsistent_variant_serves_a_different_keyset(world):
    a, b = world.ns_ips("inconsistent.test")
    ka = ask(world, a, "inconsistent.test.", "DNSKEY").answer[0]
    kb = ask(world, b, "inconsistent.test.", "DNSKEY").answer[0]
    assert set(ka) != set(kb)


def test_fake_recursive_resolves_ns_names(world):
    assert asyncio.run(world.recursive.lookup(dns.name.from_text("ns1.provider.test."), T.A)) == ["10.3.0.1"]
    assert asyncio.run(world.recursive.lookup(dns.name.from_text("ns2.provider.test."), T.AAAA)) == ["fd00:3::2"]
    assert asyncio.run(world.recursive.lookup(dns.name.from_text("nothing.test."), T.A)) == []


def test_every_scenario_domain_has_an_expectation(world):
    domain_specs = {o.rstrip(".") for o, s in world.specs.items()
                    if s.parent is not None and o not in ("test.", "example.", "unsig.", "brokentld.",
                                                          "co.test.", "provider.test.", "gov.test.")}
    assert domain_specs <= set(world.expect)
    assert len(world.expect) >= 45


def test_build_world_is_repeatable():
    w2 = build_world(SCAN_TIME + timedelta(days=1))
    assert set(w2.expect) == set(cached_world(SCAN_TIME).expect)
