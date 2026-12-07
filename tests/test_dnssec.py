"""Tests for dnssec.py: signatures, DS matching, trust anchors, per-server evaluation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdatatype
import dns.rrset
import pytest
from dns.dnssectypes import Algorithm

from conftest import SCAN_TIME
from dnssec_scan import dnssec as D
from dnssec_scan.constants import Problem as P
from fakedns.probe import parent_ds, probe
from fakedns.world import cached_world
from fakedns.zone import bogus_ds, make_ds, make_key

T = dns.rdatatype
ZONE = dns.name.from_text("unit.test.")
FIXTURES = Path(__file__).parent / "fixtures"


def sign(rrset, key, start_days=-1, end_days=14, signer=ZONE):
    return dns.dnssec.sign(rrset, key.private, signer, key.dnskey,
                           inception=SCAN_TIME + timedelta(days=start_days),
                           expiration=SCAN_TIME + timedelta(days=end_days),
                           policy=dns.dnssec.allow_all_policy)


def soa():
    return dns.rrset.from_text(ZONE, 300, "IN", "SOA", "ns1.unit.test. h.unit.test. 1 2 3 4 5")


def keys_rrset(*keys):
    rr = dns.rrset.RRset(ZONE, dns.rdataclass.IN, T.DNSKEY)
    for k in keys:
        rr.add(k.dnskey, 3600)
    return rr


# ---- verify_rrset ---------------------------------------------------------------------------


@pytest.mark.parametrize("alg,bits", [
    (Algorithm.ECDSAP256SHA256, 0), (Algorithm.ECDSAP384SHA384, 0), (Algorithm.ED25519, 0),
    (Algorithm.RSASHA256, 2048), (Algorithm.RSASHA512, 2048), (Algorithm.RSASHA1, 1024),
])
def test_valid_signature_for_each_algorithm(alg, bits):
    k = make_key(alg, bits=bits or 2048, slot=900)
    rr = soa()
    check = D.verify_rrset(rr, [sign(rr, k)], keys_rrset(k), ZONE, SCAN_TIME)
    assert check.valid and check.problems == [] and check.algorithms == {int(alg)}
    assert check.earliest_expiration == SCAN_TIME + timedelta(days=14)


def test_missing_signature():
    k = make_key(slot=901)
    check = D.verify_rrset(soa(), [], keys_rrset(k), ZONE, SCAN_TIME)
    assert not check.valid and check.problems == [P.RRSIG_MISSING]


def test_expired_is_reported_as_expired_not_invalid():
    k = make_key(slot=901)
    rr = soa()
    check = D.verify_rrset(rr, [sign(rr, k, -30, -1)], keys_rrset(k), ZONE, SCAN_TIME)
    assert check.problems == [P.RRSIG_EXPIRED]
    assert any("expired" in n for n in check.notes)


def test_not_yet_valid():
    k = make_key(slot=901)
    rr = soa()
    check = D.verify_rrset(rr, [sign(rr, k, 1, 30)], keys_rrset(k), ZONE, SCAN_TIME)
    assert check.problems == [P.RRSIG_NOT_YET_VALID]


def test_expiry_boundary_is_exact():
    k = make_key(slot=901)
    rr = soa()
    sig = sign(rr, k, -30, 0)  # expires exactly at scan time
    assert D.verify_rrset(rr, [sig], keys_rrset(k), ZONE, SCAN_TIME).valid
    assert D.verify_rrset(rr, [sig], keys_rrset(k), ZONE, SCAN_TIME + timedelta(seconds=1)).problems == \
        [P.RRSIG_EXPIRED]


def test_bad_crypto_is_invalid():
    k = make_key(slot=901)
    rr = soa()
    sig = sign(rr, k)
    bad = sig.replace(signature=bytes(b ^ 0xFF for b in sig.signature))
    assert D.verify_rrset(rr, [bad], keys_rrset(k), ZONE, SCAN_TIME).problems == [P.RRSIG_INVALID]


def test_bad_crypto_and_expired_reports_both():
    k = make_key(slot=901)
    rr = soa()
    sig = sign(rr, k, -30, -1)
    bad = sig.replace(signature=bytes(b ^ 0xFF for b in sig.signature))
    assert D.verify_rrset(rr, [bad], keys_rrset(k), ZONE, SCAN_TIME).problems == \
        [P.RRSIG_EXPIRED, P.RRSIG_INVALID] or \
        sorted(D.verify_rrset(rr, [bad], keys_rrset(k), ZONE, SCAN_TIME).problems) == \
        sorted([P.RRSIG_INVALID, P.RRSIG_EXPIRED])


def test_data_changed_after_signing_is_invalid():
    k = make_key(slot=901)
    rr = soa()
    sig = sign(rr, k)
    tampered = dns.rrset.from_text(ZONE, 300, "IN", "SOA", "ns1.unit.test. h.unit.test. 2 2 3 4 5")
    assert D.verify_rrset(tampered, [sig], keys_rrset(k), ZONE, SCAN_TIME).problems == [P.RRSIG_INVALID]


def test_signature_by_a_key_not_in_the_keyset_is_invalid():
    k1, k2 = make_key(slot=901), make_key(slot=902)
    rr = soa()
    check = D.verify_rrset(rr, [sign(rr, k2)], keys_rrset(k1), ZONE, SCAN_TIME)
    assert check.problems == [P.RRSIG_INVALID] and any("no DNSKEY with tag" in n for n in check.notes)


def test_wrong_signer_name_is_invalid():
    k = make_key(slot=901)
    rr = soa()
    sig = sign(rr, k, signer=dns.name.from_text("other.test."))
    assert D.verify_rrset(rr, [sig], keys_rrset(k), ZONE, SCAN_TIME).problems == [P.RRSIG_INVALID]


def test_one_good_signature_is_enough_and_earliest_expiry_counts_all():
    k1, k2 = make_key(slot=901), make_key(slot=902)
    rr = soa()
    good, old = sign(rr, k1, -1, 20), sign(rr, k2, -30, -1)
    check = D.verify_rrset(rr, [old, good], keys_rrset(k1, k2), ZONE, SCAN_TIME)
    assert check.valid and check.problems == []
    assert check.earliest_expiration == SCAN_TIME - timedelta(days=1)


def test_unsupported_algorithm_signatures_are_not_errors():
    rr = soa()
    sig = dns.rdata.from_text("IN", "RRSIG",
                              f"SOA 12 2 300 20261220000000 20261201000000 1234 unit.test. {'A' * 88}")
    check = D.verify_rrset(rr, [sig], None, ZONE, SCAN_TIME)
    assert check.unsupported and not check.valid and check.problems == []


def test_wildcard_expanded_answer_validates():
    k = make_key(slot=901)
    wild = dns.rrset.from_text("*.unit.test.", 300, "IN", "A", "192.0.2.1")
    sig = sign(wild, k)
    expanded = dns.rrset.from_text("anything.unit.test.", 300, "IN", "A", "192.0.2.1")
    assert D.verify_rrset(expanded, [sig], keys_rrset(k), ZONE, SCAN_TIME).valid


def test_supported_sets():
    assert {5, 7, 8, 10, 13, 14, 15} <= D.SUPPORTED_ALGORITHMS
    assert 12 not in D.SUPPORTED_ALGORITHMS
    assert D.SUPPORTED_DIGESTS == {1, 2, 4}


# ---- DS matching and DNSKEY validation -----------------------------------------------------------


@pytest.mark.parametrize("digest", ["SHA1", "SHA256", "SHA384"])
def test_ds_matches_with_every_supported_digest(digest):
    k = make_key(slot=903)
    assert D.match_ds(ZONE, [make_ds(ZONE, k, digest)], keys_rrset(k)) == [k.dnskey]


def test_bogus_ds_matches_nothing():
    k = make_key(slot=903)
    assert D.match_ds(ZONE, [bogus_ds(k)], keys_rrset(k)) == []


def test_ds_may_point_at_a_key_without_the_sep_flag():
    zsk = make_key(ksk=False, slot=904)
    assert D.match_ds(ZONE, [make_ds(ZONE, zsk)], keys_rrset(zsk)) == [zsk.dnskey]


def test_ds_with_unsupported_digest_or_algorithm_is_unusable():
    k = make_key(slot=903)
    gost_digest = dns.rdata.from_text("IN", "DS", f"{k.key_tag} 13 3 {'ab' * 32}")
    gost_alg = dns.rdata.from_text("IN", "DS", f"{k.key_tag} 12 2 {'ab' * 32}")
    assert D.usable_ds([gost_digest, gost_alg]) == []
    good = make_ds(ZONE, k)
    assert D.usable_ds([gost_digest, good]) == [good]


def _dnskey_sigs(keyset, *keys, start=-1, end=14):
    return [sign(keyset, k, start, end) for k in keys]


def test_validate_dnskeys_happy_path():
    ksk, zsk = make_key(slot=905), make_key(ksk=False, slot=906)
    ks = keys_rrset(ksk, zsk)
    out = D.validate_dnskeys(ZONE, [make_ds(ZONE, ksk)], ks, _dnskey_sigs(ks, ksk), SCAN_TIME)
    assert out.valid is True and out.problems == [] and out.matched == [ksk.dnskey]


def test_validate_dnskeys_cases():
    ksk, zsk = make_key(slot=905), make_key(ksk=False, slot=906)
    ks = keys_rrset(ksk, zsk)
    ds = [make_ds(ZONE, ksk)]
    assert D.validate_dnskeys(ZONE, [], ks, [], SCAN_TIME).valid is None
    no_keys = D.validate_dnskeys(ZONE, ds, None, [], SCAN_TIME)
    assert no_keys.valid is False and no_keys.problems == [P.DNSKEY_MISSING]
    mismatch = D.validate_dnskeys(ZONE, [bogus_ds(ksk)], ks, _dnskey_sigs(ks, ksk), SCAN_TIME)
    assert mismatch.valid is False and mismatch.problems == [P.DS_NO_MATCHING_KEY]
    zsk_only = D.validate_dnskeys(ZONE, ds, ks, _dnskey_sigs(ks, zsk), SCAN_TIME)
    assert zsk_only.valid is False and zsk_only.problems == [P.DNSKEY_NOT_SIGNED_BY_DS_KEY]
    unsigned = D.validate_dnskeys(ZONE, ds, ks, [], SCAN_TIME)
    assert unsigned.valid is False and unsigned.problems == [P.RRSIG_MISSING]
    expired = D.validate_dnskeys(ZONE, ds, ks, _dnskey_sigs(ks, ksk, start=-30, end=-1), SCAN_TIME)
    assert expired.valid is False and expired.problems == [P.RRSIG_EXPIRED]
    gost = dns.rdata.from_text("IN", "DS", f"{ksk.key_tag} 12 2 {'ab' * 32}")
    unsup = D.validate_dnskeys(ZONE, [gost], ks, [], SCAN_TIME)
    assert unsup.valid is None and unsup.problems == [P.UNSUPPORTED_ALGORITHM]


def test_dnskey_fingerprint():
    k1, k2 = make_key(slot=907), make_key(ksk=False, slot=908)
    assert D.dnskey_fingerprint(keys_rrset(k1, k2)) == D.dnskey_fingerprint(keys_rrset(k2, k1))
    assert D.dnskey_fingerprint(keys_rrset(k1)) != D.dnskey_fingerprint(keys_rrset(k1, k2))
    assert D.dnskey_fingerprint(None) is None


# ---- trust anchors -------------------------------------------------------------------------------


def _tags(ds):
    return sorted(d.key_tag for d in ds)


def test_trust_anchors_from_the_iana_file():
    path = FIXTURES / "root-anchors.xml"
    assert _tags(D.load_trust_anchors(path, SCAN_TIME)) == [20326, 38696]
    assert _tags(D.load_trust_anchors(path, datetime(2018, 1, 1, tzinfo=timezone.utc))) == [19036, 20326]
    assert _tags(D.load_trust_anchors(path, datetime(2024, 1, 1, tzinfo=timezone.utc))) == [20326]


def test_embedded_anchors_match_the_iana_file():
    path = FIXTURES / "root-anchors.xml"
    assert sorted(D.load_trust_anchors(None, SCAN_TIME), key=lambda d: d.key_tag) == \
        sorted(D.load_trust_anchors(path, SCAN_TIME), key=lambda d: d.key_tag)
    assert _tags(D.load_trust_anchors(FIXTURES / "missing.xml", SCAN_TIME)) == [20326, 38696]


# ---- evaluate_server on the fake world --------------------------------------------------------------


@pytest.fixture(scope="module")
def world():
    return cached_world(SCAN_TIME)


def evaluate(world, domain, ip_index=0):
    return D.evaluate_server(dns.name.from_text(domain), parent_ds(world, domain),
                             probe(world, domain, ip_index), SCAN_TIME)


@pytest.mark.parametrize("domain", ["secure.test", "kskzsk.test", "ed25519.test", "p384.test", "rsasha256.test",
                                    "rsasha1.test", "multids.test", "bigkeys.test", "noapexa.test",
                                    "shop.co.test", "uni.ac.test", "nsec.example", "sha1ds.test"])
def test_secure_zones_validate(world, domain):
    ev = evaluate(world, domain)
    assert ev.chain_valid is True, ev.notes
    assert ev.problems == [] and ev.notes == []
    assert ev.has_dnskey and ev.dnskey_fingerprint
    assert ev.earliest_expiration == SCAN_TIME + timedelta(days=14)


def test_algorithms_are_recorded(world):
    assert evaluate(world, "rsasha1.test").rrsig_algorithms == [5]
    assert evaluate(world, "rsasha1.test").dnskey_algorithms == [5]
    assert evaluate(world, "ed25519.test").rrsig_algorithms == [15]


@pytest.mark.parametrize("domain,problems", [
    ("expired.test", [P.RRSIG_EXPIRED]),
    ("future.test", [P.RRSIG_NOT_YET_VALID]),
    ("badsig.test", [P.RRSIG_INVALID]),
    ("nosig.test", [P.RRSIG_MISSING]),
    ("dsmismatch.test", [P.DS_NO_MATCHING_KEY]),
    ("dsnokey.test", [P.DNSKEY_MISSING]),
    ("zskonly.test", [P.DNSKEY_NOT_SIGNED_BY_DS_KEY]),
    ("baddenial.test", [P.DENIAL_INVALID, P.RRSIG_INVALID]),
    ("nodenial.test", [P.DENIAL_MISSING]),
    ("wrongnsec.test", [P.DENIAL_INVALID]),
])
def test_broken_zones_report_exactly_their_fault(world, domain, problems):
    ev = evaluate(world, domain)
    assert ev.chain_valid is False
    assert ev.problems == problems, ev.notes
    assert ev.notes  # every failure explains itself


def test_expired_zone_reports_the_expiry_date(world):
    ev = evaluate(world, "expired.test")
    assert ev.earliest_expiration == SCAN_TIME - timedelta(days=2)


def test_island_validates_against_its_own_keys(world):
    ev = evaluate(world, "island.test")
    assert ev.chain_valid is None and ev.self_valid is True and ev.has_dnskey and ev.problems == []


def test_unsigned_zone_has_nothing_to_validate(world):
    ev = evaluate(world, "unsigned.test")
    assert not ev.has_dnskey and ev.chain_valid is None and ev.self_valid is None and ev.problems == []


def test_unsupported_algorithm_zone(world):
    ev = evaluate(world, "gost.test")
    assert ev.chain_valid is None and ev.problems == [P.UNSUPPORTED_ALGORITHM] and ev.dnskey_algorithms == [12]


def test_denial_info_nsec_and_nsec3(world):
    assert evaluate(world, "secure.test").denial.kind == "NSEC"
    d3 = evaluate(world, "secure-nsec3.test").denial
    assert (d3.kind, d3.nsec3_hash_alg, d3.iterations, d3.salt_length, d3.opt_out) == ("NSEC3", 1, 0, 0, False)
    it = evaluate(world, "nsec3iter.test").denial
    assert (it.iterations, it.salt_length) == (10, 4)
    assert evaluate(world, "optout.test").denial.opt_out is True


def test_compact_and_wildcard_denial(world):
    c = evaluate(world, "compact.test")
    assert c.chain_valid and c.denial.kind == "NSEC" and c.denial.compact
    w = evaluate(world, "wildcard.test")
    assert w.chain_valid and w.denial.wildcard and not w.denial.compact
    w3 = evaluate(world, "wildcard3.test")
    assert w3.chain_valid and w3.denial.kind == "NSEC3" and w3.denial.wildcard


def test_per_server_variants(world):
    good, bad = evaluate(world, "inconsistent.test", 0), evaluate(world, "inconsistent.test", 1)
    assert good.chain_valid and bad.chain_valid is False and bad.problems == [P.DS_NO_MATCHING_KEY]
    a, b = evaluate(world, "keyset.test", 0), evaluate(world, "keyset.test", 1)
    assert a.chain_valid and b.chain_valid and a.dnskey_fingerprint != b.dnskey_fingerprint
    half = evaluate(world, "halfunsigned.test", 1)
    assert half.chain_valid is False and half.problems == [P.DNSKEY_MISSING] and not half.has_dnskey


def test_missing_replies_are_tolerated(world):
    r = probe(world, "secure.test")
    r.a = r.nx = None  # e.g. those queries timed out
    ev = D.evaluate_server(dns.name.from_text("secure.test"), parent_ds(world, "secure.test"), r, SCAN_TIME)
    assert ev.chain_valid is True and ev.denial is None
