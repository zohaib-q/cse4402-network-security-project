"""Tests for denial.py: NSEC/NSEC3 proofs.

Three sources of truth:
1. RFC 5155 Appendix A/B (the NSEC3 spec's example zone, salt aabbccdd, 12 iterations),
   read from tests/fixtures/rfc5155.txt: its hashes, NSEC3 records, and the seven example
   responses with their original signatures.
2. Hand-built NSEC records for each rule (wrap-around, delegation points, ENTs).
3. Signed fake zones, probed with hundreds of random names, plus forged proofs.
"""

from __future__ import annotations

import base64
import random
import re
from datetime import datetime, timedelta, timezone

import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.rrset
import pytest

import rfc5155_fixture as RFC
from conftest import SCAN_TIME
from dnssec_scan import denial as DN
from dnssec_scan.constants import Problem as P
from fakedns.probe import ask
from fakedns.world import build_world, cached_world

T = dns.rdatatype
N = dns.name.from_text

# ---- RFC 5155 example zone --------------------------------------------------------------------

RFC_ZONE = N("example.")
RFC_SALT, RFC_ITER = "aabbccdd", 12
# Appendix A, "hashed owner names" (verbatim).
RFC_HASHES = {
    "example.": "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
    "a.example.": "35mthgpgcu1qg68fab165klnsnk3dpvl",
    "ai.example.": "gjeqe526plbf1g8mklp59enfd789njgi",
    "ns1.example.": "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
    "ns2.example.": "q04jkcevqvmu85r014c7dkba38o0ji5r",
    "w.example.": "k8udemvp1j2f7eg6jebps17vp3n8i58h",
    "*.w.example.": "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
    "x.w.example.": "b4um86eghhds6nea196smvmlo4ors995",
    "y.w.example.": "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
    "x.y.w.example.": "2vptu5timamqttgl4luu9kg21e0aor3s",
    "xx.example.": "t644ebqk9bibcna874givr6joj62mlhv",
    "2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.": "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
}
# Types at each name in the Appendix A zone (empty = empty non-terminal).
RFC_TYPES = {
    "example.": "MX DNSKEY NS SOA NSEC3PARAM RRSIG",
    "a.example.": "NS DS RRSIG",
    "ai.example.": "A HINFO AAAA RRSIG",
    "ns1.example.": "A RRSIG",
    "ns2.example.": "A RRSIG",
    "w.example.": "",
    "*.w.example.": "MX RRSIG",
    "x.w.example.": "MX RRSIG",
    "y.w.example.": "",
    "x.y.w.example.": "MX RRSIG",
    "xx.example.": "A HINFO AAAA RRSIG",
    "2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.": "A RRSIG",
}
# Appendix A NSEC3 records (verbatim): owner hash -> (next hash, types).
RFC_VERBATIM_RECORDS = {
    "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom": ("2t7b4g4vsa5smi47k61mv5bv1a22bojr", "MX DNSKEY NS SOA NSEC3PARAM RRSIG"),
    "2t7b4g4vsa5smi47k61mv5bv1a22bojr": ("2vptu5timamqttgl4luu9kg21e0aor3s", "A RRSIG"),
    "2vptu5timamqttgl4luu9kg21e0aor3s": ("35mthgpgcu1qg68fab165klnsnk3dpvl", "MX RRSIG"),
    "35mthgpgcu1qg68fab165klnsnk3dpvl": ("b4um86eghhds6nea196smvmlo4ors995", "NS DS RRSIG"),
}


def rfc_chain(flags: int = 1) -> dict[str, dns.rdata.Rdata]:
    by_hash = {h: name for name, h in RFC_HASHES.items()}
    hashes = sorted(by_hash)
    out = {}
    for i, h in enumerate(hashes):
        nxt = hashes[(i + 1) % len(hashes)]
        text = f"1 {flags} {RFC_ITER} {RFC_SALT} {nxt.upper()} {RFC_TYPES[by_hash[h]]}".strip()
        out[h] = dns.rdata.from_text("IN", "NSEC3", text)
    return out


def recs_from(chain: dict[str, dns.rdata.Rdata], owners=None) -> DN._Records:
    owners = owners if owners is not None else list(chain)
    return DN._Records(nsec3=[(base64.b32hexdecode(o.upper()), chain[o]) for o in owners])


def needed(name: str) -> str:
    return RFC_HASHES[name]


def h(name: str) -> str:
    return dns.dnssec.nsec3_hash(name, RFC_SALT, RFC_ITER, 1).lower()


def covering_owner(chain, name: str) -> str:
    target = h(name)
    for o in sorted(chain):
        nxt = base64.b32hexencode(chain[o].next).decode().lower()
        if (o < target < nxt) if o < nxt else (target > o or target < nxt):
            return o
    raise AssertionError(f"nothing covers {name}")


def test_dnspython_reproduces_every_rfc_hash():
    for name, expected in RFC_HASHES.items():
        assert h(name) == expected, name


def test_built_chain_matches_the_rfc_verbatim_records():
    chain = rfc_chain()
    for owner, (nxt, types) in RFC_VERBATIM_RECORDS.items():
        rd = chain[owner]
        assert base64.b32hexencode(rd.next).decode().lower() == nxt
        assert set(rd.to_text().upper().split()[5:]) == set(types.split())
        assert rd.flags == 1 and rd.iterations == 12 and rd.salt == bytes.fromhex("aabbccdd")


def nx(recs, qname):
    return DN._nsec3_nxdomain(DN.DenialResult(), recs, N(qname), RFC_ZONE)


def nodata(recs, qname, qtype):
    return DN.check_nodata(None, N(qname), qtype, RFC_ZONE, None, SCAN_TIME, _res=DN.DenialResult(), _recs=recs)


def test_b1_name_error_with_the_whole_chain():
    res = nx(recs_from(rfc_chain()), "a.c.x.w.example.")
    assert res.ok and res.problems == []


def test_b1_minimal_proof_is_the_three_records_in_the_rfc():
    chain = rfc_chain()
    proof = {needed("x.w.example."), covering_owner(chain, "c.x.w.example."), covering_owner(chain, "*.x.w.example.")}
    # RFC 5155 B.1 answers with exactly these three NSEC3 records.
    assert proof == {"b4um86eghhds6nea196smvmlo4ors995", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
                     "35mthgpgcu1qg68fab165klnsnk3dpvl"}
    assert nx(recs_from(chain, sorted(proof)), "a.c.x.w.example.").ok


@pytest.mark.parametrize("drop,why", [
    # Without x.w.example's record, the best provable encloser is the apex, and then
    # the next closer (w.example) is an existing name that nothing covers.
    ("x.w.example.", "next closer w.example. not covered"),
    ("cover:c.x.w.example.", "next closer"),
    ("cover:*.x.w.example.", "wildcard"),
])
def test_b1_each_piece_of_the_proof_is_required(drop, why):
    chain = rfc_chain()
    proof = {needed("x.w.example."), covering_owner(chain, "c.x.w.example."), covering_owner(chain, "*.x.w.example.")}
    gone = covering_owner(chain, drop[6:]) if drop.startswith("cover:") else needed(drop)
    res = nx(recs_from(chain, sorted(proof - {gone})), "a.c.x.w.example.")
    assert not res.ok and P.DENIAL_INVALID in res.problems
    assert any(why in n for n in res.notes), res.notes


def test_nxdomain_for_an_existing_name_is_rejected():
    res = nx(recs_from(rfc_chain()), "x.w.example.")
    assert not res.ok and any("exists" in n for n in res.notes)


def test_b2_nodata():
    chain = rfc_chain()
    recs = recs_from(chain, [needed("ns1.example.")])
    assert nodata(recs, "ns1.example.", T.MX).ok
    bad = nodata(recs, "ns1.example.", T.A)  # ns1 does have an A record
    assert not bad.ok and P.DENIAL_INVALID in bad.problems


def test_b2_1_nodata_at_an_empty_non_terminal():
    assert nodata(recs_from(rfc_chain(), [needed("y.w.example.")]), "y.w.example.", T.A).ok


def test_b3_opt_out_ds_nodata():
    chain = rfc_chain(flags=1)
    recs = recs_from(chain, [needed("example."), covering_owner(chain, "c.example.")])
    assert nodata(recs, "c.example.", T.DS).ok
    no_opt_out = rfc_chain(flags=0)
    recs0 = recs_from(no_opt_out, [needed("example."), covering_owner(no_opt_out, "c.example.")])
    assert not nodata(recs0, "c.example.", T.DS).ok


def test_b4_wildcard_next_closer_is_covered():
    chain = rfc_chain()
    n3 = DN._Nsec3(recs_from(chain))
    assert n3.covering(N("z.w.example.")) is not None
    assert covering_owner(chain, "z.w.example.") == "q04jkcevqvmu85r014c7dkba38o0ji5r"


def test_mixed_nsec3_parameters_are_rejected():
    chain = rfc_chain()
    proof = [needed("x.w.example."), covering_owner(chain, "c.x.w.example."), covering_owner(chain, "*.x.w.example.")]
    recs = recs_from(chain, proof)
    h0, rd0 = recs.nsec3[0]
    recs.nsec3[0] = (h0, rd0.replace(iterations=0))
    res = nx(recs, "a.c.x.w.example.")
    assert not res.ok and any("disagree" in n for n in res.notes)


def test_unknown_hash_algorithm_records_are_ignored():
    chain = rfc_chain()
    recs = DN._Records(nsec3=[(b"\x00" * 20, chain[needed("example.")].replace(algorithm=2))])
    res = nx(recs, "a.c.x.w.example.")
    assert res.ok and any("unknown hash" in n for n in res.notes)


def test_nsec3_hash_order_wraps_around():
    chain = rfc_chain()
    last = sorted(chain)[-1]  # t644...: its next is the first hash, 0p9m...
    assert base64.b32hexencode(chain[last].next).decode().lower() == sorted(chain)[0]


# ---- RFC 5155 text (tests/fixtures/rfc5155.txt) -----------------------------------------------


def test_fixture_is_rfc_5155():
    assert "Request for Comments: 5155" in RFC.text()
    assert "DNS Security (DNSSEC) Hashed Authenticated Denial of Existence" in RFC.text()


def test_rfc_constants_are_copied_from_the_rfc_text():
    assert RFC.appendix_a_hashes() == RFC_HASHES
    printed = {owner: (nxt, types) for owner, nxt, types in RFC.nsec3_records()}
    for owner, (nxt, types) in RFC_VERBATIM_RECORDS.items():
        assert printed[owner] == (nxt, frozenset(types.split()))


def test_every_hash_written_in_the_rfc_is_reproduced():
    found = RFC.all_hash_comments()
    assert len(found) == 16  # the 12 zone names + 4 names used in the Appendix B examples
    for name, expected in found.items():
        assert h(name) == expected, name


def test_every_nsec3_record_printed_in_the_rfc_matches_the_built_chain():
    chain = rfc_chain()
    printed = RFC.nsec3_records()
    assert {owner for owner, _, _ in printed} == set(chain)  # the whole chain appears at least once
    for owner, nxt, types in printed:
        rd = chain[owner]
        assert base64.b32hexencode(rd.next).decode().lower() == nxt, owner
        assert {T.to_text(t) for t in DN._types(rd)} == set(types), owner


def rfc_check(title: str, msg=None, now=RFC.SIG_TIME):
    """Run the RFC's own Appendix B response through the check the scanner uses for it."""
    reply, qname, qtype = RFC.response(title)
    msg = msg or reply
    keys = RFC.dnskeys()
    if msg.rcode() == dns.rcode.NXDOMAIN or msg.answer:
        return DN.check_nonexistent(msg, qname, RFC_ZONE, keys, now, qtype=qtype)
    if title == "B.3.":  # a referral to unsigned c.example: the proof is for "no DS at c.example"
        return DN.check_nodata(msg, N("c.example."), T.DS, RFC_ZONE, keys, now)
    return DN.check_nodata(msg, qname, qtype, RFC_ZONE, keys, now)


@pytest.mark.parametrize("title,wildcard", [
    ("B.1.", False),  # name error
    ("B.2.", False),  # no data
    ("B.2.1.", False),  # no data at an empty non-terminal
    ("B.3.", False),  # opt-out referral (no DS)
    ("B.4.", True),  # wildcard expansion
    ("B.5.", True),  # wildcard no data
    ("B.6.", False),  # DS asked of the child apex
])
def test_rfc_appendix_b_responses_prove_with_their_real_signatures(title, wildcard):
    res = rfc_check(title)
    assert res.ok and res.problems == [] and res.notes == [], (res.problems, res.notes)
    assert res.algorithms == {7}  # RSASHA1-NSEC3-SHA1, the RFC's key algorithm
    assert res.earliest_expiration == datetime(2015, 4, 20, 23, 59, 59, tzinfo=timezone.utc)
    info = res.info
    assert (info.kind, info.nsec3_hash_alg, info.iterations, info.salt_length) == ("NSEC3", 1, 12, 4)
    assert info.opt_out is True and info.compact is False and info.wildcard is wildcard


@pytest.mark.parametrize("title", RFC.SECTIONS)
def test_rfc_responses_checked_today_report_expired_signatures(title):
    res = rfc_check(title, now=SCAN_TIME)  # the RFC's signatures expired in 2015
    assert not res.ok and res.problems == [P.RRSIG_EXPIRED]


@pytest.mark.parametrize("title", RFC.SECTIONS)
def test_rfc_responses_with_a_tampered_nsec3_signature_fail(title):
    msg, _, _ = RFC.response(title)
    sigs = next(rr for rr in msg.authority if rr.rdtype == T.RRSIG and rr.covers == T.NSEC3)
    sig = next(iter(sigs))
    sigs.clear()
    sigs.add(sig.replace(signature=bytes(len(sig.signature))))
    res = rfc_check(title, msg)
    assert not res.ok and P.RRSIG_INVALID in res.problems and P.DENIAL_INVALID in res.problems


def test_rfc_responses_do_not_prove_other_questions():
    keys = RFC.dnskeys()
    b2, _, _ = RFC.response("B.2.")
    res = DN.check_nodata(b2, N("ns1.example."), T.A, RFC_ZONE, keys, RFC.SIG_TIME)  # ns1 has an A
    assert not res.ok and P.DENIAL_INVALID in res.problems
    b5, _, _ = RFC.response("B.5.")
    res = DN.check_nodata(b5, N("a.z.w.example."), T.MX, RFC_ZONE, keys, RFC.SIG_TIME)  # *.w has an MX
    assert not res.ok and any("bitmap includes MX" in n for n in res.notes)
    b6, _, _ = RFC.response("B.6.")
    res = DN.check_nodata(b6, N("example."), T.MX, RFC_ZONE, keys, RFC.SIG_TIME)
    assert not res.ok
    b1, _, _ = RFC.response("B.1.")
    res = DN.check_nonexistent(b1, N("b.c.x.w.example."), RFC_ZONE, keys, RFC.SIG_TIME)  # still proven
    assert res.ok
    res = DN.check_nonexistent(b1, N("a.ai.example."), RFC_ZONE, keys, RFC.SIG_TIME)
    assert not res.ok and P.DENIAL_INVALID in res.problems


def test_rfc_proof_with_records_removed_fails():
    for title in ("B.1.", "B.5."):
        msg, _, _ = RFC.response(title)
        for victim in [rr.name for rr in msg.authority if rr.rdtype == T.NSEC3]:
            trimmed, _, _ = RFC.response(title)
            trimmed.authority = [rr for rr in trimmed.authority if rr.name != victim]
            res = rfc_check(title, trimmed)
            assert not res.ok and P.DENIAL_INVALID in res.problems, (title, victim)


# ---- NSEC rules on hand-built records ----------------------------------------------------------------


ZONE = N("example.")


def nsec(owner: str, nxt: str, types: str = "A RRSIG NSEC"):
    return (N(owner), dns.rdata.from_text("IN", "NSEC", f"{nxt} {types}"))


def nsec_recs(*items):
    return DN._Records(nsec=list(items))


def nsec_nx(recs, qname):
    return DN._nsec_nxdomain(DN.DenialResult(), recs, N(qname), ZONE)


def test_covers_with_wrap_around():
    assert DN._covers(N("a.example."), N("c.example."), N("b.example."), ZONE)
    assert not DN._covers(N("a.example."), N("c.example."), N("d.example."), ZONE)
    assert not DN._covers(N("a.example."), N("c.example."), N("a.example."), ZONE)  # strict
    assert DN._covers(N("z.example."), N("example."), N("zz.example."), ZONE)  # last NSEC wraps


def test_nsec_nxdomain_with_qname_and_wildcard_covered():
    recs = nsec_recs(nsec("example.", "a.example.", "SOA NS RRSIG NSEC DNSKEY"), nsec("a.example.", "m.example."))
    assert nsec_nx(recs, "b.example.").ok


def test_nsec_nxdomain_past_the_last_name():
    recs = nsec_recs(nsec("example.", "a.example.", "SOA NS RRSIG NSEC DNSKEY"), nsec("m.example.", "example."))
    assert nsec_nx(recs, "zz.example.").ok


def test_nsec_nxdomain_needs_the_wildcard_denied():
    recs = nsec_recs(nsec("a.example.", "m.example."))
    res = nsec_nx(recs, "b.example.")
    assert not res.ok and any("wildcard" in n for n in res.notes)


def test_nsec_nxdomain_rejected_when_the_wildcard_exists():
    recs = nsec_recs(nsec("*.example.", "m.example."))
    res = nsec_nx(recs, "b.example.")
    assert not res.ok


def test_nsec_nxdomain_rejected_when_nothing_covers():
    recs = nsec_recs(nsec("example.", "a.example.", "SOA NS RRSIG NSEC DNSKEY"), nsec("c.example.", "d.example."))
    res = nsec_nx(recs, "b.example.")
    assert not res.ok and any("no NSEC covers" in n for n in res.notes)


def test_nsec_from_a_delegation_point_cannot_deny_names_below_it():
    recs = nsec_recs(nsec("example.", "a.example.", "SOA NS RRSIG NSEC DNSKEY"),
                     nsec("sub.example.", "z.example.", "NS RRSIG NSEC"))
    res = nsec_nx(recs, "x.sub.example.")
    assert not res.ok and any("delegation point" in n for n in res.notes)


def test_nsec_nxdomain_rejected_when_the_qname_owns_an_nsec():
    res = nsec_nx(nsec_recs(nsec("b.example.", "c.example.")), "b.example.")
    assert not res.ok and any("exists" in n for n in res.notes)


def test_closest_encloser_below_the_apex():
    # x.a.example doesn't exist; a.example does. The wildcard to deny is *.a.example.
    recs = nsec_recs(nsec("a.example.", "b.a.example."), nsec("b.a.example.", "c.example."))
    assert nsec_nx(recs, "x.a.example.").ok


def nsec_nodata(recs, qname, qtype):
    return DN.check_nodata(None, N(qname), qtype, ZONE, None, SCAN_TIME, _res=DN.DenialResult(), _recs=recs)


def test_nsec_nodata_rules():
    assert nsec_nodata(nsec_recs(nsec("www.example.", "z.example.", "A RRSIG NSEC")), "www.example.", T.AAAA).ok
    assert not nsec_nodata(nsec_recs(nsec("www.example.", "z.example.", "A RRSIG NSEC")), "www.example.", T.A).ok
    assert not nsec_nodata(nsec_recs(nsec("www.example.", "z.example.", "CNAME RRSIG NSEC")),
                           "www.example.", T.A).ok
    # Empty non-terminal: b.example has nothing, but x.b.example exists.
    assert nsec_nodata(nsec_recs(nsec("a.example.", "x.b.example.")), "b.example.", T.A).ok
    assert not nsec_nodata(nsec_recs(nsec("a.example.", "c.example.")), "b.example.", T.A).ok


def test_nsec_wildcard_nodata():
    # RFC 4035 3.1.3.4: qname is covered (no exact match), and *.w.example exists without AAAA.
    cover = nsec("a.example.", "w.example.", "A RRSIG NSEC")
    wild = nsec("*.w.example.", "x.w.example.", "MX RRSIG NSEC")
    res = nsec_nodata(nsec_recs(cover, wild), "a.z.w.example.", T.AAAA)
    assert not res.ok  # neither NSEC covers a.z.w.example
    good_cover = nsec("x.w.example.", "example.", "MX RRSIG NSEC")
    res = nsec_nodata(nsec_recs(good_cover, wild), "a.z.w.example.", T.AAAA)
    assert res.ok and res.info.wildcard
    res = nsec_nodata(nsec_recs(good_cover, wild), "a.z.w.example.", T.MX)  # the wildcard has MX
    assert not res.ok and any("bitmap includes MX" in n for n in res.notes)
    res = nsec_nodata(nsec_recs(good_cover), "a.z.w.example.", T.AAAA)  # no wildcard NSEC
    assert not res.ok and not res.info.wildcard


def test_nx_label():
    labels = {DN.nx_label() for _ in range(200)}
    assert len(labels) == 200
    assert all(re.fullmatch(r"nx-[a-z0-9]{12}", label) for label in labels)


# ---- signed fake zones ---------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def world():
    return cached_world(SCAN_TIME)


def keys_of(world, zone):
    z = world.zone(zone)
    return z.get(z.origin, T.DNSKEY)


def check_nx(world, zone, qname, ip_index=0, qtype=T.A):
    ip = world.ns_ips(zone.rstrip("."))[ip_index] if zone not in ("test.",) else "10.1.0.1"
    msg = ask(world, ip, N(qname), qtype)
    return msg, DN.check_nonexistent(msg, N(qname), N(zone), keys_of(world, zone), SCAN_TIME, qtype)


def random_names(zone: str, count: int, seed: int) -> list[str]:
    rnd = random.Random(seed)
    parents = ["", "www.", "nx-deep.www."]
    out = []
    for _ in range(count):
        label = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789-") for _ in range(rnd.randint(1, 20)))
        label = label.strip("-") or "q"
        out.append(f"{label}.{rnd.choice(parents)}{zone}")
    return out


@pytest.mark.parametrize("zone", ["secure.test.", "secure-nsec3.test.", "nsec3iter.test.", "optout.test.",
                                  "kskzsk.test.", "nsec.example."])
def test_hundreds_of_random_nonexistent_names_all_prove(world, zone):
    z = world.zone(zone)
    for qname in random_names(zone, 150, seed=hash(zone) & 0xFFFF):
        if z.exists(N(qname)):
            continue
        msg, res = check_nx(world, zone, qname)
        assert msg.rcode() == dns.rcode.NXDOMAIN
        assert res.ok and res.problems == [], (qname, res.notes)


def test_tld_opt_out_chain_proves_nonexistence(world):
    for qname in random_names("test.", 100, seed=7):
        z = world.zone("test.")
        if z.exists(N(qname)) or z.cut_above(N(qname)) is not None:
            continue
        msg = ask(world, "10.1.0.1", N(qname), T.A)
        res = DN.check_nonexistent(msg, N(qname), N("test."), keys_of(world, "test."), SCAN_TIME)
        assert res.ok, (qname, res.notes)
        assert res.info.opt_out is True


def test_proof_for_one_name_does_not_prove_another(world):
    msg, res = check_nx(world, "secure.test.", "nx-aaa.secure.test.")
    assert res.ok
    forged = DN.check_nonexistent(msg, N("www.secure.test."), N("secure.test."),
                                  keys_of(world, "secure.test."), SCAN_TIME)
    assert not forged.ok and P.DENIAL_INVALID in forged.problems


def test_removing_any_nsec3_record_breaks_the_proof(world):
    msg, res = check_nx(world, "secure-nsec3.test.", "nx-q1.www.secure-nsec3.test.")
    assert res.ok
    nsec3_sets = [rr for rr in msg.authority if rr.rdtype == T.NSEC3]
    assert len(nsec3_sets) >= 2
    for victim in nsec3_sets:
        trimmed = dns.message.from_wire(msg.to_wire())
        trimmed.authority = [rr for rr in trimmed.authority
                             if not (rr.name == victim.name and rr.rdtype in (T.NSEC3, T.RRSIG))]
        if len({rr.name for rr in trimmed.authority if rr.rdtype == T.NSEC3}) == len(nsec3_sets):
            continue  # the same record served two roles
        r = DN.check_nonexistent(trimmed, N("nx-q1.www.secure-nsec3.test."), N("secure-nsec3.test."),
                                 keys_of(world, "secure-nsec3.test."), SCAN_TIME)
        assert not r.ok


def test_missing_denial_records(world):
    msg, res = check_nx(world, "nodenial.test.", "nx-x.nodenial.test.")
    assert res.problems == [P.DENIAL_MISSING]


def test_bad_signatures_on_nsec_break_the_proof(world):
    _, res = check_nx(world, "baddenial.test.", "nx-x.baddenial.test.")
    assert res.problems == [P.DENIAL_INVALID, P.RRSIG_INVALID]


def test_expired_nsec_signatures_are_reported_as_expiry_only():
    w = build_world(SCAN_TIME)
    z = w.zone("secure.test.")
    for owner in z.denial_rrsets:
        z.resign(owner, "NSEC", SCAN_TIME - timedelta(days=20), SCAN_TIME - timedelta(days=1))
    msg = ask(w, w.ns_ips("secure.test")[0], N("nx-y.secure.test."), T.A)
    res = DN.check_nonexistent(msg, N("nx-y.secure.test."), N("secure.test."), keys_of(w, "secure.test."), SCAN_TIME)
    assert res.problems == [P.RRSIG_EXPIRED]


def test_compact_denial(world):
    msg, res = check_nx(world, "compact.test.", "nx-z.compact.test.")
    assert msg.rcode() == dns.rcode.NOERROR
    assert res.ok and res.info.kind == "NSEC" and res.info.compact


def test_compact_denial_bitmap_must_not_list_the_queried_type(world):
    msg, res = check_nx(world, "compact.test.", "nx-z.compact.test.", qtype=T.NXNAME)
    assert not res.ok and P.DENIAL_INVALID in res.problems


def test_wildcard_answers(world):
    for zone, kind in (("wildcard.test.", "NSEC"), ("wildcard3.test.", "NSEC3")):
        msg, res = check_nx(world, zone, f"nx-w.{zone}")
        assert msg.answer and res.ok and res.info.wildcard and res.info.kind == kind, res.notes


def test_wildcard_answer_without_denial_is_missing(world):
    msg, _ = check_nx(world, "wildcard.test.", "nx-w.wildcard.test.")
    stripped = dns.message.from_wire(msg.to_wire())
    stripped.authority = []
    res = DN.check_nonexistent(stripped, N("nx-w.wildcard.test."), N("wildcard.test."),
                               keys_of(world, "wildcard.test."), SCAN_TIME)
    assert P.DENIAL_MISSING in res.problems


def test_a_real_record_at_the_probe_name_is_not_an_error(world):
    msg = ask(world, world.ns_ips("secure.test")[0], N("www.secure.test."), T.A)
    res = DN.check_nonexistent(msg, N("www.secure.test."), N("secure.test."), keys_of(world, "secure.test."), SCAN_TIME)
    assert res.ok and res.info is None


def test_unexpected_rcode_is_invalid(world):
    msg, _ = check_nx(world, "secure.test.", "nx-r.secure.test.")
    msg.set_rcode(dns.rcode.SERVFAIL)
    res = DN.check_nonexistent(msg, N("nx-r.secure.test."), N("secure.test."), keys_of(world, "secure.test."), SCAN_TIME)
    assert not res.ok and P.DENIAL_INVALID in res.problems


def test_apex_nodata_nsec3(world):
    msg = ask(world, world.ns_ips("noapexa.test")[0], N("noapexa.test."), T.A)
    res = DN.check_nodata(msg, N("noapexa.test."), T.A, N("noapexa.test."), keys_of(world, "noapexa.test."), SCAN_TIME)
    assert res.ok
