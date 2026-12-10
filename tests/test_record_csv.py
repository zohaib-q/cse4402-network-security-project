from datetime import datetime, timedelta, timezone

import pytest
from conftest import SCAN_TIME, make_denial, make_domain_record, make_ds, make_server_result

from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.record import (
    CSV_HEADER,
    EMPTY,
    NS_HEADER,
    CsvLayout,
    DenialInfo,
    KeyInfo,
    csv_header,
    csv_layout,
    has_ds,
    ns_rows,
    to_csv_row,
)


@pytest.fixture(scope="module")
def reg():
    return AlgorithmRegistry()


def row(rec, reg, layout=None):
    layout = layout or CsvLayout().fit(rec)
    r = to_csv_row(rec, reg, layout)
    header = csv_header(layout)
    assert len(r) == len(header)
    assert all(r), r  # no empty cells: EMPTY stands in for them
    return dict(zip(header, r))


KSK = KeyInfo(key_tag=11111, algorithm=13, flags=257, bits=256)
ZSK = KeyInfo(key_tag=22222, algorithm=13, flags=256, bits=256)


def test_secure_domain_row(reg):
    servers = [make_server_result(dnskeys=[ZSK, KSK], udp_ok=True),
               make_server_result(ns_name="ns2.example.com", ip="198.51.100.53", dnskeys=[KSK, ZSK], udp_ok=True)]
    r = row(make_domain_record(status="secure", problems=[], servers=servers), reg)
    assert r == {
        "Rank": "1",
        "Domain": "example.com",
        "Status": "secure",
        "NS_IPv4_count": "2",
        "NS_IPv6_count": "0",
        "Problems": EMPTY,
        "Signature_algorithm_count": "1",
        "Signature_algorithm_1": "13 ECDSAP256SHA256",
        "Hash_algorithms": "2 SHA-256;1 SHA-1 (NSEC3)",
        "RSA_key_sizes": EMPTY,
        "RSA_key_below_2048": EMPTY,
        "Denial": "NSEC3 opt-out=no iterations=0 salt_length=0",
        "TTLs": "NS=172800; DNSKEY=3600; DS=86400",
        "Signature_validity": "2026-12-21 12:00 UTC (14 days)",
        "TCP_supported": "yes",
        "TCP_forced": "no",
    }


def test_header_narrowest_layout():
    assert CSV_HEADER[:7] == ["Rank", "Domain", "Status", "NS_IPv4_count", "NS_IPv6_count",
                              "Signature_algorithm_count", "Signature_algorithm_1"]
    assert CSV_HEADER == csv_header(CsvLayout(1))
    assert CSV_HEADER[-1] == "TCP_forced"


def test_unsigned_unreachable_blanks(reg):
    rec = make_domain_record(
        rank=None, status="unreachable", problems=["nxdomain"], ds=[], ttls={},
        delegation="nxdomain", servers=[], parent_ns=[],
    )
    r = row(rec, reg)
    assert r["Rank"] == EMPTY and r["Problems"] == "nxdomain"
    assert set(r.values()) - {"unreachable", "nxdomain", "example.com"} == {EMPTY}


def _three_name_servers():
    return make_domain_record(rank=7, parent_ns=["a.ns.net", "b.ns.net", "c.ns.net"], servers=[
        make_server_result(ns_name="a.ns.net", ip="2001:db8::1", ip_version=6, probed=False, responsive=False,
                           asn=64501, prefix="2001:db8::/32", org="Org B"),
        make_server_result(ns_name="a.ns.net", ip="192.0.2.1", asn=64500, prefix="192.0.2.0/24", org="Org; A"),
        make_server_result(ns_name="a.ns.net", ip="192.0.2.2", asn=None, prefix=None, org=None),
        make_server_result(ns_name="b.ns.net", ip="2001:db8::2", ip_version=6, asn=64501,
                           prefix="2001:db8::/32", org="Org B"),
        make_server_result(ns_name="b.ns.net", ip="192.0.2.1", asn=64500, prefix="192.0.2.0/24", org="Org A"),
    ])  # c.ns.net has no address; 192.0.2.1 is shared by a and b


def test_ns_ip_counts_are_distinct_addresses(reg):
    r = row(_three_name_servers(), reg)
    assert (r["NS_IPv4_count"], r["NS_IPv6_count"]) == ("2", "2")


def test_ns_ip_counts_zero_when_names_have_no_address(reg):
    r = row(make_domain_record(parent_ns=["a.ns.net"], servers=[]), reg)
    assert (r["NS_IPv4_count"], r["NS_IPv6_count"]) == ("0", "0")


def test_ns_rows_one_per_address_numbered_within_the_domain():
    rows = ns_rows(_three_name_servers())
    assert all(len(r) == len(NS_HEADER) for r in rows)
    assert rows == [
        ["7", "example.com", "1", "a.ns.net", "4", "192.0.2.1", "64500", "192.0.2.0/24", "Org A"],
        ["7", "example.com", "2", "a.ns.net", "4", "192.0.2.2", EMPTY, EMPTY, EMPTY],
        ["7", "example.com", "3", "a.ns.net", "6", "2001:db8::1", "64501", "2001:db8::/32", "Org B"],
        ["7", "example.com", "4", "b.ns.net", "4", "192.0.2.1", "64500", "192.0.2.0/24", "Org A"],
        ["7", "example.com", "5", "b.ns.net", "6", "2001:db8::2", "64501", "2001:db8::/32", "Org B"],
        ["7", "example.com", "6", "c.ns.net", EMPTY, EMPTY, EMPTY, EMPTY, EMPTY],
    ]
    assert ns_rows(make_domain_record(delegation="nxdomain", servers=[], parent_ns=[])) == []


def test_layout_pads_narrow_rows_and_rejects_wide_ones(reg):
    small = make_domain_record()
    big = make_domain_record(servers=[make_server_result(dnskey_algorithms=[8, 13], rrsig_algorithms=[8, 13])])
    layout = csv_layout([small, big])
    assert layout == CsvLayout(sig_algs=2)
    r = row(small, reg, layout)
    assert r["Signature_algorithm_2"] == EMPTY
    with pytest.raises(ValueError):
        to_csv_row(big, reg, CsvLayout())


def test_algorithms_one_column_each_and_count(reg):
    s = make_server_result(rrsig_algorithms=[8, 13], dnskey_algorithms=[13, 8, 5], denial=make_denial("NSEC"))
    rec = make_domain_record(ds=[make_ds(digest_type=2), make_ds(digest_type=1), make_ds(digest_type=2)],
                             servers=[s])
    r = row(rec, reg)
    assert r["Signature_algorithm_count"] == "3"
    assert [r[f"Signature_algorithm_{i}"] for i in (1, 2, 3)] == [
        "5 RSASHA1", "8 RSASHA256", "13 ECDSAP256SHA256"]
    assert r["Hash_algorithms"] == "1 SHA-1;2 SHA-256"
    assert r["Denial"] == "NSEC"


@pytest.mark.parametrize("bits, expected", [((1024, 2048), "yes"), ((2048, 4096), "no"), ((None, None), EMPTY)])
def test_rsa_key_sizes(reg, bits, expected):
    keys = [KeyInfo(1, 8, 257, bits[0]), KeyInfo(2, 8, 256, bits[1]), KeyInfo(3, 13, 256, 256)]
    r = row(make_domain_record(servers=[make_server_result(dnskeys=keys, dnskey_algorithms=[8, 13])]), reg)
    assert r["RSA_key_below_2048"] == expected
    # RSA keys only: the ECDSA key (tag 3) is not listed.
    assert r["RSA_key_sizes"] == f"KSK 1 {bits[0] or '?'} bits;ZSK 2 {bits[1] or '?'} bits"
    assert "rsa" not in r["Problems"]


def test_rsa_keys_deduplicated_across_servers(reg):
    k1, k2 = KeyInfo(1, 8, 257, 2048), KeyInfo(2, 8, 256, 1024)
    rec = make_domain_record(servers=[make_server_result(dnskeys=[k1]),
                                      make_server_result(ns_name="ns2.example.com", dnskeys=[k1, k2])])
    assert row(rec, reg)["RSA_key_sizes"] == "KSK 1 2048 bits;ZSK 2 1024 bits"


def test_denial_variants(reg):
    compact = make_server_result(denial=DenialInfo(kind="NSEC", compact=True))
    optout = make_server_result(ns_name="ns2.example.com", denial=make_denial(
        "NSEC3", opt_out=True, iterations=10, salt_length=8, wildcard=True))
    r = row(make_domain_record(servers=[compact, optout]), reg)
    assert r["Denial"] == ("NSEC compact=yes;"
                           "NSEC3 opt-out=yes iterations=10 salt_length=8 wildcard=yes")
    same = row(make_domain_record(), reg)["Denial"]
    assert ";" not in same  # identical denials on both servers are shown once


def test_ttls_partial(reg):
    assert row(make_domain_record(ttls={"DS": 3600, "NS": 300}), reg)["TTLs"] == "NS=300; DS=3600"


@pytest.mark.parametrize("delta, expected", [
    (timedelta(days=3, hours=5), "(3 days)"),
    (timedelta(hours=5), "(0 days)"),
    (timedelta(hours=-5), "(-1 days)"),
])
def test_validity_days(reg, delta, expected):
    exp = SCAN_TIME + delta
    rec = make_domain_record(servers=[
        make_server_result(earliest_expiration=exp),
        make_server_result(ns_name="ns2.example.com", earliest_expiration=SCAN_TIME + timedelta(days=30)),
    ])
    assert row(rec, reg)["Signature_validity"] == f"{exp:%Y-%m-%d %H:%M} UTC {expected}"


def test_validity_naive_datetime(reg):
    rec = make_domain_record(scan_time=datetime(2026, 12, 7, 12, 0),
                             servers=[make_server_result(earliest_expiration=datetime(2026, 12, 9, 12, 0))])
    assert row(rec, reg)["Signature_validity"] == "2026-12-09 12:00 UTC (2 days)"


def test_validity_ignores_unresponsive(reg):
    rec = make_domain_record(servers=[
        make_server_result(),
        make_server_result(ns_name="ns2.example.com", responsive=False,
                           earliest_expiration=SCAN_TIME - timedelta(days=100)),
    ])
    assert row(rec, reg)["Signature_validity"].endswith("(14 days)")


@pytest.mark.parametrize("tcp, expected", [
    ((True, True), "yes"), ((False, False), "no"), ((True, False), "partial"),
    ((None, None), EMPTY), ((True, None), "yes"),
])
def test_tcp_supported(reg, tcp, expected):
    servers = [make_server_result(ns_name=f"ns{i}", tcp_ok=t) for i, t in enumerate(tcp)]
    assert row(make_domain_record(servers=servers), reg)["TCP_supported"] == expected


def test_tcp_supported_ignores_servers_that_answer_nothing(reg):
    servers = [make_server_result(tcp_ok=True),
               make_server_result(ns_name="ns2", responsive=False, tcp_ok=False)]
    assert row(make_domain_record(servers=servers), reg)["TCP_supported"] == "yes"


@pytest.mark.parametrize("udp, expected", [
    ((True, True), "no"), ((True, False), "partial"), ((False, False), "yes"),
    ((None, None), EMPTY), ((True, None), "no"),
])
def test_tcp_forced(reg, udp, expected):
    servers = [make_server_result(ns_name=f"ns{i}", udp_ok=u) for i, u in enumerate(udp)]
    r = row(make_domain_record(servers=servers), reg)
    assert (r["TCP_supported"], r["TCP_forced"]) == ("yes", expected)


def test_tcp_forced_ignores_unresponsive(reg):
    servers = [make_server_result(udp_ok=True), make_server_result(ns_name="ns2", responsive=False, udp_ok=False)]
    assert row(make_domain_record(servers=servers), reg)["TCP_forced"] == "no"


def test_has_ds():
    assert has_ds(make_domain_record())
    assert not has_ds(make_domain_record(ds=[]))  # DNSKEY, no DS: signed but not anchored
    assert not has_ds(make_domain_record(ds=[], servers=[make_server_result(has_dnskey=False)]))


def test_key_info_json_round_trip():
    from dnssec_scan.record import DomainRecord

    rec = make_domain_record(servers=[make_server_result(dnskeys=[KSK, ZSK], udp_ok=False)])
    back = DomainRecord.from_json(rec.to_json())
    assert back.servers[0].dnskeys == [KSK, ZSK] and back.servers[0].udp_ok is False
    # Records saved before these fields existed still load.
    d = rec.to_dict()
    for s in d["servers"]:
        del s["dnskeys"], s["udp_ok"]
    old = DomainRecord.from_dict(d)
    assert old.servers[0].dnskeys == [] and old.servers[0].udp_ok is None


def test_naive_scan_time_ok(reg):
    rec = make_domain_record(scan_time=datetime(2026, 12, 7, tzinfo=timezone.utc).replace(tzinfo=None))
    assert row(rec, reg)["Domain"] == "example.com"
