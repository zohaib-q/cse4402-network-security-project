from datetime import datetime, timedelta, timezone

import pytest
from conftest import SCAN_TIME, make_denial, make_domain_record, make_ds, make_server_result

from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.record import CSV_HEADER, EMPTY, NAMESERVERS_COLUMN, DenialInfo, to_csv_row


@pytest.fixture(scope="module")
def reg():
    return AlgorithmRegistry()


def row(rec, reg):
    r = to_csv_row(rec, reg)
    assert len(r) == len(CSV_HEADER)
    assert all(r), r  # no empty cells: EMPTY stands in for them
    out = dict(zip(CSV_HEADER, r))
    out["Nameservers"] = out.pop(NAMESERVERS_COLUMN)
    return out


def test_secure_domain_row(reg):
    rec = make_domain_record(status="secure", problems=[])
    r = row(rec, reg)
    assert r == {
        "Rank": "1",
        "Domain": "example.com",
        "Status": "secure",
        "Nameservers": "ns1.example.com | 192.0.2.53 | 64500 | 192.0.2.0/24 | Example Org;\n"
                       "ns2.example.com | 198.51.100.53 | 64500 | 192.0.2.0/24 | Example Org",
        "Signature_algorithms": "13 ECDSAP256SHA256",
        "Hash_algorithms": "2 SHA-256;1 SHA-1 (NSEC3)",
        "Problems": EMPTY,
        "Denial": "NSEC3 opt-out=no iterations=0 salt_length=0",
        "TTLs": "NS=172800; DNSKEY=3600; DS=86400",
        "Signature_validity": "2026-12-21 12:00 UTC (14 days)",
        "TCP": "yes",
    }


def test_unsigned_unreachable_blanks(reg):
    rec = make_domain_record(
        rank=None, status="unreachable", problems=["nxdomain"], ds=[], ttls={},
        delegation="nxdomain", servers=[],
    )
    r = row(rec, reg)
    assert r["Rank"] == EMPTY and r["Problems"] == "nxdomain"
    for col in ("Nameservers", "Signature_algorithms", "Hash_algorithms", "Denial",
                "TTLs", "Signature_validity", "TCP"):
        assert r[col] == EMPTY, col


def test_org_and_missing_asn_sanitized(reg):
    rec = make_domain_record(servers=[
        make_server_result(org="Evil; Corp | Ltd", asn=None, prefix=None),
        make_server_result(ns_name="ns2.example.com", ip="2001:db8::53", ip_version=6,
                           probed=False, responsive=False, org=None),
    ])
    assert row(rec, reg)["Nameservers"] == (
        "ns1.example.com | 192.0.2.53 | - | - | Evil Corp Ltd;\n"
        "ns2.example.com | 2001:db8::53 | 64500 | 192.0.2.0/24 | -")


def test_algorithms_multiple_sorted(reg):
    s = make_server_result(rrsig_algorithms=[8, 13], dnskey_algorithms=[13, 8, 5], denial=make_denial("NSEC"))
    rec = make_domain_record(ds=[make_ds(digest_type=2), make_ds(digest_type=1), make_ds(digest_type=2)],
                             servers=[s])
    r = row(rec, reg)
    assert r["Signature_algorithms"] == "5 RSASHA1;8 RSASHA256;13 ECDSAP256SHA256"
    assert r["Hash_algorithms"] == "1 SHA-1;2 SHA-256"
    assert r["Denial"] == "NSEC"


def test_denial_variants(reg):
    compact = make_server_result(denial=DenialInfo(kind="NSEC", compact=True))
    optout = make_server_result(ns_name="ns2", denial=make_denial(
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
        make_server_result(ns_name="ns2", earliest_expiration=SCAN_TIME + timedelta(days=30)),
    ])
    assert row(rec, reg)["Signature_validity"] == f"{exp:%Y-%m-%d %H:%M} UTC {expected}"


def test_validity_naive_datetime(reg):
    rec = make_domain_record(scan_time=datetime(2026, 12, 7, 12, 0),
                             servers=[make_server_result(earliest_expiration=datetime(2026, 12, 9, 12, 0))])
    assert row(rec, reg)["Signature_validity"] == "2026-12-09 12:00 UTC (2 days)"


def test_validity_ignores_unresponsive(reg):
    rec = make_domain_record(servers=[
        make_server_result(),
        make_server_result(ns_name="ns2", responsive=False,
                           earliest_expiration=SCAN_TIME - timedelta(days=100)),
    ])
    assert row(rec, reg)["Signature_validity"].endswith("(14 days)")


@pytest.mark.parametrize("tcp, expected", [
    ((True, True), "yes"), ((False, False), "no"), ((True, False), "partial"),
    ((None, None), EMPTY), ((True, None), "yes"),
])
def test_tcp_column(reg, tcp, expected):
    servers = [make_server_result(ns_name=f"ns{i}", tcp_ok=t) for i, t in enumerate(tcp)]
    assert row(make_domain_record(servers=servers), reg)["TCP"] == expected


def test_tcp_ignores_unresponsive(reg):
    servers = [make_server_result(tcp_ok=True),
               make_server_result(ns_name="ns2", responsive=False, tcp_ok=False)]
    assert row(make_domain_record(servers=servers), reg)["TCP"] == "yes"
