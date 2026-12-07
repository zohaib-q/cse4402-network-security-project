"""Shared contract tests for record.py dataclasses and their JSON round-trip."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from dnssec_scan.record import CSV_HEADER, DenialInfo, DomainRecord, ServerResult

from conftest import SCAN_TIME, make_denial, make_domain_record, make_server_result


def test_json_round_trip_preserves_every_field():
    rec = make_domain_record(
        status="secure",
        problems=["soa_serial_mismatch"],
        domain_problems=["ds_rrsig_invalid"],
        error=None,
        query_count=17,
    )
    back = DomainRecord.from_json(rec.to_json())
    assert back == rec
    assert isinstance(back.scan_time, datetime)
    assert isinstance(back.servers[0], ServerResult)
    assert isinstance(back.servers[0].denial, DenialInfo)
    assert back.servers[0].earliest_expiration == rec.servers[0].earliest_expiration


def test_round_trip_with_nones_and_empty_lists():
    rec = make_domain_record(
        rank=None,
        parent_zone=None,
        parent_secure=None,
        ds=[],
        ds_rrsig_valid=None,
        ttls={},
        servers=[
            make_server_result(
                asn=None,
                prefix=None,
                org=None,
                responsive=False,
                error="timeout",
                soa_serial=None,
                ns_set=[],
                has_dnskey=False,
                dnskey_fingerprint=None,
                chain_valid=None,
                earliest_expiration=None,
                denial=None,
                tcp_ok=None,
                rrsig_algorithms=[],
                dnskey_algorithms=[],
            )
        ],
        delegation="error",
        error="boom",
    )
    assert DomainRecord.from_json(rec.to_json()) == rec


def test_round_trip_nsec_compact_denial():
    srv = make_server_result(denial=DenialInfo(kind="NSEC", compact=True))
    rec = make_domain_record(servers=[srv])
    back = DomainRecord.from_json(rec.to_json())
    assert back.servers[0].denial == DenialInfo(kind="NSEC", compact=True)


def test_json_is_plain_and_deterministic():
    rec = make_domain_record()
    s1, s2 = rec.to_json(), make_domain_record().to_json()
    assert s1 == s2
    d = json.loads(s1)
    assert d["scan_time"] == "2026-12-07T12:00:00+00:00"
    assert d["servers"][0]["denial"]["kind"] == "NSEC3"


def test_naive_datetimes_are_treated_as_utc():
    naive = datetime(2026, 12, 7, 12, 0, 0)
    rec = make_domain_record(scan_time=naive)
    back = DomainRecord.from_json(rec.to_json())
    assert back.scan_time == SCAN_TIME
    assert back.scan_time.tzinfo is not None


def test_non_utc_datetimes_are_normalized_to_utc():
    est = timezone(timedelta(hours=-5))
    rec = make_domain_record(scan_time=datetime(2026, 12, 7, 7, 0, 0, tzinfo=est))
    assert json.loads(rec.to_json())["scan_time"] == "2026-12-07T12:00:00+00:00"


def test_mutable_defaults_are_not_shared():
    a = DomainRecord(rank=1, domain="a.com", scan_time=SCAN_TIME)
    b = DomainRecord(rank=2, domain="b.com", scan_time=SCAN_TIME)
    a.problems.append("x")
    a.servers.append(make_server_result())
    a.ttls["NS"] = 1
    assert b.problems == [] and b.servers == [] and b.ttls == {}
    s1, s2 = ServerResult(ns_name="a", ip="1"), ServerResult(ns_name="b", ip="2")
    s1.problems.append("x")
    s1.notes.append("y")
    assert s2.problems == [] and s2.notes == []


def test_defaults_of_a_bare_record():
    rec = DomainRecord(rank=None, domain="x.org", scan_time=SCAN_TIME)
    assert rec.delegation == "ok"
    assert rec.status is None and rec.error is None
    assert rec.query_count == 0


def test_csv_header_matches_pdf_plus_tcp():
    assert CSV_HEADER == [
        "Rank",
        "Domain",
        "Status",
        "Nameservers (name | IP | ASN | prefix | org)",
        "Signature_algorithms",
        "Hash_algorithms",
        "Problems",
        "Denial",
        "TTLs",
        "Signature_validity",
        "TCP",
    ]


def test_builders_produce_valid_defaults():
    srv = make_server_result()
    assert srv.responsive and srv.chain_valid and srv.denial == make_denial()
