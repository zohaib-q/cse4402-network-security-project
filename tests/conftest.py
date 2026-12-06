"""Shared test helpers (SHARED FILE: both owners use these builders).

Build records by overriding only the fields a test cares about:

    rec = make_domain_record(ds=[make_ds()], servers=[make_server_result(chain_valid=True)])
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from dnssec_scan.record import DenialInfo, DomainRecord, DsInfo, ServerResult

# One fixed scan timestamp for every test.
SCAN_TIME = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)


def make_ds(key_tag: int = 12345, algorithm: int = 13, digest_type: int = 2) -> DsInfo:
    return DsInfo(key_tag=key_tag, algorithm=algorithm, digest_type=digest_type)


def make_denial(kind: str = "NSEC3", **kw) -> DenialInfo:
    if kind == "NSEC3":
        defaults = dict(nsec3_hash_alg=1, iterations=0, salt_length=0, opt_out=False)
        defaults.update(kw)
        return DenialInfo(kind="NSEC3", **defaults)
    return DenialInfo(kind=kind, **kw)


def make_server_result(**kw) -> ServerResult:
    """A responsive, signed, valid server unless overridden."""
    defaults = dict(
        ns_name="ns1.example.com",
        ip="192.0.2.53",
        ip_version=4,
        asn=64500,
        prefix="192.0.2.0/24",
        org="Example Org",
        probed=True,
        responsive=True,
        error=None,
        soa_serial=2026120701,
        ns_set=["ns1.example.com", "ns2.example.com"],
        has_dnskey=True,
        dnskey_fingerprint="fp-a",
        chain_valid=True,
        self_valid=None,
        problems=[],
        notes=[],
        rrsig_algorithms=[13],
        dnskey_algorithms=[13],
        earliest_expiration=SCAN_TIME + timedelta(days=14),
        denial=make_denial(),
        tcp_ok=True,
    )
    defaults.update(kw)
    return ServerResult(**defaults)


def make_domain_record(**kw) -> DomainRecord:
    """A secure-looking domain with two valid servers unless overridden."""
    defaults = dict(
        rank=1,
        domain="example.com",
        scan_time=SCAN_TIME,
        parent_zone="com",
        parent_secure=True,
        delegation="ok",
        parent_ns=["ns1.example.com", "ns2.example.com"],
        ds=[make_ds()],
        ds_rrsig_valid=True,
        ttls={"NS": 172800, "DNSKEY": 3600, "DS": 86400},
        servers=[
            make_server_result(),
            make_server_result(ns_name="ns2.example.com", ip="198.51.100.53"),
        ],
        domain_problems=[],
    )
    defaults.update(kw)
    return DomainRecord(**defaults)


@pytest.fixture
def scan_time() -> datetime:
    return SCAN_TIME
