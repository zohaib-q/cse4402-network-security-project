import csv
import sqlite3

import pytest
from conftest import make_domain_record, make_server_result

from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.record import CSV_HEADER, NS_HEADER, CsvLayout, csv_header
from dnssec_scan.store import Store


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "run.sqlite")
    yield s
    s.close()


def rec(domain, rank, status="secure", **kw):
    return make_domain_record(domain=domain, rank=rank, status=status, **kw)


def test_meta(store):
    assert store.get_meta("tranco_id") is None
    store.set_meta("tranco_id", "94LZ2")
    store.set_meta("tranco_id", "ABC12")
    store.set_meta("ipasn_date", "20261206.2000")
    assert store.get_meta("tranco_id") == "ABC12"
    assert store.all_meta() == {"ipasn_date": "20261206.2000", "tranco_id": "ABC12"}


def test_save_roundtrip_and_upsert(store):
    r = rec("a.com", 2, problems=["soa_serial_mismatch"], query_count=12)
    store.save(r)
    assert list(store.iter_records()) == [r]
    r2 = rec("a.com", 2, status="broken", problems=["rrsig_expired"])
    store.save(r2)
    assert list(store.iter_records()) == [r2]
    assert store.count() == 1
    assert store.done_domains() == {"a.com"}


def test_order_by_rank_unranked_last(store):
    for d, r in [("c.com", 3), ("x.org", None), ("a.com", 1), ("y.org", None), ("b.com", 2)]:
        store.save(rec(d, r))
    assert [r.domain for r in store.iter_records()] == ["a.com", "b.com", "c.com", "x.org", "y.org"]


def test_resume_survives_reopen(tmp_path):
    path = tmp_path / "run.sqlite"
    with Store(path) as s:
        s.set_meta("tranco_id", "94LZ2")
        s.save(rec("a.com", 1))
        s.save(rec("b.com", 2, error="boom", status="unreachable"))
    with Store(path) as s:  # e.g. after a crash / restart
        assert s.done_domains() == {"a.com", "b.com"}
        assert s.get_meta("tranco_id") == "94LZ2"
        assert s.status_counts() == {"secure": 1, "unreachable": 1}


def test_wal_and_key_columns(store):
    store.save(rec("a.com", 1, problems=["deprecated_algorithm", "tcp_unsupported"]))
    db = sqlite3.connect(store.path)
    assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert db.execute("SELECT domain, rank, status, problems FROM records").fetchone() == (
        "a.com", 1, "secure", "deprecated_algorithm;tcp_unsupported")
    db.close()


def test_export_csv(store, tmp_path):
    store.save(rec("b.com", 2, status="unsigned", ds=[], servers=[]))
    store.save(rec("a.com", 1, problems=["soa_serial_mismatch"]))
    out = tmp_path / "out" / "results.csv"
    store.export_csv(out, AlgorithmRegistry())
    rows = list(csv.reader(out.open(newline="")))
    assert rows[0] == csv_header(CsvLayout(sig_algs=1))
    i = rows[0].index("Problems")
    assert [(r[0], r[1], r[2], r[i]) for r in rows[1:]] == [
        ("1", "a.com", "secure", "soa_serial_mismatch"),
        ("2", "b.com", "unsigned", "-"),
    ]
    assert not list(out.parent.glob("*.part"))


def test_export_empty(store, tmp_path):
    out = tmp_path / "e.csv"
    assert store.export_csv(out, AlgorithmRegistry()) == 0
    assert out.read_text().strip() == ",".join(CSV_HEADER)


def test_export_signed_only_keeps_domains_with_a_ds(store, tmp_path):
    store.save(rec("b.com", 2, status="unsigned", ds=[], servers=[make_server_result(has_dnskey=False)]))
    store.save(rec("c.com", 3, status="signed but not anchored", ds=[]))  # DNSKEY, no DS
    store.save(rec("a.com", 1))
    out = tmp_path / "signed.csv"
    assert store.export_csv(out, AlgorithmRegistry(), signed_only=True) == 1
    assert [r[1] for r in list(csv.reader(out.open(newline="")))[1:]] == ["a.com"]


def test_export_ns_csv(store, tmp_path):
    store.save(rec("b.com", 2, ds=[], parent_ns=["ns.b.com"], servers=[make_server_result(ns_name="ns.b.com", ip="192.0.2.9")]))
    store.save(rec("a.com", 1, parent_ns=["ns1.a.com", "ns2.a.com"], servers=[make_server_result(ns_name="ns1.a.com", ip="192.0.2.1"),
                                        make_server_result(ns_name="ns2.a.com", ip="2001:db8::1", ip_version=6)]))
    out = tmp_path / "ns.csv"
    assert store.export_ns_csv(out) == 2
    rows = list(csv.reader(out.open(newline="")))
    assert rows[0] == NS_HEADER
    assert [r[1:6] for r in rows[1:]] == [
        ["a.com", "1", "ns1.a.com", "4", "192.0.2.1"],
        ["a.com", "2", "ns2.a.com", "6", "2001:db8::1"],
        ["b.com", "1", "ns.b.com", "4", "192.0.2.9"],
    ]
    assert store.export_ns_csv(out, signed_only=True) == 1
    assert {r[1] for r in list(csv.reader(out.open(newline="")))[1:]} == {"a.com"}
