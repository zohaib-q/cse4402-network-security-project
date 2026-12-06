import csv

import pytest
from conftest import make_denial, make_domain_record, make_ds, make_server_result

from dnssec_scan import analysis
from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.constants import Problem, Status
from dnssec_scan.store import Store


def srv(asn=64500, org="Example Org", **kw):
    return make_server_result(asn=asn, org=org, **kw)


def unsigned_srv(asn=64500, org="Example Org", **kw):
    return srv(asn, org, has_dnskey=False, dnskey_fingerprint=None, chain_valid=None,
               rrsig_algorithms=[], dnskey_algorithms=[], denial=None,
               earliest_expiration=None, **kw)


@pytest.fixture
def records():
    return [
        # rank 1: secure at two providers, NSEC3 iterations 0
        make_domain_record(rank=1, domain="a.com", status=Status.SECURE, problems=[],
                           servers=[srv(), srv(64501, "Other Host", ns_name="ns2", ip="198.51.100.1")]),
        # rank 2: secure but RSASHA1 + SHA-1 DS -> not strict
        make_domain_record(rank=2, domain="b.com", status=Status.SECURE,
                           problems=[Problem.DEPRECATED_ALGORITHM, Problem.DEPRECATED_DIGEST],
                           ds=[make_ds(algorithm=5, digest_type=1)],
                           servers=[srv(rrsig_algorithms=[5], dnskey_algorithms=[5],
                                        denial=make_denial("NSEC"))]),
        # rank 1500: broken, NSEC3 opt-out with iterations
        make_domain_record(rank=1500, domain="c.com", status=Status.BROKEN,
                           problems=[Problem.NSEC3_PARAMS_NOT_RECOMMENDED, Problem.RRSIG_EXPIRED],
                           servers=[srv(chain_valid=False, tcp_ok=False,
                                        denial=make_denial("NSEC3", opt_out=True, iterations=10,
                                                           salt_length=8))]),
        # rank 20000: unsigned
        make_domain_record(rank=20000, domain="d.com", status=Status.UNSIGNED, problems=[],
                           ds=[], servers=[unsigned_srv(64501, "Other Host", tcp_ok=None)]),
        # unranked: unreachable, no servers
        make_domain_record(rank=None, domain="e.org", status=Status.UNREACHABLE,
                           problems=[Problem.NXDOMAIN], delegation="nxdomain", ds=[], servers=[]),
    ]


def read(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def test_rank_bucket():
    assert analysis.rank_bucket(1) == "1-1,000"
    assert analysis.rank_bucket(1000) == "1-1,000"
    assert analysis.rank_bucket(1001) == "1,001-10,000"
    assert analysis.rank_bucket(None) == "unranked"
    assert analysis.rank_bucket(2_000_000) == ">1,000,000"


def test_summary_counts(records):
    s = analysis.summarize(records)
    assert s.total == 5
    assert s.signed == 3
    assert s.strict_secure == 1
    assert s.status[Status.SECURE] == 2
    assert s.problems_signed[Problem.RRSIG_EXPIRED] == 1
    assert Problem.NXDOMAIN not in s.problems_signed
    assert s.sig_algs == {13: 2, 5: 1}
    assert s.digests == {2: 2, 1: 1}
    assert s.denial == {"NSEC3": 1, "NSEC": 1, "NSEC3 opt-out": 1}
    assert s.nsec3_iterations == {0: 1, 10: 1}
    assert s.tcp == {"yes": 2, "no": 1, "untested": 1}  # unreachable excluded
    assert s.asn[64500]["domains"] == 3 and s.asn[64501]["domains"] == 2
    assert s.org["Other Host"]["secure"] == 1


def test_tables(records, tmp_path):
    s = analysis.summarize(records)
    files = analysis.write_tables(s, AlgorithmRegistry(), tmp_path, min_domains=1)
    assert {f.name for f in files} >= {"status.csv", "problems.csv", "by_asn.csv", "by_org.csv",
                                        "algorithms.csv", "denial.csv", "tcp.csv",
                                        "status_by_rank.csv", "nsec3_iterations.csv"}

    status = {r["status"]: r for r in read(tmp_path / "status.csv")}
    assert status["secure"]["domains"] == "2" and status["secure"]["pct_of_all"] == "40.00"
    assert status["strict secure"]["domains"] == "1"
    assert status["total"]["domains"] == "5"
    assert list(status)[:7] == ["unreachable", "parent unsigned", "unsigned",
                                "signed but not anchored", "broken", "inconsistent", "secure"]

    asn = read(tmp_path / "by_asn.csv")
    assert [r["asn"] for r in asn] == ["64500", "64501"]  # most domains first
    assert asn[0]["pct_signed"] == "100.00"
    assert asn[1]["pct_signed"] == "50.00" and asn[1]["org"] == "Other Host"

    algs = {(r["kind"], r["number"]): r for r in read(tmp_path / "algorithms.csv")}
    assert algs[("signature", "5")]["deprecated"] == "True"
    assert algs[("signature", "5")]["name"] == "RSASHA1"
    assert algs[("ds_digest", "1")]["pct_of_signed"] == "33.33"

    by_rank = {r["rank_bucket"]: r for r in read(tmp_path / "status_by_rank.csv")}
    assert by_rank["1-1,000"]["pct_secure"] == "100.00"
    assert by_rank["1,001-10,000"]["pct_broken"] == "100.00"


def test_min_domains_filter(records, tmp_path):
    s = analysis.summarize(records)
    analysis.write_tables(s, AlgorithmRegistry(), tmp_path, min_domains=3)
    assert [r["asn"] for r in read(tmp_path / "by_asn.csv")] == ["64500"]


def test_charts(records, tmp_path):
    s = analysis.summarize(records)
    files = analysis.write_charts(s, AlgorithmRegistry(), tmp_path, min_domains=1)
    names = {f.name for f in files}
    assert names == {"status.png", "status_by_rank.png", "problems_signed.png",
                     "signature_algorithms.png", "denial.png", "orgs_signed_share.png"}
    for f in files:
        assert f.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_empty_store(tmp_path):
    s = analysis.summarize([])
    analysis.write_tables(s, AlgorithmRegistry(), tmp_path)
    files = analysis.write_charts(s, AlgorithmRegistry(), tmp_path)
    assert [f.name for f in files] == ["status.png"]


def test_main_end_to_end(records, tmp_path, capsys):
    db = tmp_path / "scan.sqlite"
    with Store(db) as st:
        st.set_meta("tranco_id", "94LZ2")
        for r in records:
            st.save(r)
    out = tmp_path / "out"
    assert analysis.main(["--db", str(db), "--out", str(out), "--data-dir", str(tmp_path),
                          "--min-domains", "1"]) == 0
    assert (out / "status.png").exists() and (out / "run_meta.csv").exists()
    printed = capsys.readouterr().out
    assert "5 domains" in printed and "strict secure" in printed
