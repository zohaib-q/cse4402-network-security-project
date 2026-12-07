"""crossval with a fake resolver and fake DNSViz: no network."""

import csv

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import pytest
from conftest import make_domain_record

from dnssec_scan import crossval as cv
from dnssec_scan.constants import Problem, Status
from dnssec_scan.store import Store

R1, R2 = cv.RESOLVERS  # 1.1.1.1, 8.8.8.8

# What the fake resolvers say per domain: secure | insecure | bogus | nx | servfail | timeout.
# A tuple gives (1.1.1.1's answer, 8.8.8.8's answer) when they differ.
BEHAVIOR = {
    "secure.com": "secure", "broken.com": "bogus", "plain.com": "insecure",
    "gone.com": "nx", "dead.com": "servfail", "slow.com": "timeout",
    "mixed.com": "secure", "wrong.com": "insecure", "isc.org": "secure",
    "agency.gov": ("insecure", "secure"),  # like ssa.gov / cdc.gov on Dec 6
    "sub.apple": "insecure",  # inside its parent's zone (no_zone_cut)
}


def fake_send(msg, ip, timeout):
    domain = msg.question[0].name.to_text().rstrip(".")
    mode = BEHAVIOR.get(domain, "insecure")
    if isinstance(mode, tuple):
        mode = mode[cv.RESOLVERS.index(ip)]
    if mode == "timeout":
        raise dns.exception.Timeout
    r = dns.message.make_response(msg)
    cd = bool(msg.flags & dns.flags.CD)
    if mode == "secure":
        r.flags |= dns.flags.AD
    elif mode == "nx":
        r.set_rcode(dns.rcode.NXDOMAIN)
    elif mode == "servfail" or (mode == "bogus" and not cd):
        r.set_rcode(dns.rcode.SERVFAIL)
    return r


@pytest.fixture(autouse=True)
def fake_resolver(monkeypatch):
    monkeypatch.setattr(cv, "_send", fake_send)


@pytest.mark.parametrize("domain, expected", [
    ("secure.com", cv.SECURE), ("broken.com", cv.BOGUS), ("plain.com", cv.INSECURE),
    ("gone.com", cv.NXDOMAIN), ("dead.com", cv.SERVFAIL), ("slow.com", cv.ERROR),
])
def test_resolver_class(domain, expected):
    assert cv.resolver_class(domain, R1) == expected


def test_both_resolvers_always_asked():
    assert cv.resolver_classes("secure.com") == {R1: cv.SECURE, R2: cv.SECURE}
    assert cv.resolver_classes("agency.gov") == {R1: cv.INSECURE, R2: cv.SECURE}


def test_one_resolver_down(monkeypatch):
    def first_down(msg, ip, timeout):
        if ip == R1:
            raise OSError("unreachable")
        return fake_send(msg, ip, timeout)

    monkeypatch.setattr(cv, "_send", first_down)
    classes = cv.resolver_classes("secure.com")
    assert classes == {R1: cv.ERROR, R2: cv.SECURE}
    assert cv.combine(classes) == cv.SECURE  # an error doesn't make it a split
    assert cv.agrees_any(Status.SECURE, classes) is True


@pytest.mark.parametrize("classes, expected", [
    ({R1: cv.SECURE, R2: cv.SECURE}, cv.SECURE),
    ({R1: cv.INSECURE, R2: cv.SECURE}, cv.SPLIT),
    ({R1: cv.ERROR, R2: cv.BOGUS}, cv.BOGUS),
    ({R1: cv.ERROR, R2: cv.ERROR}, cv.ERROR),
])
def test_combine(classes, expected):
    assert cv.combine(classes) == expected


@pytest.mark.parametrize("status, classes, expected", [
    (Status.SECURE, {R1: cv.INSECURE, R2: cv.SECURE}, True),     # matches 8.8.8.8
    (Status.UNSIGNED, {R1: cv.INSECURE, R2: cv.SECURE}, True),   # matches 1.1.1.1
    (Status.BROKEN, {R1: cv.INSECURE, R2: cv.SECURE}, False),    # matches neither
    (Status.UNREACHABLE, {R1: cv.ERROR, R2: cv.ERROR}, True),    # no answers = error
    (Status.SECURE, {R1: cv.ERROR, R2: cv.ERROR}, False),
    (Status.SECURE, {}, None),
])
def test_agrees_any(status, classes, expected):
    assert cv.agrees_any(status, classes) is expected


@pytest.mark.parametrize("status, other, expected", [
    (Status.SECURE, cv.SECURE, True), (Status.SECURE, cv.INSECURE, False),
    (Status.BROKEN, cv.BOGUS, True), (Status.UNSIGNED, cv.INSECURE, True),
    (Status.SIGNED_NOT_ANCHORED, cv.INSECURE, True), (Status.PARENT_UNSIGNED, cv.SECURE, False),
    (Status.INCONSISTENT, cv.BOGUS, True), (Status.INCONSISTENT, cv.SECURE, True),
    (Status.UNREACHABLE, cv.SERVFAIL, True), (Status.UNREACHABLE, cv.SECURE, False),
    (None, cv.SECURE, None), (Status.SECURE, None, None),
])
def test_agrees(status, other, expected):
    assert cv.agrees(status, other) is expected


def test_no_zone_cut_is_not_compared():
    assert cv.comparable("no_zone_cut") is False
    assert cv.comparable(["no_zone_cut", "ns_unreachable"]) is False
    assert cv.comparable("soa_serial_mismatch;tcp_unsupported") is True
    assert cv.comparable("") is True
    assert cv.agrees(Status.UNREACHABLE, cv.INSECURE, "no_zone_cut") is None
    assert cv.agrees_any(Status.UNREACHABLE, {R1: cv.INSECURE, R2: cv.INSECURE},
                         [Problem.NO_ZONE_CUT]) is None
    # other unreachable domains are still compared
    assert cv.agrees(Status.UNREACHABLE, cv.INSECURE, "nxdomain") is False


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "scan.sqlite"
    statuses = {"secure.com": Status.SECURE, "broken.com": Status.BROKEN,
                "plain.com": Status.UNSIGNED, "gone.com": Status.UNREACHABLE,
                "mixed.com": Status.INCONSISTENT, "wrong.com": Status.SECURE,
                "isc.org": Status.SECURE, "agency.gov": Status.SECURE}
    with Store(path) as st:
        for i, (d, s) in enumerate(statuses.items(), 1):
            st.save(make_domain_record(rank=i, domain=d, status=s))
        st.save(make_domain_record(rank=9, domain="sub.apple", status=Status.UNREACHABLE,
                                   delegation="no_zone_cut", problems=[Problem.NO_ZONE_CUT],
                                   servers=[]))
        for i in range(50):
            st.save(make_domain_record(rank=100 + i, domain=f"u{i}.com", status=Status.UNSIGNED))
    return path


def read(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def test_sampling_is_seeded_and_disjoint(db):
    a = cv.sample_rows(db, 10, 3, seed=1)
    b = cv.sample_rows(db, 10, 3, seed=1)
    assert [r.domain for r in a] == [r.domain for r in b]
    random_ = [r for r in a if r.sample == "random"]
    signed = [r for r in a if r.sample == "signed"]
    assert len(random_) == 10 and len(signed) == 3
    assert all(r.status in cv.SIGNED_STATUSES for r in signed)
    assert not {r.domain for r in random_} & {r.domain for r in signed}


def test_sample_larger_than_store(db):
    rows = cv.sample_rows(db, 10_000, 10_000, seed=1)
    assert len({r.domain for r in rows}) == len(rows) == 59


def test_run_end_to_end(db, tmp_path):
    out = tmp_path / "cv"
    known = {"isc.org": Status.SECURE, "broken.com": Status.BROKEN, "notscanned.net": Status.SECURE}
    summary = cv.run(db, out, n=100, signed_extra=0, known=known, workers=2)

    rows = {r["domain"]: r for r in read(out / "crossval_domains.csv") if r["sample"] == "random"}
    assert rows["secure.com"]["agree_resolver"] == "yes"
    assert rows["broken.com"]["resolver"] == "bogus" and rows["broken.com"]["agree_resolver"] == "yes"
    assert rows["mixed.com"]["agree_resolver"] == "yes"
    assert rows["wrong.com"]["agree_resolver"] == "no"
    # resolvers split on agency.gov: ours (secure) matches 8.8.8.8, so it agrees
    gov = rows["agency.gov"]
    assert (gov["resolver"], gov[f"resolver_{R1}"], gov[f"resolver_{R2}"]) == ("split", "insecure", "secure")
    assert gov["agree_resolver"] == "yes"
    # no_zone_cut: listed, not compared
    apple = rows["sub.apple"]
    assert apple["compared"] == "no (no_zone_cut)" and apple["agree_resolver"] == ""

    m = {r["our_status"]: r for r in read(out / "matrix_resolver.csv")}
    assert m["secure"]["secure"] == "2" and m["secure"]["insecure"] == "1" and m["secure"]["split"] == "1"
    assert m["secure"]["agree"] == "3" and m["secure"]["total"] == "4"
    assert m["unsigned"]["agree"] == "51"
    assert m["unreachable"]["total"] == "1"  # gone.com only; sub.apple left out

    k = {r["domain"]: r for r in read(out / "known.csv")}
    assert k["broken.com"]["ours_ok"] == "yes" and k["broken.com"]["resolver_agrees_with_expected"] == "yes"
    assert k["isc.org"][f"resolver_{R2}"] == "secure"
    assert k["notscanned.net"]["our_status"] == "not scanned"
    assert (out / "known_domains.txt").read_text() == "notscanned.net\n"

    # 59 sampled, sub.apple not compared -> 58; only wrong.com disagrees
    assert "resolver agreement (random): 57/58 = 98.3%" in summary
    # 1.1.1.1 alone misses agency.gov too; 8.8.8.8 alone only wrong.com
    assert f"{R1} 56/58" in summary and f"{R2} 57/58" in summary
    assert "not compared (no_zone_cut, not a zone of its own): 1: sub.apple" in summary
    assert "resolvers disagreed with each other on 1: agency.gov" in summary
    assert not (out / "matrix_dnsviz.csv").exists()


def test_single_resolver_option(db, tmp_path):
    summary = cv.run(db, tmp_path / "cv", n=100, signed_extra=0, known={}, workers=2,
                     resolvers=(R1,))
    assert "resolver agreement (random): 56/58" in summary  # agency.gov now disagrees
    assert "split" not in (tmp_path / "cv" / "matrix_resolver.csv").read_text()


def test_run_with_fake_dnsviz(db, tmp_path, monkeypatch):
    seen_ipv6 = []

    def fake_dnsviz(domains, threads, timeout, ipv6=True):
        seen_ipv6.append(ipv6)
        status = {"secure.com": "SECURE", "broken.com": "BOGUS"}
        return {d + ".": {"status": "NOERROR", "delegation": {"status": status.get(d, "INSECURE")}}
                for d in domains if d != "gone.com"}

    monkeypatch.setattr(cv, "_run_dnsviz", fake_dnsviz)
    monkeypatch.setattr(cv, "_dnsviz_bin", lambda: "/fake/dnsviz")
    out = tmp_path / "cv"
    summary = cv.run(db, out, n=100, signed_extra=0, known={}, use_dnsviz=True, workers=2,
                     dnsviz_ipv6=False)
    assert seen_ipv6 and not any(seen_ipv6)
    rows = {r["domain"]: r for r in read(out / "crossval_domains.csv")}
    assert rows["secure.com"]["dnsviz"] == "secure" and rows["broken.com"]["dnsviz"] == "bogus"
    assert rows["gone.com"]["dnsviz"] == "error" and rows["gone.com"]["agree_dnsviz"] == "yes"
    assert rows["sub.apple"]["agree_dnsviz"] == ""  # not compared
    assert (out / "matrix_dnsviz.csv").exists()
    assert "dnsviz agreement" in summary


def test_dnsviz_failure_is_error(monkeypatch):
    def boom(domains, threads, timeout, ipv6=True):
        raise FileNotFoundError("dnsviz not installed")

    monkeypatch.setattr(cv, "_run_dnsviz", boom)
    assert cv.dnsviz_classes(["a.com", "b.com"]) == {"a.com": cv.ERROR, "b.com": cv.ERROR}


@pytest.mark.parametrize("system, ipv6, expected", [
    ("Linux", True, ["probe", "-A", "-a", ".", "-t", "8", "a.com", "b.com"]),
    ("Linux", False, ["probe", "-A", "-a", ".", "-t", "8", "-4", "a.com", "b.com"]),
    ("Darwin", True, ["probe", "-A", "-a", ".", "a.com", "b.com"]),  # -t is refused on macOS
    ("Darwin", False, ["probe", "-A", "-a", ".", "-4", "a.com", "b.com"]),
])
def test_dnsviz_probe_args(system, ipv6, expected):
    assert cv.probe_args(["a.com", "b.com"], 8, ipv6, system=system) == expected


def test_dnsviz_missing_stops_before_any_query(db, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cv, "_dnsviz_bin", lambda: None)
    monkeypatch.setattr(cv, "resolver_classes", lambda *a, **k: pytest.fail("queried"))
    with pytest.raises(FileNotFoundError, match="crossval"):
        cv.run(db, tmp_path / "o", n=5, signed_extra=0, known={}, use_dnsviz=True)
    assert cv.main(["--db", str(db), "--out", str(tmp_path / "o"), "--dnsviz"]) == 2
    assert "dnsviz not installed" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_cli_resolvers_flag(db, tmp_path, capsys):
    assert cv.main(["--db", str(db), "--out", str(tmp_path / "o"), "--sample", "5",
                    "--signed-extra", "0", "--resolvers", R2]) == 0
    assert f"[{R2} " in capsys.readouterr().out
