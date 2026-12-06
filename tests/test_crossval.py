"""crossval with a fake resolver and fake DNSViz: no network."""

import csv

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import pytest
from conftest import make_domain_record

from dnssec_scan import crossval as cv
from dnssec_scan.constants import Status
from dnssec_scan.store import Store

# What the fake resolver says per domain: secure | insecure | bogus | nx | servfail | timeout
BEHAVIOR = {
    "secure.com": "secure", "broken.com": "bogus", "plain.com": "insecure",
    "gone.com": "nx", "dead.com": "servfail", "slow.com": "timeout",
    "mixed.com": "secure", "wrong.com": "insecure", "isc.org": "secure",
}


def fake_send(msg, ip, timeout):
    domain = msg.question[0].name.to_text().rstrip(".")
    mode = BEHAVIOR.get(domain, "insecure")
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
    cls, ip = cv.resolver_class(domain)
    assert cls == expected
    assert (ip is None) == (expected == cv.ERROR)


def test_falls_back_to_second_resolver(monkeypatch):
    def first_down(msg, ip, timeout):
        if ip == cv.RESOLVERS[0]:
            raise OSError("unreachable")
        return fake_send(msg, ip, timeout)

    monkeypatch.setattr(cv, "_send", first_down)
    assert cv.resolver_class("secure.com") == (cv.SECURE, cv.RESOLVERS[1])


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


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "scan.sqlite"
    statuses = {"secure.com": Status.SECURE, "broken.com": Status.BROKEN,
                "plain.com": Status.UNSIGNED, "gone.com": Status.UNREACHABLE,
                "mixed.com": Status.INCONSISTENT, "wrong.com": Status.SECURE,
                "isc.org": Status.SECURE}
    with Store(path) as st:
        for i, (d, s) in enumerate(statuses.items(), 1):
            st.save(make_domain_record(rank=i, domain=d, status=s))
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
    assert len({r.domain for r in rows}) == len(rows) == 57


def test_run_end_to_end(db, tmp_path):
    out = tmp_path / "cv"
    known = {"isc.org": Status.SECURE, "broken.com": Status.BROKEN, "notscanned.net": Status.SECURE}
    summary = cv.run(db, out, n=100, signed_extra=0, known=known, workers=2)

    rows = {r["domain"]: r for r in read(out / "crossval_domains.csv") if r["sample"] == "random"}
    assert rows["secure.com"]["agree_resolver"] == "yes"
    assert rows["broken.com"]["resolver"] == "bogus" and rows["broken.com"]["agree_resolver"] == "yes"
    assert rows["mixed.com"]["agree_resolver"] == "yes"
    assert rows["wrong.com"]["agree_resolver"] == "no"

    m = {r["our_status"]: r for r in read(out / "matrix_resolver.csv")}
    assert m["secure"]["secure"] == "2" and m["secure"]["insecure"] == "1"
    assert m["secure"]["agree"] == "2" and m["secure"]["total"] == "3"
    assert m["unsigned"]["agree"] == "51"

    k = {r["domain"]: r for r in read(out / "known.csv")}
    assert k["broken.com"]["ours_ok"] == "yes" and k["broken.com"]["resolver_agrees_with_expected"] == "yes"
    assert k["notscanned.net"]["our_status"] == "not scanned"
    assert (out / "known_domains.txt").read_text() == "notscanned.net\n"
    assert "resolver agreement (random): 56/57" in summary
    assert not (out / "matrix_dnsviz.csv").exists()


def test_run_with_fake_dnsviz(db, tmp_path, monkeypatch):
    def fake_dnsviz(domains, threads, timeout):
        status = {"secure.com": "SECURE", "broken.com": "BOGUS"}
        return {d + ".": {"status": "NOERROR", "delegation": {"status": status.get(d, "INSECURE")}}
                for d in domains if d != "gone.com"}

    monkeypatch.setattr(cv, "_run_dnsviz", fake_dnsviz)
    out = tmp_path / "cv"
    summary = cv.run(db, out, n=100, signed_extra=0, known={}, use_dnsviz=True, workers=2)
    rows = {r["domain"]: r for r in read(out / "crossval_domains.csv")}
    assert rows["secure.com"]["dnsviz"] == "secure" and rows["broken.com"]["dnsviz"] == "bogus"
    assert rows["gone.com"]["dnsviz"] == "error" and rows["gone.com"]["agree_dnsviz"] == "yes"
    assert (out / "matrix_dnsviz.csv").exists()
    assert "dnsviz agreement" in summary


def test_dnsviz_failure_is_error(monkeypatch):
    def boom(domains, threads, timeout):
        raise FileNotFoundError("dnsviz not installed")

    monkeypatch.setattr(cv, "_run_dnsviz", boom)
    assert cv.dnsviz_classes(["a.com", "b.com"]) == {"a.com": cv.ERROR, "b.com": cv.ERROR}
