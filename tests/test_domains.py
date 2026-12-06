import pytest

from dnssec_scan import domains
from dnssec_scan.domains import DomainEntry, load_domains, normalize_domain


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("google.com", "google.com"),
        ("  Google.COM.  ", "google.com"),
        ("www.google.com", "google.com"),
        ("bbc.co.uk", "bbc.co.uk"),
        ("news.bbc.co.uk", "bbc.co.uk"),
        # ICANN section only: private suffixes like github.io don't count
        ("user.github.io", "github.io"),
        ("foo.blogspot.com", "blogspot.com"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("www.BÜCHER.de", "xn--bcher-kva.de"),
        ("xn--bcher-kva.de", "xn--bcher-kva.de"),
        ("https://www.example.com/path?q=1", "example.com"),
        ("example.com:8080", "example.com"),
        ("*.example.org", "example.org"),
    ],
)
def test_normalize_valid(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "com",
        "co.uk",  # bare public suffix
        "localhost",
        "1.2.3.4",
        "2001:db8::1",
        "-bad.com",
        "bad-.com",
        "under_score.com",
        "a..com",
        "x" * 64 + ".com",
        "example.notarealtld",
    ],
)
def test_normalize_invalid(raw):
    assert normalize_domain(raw) is None


def test_load_tranco_sorts_dedupes_keeps_best_rank(tmp_path):
    f = tmp_path / "t.csv"
    f.write_text(
        "3,www.example.com\n"
        "1,google.com\n"
        "2,example.com\n"   # same registrable domain as rank 3: keep 2
        "4,mail.google.com\n"  # duplicate of rank 1
        "5,not a domain\n"
        "6,user.github.io\n"
    )
    assert load_domains(f) == [
        DomainEntry(1, "google.com"),
        DomainEntry(2, "example.com"),
        DomainEntry(6, "github.io"),
    ]


def test_load_plain_list_keeps_input_order(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text(
        "# known test domains\n"
        "\n"
        "zzz.org\n"
        "dnssec-failed.org\n"
        "www.zzz.org\n"
        "aaa.net.\n"
    )
    assert load_domains(f) == [
        DomainEntry(None, "zzz.org"),
        DomainEntry(None, "dnssec-failed.org"),
        DomainEntry(None, "aaa.net"),
    ]


def test_load_header_and_bom(tmp_path):
    f = tmp_path / "h.csv"
    f.write_text("﻿rank,domain\n1,a.com\n2,b.com\n", encoding="utf-8")
    assert [e.domain for e in load_domains(f)] == ["a.com", "b.com"]


def test_load_mixed_ranked_and_unranked(tmp_path):
    f = tmp_path / "m.csv"
    f.write_text("b.com\n2,a.com\nb.com\n")
    # ranked first; an unranked dup doesn't erase a rank, a rank upgrades an unranked
    assert load_domains(f) == [DomainEntry(2, "a.com"), DomainEntry(None, "b.com")]
    g = tmp_path / "n.csv"
    g.write_text("c.com\n5,c.com\n")
    assert load_domains(g) == [DomainEntry(5, "c.com")]


def test_download_tranco_rejects_bad_id(tmp_path):
    with pytest.raises(ValueError):
        domains.download_tranco("../etc", tmp_path)


def test_download_tranco_skips_existing(tmp_path, monkeypatch):
    existing = tmp_path / "tranco_94LZ2.csv"
    existing.write_text("1,google.com\n")

    def boom(*a, **k):
        raise AssertionError("should not hit the network")

    monkeypatch.setattr(domains.urllib.request, "urlopen", boom)
    assert domains.download_tranco("94LZ2", tmp_path) == existing


class _FakeResp:
    def __init__(self, body: bytes):
        self._body = body

    def read(self, n=-1):
        out, self._body = self._body[:n], self._body[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_download_tranco_writes_file(tmp_path, monkeypatch):
    monkeypatch.setattr(
        domains.urllib.request,
        "urlopen",
        lambda req, timeout: _FakeResp(b"1,google.com\n2,cloudflare.com\n"),
    )
    path = domains.download_tranco("ABC12", tmp_path / "d")
    assert path.read_text().startswith("1,google.com")
    assert not path.with_suffix(".csv.part").exists()


def test_download_tranco_rejects_garbage(tmp_path, monkeypatch):
    monkeypatch.setattr(
        domains.urllib.request,
        "urlopen",
        lambda req, timeout: _FakeResp(b"<html>rate limited</html>"),
    )
    with pytest.raises(RuntimeError):
        domains.download_tranco("ABC12", tmp_path)
    assert not list(tmp_path.iterdir())
