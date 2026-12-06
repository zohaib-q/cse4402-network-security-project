from pathlib import Path

import pytest

from dnssec_scan.asnmap import AsnInfo, AsnMapper, load_as2org

FIX = Path(__file__).parent / "fixtures" / "asn"
IPASN = FIX / "ipasn-small.dat"


@pytest.mark.parametrize("name", ["as2org-small.jsonl", "as2org-small.jsonl.gz", "as2org-small.txt"])
def test_load_as2org_formats(name):
    orgs = load_as2org(FIX / name)
    assert orgs[64500] == "Example Hosting, Inc."  # whitespace collapsed
    assert orgs[64510].startswith("Beispiel GmbH")
    assert orgs[64511] == "ORPHAN-AS"  # org id unknown -> AS name


def test_load_as2org_empty(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_text("# nothing\n")
    with pytest.raises(ValueError):
        load_as2org(f)


@pytest.fixture(scope="module")
def mapper():
    return AsnMapper(IPASN, FIX / "as2org-small.jsonl.gz")


def test_lookup_v4(mapper):
    assert mapper.lookup("192.0.2.53") == AsnInfo(64500, "192.0.2.0/24", "Example Hosting, Inc.")
    assert mapper.lookup("198.51.103.255") == AsnInfo(64501, "198.51.100.0/22", "Example Hosting, Inc.")


def test_lookup_v6_longest_prefix(mapper):
    assert mapper.lookup("2001:db8::53").asn == 64510
    assert mapper.lookup("2001:db8:1::53") == AsnInfo(64511, "2001:db8:1::/48", "ORPHAN-AS")
    assert mapper.lookup("2001:DB8:0:0::53").asn == 64510  # non-canonical spelling


def test_asn_without_org(mapper):
    assert mapper.lookup("203.0.113.7") == AsnInfo(64502, "203.0.113.0/24", None)


def test_ipv4_mapped_v6(mapper):
    assert mapper.lookup("::ffff:192.0.2.1").asn == 64500


@pytest.mark.parametrize("ip", ["10.0.0.1", "2a00::1", "not-an-ip", "", "999.1.1.1", "1.2.3"])
def test_unknown_or_bad_input_never_raises(mapper, ip):
    assert mapper.lookup(ip) == AsnInfo(None, None, None)


def test_bracketed_v6(mapper):
    assert mapper.lookup("[2001:db8::1]").asn == 64510


def test_cached(mapper, monkeypatch):
    first = mapper.lookup("192.0.2.99")
    monkeypatch.setattr(mapper, "_lookup", lambda ip: pytest.fail("not cached"))
    assert mapper.lookup("192.0.2.99") is first
