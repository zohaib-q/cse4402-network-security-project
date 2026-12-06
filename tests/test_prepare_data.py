import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from dnssec_scan import prepare_data as pd

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 6, 21, 0, tzinfo=timezone.utc)

IANA_CSV = {
    "dns-sec-alg-numbers-1.csv":
        'Number,Description,Mnemonic,"Zone\nSigning","Trans.\nSec.","Use for\nDNSSEC Signing",'
        '"Use for\nDNSSEC Validation","Implement for\nDNSSEC Signing",'
        '"Implement for\nDNSSEC Validation",Reference\n'
        "13,ECDSA Curve P-256 with SHA-256,ECDSAP256SHA256,Y,*,RECOMMENDED,RECOMMENDED,MUST,MUST,[RFC 6605]\n",
    "ds-rr-types-1.csv":
        "Value,Description,Use for DNSSEC Delegation,Use for DNSSEC Validation,"
        "Implement for DNSSEC Delegation,Implement for DNSSEC Validation,Reference\n"
        "2,SHA-256,RECOMMENDED,RECOMMENDED,MUST,MUST,[RFC 4509]\n",
    "dnssec-nsec3-parameters-3.csv": "Value,Description,Reference\n1,SHA-1,[RFC 5155]\n",
}


class FakeNet:
    """Fake _http_get/_download: serves listings and file bodies by URL."""

    def __init__(self, pages: dict[str, bytes]):
        self.pages = pages
        self.downloads: list[str] = []

    def get(self, url, timeout=60):
        if url not in self.pages:
            raise OSError(f"404 {url}")
        return self.pages[url]

    def download(self, url, dest, timeout=300):
        self.downloads.append(url)
        body = self.get(url)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        return {"sha256": "x", "bytes": len(body)}


def _listing(names):
    return "".join(f'<a href="{n}">{n}</a>\n' for n in names).encode()


# --- discovery ---------------------------------------------------------------

def test_latest_rib_picks_newest(monkeypatch):
    base = pd.ROUTEVIEWS_V4.format(ym="2026.12")
    net = FakeNet({base: _listing(["rib.20261206.1800.bz2", "rib.20261206.2000.bz2",
                                   "rib.20261201.0000.bz2", "updates.20261206.2015.bz2"])})
    monkeypatch.setattr(pd, "_http_get", net.get)
    url, stamp = pd.latest_rib_url(pd.ROUTEVIEWS_V4, NOW)
    assert stamp == "20261206.2000"
    assert url == base + "rib.20261206.2000.bz2"


def test_latest_rib_falls_back_to_last_month(monkeypatch):
    jan1 = datetime(2027, 1, 1, 0, 30, tzinfo=timezone.utc)
    dec = pd.ROUTEVIEWS_V6.format(ym="2026.12")
    net = FakeNet({pd.ROUTEVIEWS_V6.format(ym="2027.01"): b"<html>empty</html>",
                   dec: _listing(["rib.20261231.2200.bz2"])})
    monkeypatch.setattr(pd, "_http_get", net.get)
    assert pd.latest_rib_url(pd.ROUTEVIEWS_V6, jan1) == (dec + "rib.20261231.2200.bz2", "20261231.2200")


def test_latest_rib_none(monkeypatch):
    monkeypatch.setattr(pd, "_http_get", FakeNet({}).get)
    with pytest.raises(RuntimeError):
        pd.latest_rib_url(pd.ROUTEVIEWS_V4, NOW)


def test_latest_as2org_prefers_jsonl(monkeypatch):
    net = FakeNet({pd.CAIDA_AS2ORG: _listing([
        "20261001.as-org2info.jsonl.gz", "20261101.as-org2info.txt.gz",
        "20261101.as-org2info.jsonl.gz", "README.txt"])})
    monkeypatch.setattr(pd, "_http_get", net.get)
    assert pd.latest_as2org_url() == (
        pd.CAIDA_AS2ORG + "20261101.as-org2info.jsonl.gz", "20261101", "jsonl")


def test_latest_as2org_txt_only(monkeypatch):
    net = FakeNet({pd.CAIDA_AS2ORG: _listing(["20200101.as-org2info.txt.gz"])})
    monkeypatch.setattr(pd, "_http_get", net.get)
    assert pd.latest_as2org_url()[2] == "txt"


# --- processing --------------------------------------------------------------

def test_merge_ribs_v4_and_v6_lookup(tmp_path, monkeypatch):
    pyasn = pytest.importorskip("pyasn")
    import pyasn.mrtx

    fake = {
        "v4.bz2": {"192.0.2.0/24": 64500, "198.51.100.0/22": {64501, 64502}},
        "v6.bz2": {"2001:db8::/32": 64510},
    }
    monkeypatch.setattr(pyasn.mrtx, "parse_mrt_file", lambda p, **k: fake[Path(p).name])
    out = tmp_path / "ipasn.dat"
    counts = pd.merge_ribs([tmp_path / "v4.bz2", tmp_path / "v6.bz2"], out, "test")
    assert counts == {"prefixes_v4": 2, "prefixes_v6": 1}
    db = pyasn.pyasn(str(out))
    assert db.lookup("192.0.2.53") == (64500, "192.0.2.0/24")
    assert db.lookup("2001:db8::53") == (64510, "2001:db8::/32")
    assert db.lookup("203.0.113.1") == (None, None)


def test_root_anchors_fixture():
    assert pd.check_root_anchors(FIXTURES / "root-anchors.xml", NOW) == [20326, 38696]
    # before KSK-2024 was valid
    assert pd.check_root_anchors(FIXTURES / "root-anchors.xml",
                                 datetime(2018, 1, 1, tzinfo=timezone.utc)) == [19036, 20326]


@pytest.mark.parametrize("xml", [
    "<html>error page</html>",
    "<TrustAnchor><Zone>com.</Zone></TrustAnchor>",
    '<TrustAnchor><Zone>.</Zone><KeyDigest id="a" validFrom="2010-01-01T00:00:00+00:00" '
    'validUntil="2011-01-01T00:00:00+00:00"><KeyTag>1</KeyTag><Digest>AA</Digest></KeyDigest></TrustAnchor>',
])
def test_root_anchors_rejects(tmp_path, xml):
    f = tmp_path / "ra.xml"
    f.write_text(xml)
    with pytest.raises(ValueError):
        pd.check_root_anchors(f, NOW)


def test_check_iana_csv(tmp_path):
    good = tmp_path / "ds-rr-types-1.csv"
    good.write_text(IANA_CSV["ds-rr-types-1.csv"])
    pd.check_iana_csv(good)
    bad = tmp_path / "dns-sec-alg-numbers-1.csv"
    bad.write_text("Number,Description\n13,x\n")
    with pytest.raises(ValueError):
        pd.check_iana_csv(bad)
    assert not bad.exists()


# --- end to end with a fake network --------------------------------------------

@pytest.fixture
def fake_world(monkeypatch):
    pages = {
        pd.ROUTEVIEWS_V4.format(ym="2026.12"): _listing(["rib.20261206.2000.bz2"]),
        pd.ROUTEVIEWS_V6.format(ym="2026.12"): _listing(["rib.20261206.1800.bz2"]),
        pd.ROUTEVIEWS_V4.format(ym="2026.12") + "rib.20261206.2000.bz2": b"v4rib",
        pd.ROUTEVIEWS_V6.format(ym="2026.12") + "rib.20261206.1800.bz2": b"v6rib",
        pd.CAIDA_AS2ORG: _listing(["20261101.as-org2info.jsonl.gz"]),
        pd.CAIDA_AS2ORG + "20261101.as-org2info.jsonl.gz": b"gz",
        pd.ROOT_ANCHORS_URL: (FIXTURES / "root-anchors.xml").read_bytes(),
        **{pd.IANA_BASE + rel: IANA_CSV[name].encode() for name, rel in pd.IANA_FILES.items()},
    }
    net = FakeNet(pages)
    monkeypatch.setattr(pd, "_http_get", net.get)
    monkeypatch.setattr(pd, "_download", net.download)
    monkeypatch.setattr(pd, "_now", lambda: NOW)

    def fake_merge(paths, out, source=""):
        out.write_text("; fake ipasn\n192.0.2.0/24\t64500\n")
        return {"prefixes_v4": 1, "prefixes_v6": 0}

    monkeypatch.setattr(pd, "merge_ribs", fake_merge)

    def fake_tranco(list_id, dest_dir):
        p = Path(dest_dir) / f"tranco_{list_id}.csv"
        p.write_text("1,google.com\n")
        net.downloads.append(f"tranco:{list_id}")
        return p

    import dnssec_scan.domains as domains
    monkeypatch.setattr(domains, "download_tranco", fake_tranco)
    return net


def test_prepare_all_then_idempotent(tmp_path, fake_world):
    pd.prepare(tmp_path)
    m = json.loads((tmp_path / "manifest.json").read_text())
    assert set(m) == set(pd.STEPS)
    assert m["tranco"]["list_id"] == "94LZ2"
    assert [s["data_date"] for s in m["ipasn"]["sources"]] == ["20261206.2000", "20261206.1800"]
    assert m["ipasn"]["sources"][1]["file"] == "ribs/rib.v6.20261206.1800.bz2"
    assert m["as2org"]["file"] == "as2org/20261101.as-org2info.jsonl.gz"
    assert m["as2org"]["format"] == "jsonl"
    assert m["root_anchors"]["valid_key_tags"] == [20326, 38696]
    assert sorted(m["iana"]["files"]) == sorted(f"iana/{n}" for n in pd.IANA_FILES)
    n = len(fake_world.downloads)

    pd.prepare(tmp_path)  # everything present: nothing downloaded again
    assert len(fake_world.downloads) == n

    (tmp_path / "root-anchors.xml").unlink()  # a missing file redoes just that step
    pd.prepare(tmp_path)
    assert fake_world.downloads[n:] == [pd.ROOT_ANCHORS_URL]


def test_prepare_new_tranco_id_refetches(tmp_path, fake_world):
    pd.prepare(tmp_path, steps=("tranco",))
    pd.prepare(tmp_path, steps=("tranco",), tranco_id="ABC12")
    assert fake_world.downloads == ["tranco:94LZ2", "tranco:ABC12"]
    assert json.loads((tmp_path / "manifest.json").read_text())["tranco"]["list_id"] == "ABC12"


def test_prepare_failure_keeps_going(tmp_path, fake_world):
    del fake_world.pages[pd.ROOT_ANCHORS_URL]
    with pytest.raises(RuntimeError, match="root_anchors"):
        pd.prepare(tmp_path, steps=("root_anchors", "iana"))
    m = json.loads((tmp_path / "manifest.json").read_text())
    assert "iana" in m and "root_anchors" not in m


def test_cli_rejects_unknown_step():
    with pytest.raises(SystemExit):
        pd.main(["--only", "bogus"])
