"""Tests for main.py: arguments, required data, and whole runs over the fake network."""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path

import dns.dnssec
import pytest

import main as M
from conftest import SCAN_TIME
from dnssec_scan import domains
from dnssec_scan.constants import Status
from dnssec_scan.delegation import AddressCache
from dnssec_scan.domains import DomainEntry
from dnssec_scan.record import CSV_HEADER, NS_HEADER
from dnssec_scan.store import Store
from fakedns.world import cached_world

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def world():
    return cached_world(SCAN_TIME)


def anchors_xml(world) -> str:
    """A root-anchors.xml (IANA format) for the fake world's root key."""
    digests = "".join(
        f'<KeyDigest id="k{ds.key_tag}" validFrom="2020-01-01T00:00:00+00:00">'
        f"<KeyTag>{ds.key_tag}</KeyTag><Algorithm>{ds.algorithm}</Algorithm>"
        f"<DigestType>{ds.digest_type}</DigestType><Digest>{ds.digest.hex().upper()}</Digest></KeyDigest>"
        for ds in world.trust_anchor)
    return f'<?xml version="1.0" encoding="UTF-8"?><TrustAnchor id="fake" source="test"><Zone>.</Zone>{digests}</TrustAnchor>'


@pytest.fixture
def data_dir(tmp_path, world):
    d = tmp_path / "data"
    d.mkdir()
    (d / "root-anchors.xml").write_text(anchors_xml(world))
    (d / "manifest.json").write_text(json.dumps({"root_anchors": {"file": "root-anchors.xml"}}))
    return d


@pytest.fixture
def plain_loader(monkeypatch):
    """The fake .test names aren't public suffixes, so load them without normalization."""
    def load(path):
        out = []
        for line in Path(path).read_text().splitlines():
            rank, name = line.split(",")
            out.append(DomainEntry(int(rank), name))
        return out

    monkeypatch.setattr(domains, "load_domains", load)


def fake_net(world):
    return dict(transport=world.network, root_servers=[ip for _, ip in world.root_hints],
                addresses=AddressCache(world.recursive), clock=lambda: SCAN_TIME, ipv6=False)


def write_input(path: Path, names: list[str]) -> Path:
    path.write_text("".join(f"{i},{n}\n" for i, n in enumerate(names, 1)))
    return path


NAMES = ["secure.test", "unsigned.test", "expired.test", "island.test", "nonexistent.test",
         "foo.unsig", "inconsistent.test", "compact.test"]


# ---- arguments -------------------------------------------------------------------------------


def test_database_defaults_to_the_output_name():
    args = M.parse_args(["top-1k.csv", "-o", "results-1k.csv"])
    assert args.db == Path("results-1k.sqlite") and args.output == Path("results-1k.csv")


def test_explicit_database_without_output():
    args = M.parse_args(["known.txt", "--db", "results.sqlite"])
    assert args.db == Path("results.sqlite") and args.output is None


@pytest.mark.parametrize("argv", [
    [],  # no input
    ["in.csv"],  # nowhere to put results
    ["--export-only", "--db", "x.sqlite"],  # export needs -o
    ["in.csv", "-o", "o.csv", "--limit", "5", "--sample", "5"],
])
def test_bad_arguments(argv):
    with pytest.raises(SystemExit) as exc:
        M.parse_args(argv)
    assert exc.value.code == 2


def test_defaults():
    a = M.parse_args(["in.csv", "-o", "o.csv"])
    assert (a.concurrency, a.qps_per_ip, a.timeout, a.retries, a.ipv6, a.tranco_id, a.no_asn) == (
        50, 20.0, 5.0, 2, "auto", "94LZ2", False)


# ---- required data ----------------------------------------------------------------------------


def test_missing_asn_data_fails_loudly(tmp_path, caplog):
    inp = write_input(tmp_path / "in.csv", ["secure.test"])
    with caplog.at_level(logging.ERROR):
        code = M.main([str(inp), "-o", str(tmp_path / "o.csv"), "--data-dir", str(tmp_path / "nodata")])
    assert code == 2
    assert "prepare_data" in caplog.text and "--no-asn" in caplog.text
    assert not (tmp_path / "o.sqlite").exists()


def test_manifest_pointing_at_a_missing_file_fails(tmp_path, caplog):
    d = tmp_path / "data"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps({"ipasn": {"file": "ipasn.dat"}, "as2org": {"file": "x.gz"}}))
    inp = write_input(tmp_path / "in.csv", ["secure.test"])
    with caplog.at_level(logging.ERROR):
        assert M.main([str(inp), "-o", str(tmp_path / "o.csv"), "--data-dir", str(d)]) == 2
    assert "ipasn.dat not found" in caplog.text


def test_asn_data_from_the_manifest_is_used(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    (d / "ipasn.dat").write_bytes((FIXTURES / "asn" / "ipasn-small.dat").read_bytes())
    (d / "as2org.jsonl").write_bytes((FIXTURES / "asn" / "as2org-small.jsonl").read_bytes())
    (d / "manifest.json").write_text(json.dumps({"ipasn": {"file": "ipasn.dat"}, "as2org": {"file": "as2org.jsonl"}}))
    args = M.parse_args(["in.csv", "-o", "o.csv", "--data-dir", str(d)])
    mapper = M.asn_mapper(args, M.load_manifest(d))
    info = mapper.lookup("192.0.2.53")
    assert (info.asn, info.prefix, info.org) == (64500, "192.0.2.0/24", "Example Hosting, Inc.")


def test_no_asn_skips_the_data_check(tmp_path):
    args = M.parse_args(["in.csv", "-o", "o.csv", "--data-dir", str(tmp_path / "nothing"), "--no-asn"])
    assert M.asn_mapper(args, {}) is None


def test_trust_anchor_falls_back_to_the_embedded_copy(tmp_path):
    args = M.parse_args(["in.csv", "-o", "o.csv", "--data-dir", str(tmp_path)])
    anchors, source = M.trust_anchor(args, {}, SCAN_TIME)
    assert source == "embedded" and {a.key_tag for a in anchors} == {20326, 38696}


def test_trust_anchor_from_the_real_iana_file(tmp_path):
    (tmp_path / "root-anchors.xml").write_bytes((FIXTURES / "root-anchors.xml").read_bytes())
    args = M.parse_args(["in.csv", "-o", "o.csv", "--data-dir", str(tmp_path)])
    anchors, source = M.trust_anchor(args, {}, SCAN_TIME)
    assert source.endswith("root-anchors.xml") and {a.key_tag for a in anchors} == {20326, 38696}


# ---- choosing domains -------------------------------------------------------------------------


def test_limit_and_sample(tmp_path):
    inp = tmp_path / "top.csv"
    inp.write_text("".join(f"{i},site{i}.com\n" for i in range(1, 101)))
    a = M.parse_args([str(inp), "-o", "o.csv", "--limit", "10"])
    assert [e.rank for e in M.choose_entries(a)] == list(range(1, 11))
    a = M.parse_args([str(inp), "-o", "o.csv", "--sample", "10", "--seed", "1"])
    first = M.choose_entries(a)
    assert len(first) == 10 and [e.rank for e in first] == sorted(e.rank for e in first)
    assert first == M.choose_entries(a)  # same seed, same sample
    a2 = M.parse_args([str(inp), "-o", "o.csv", "--sample", "10", "--seed", "2"])
    assert M.choose_entries(a2) != first


def test_tranco_rows_go_through_the_real_loader(tmp_path):
    inp = tmp_path / "top.csv"
    inp.write_text("1,google.com\n2,WWW.Example.COM.\n3,google.com\n4,not a domain\n")
    entries = M.choose_entries(M.parse_args([str(inp), "-o", "o.csv"]))
    assert [(e.rank, e.domain) for e in entries] == [(1, "google.com"), (2, "example.com")]


# ---- whole runs over the fake network -------------------------------------------------------


def test_full_run_writes_database_and_csv(world, tmp_path, data_dir, plain_loader):
    inp = write_input(tmp_path / "in.csv", NAMES)
    out = tmp_path / "results.csv"
    code = M.main([str(inp), "-o", str(out), "--data-dir", str(data_dir), "--no-asn"], **fake_net(world))
    assert code == 0

    with Store(tmp_path / "results.sqlite") as store:
        recs = {r.domain: r for r in store.iter_records()}
        meta = store.all_meta()
    assert set(recs) == set(NAMES)
    for name in NAMES:
        assert recs[name].status == world.expect[name].status, name
        assert set(recs[name].problems) == set(world.expect[name].problems), name
        assert recs[name].scan_time == SCAN_TIME

    rows = list(csv.reader(out.open()))
    assert rows[0][:5] == CSV_HEADER[:5] and "NS_IPv4_count" in rows[0] and len(rows) == len(NAMES) + 1
    assert [r[1] for r in rows[1:]] == NAMES  # ordered by rank
    assert rows[1][2] == Status.SECURE

    assert meta["tranco_id"] == "94LZ2" and meta["runs"] == "1" and meta["asn_data"] == "none"
    assert "finished" in meta and meta["trust_anchor"].endswith(f"key tags {sorted(a.key_tag for a in world.trust_anchor)}")
    run1 = json.loads(meta["run1"])
    assert run1["domains"] == len(NAMES) and run1["ipv6"] is False and run1["qps_per_ip"] == 20.0


def test_rerun_resumes_and_a_plain_list_adds_to_the_database(world, tmp_path, data_dir, plain_loader):
    inp = write_input(tmp_path / "in.csv", NAMES[:3])
    out = tmp_path / "r.csv"
    argv = [str(inp), "-o", str(out), "--data-dir", str(data_dir), "--no-asn"]
    assert M.main(argv, **fake_net(world)) == 0
    world.network.log.clear()
    assert M.main(argv, **fake_net(world)) == 0
    assert not any(qn.endswith(("secure.test.", "unsigned.test.", "expired.test.")) for _, _, qn, _ in world.network.log)

    extra = write_input(tmp_path / "known.txt", ["island.test"])
    assert M.main([str(extra), "--db", str(tmp_path / "r.sqlite"), "--data-dir", str(data_dir), "--no-asn"],
                  **fake_net(world)) == 0
    with Store(tmp_path / "r.sqlite") as store:
        assert store.count() == 4 and store.get_meta("runs") == "3"
        assert store.get_meta("input") == str(inp)  # the first run's input is kept


def test_export_only(world, tmp_path, data_dir, plain_loader):
    inp = write_input(tmp_path / "in.csv", NAMES[:2])
    assert M.main([str(inp), "--db", str(tmp_path / "x.sqlite"), "--data-dir", str(data_dir), "--no-asn"],
                  **fake_net(world)) == 0
    out = tmp_path / "later.csv"
    assert M.main(["--export-only", "--db", str(tmp_path / "x.sqlite"), "-o", str(out),
                   "--data-dir", str(data_dir)]) == 0
    assert len(list(csv.reader(out.open()))) == 3


def test_every_export_writes_the_ds_only_and_name_server_files(world, tmp_path, data_dir, plain_loader):
    signed, island, unsigned = "secure.test", "island.test", "unsigned.test"
    assert {signed, island, unsigned} <= set(NAMES)
    inp = write_input(tmp_path / "in.csv", [signed, island, unsigned])
    out = tmp_path / "res.csv"
    assert M.main([str(inp), "-o", str(out), "--data-dir", str(data_dir), "--no-asn"], **fake_net(world)) == 0
    files = [out, M.ns_path(out), M.signed_path(out), M.ns_path(M.signed_path(out))]
    assert [f.name for f in files] == ["res.csv", "res-nameservers.csv", "res-signed.csv", "res-signed-nameservers.csv"]

    def domains(path):
        return sorted({r[1] for r in list(csv.reader(path.open()))[1:]})

    assert domains(files[0]) == domains(files[1]) == sorted([signed, island, unsigned])
    # Signed but not anchored (no DS) is left out of the signed-only files.
    assert domains(files[2]) == domains(files[3]) == [signed]
    ns = list(csv.reader(files[3].open()))
    assert ns[0] == NS_HEADER and [r[2] for r in ns[1:]] == [str(i) for i in range(1, len(ns))]

    for f in files[1:]:
        f.unlink()
    assert M.main(["--export-only", "--db", str(tmp_path / "res.sqlite"), "-o", str(out),
                   "--data-dir", str(data_dir)]) == 0
    assert all(f.is_file() for f in files)


def test_export_only_without_a_database(tmp_path):
    assert M.main(["--export-only", "--db", str(tmp_path / "none.sqlite"), "-o", str(tmp_path / "o.csv")]) == 2


def test_wrong_trust_anchor_makes_everything_parent_unsigned(world, tmp_path, plain_loader):
    d = tmp_path / "data"
    d.mkdir()
    (d / "root-anchors.xml").write_bytes((FIXTURES / "root-anchors.xml").read_bytes())  # the real root's keys
    inp = write_input(tmp_path / "in.csv", ["secure.test"])
    assert M.main([str(inp), "-o", str(tmp_path / "o.csv"), "--data-dir", str(d), "--no-asn"],
                  **fake_net(world)) == 0
    with Store(tmp_path / "o.sqlite") as store:
        rec = next(store.iter_records())
    assert rec.status == Status.PARENT_UNSIGNED and "parent_chain_invalid" in rec.problems
