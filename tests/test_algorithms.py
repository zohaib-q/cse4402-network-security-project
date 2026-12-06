import logging
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from dnssec_scan.algorithms import (
    DIGEST_FILE,
    NSEC3_HASH_FILE,
    SIG_ALG_FILE,
    AlgorithmRegistry,
    _EMBEDDED_DIGEST,
    _EMBEDDED_NSEC3_HASH,
    _EMBEDDED_SIG,
    algorithm_problems,
    used_digest_types,
    used_nsec3_hash_algorithms,
    used_sig_algorithms,
)

FIXTURES = Path(__file__).parent / "fixtures"  # contains iana/*.csv (IANA, Dec 2026)

DEPRECATED_SIG = {1, 3, 5, 6, 7, 12}
DEPRECATED_DIGEST = {1, 3}


@pytest.fixture(scope="module")
def reg():
    r = AlgorithmRegistry.load(FIXTURES)
    assert r.source != "embedded"
    return r


def test_loaded_deprecations_match_spec(reg):
    assert {n for n, (_, dep) in reg.sig.items() if dep} == DEPRECATED_SIG
    assert {n for n, (_, dep) in reg.digest.items() if dep} == DEPRECATED_DIGEST


def test_embedded_table_matches_iana_files(reg):
    assert reg.sig == _EMBEDDED_SIG
    assert reg.digest == _EMBEDDED_DIGEST
    assert reg.nsec3_hash == _EMBEDDED_NSEC3_HASH


def test_names(reg):
    assert reg.sig_alg_name(13) == "ECDSAP256SHA256"
    assert reg.sig_alg_name(8) == "RSASHA256"
    assert reg.sig_alg_name(7) == "RSASHA1-NSEC3-SHA1"
    assert reg.sig_alg_name(99) == "ALG99"
    assert reg.digest_name(2) == "SHA-256"
    assert reg.digest_name(3) == "GOST R 34.11-94"
    assert reg.digest_name(0) == "DIGEST0"  # reserved
    assert reg.nsec3_hash_name(1) == "SHA-1"
    assert reg.nsec3_hash_name(2) == "HASH2"


def test_flags(reg):
    assert reg.is_deprecated_sig_alg(5)
    assert not reg.is_deprecated_sig_alg(13)
    assert not reg.is_deprecated_sig_alg(99)
    assert reg.is_deprecated_digest(1)
    assert not reg.is_deprecated_digest(2)


def test_fallback_when_missing(tmp_path, caplog):
    with caplog.at_level(logging.WARNING):
        r = AlgorithmRegistry.load(tmp_path)
    assert r.source == "embedded"
    assert r.is_deprecated_sig_alg(5) and r.sig_alg_name(15) == "ED25519"
    assert "not found" in caplog.text


def test_fallback_when_unparseable(tmp_path):
    (tmp_path / SIG_ALG_FILE).write_text("Number,Description\n13,ECDSA\n")  # no signing column
    (tmp_path / DIGEST_FILE).write_text("")
    (tmp_path / NSEC3_HASH_FILE).write_text("Value,Description,Reference\n1,SHA-1,[RFC 5155]\n")
    r = AlgorithmRegistry.load(tmp_path)
    assert r.sig == _EMBEDDED_SIG
    assert r.digest == _EMBEDDED_DIGEST
    assert r.source.endswith(NSEC3_HASH_FILE)


def test_files_directly_in_data_dir(tmp_path):
    for f in (SIG_ALG_FILE, DIGEST_FILE, NSEC3_HASH_FILE):
        (tmp_path / f).write_bytes((FIXTURES / "iana" / f).read_bytes())
    assert AlgorithmRegistry.load(tmp_path).source.count(str(tmp_path)) == 3


# --- algorithm_problems on hand-built records -----------------------------

def server(rrsig=(), dnskey=(), denial=None):
    return NS(rrsig_algorithms=list(rrsig), dnskey_algorithms=list(dnskey), denial=denial)


def nsec3(iterations=0, salt_length=0, hash_alg=1):
    return NS(kind="NSEC3", nsec3_hash_alg=hash_alg, iterations=iterations,
              salt_length=salt_length, opt_out=False, compact=False)


NSEC = NS(kind="NSEC", nsec3_hash_alg=None, iterations=None, salt_length=None,
          opt_out=None, compact=False)


def record(servers=(), digests=()):
    return NS(servers=list(servers),
              ds=[NS(key_tag=1, algorithm=13, digest_type=d) for d in digests])


def test_unsigned_has_no_problems(reg):
    assert algorithm_problems(record([server(), server()]), reg) == []


def test_modern_zone_clean(reg):
    rec = record([server((13,), (13,), nsec3())], digests=(2,))
    assert algorithm_problems(rec, reg) == []


def test_rsasha1_and_sha1_digest(reg):
    rec = record([server((5,), (5,), NSEC)], digests=(1, 2))
    assert algorithm_problems(rec, reg) == ["deprecated_algorithm", "deprecated_digest"]


def test_deprecated_on_one_server_only(reg):
    rec = record([server((13,), (13,)), server((7,), (7, 13))], digests=(2,))
    assert algorithm_problems(rec, reg) == ["deprecated_algorithm"]


def test_nsec3_params(reg):
    assert algorithm_problems(record([server((13,), (13,), nsec3(iterations=10))]), reg) == [
        "nsec3_params_not_recommended"]
    assert algorithm_problems(record([server((13,), (13,), nsec3(salt_length=8))]), reg) == [
        "nsec3_params_not_recommended"]
    assert algorithm_problems(record([server((13,), (13,), NSEC)]), reg) == []


def test_used_helpers():
    rec = record(
        [server((13,), (13, 8), nsec3(hash_alg=1)), server((8,), (8,), NSEC), server()],
        digests=(2, 1, 2),
    )
    assert used_sig_algorithms(rec) == [8, 13]
    assert used_digest_types(rec) == [1, 2]
    assert used_nsec3_hash_algorithms(rec) == [1]
