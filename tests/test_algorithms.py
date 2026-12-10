import logging
from pathlib import Path

import pytest
from conftest import make_denial, make_domain_record, make_ds, make_server_result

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
    return make_server_result(rrsig_algorithms=list(rrsig), dnskey_algorithms=list(dnskey),
                              denial=denial, has_dnskey=bool(dnskey))


def nsec3(iterations=0, salt_length=0, hash_alg=1):
    return make_denial("NSEC3", nsec3_hash_alg=hash_alg, iterations=iterations,
                       salt_length=salt_length)


NSEC = make_denial("NSEC")


def record(servers=(), digests=()):
    return make_domain_record(servers=list(servers), ds=[make_ds(digest_type=d) for d in digests])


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


# --- key sizes ----------------------------------------------------------------

def _rsa_dnskey(bits, flags=257):
    import dns.dnssec
    from cryptography.hazmat.primitives.asymmetric import rsa

    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return dns.dnssec.make_dnskey(priv.public_key(), 8, flags=flags)


@pytest.mark.parametrize("bits", [1024, 2048])
def test_key_bits_rsa_from_real_dnskey(bits):
    from dnssec_scan.algorithms import key_bits

    k = _rsa_dnskey(bits)
    assert key_bits(8, bytes(k.key)) == bits


def test_key_bits_rsa_long_exponent_and_others():
    from dnssec_scan.algorithms import key_bits

    modulus = (1 << 1279 | 1).to_bytes(160, "big")  # a 1280-bit modulus
    long_exp = b"\x00\x01\x00" + b"\x01" * 256 + modulus  # RFC 3110: 0, then a 2-byte length
    assert key_bits(5, long_exp) == 1280
    assert key_bits(8, b"\x03\x01\x00\x01" + modulus) == 1280
    assert key_bits(8, b"") is None and key_bits(8, b"\x00\x01") is None
    assert key_bits(13, b"x" * 64) == 256 and key_bits(14, b"x" * 96) == 384
    assert key_bits(15, b"x" * 32) == 256 and key_bits(16, b"x" * 57) == 456
    assert key_bits(3, bytes([8]) + b"x" * 20) == 1024
    assert key_bits(99, b"x") is None


def test_dnskey_infos():
    import dns.dnssec

    from dnssec_scan.algorithms import dnskey_infos

    ksk, zsk = _rsa_dnskey(2048, 257), _rsa_dnskey(1024, 256)
    infos = dnskey_infos([zsk, ksk])
    assert {(i.key_tag, i.flags, i.bits) for i in infos} == {
        (dns.dnssec.key_id(ksk), 257, 2048), (dns.dnssec.key_id(zsk), 256, 1024)}
    assert infos == sorted(infos, key=lambda i: i.key_tag)
    assert dnskey_infos(None) == []


def test_rsa_short_keys_is_not_a_problem_code(reg):
    from dnssec_scan.algorithms import rsa_short_keys
    from dnssec_scan.record import KeyInfo

    def rec(*keys):
        return make_domain_record(servers=[make_server_result(dnskeys=list(keys))])

    short = KeyInfo(2, 8, 256, 1024)
    assert rsa_short_keys(rec(KeyInfo(1, 8, 257, 2048), short)) == [short]
    assert rsa_short_keys(rec(KeyInfo(1, 8, 257, 2048), KeyInfo(2, 10, 256, 4096))) == []
    assert rsa_short_keys(rec(KeyInfo(1, 13, 257, 256))) == []  # not RSA
    assert rsa_short_keys(rec(KeyInfo(1, 8, 257, None))) == []  # size unknown
    assert algorithm_problems(rec(short), reg) == []  # flagged in the CSV only
