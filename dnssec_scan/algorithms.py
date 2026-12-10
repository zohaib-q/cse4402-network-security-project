"""DNSSEC algorithm names and deprecation flags from the IANA registries.

Reads the IANA CSVs that prepare_data.py saves under ``data/iana/``:

- dns-sec-alg-numbers-1.csv       DNSKEY / RRSIG signature algorithms
- ds-rr-types-1.csv               DS digest types
- dnssec-nsec3-parameters-3.csv   NSEC3 hash algorithms

and falls back to an embedded copy (IANA, Dec 2026) when they are missing.

An algorithm is deprecated when the registry says MUST NOT in "Use for DNSSEC
Signing" (signature algorithms) or "Use for DNSSEC Delegation" (DS digests),
per RFC 9904/9905. That gives RSAMD5 1, DSA 3, RSASHA1 5, DSA-NSEC3-SHA1 6,
RSASHA1-NSEC3-SHA1 7, ECC-GOST 12, and digests SHA-1 1 and GOST 3.
Deprecation is reported as a problem code only; it never changes the status.
"""

from __future__ import annotations

import csv
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable

from .constants import Problem

if TYPE_CHECKING:
    from .record import DenialInfo, DomainRecord, KeyInfo

log = logging.getLogger(__name__)

SIG_ALG_FILE = "dns-sec-alg-numbers-1.csv"
DIGEST_FILE = "ds-rr-types-1.csv"
NSEC3_HASH_FILE = "dnssec-nsec3-parameters-3.csv"
IANA_SUBDIR = "iana"

# Embedded fallback: number -> (name, deprecated). Unlisted numbers are unknown.
_EMBEDDED_SIG: dict[int, tuple[str, bool]] = {
    0: ("DELETE", False),
    1: ("RSAMD5", True),
    2: ("DH", False),
    3: ("DSA", True),
    5: ("RSASHA1", True),
    6: ("DSA-NSEC3-SHA1", True),
    7: ("RSASHA1-NSEC3-SHA1", True),
    8: ("RSASHA256", False),
    10: ("RSASHA512", False),
    12: ("ECC-GOST", True),
    13: ("ECDSAP256SHA256", False),
    14: ("ECDSAP384SHA384", False),
    15: ("ED25519", False),
    16: ("ED448", False),
    17: ("SM2SM3", False),
    18: ("MLDSA44", False),
    19: ("MTLMLDSA44", False),
    23: ("ECC-GOST12", False),
    253: ("PRIVATEDNS", False),
    254: ("PRIVATEOID", False),
}
_EMBEDDED_DIGEST: dict[int, tuple[str, bool]] = {
    1: ("SHA-1", True),
    2: ("SHA-256", False),
    3: ("GOST R 34.11-94", True),
    4: ("SHA-384", False),
    5: ("GOST R 34.11-2012", False),
    6: ("SM3", False),
}
_EMBEDDED_NSEC3_HASH: dict[int, str] = {1: "SHA-1"}

_SKIP_DESCRIPTIONS = re.compile(r"^(reserved|unassigned)\b", re.IGNORECASE)


def _norm_header(h: str) -> str:
    return " ".join(h.split()).lower()


def _clean_name(desc: str) -> str:
    # "GOST R 34.11-94 (DEPRECATED)" -> "GOST R 34.11-94"
    return re.sub(r"\s*\(deprecated[^)]*\)", "", desc, flags=re.IGNORECASE).strip()


def _read_rows(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.reader(fh)
        header = [_norm_header(h) for h in next(reader)]
        return [dict(zip(header, (c.strip() for c in row))) for row in reader if row]


def _single_number(value: str) -> int | None:
    return int(value) if value.isdigit() else None  # skips ranges like "20-22"


def _parse_registry(
    path: Path, number_col: str, name_cols: tuple[str, ...], deprecated_col: str | None
) -> dict[int, tuple[str, bool]]:
    out: dict[int, tuple[str, bool]] = {}
    for row in _read_rows(path):
        n = _single_number(row.get(number_col, ""))
        desc = row.get("description", "")
        if n is None or _SKIP_DESCRIPTIONS.match(desc):
            continue
        name = next((row[c] for c in name_cols if row.get(c)), "") or _clean_name(desc)
        deprecated = False
        if deprecated_col is not None:
            if deprecated_col not in row:
                raise ValueError(f"{path.name}: missing column {deprecated_col!r}")
            deprecated = row[deprecated_col].upper() == "MUST NOT"
        out[n] = (_clean_name(name), deprecated)
    if not out:
        raise ValueError(f"{path.name}: no entries parsed")
    return out


@dataclass
class AlgorithmRegistry:
    sig: dict[int, tuple[str, bool]] = field(default_factory=lambda: dict(_EMBEDDED_SIG))
    digest: dict[int, tuple[str, bool]] = field(
        default_factory=lambda: dict(_EMBEDDED_DIGEST)
    )
    nsec3_hash: dict[int, str] = field(default_factory=lambda: dict(_EMBEDDED_NSEC3_HASH))
    source: str = "embedded"

    @classmethod
    def load(cls, data_dir: Path | None = None) -> "AlgorithmRegistry":
        """Load from ``data_dir/iana/`` (default ``data/``); on any missing or
        unparseable file, use the embedded table for that registry."""
        base = Path(data_dir if data_dir is not None else "data")
        candidates = [base / IANA_SUBDIR, base]
        reg = cls()
        loaded: list[str] = []

        def find(name: str) -> Path | None:
            return next((d / name for d in candidates if (d / name).is_file()), None)

        try_specs: list[tuple[str, Callable[[Path], None]]] = [
            (SIG_ALG_FILE, lambda p: setattr(
                reg, "sig", _parse_registry(p, "number", ("mnemonic",), "use for dnssec signing"))),
            (DIGEST_FILE, lambda p: setattr(
                reg, "digest", _parse_registry(p, "value", (), "use for dnssec delegation"))),
            (NSEC3_HASH_FILE, lambda p: setattr(
                reg, "nsec3_hash",
                {n: name for n, (name, _) in _parse_registry(p, "value", (), None).items()})),
        ]
        for fname, apply in try_specs:
            path = find(fname)
            if path is None:
                log.warning("IANA file %s not found under %s; using embedded table", fname, base)
                continue
            try:
                apply(path)
                loaded.append(str(path))
            except (OSError, ValueError, StopIteration) as exc:
                log.warning("could not parse %s (%s); using embedded table", path, exc)
        if loaded:
            reg.source = "; ".join(loaded)
        return reg

    def sig_alg_name(self, n: int) -> str:
        return self.sig.get(n, (f"ALG{n}", False))[0]

    def digest_name(self, n: int) -> str:
        return self.digest.get(n, (f"DIGEST{n}", False))[0]

    def nsec3_hash_name(self, n: int) -> str:
        return self.nsec3_hash.get(n, f"HASH{n}")

    def is_deprecated_sig_alg(self, n: int) -> bool:
        return self.sig.get(n, ("", False))[1]

    def is_deprecated_digest(self, n: int) -> bool:
        return self.digest.get(n, ("", False))[1]


# --- public key sizes ----------------------------------------------------------

RSA_ALGORITHMS = frozenset({1, 5, 7, 8, 10})
RSA_MIN_BITS = 2048  # RSA keys shorter than this are flagged (NIST SP 800-57)
DSA_ALGORITHMS = frozenset({3, 6})
# Algorithms whose key size is fixed by the algorithm: the curve size in bits.
_FIXED_KEY_BITS = {12: 256, 13: 256, 14: 384, 15: 256, 16: 456}


def key_bits(algorithm: int, key: bytes) -> int | None:
    """Size in bits of a DNSKEY's public key, from its wire-format key field.

    RSA (RFC 3110): the modulus length, read past the exponent (whose length is one
    byte, or 0 followed by two bytes). DSA (RFC 2536): 512 + 64*T. Elliptic curves:
    the curve size. None for unknown algorithms or a malformed key.
    """
    if algorithm in RSA_ALGORITHMS:
        if not key:
            return None
        exp_len, off = key[0], 1
        if exp_len == 0:
            if len(key) < 3:
                return None
            exp_len, off = int.from_bytes(key[1:3], "big"), 3
        modulus = key[off + exp_len:]
        return int.from_bytes(modulus, "big").bit_length() or None
    if algorithm in DSA_ALGORITHMS:
        return 512 + 64 * key[0] if key and key[0] <= 8 else None
    return _FIXED_KEY_BITS.get(algorithm)


def dnskey_infos(dnskeys: Iterable) -> list["KeyInfo"]:
    """KeyInfo for each DNSKEY rdata (e.g. a dnspython DNSKEY RRset), sorted by tag.

    For the scanner: ServerResult.dnskeys = dnskey_infos(dnskey_rrset).
    """
    import dns.dnssec

    from .record import KeyInfo

    out = [KeyInfo(key_tag=int(dns.dnssec.key_id(k)), algorithm=int(k.algorithm), flags=int(k.flags),
                   bits=key_bits(int(k.algorithm), bytes(k.key)))
           for k in (dnskeys or [])]
    return sorted(out, key=lambda k: (k.key_tag, k.algorithm, k.flags))


def rsa_short_keys(rec: "DomainRecord") -> list["KeyInfo"]:
    """Distinct RSA DNSKEYs (on any server) shorter than RSA_MIN_BITS."""
    return [k for k in served_keys(rec)
            if k.algorithm in RSA_ALGORITHMS and k.bits is not None and k.bits < RSA_MIN_BITS]


def served_keys(rec: "DomainRecord") -> list["KeyInfo"]:
    """Distinct DNSKEYs served by any server, KSKs first, then by tag."""
    seen: dict[tuple, "KeyInfo"] = {}
    for s in rec.servers:
        for k in s.dnskeys:
            seen.setdefault((k.key_tag, k.algorithm, k.flags, k.bits), k)
    return sorted(seen.values(), key=lambda k: (not k.flags & 1, k.key_tag, k.algorithm))


# --- helpers over a DomainRecord ---------------------------------------------

def used_sig_algorithms(rec: "DomainRecord") -> list[int]:
    """Signature algorithms seen in DNSKEYs and served RRSIGs on any server."""
    algs: set[int] = set()
    for s in rec.servers:
        algs.update(s.dnskey_algorithms or ())
        algs.update(s.rrsig_algorithms or ())
    return sorted(algs)


def used_digest_types(rec: "DomainRecord") -> list[int]:
    return sorted({ds.digest_type for ds in rec.ds})


def _denials(rec: "DomainRecord") -> Iterable["DenialInfo"]:
    return (s.denial for s in rec.servers if s.denial is not None)


def used_nsec3_hash_algorithms(rec: "DomainRecord") -> list[int]:
    return sorted({
        d.nsec3_hash_alg for d in _denials(rec)
        if d.kind == "NSEC3" and d.nsec3_hash_alg is not None
    })


def algorithm_problems(rec: "DomainRecord", reg: AlgorithmRegistry) -> list[str]:
    """deprecated_algorithm, deprecated_digest and nsec3_params_not_recommended."""
    problems: set[str] = set()
    if any(reg.is_deprecated_sig_alg(a) for a in used_sig_algorithms(rec)):
        problems.add(Problem.DEPRECATED_ALGORITHM)
    if any(reg.is_deprecated_digest(d) for d in used_digest_types(rec)):
        problems.add(Problem.DEPRECATED_DIGEST)
    for d in _denials(rec):
        # RFC 9276: iterations MUST be 0 and the salt SHOULD be empty.
        if d.kind == "NSEC3" and ((d.iterations or 0) > 0 or (d.salt_length or 0) > 0):
            problems.add(Problem.NSEC3_PARAMS_NOT_RECOMMENDED)
            break
    return sorted(problems)
