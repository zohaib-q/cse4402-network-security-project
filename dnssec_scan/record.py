"""Per-domain record: everything collected for one domain, its JSON form and its CSV row."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .constants import Delegation

if TYPE_CHECKING:  # avoid an import cycle at runtime
    from collections.abc import Iterable

    from .algorithms import AlgorithmRegistry


@dataclass
class DsInfo:
    """One DS record at the parent."""

    key_tag: int
    algorithm: int
    digest_type: int


@dataclass
class DenialInfo:
    """How a zone proves that names don't exist."""

    kind: str  # "NSEC" | "NSEC3"
    nsec3_hash_alg: int | None = None
    iterations: int | None = None
    salt_length: int | None = None
    opt_out: bool | None = None
    compact: bool = False  # NODATA-style "black lies" / RFC 9824 compact denial
    wildcard: bool = False  # the NX probe was answered from a wildcard


@dataclass
class KeyInfo:
    """One DNSKEY served by a name server."""

    key_tag: int
    algorithm: int
    flags: int  # 257 = KSK (SEP bit set), 256 = ZSK
    bits: int | None = None  # public key size (RSA: modulus bits); None if unknown


@dataclass
class ServerResult:
    """Evidence from one name-server IP."""

    ns_name: str
    ip: str
    ip_version: int = 4
    asn: int | None = None
    prefix: str | None = None
    org: str | None = None
    # False when the IP was not queried (e.g. IPv6 with no v6 connectivity).
    probed: bool = True
    # True when the server gave an authoritative answer for the zone's SOA.
    responsive: bool = False
    error: str | None = None  # a constants.ServerError value, or None
    soa_serial: int | None = None
    ns_set: list[str] = field(default_factory=list)  # child NS RRset from this IP
    has_dnskey: bool = False
    dnskey_fingerprint: str | None = None  # stable hash of the DNSKEY rdata set
    # None = no DS at the parent. Else: DS -> DNSKEY -> SOA/NS/A + denial all OK here.
    chain_valid: bool | None = None
    # Only for zones without DS: do the zone's records validate against its own keys?
    self_valid: bool | None = None
    problems: list[str] = field(default_factory=list)  # per-server problem codes
    notes: list[str] = field(default_factory=list)  # human-readable details for debugging
    rrsig_algorithms: list[int] = field(default_factory=list)
    dnskey_algorithms: list[int] = field(default_factory=list)
    earliest_expiration: datetime | None = None
    denial: DenialInfo | None = None
    tcp_ok: bool | None = None  # None = not tested
    # True: a complete SOA answer over UDP. False: even a plain (no DO bit) SOA comes back
    # truncated over UDP, so the server forces TCP. None: not tested (or unresponsive).
    udp_ok: bool | None = None
    dnskeys: list[KeyInfo] = field(default_factory=list)  # the DNSKEY RRset served here


@dataclass
class DomainRecord:
    """Everything collected for one domain. classify() fills status and problems."""

    rank: int | None
    domain: str
    scan_time: datetime  # one fixed timestamp per run
    parent_zone: str | None = None
    parent_secure: bool | None = None
    delegation: str = Delegation.OK  # a constants.Delegation value
    parent_ns: list[str] = field(default_factory=list)
    ds: list[DsInfo] = field(default_factory=list)
    ds_rrsig_valid: bool | None = None
    ttls: dict[str, int] = field(default_factory=dict)  # keys "NS", "DNSKEY", "DS"
    servers: list[ServerResult] = field(default_factory=list)
    domain_problems: list[str] = field(default_factory=list)
    status: str | None = None  # set by classify
    problems: list[str] = field(default_factory=list)  # set by classify: sorted union
    error: str | None = None  # unexpected exception text, if any
    query_count: int = 0

    # ---- JSON round-trip (used by store.py) ---------------------------------

    def to_dict(self) -> dict[str, Any]:
        return _encode(asdict(self))

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "DomainRecord":
        d = dict(d)
        d["scan_time"] = _parse_dt(d["scan_time"])
        d["ds"] = [DsInfo(**x) for x in d.get("ds", [])]
        d["servers"] = [_server_from_dict(s) for s in d.get("servers", [])]
        return cls(**d)

    @classmethod
    def from_json(cls, s: str) -> "DomainRecord":
        return cls.from_dict(json.loads(s))


def _server_from_dict(d: dict[str, Any]) -> ServerResult:
    d = dict(d)
    d["earliest_expiration"] = _parse_dt(d.get("earliest_expiration"))
    if d.get("denial") is not None:
        d["denial"] = DenialInfo(**d["denial"])
    d["dnskeys"] = [KeyInfo(**k) for k in d.get("dnskeys", [])]
    return ServerResult(**d)


def _encode(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return _format_dt(obj)
    if isinstance(obj, dict):
        return {k: _encode(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_encode(v) for v in obj]
    return obj


def _format_dt(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def _parse_dt(s: str | None) -> datetime | None:
    if s is None:
        return None
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# ---- CSV serialization ------------------------------------------------------

# Two files per export (see CLAUDE.md "Output CSV" and README.md):
# - the domain file: one row per domain (csv_header / to_csv_row). The number of
#   Signature_algorithm_N columns depends on the data: Store.export_csv sizes it
#   to the widest record (csv_layout).
# - the name-server file: one row per name-server address of each domain
#   (NS_HEADER / ns_rows).

EMPTY = "-"  # written instead of an empty cell, so spreadsheets show it as empty
             # and don't spill the neighbouring cell's text across it
_LIST_SEP = ";"


@dataclass(frozen=True)
class CsvLayout:
    """How many Signature_algorithm_N columns to write."""

    sig_algs: int = 1

    def fit(self, rec: "DomainRecord") -> "CsvLayout":
        """The smallest layout that holds both this layout and rec."""
        from .algorithms import used_sig_algorithms

        return CsvLayout(max(self.sig_algs, len(used_sig_algorithms(rec))))


def csv_layout(records: "Iterable[DomainRecord]") -> CsvLayout:
    layout = CsvLayout()
    for rec in records:
        layout = layout.fit(rec)
    return layout


def csv_header(layout: CsvLayout = CsvLayout()) -> list[str]:
    return [
        "Rank",
        "Domain",
        "Status",
        "NS_IPv4_count",
        "NS_IPv6_count",
        "Signature_algorithm_count",
        *(f"Signature_algorithm_{i}" for i in range(1, layout.sig_algs + 1)),
        "Hash_algorithms",
        "RSA_key_sizes",
        "RSA_key_below_2048",
        "Problems",
        "Denial",
        "TTLs",
        "Signature_validity",
        "TCP_supported",
        "TCP_forced",
    ]


CSV_HEADER: list[str] = csv_header()  # the narrowest layout


def _clean(value: object) -> str:
    """Field text safe inside a ;-separated list."""
    if value is None:
        return ""
    return " ".join(str(value).replace(";", " ").split())


# ---- name servers -------------------------------------------------------------

def ns_names(rec: DomainRecord) -> list[str]:
    """NS names in the parent's order, then any others the servers list."""
    return list(dict.fromkeys([*rec.parent_ns, *(s.ns_name for s in rec.servers)]))


def _fmt_ip_count(rec: DomainRecord, version: int) -> str:
    """Distinct name-server addresses of one IP version; empty if no NS was found at all."""
    if not rec.parent_ns and not rec.servers:
        return ""
    return str(len({s.ip for s in rec.servers if s.ip_version == version}))


# The name-server file: one row per (NS name, address), numbered from 1 within each
# domain. An NS name with no address gets one row with the address fields empty.
NS_HEADER: list[str] = ["Rank", "Domain", "NS_serial", "NS_name", "IP_version", "IP", "ASN", "Prefix", "Org"]


def ns_rows(rec: DomainRecord) -> list[list[str]]:
    """The name-server file rows of one domain, in NS_HEADER order: IPv4 before IPv6 per name."""
    rank = "" if rec.rank is None else str(rec.rank)
    rows: list[list[str]] = []
    for name in ns_names(rec):
        servers = sorted((s for s in rec.servers if s.ns_name == name), key=lambda s: s.ip_version)
        for s in servers or [None]:
            addr = ["", "", "", "", ""] if s is None else [
                str(s.ip_version), s.ip, _clean(s.asn), _clean(s.prefix), _clean(s.org)]
            rows.append([rank, rec.domain, str(len(rows) + 1), name, *addr])
    return [[v or EMPTY for v in r] for r in rows]


# ---- algorithms and keys --------------------------------------------------------

def _fmt_sig_algs(rec: DomainRecord, algs: "AlgorithmRegistry", slots: int) -> list[str]:
    from .algorithms import used_sig_algorithms

    used = used_sig_algorithms(rec)
    if len(used) > slots:
        raise ValueError(f"{rec.domain}: {len(used)} signature algorithms, layout has {slots}")
    return [f"{n} {algs.sig_alg_name(n)}" for n in used] + [""] * (slots - len(used))


def _fmt_hash_algs(rec: DomainRecord, algs: "AlgorithmRegistry") -> str:
    from .algorithms import used_digest_types, used_nsec3_hash_algorithms

    parts = [f"{n} {algs.digest_name(n)}" for n in used_digest_types(rec)]
    parts += [f"{n} {algs.nsec3_hash_name(n)} (NSEC3)" for n in used_nsec3_hash_algorithms(rec)]
    return _LIST_SEP.join(parts)


def _fmt_rsa_keys(rec: DomainRecord) -> str:
    """KSK/ZSK, key tag and modulus size of each distinct RSA DNSKEY."""
    from .algorithms import RSA_ALGORITHMS, served_keys

    return _LIST_SEP.join(
        f"{'KSK' if k.flags & 1 else 'ZSK'} {k.key_tag} {'?' if k.bits is None else k.bits} bits"
        for k in served_keys(rec) if k.algorithm in RSA_ALGORITHMS)


def _fmt_rsa_short(rec: DomainRecord) -> str:
    """yes: an RSA key below 2048 bits; no: RSA keys, all at least 2048; empty: no RSA key."""
    from .algorithms import RSA_ALGORITHMS, rsa_short_keys, served_keys

    if rsa_short_keys(rec):
        return "yes"
    if any(k.algorithm in RSA_ALGORITHMS and k.bits is not None for k in served_keys(rec)):
        return "no"
    return ""


# ---- the rest ----------------------------------------------------------------------

def _fmt_denial(d: DenialInfo) -> str:
    if d.kind == "NSEC3":
        yn = {True: "yes", False: "no", None: "?"}
        text = (f"NSEC3 opt-out={yn[d.opt_out]} iterations={_clean(d.iterations) or '?'} "
                f"salt_length={_clean(d.salt_length) or '?'}")
    else:
        text = d.kind
    if d.compact:
        text += " compact=yes"
    if d.wildcard:
        text += " wildcard=yes"
    return text


def _responsive(rec: DomainRecord) -> list[ServerResult]:
    return [s for s in rec.servers if s.probed and s.responsive]


def _fmt_denials(rec: DomainRecord) -> str:
    seen: list[str] = []  # unique, in server order; several only if servers differ
    for s in _responsive(rec):
        if s.denial is not None and (text := _fmt_denial(s.denial)) not in seen:
            seen.append(text)
    return _LIST_SEP.join(seen)


def _fmt_ttls(rec: DomainRecord) -> str:
    from .constants import TTL_KEYS

    return "; ".join(f"{k}={rec.ttls[k]}" for k in TTL_KEYS if k in rec.ttls)


def _fmt_validity(rec: DomainRecord) -> str:
    exps = [s.earliest_expiration for s in _responsive(rec) if s.earliest_expiration is not None]
    if not exps:
        return ""
    exp = min(_parse_dt(_format_dt(e)) for e in exps)  # normalize to aware UTC
    scan = _parse_dt(_format_dt(rec.scan_time))
    days = int((exp - scan).total_seconds() // 86400)  # floor: negative once expired
    return f"{exp:%Y-%m-%d %H:%M} UTC ({days} days)"


def _yes_no_partial(flags: list[bool]) -> str:
    from .constants import TCP_NO, TCP_PARTIAL, TCP_YES

    if not flags:
        return ""
    if all(flags):
        return TCP_YES
    return TCP_PARTIAL if any(flags) else TCP_NO


def _fmt_tcp(rec: DomainRecord) -> str:
    """TCP_supported: do the responsive servers answer over TCP? yes / no / partial."""
    return _yes_no_partial([s.tcp_ok for s in _responsive(rec) if s.tcp_ok is not None])


def _fmt_tcp_forced(rec: DomainRecord) -> str:
    """TCP_forced: do the responsive servers truncate even a plain SOA over UDP? yes / no / partial."""
    return _yes_no_partial([s.udp_ok is False for s in _responsive(rec) if s.udp_ok is not None])


def has_ds(rec: DomainRecord) -> bool:
    """Protected by DNSSEC: the parent has a DS for the domain (the signed-only files).

    Zones that serve DNSKEYs without a DS ("signed but not anchored") are left out:
    validators treat them as unsigned.
    """
    return bool(rec.ds)


def to_csv_row(rec: DomainRecord, algs: "AlgorithmRegistry", layout: CsvLayout | None = None) -> list[str]:
    """One CSV row in csv_header(layout) order (columns described in README.md).

    layout defaults to the smallest one that fits this record. Lists inside a field
    are ";"-separated. Empty fields are written as EMPTY ("-") and mean "not
    applicable" (e.g. no signatures, no responsive server, TCP not tested, no rank).
    """
    layout = layout or CsvLayout().fit(rec)
    from .algorithms import used_sig_algorithms

    n_algs = len(used_sig_algorithms(rec))
    row = [
        "" if rec.rank is None else str(rec.rank),
        rec.domain,
        rec.status or "",
        _fmt_ip_count(rec, 4),
        _fmt_ip_count(rec, 6),
        str(n_algs) if n_algs else "",
        *_fmt_sig_algs(rec, algs, layout.sig_algs),
        _fmt_hash_algs(rec, algs),
        _fmt_rsa_keys(rec),
        _fmt_rsa_short(rec),
        _LIST_SEP.join(rec.problems),
        _fmt_denials(rec),
        _fmt_ttls(rec),
        _fmt_validity(rec),
        _fmt_tcp(rec),
        _fmt_tcp_forced(rec),
    ]
    return [v or EMPTY for v in row]
