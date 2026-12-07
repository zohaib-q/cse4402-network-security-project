"""Per-domain record: everything collected for one domain, its JSON form and its CSV row."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .constants import Delegation

if TYPE_CHECKING:  # avoid an import cycle at runtime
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

# Column order from the PDF, plus the TCP column (see CLAUDE.md "Output CSV").
# The Nameservers header names the fields of each of its lines.
NAMESERVERS_COLUMN = "Nameservers (name | IP | ASN | prefix | org)"
CSV_HEADER: list[str] = [
    "Rank",
    "Domain",
    "Status",
    NAMESERVERS_COLUMN,
    "Signature_algorithms",
    "Hash_algorithms",
    "Problems",
    "Denial",
    "TTLs",
    "Signature_validity",
    "TCP",
]


_LIST_SEP = ";"
_NS_SEP = ";\n"  # one name-server IP per line inside the cell
_NS_FIELD_SEP = " | "
EMPTY = "-"  # written instead of an empty cell, so spreadsheets show it as empty
             # and don't spill the neighbouring cell's text across it


def _clean(value: object) -> str:
    """Field text safe inside the |- and ;-separated Nameservers column."""
    if value is None:
        return ""
    return " ".join(str(value).replace("|", " ").replace(";", " ").split())


def _fmt_nameservers(rec: DomainRecord) -> str:
    return _NS_SEP.join(
        _NS_FIELD_SEP.join(_clean(v) or EMPTY for v in (s.ns_name, s.ip, s.asn, s.prefix, s.org))
        for s in rec.servers
    )


def _fmt_sig_algs(rec: DomainRecord, algs: "AlgorithmRegistry") -> str:
    from .algorithms import used_sig_algorithms

    return _LIST_SEP.join(f"{n} {algs.sig_alg_name(n)}" for n in used_sig_algorithms(rec))


def _fmt_hash_algs(rec: DomainRecord, algs: "AlgorithmRegistry") -> str:
    from .algorithms import used_digest_types, used_nsec3_hash_algorithms

    parts = [f"{n} {algs.digest_name(n)}" for n in used_digest_types(rec)]
    parts += [f"{n} {algs.nsec3_hash_name(n)} (NSEC3)" for n in used_nsec3_hash_algorithms(rec)]
    return _LIST_SEP.join(parts)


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


def _fmt_tcp(rec: DomainRecord) -> str:
    from .constants import TCP_NO, TCP_PARTIAL, TCP_YES

    tested = [s.tcp_ok for s in _responsive(rec) if s.tcp_ok is not None]
    if not tested:
        return ""
    if all(tested):
        return TCP_YES
    return TCP_PARTIAL if any(tested) else TCP_NO


def to_csv_row(rec: DomainRecord, algs: "AlgorithmRegistry") -> list[str]:
    """One CSV row in CSV_HEADER order (formats in CLAUDE.md "Output CSV").

    Lists inside a field are ";"-separated; Nameservers puts each IP on its own
    line. Empty fields are written as EMPTY ("-") and mean "not applicable"
    (e.g. no signatures, no responsive server, TCP not tested, no rank).
    """
    row = [
        "" if rec.rank is None else str(rec.rank),
        rec.domain,
        rec.status or "",
        _fmt_nameservers(rec),
        _fmt_sig_algs(rec, algs),
        _fmt_hash_algs(rec, algs),
        _LIST_SEP.join(rec.problems),
        _fmt_denials(rec),
        _fmt_ttls(rec),
        _fmt_validity(rec),
        _fmt_tcp(rec),
    ]
    return [v or EMPTY for v in row]
