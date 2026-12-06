"""Per-domain record: everything collected for one domain, plus its CSV row.

SHARED CONTRACT. The dataclasses and their JSON round-trip are shared: change them
only in a small PR that both Zohaib and Krish approve, and update CLAUDE.md with it.
The CSV functions at the bottom (`to_csv_row`) belong to Krish.
"""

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
    """Evidence from one name-server IP (filled by Zohaib's modules)."""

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


# ---- CSV serialization (Krish) ----------------------------------------------

# Column order from the PDF, plus the TCP column (see CLAUDE.md "Output CSV").
CSV_HEADER: list[str] = [
    "Rank",
    "Domain",
    "Status",
    "Nameservers",
    "Signature_algorithms",
    "Hash_algorithms",
    "Problems",
    "Denial",
    "TTLs",
    "Signature_validity",
    "TCP",
]


def to_csv_row(rec: DomainRecord, algs: "AlgorithmRegistry") -> list[str]:
    """One CSV row in CSV_HEADER order (formats in CLAUDE.md "Output CSV")."""
    raise NotImplementedError("Krish: record.to_csv_row")
