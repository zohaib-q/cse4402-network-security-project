"""IP -> origin ASN, BGP prefix and AS organization (Krish).

pyasn over a combined IPv4+IPv6 RouteViews ipasn.dat; ASN -> org name from CAIDA as2org.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AsnInfo:
    asn: int | None
    prefix: str | None
    org: str | None


class AsnMapper:
    def __init__(self, ipasn_path: str | Path, as2org_path: str | Path) -> None:
        raise NotImplementedError("Krish: AsnMapper")

    def lookup(self, ip: str) -> AsnInfo:
        """Cached. Unknown IPs return AsnInfo(None, None, None), never raise."""
        raise NotImplementedError("Krish: AsnMapper.lookup")
