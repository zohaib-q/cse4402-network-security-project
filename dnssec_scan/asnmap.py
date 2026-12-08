"""IP -> origin ASN, BGP prefix and AS organization.

pyasn over a combined IPv4+IPv6 RouteViews ipasn.dat; ASN -> org name from CAIDA as2org.

CAIDA as2org comes in two formats, both read here (gzipped or not):
- JSONL (2024+): one object per line, "type": "Organization" rows
  (organizationId -> name) and "type": "ASN" rows (asn -> organizationId, name)
- txt: "|"-separated sections announced by "# format:org_id|changed|org_name|..."
  and "# format:aut|changed|aut_name|org_id|..." comment lines

The org is the organization's name; when CAIDA has no organization for an
ASN, the AS name (e.g. "GOOGLE") is used instead.

    python -m dnssec_scan.asnmap 8.8.8.8 2606:4700:4700::1111
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Iterator

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AsnInfo:
    asn: int | None
    prefix: str | None
    org: str | None


_UNKNOWN = AsnInfo(None, None, None)


def _open_text(path: Path) -> IO[str]:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


# CAIDA org names that are wrong at the source: an address instead of a name
# (AS4134), or a registry that dropped the non-ASCII letters (ARIN).
_ORG_NAME_FIXES = {
    "No.31,Jin-rong Street": "China Telecom",
    "CIRA Canadian Internet Registration Authority Autorit Canadienne pour les "
    "enregistrements Internet": "CIRA Canadian Internet Registration Authority "
    "Autorité Canadienne pour les enregistrements Internet",
}


def _fix_mojibake(name: str) -> str:
    """Undo UTF-8 that was decoded as Latin-1 upstream ("ComunicaÃ§Ã£o")."""
    if "Ã" not in name and "Â" not in name:
        return name
    try:
        return name.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return name


def _clean(name: str | None) -> str | None:
    # Repair before collapsing whitespace: a mis-decoded "à" ends in a
    # no-break space (U+00A0) that split() would otherwise eat.
    name = " ".join(_fix_mojibake(name or "").split())
    if not name:
        return None
    return _ORG_NAME_FIXES.get(name, name)


def _iter_jsonl(fh: IO[str]) -> Iterator[tuple[str, dict]]:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        yield obj.get("type", ""), obj


def load_as2org(path: str | Path) -> dict[int, str]:
    """Return ASN -> organization name (or AS name when no org is known)."""
    path = Path(path)
    org_names: dict[str, str] = {}
    asn_org: dict[int, str] = {}  # asn -> org id
    asn_name: dict[int, str] = {}  # asn -> AS name (fallback)

    with _open_text(path) as fh:
        first = fh.readline()
        fh.seek(0)
        if first.lstrip().startswith("{"):
            for kind, obj in _iter_jsonl(fh):
                if kind == "Organization":
                    if (oid := obj.get("organizationId")) and (n := _clean(obj.get("name"))):
                        org_names[oid] = n
                elif kind == "ASN":
                    try:
                        asn = int(obj["asn"])
                    except (KeyError, TypeError, ValueError):
                        continue
                    if obj.get("organizationId"):
                        asn_org[asn] = obj["organizationId"]
                    if n := _clean(obj.get("name")):
                        asn_name[asn] = n
        else:
            section = None
            for line in fh:
                line = line.rstrip("\n")
                if line.startswith("# format:"):
                    section = line[len("# format:"):].split("|")[0]
                    continue
                if not line or line.startswith("#"):
                    continue
                f = line.split("|")
                if section == "org_id" and len(f) >= 3:
                    if n := _clean(f[2]):
                        org_names[f[0]] = n
                elif section == "aut" and len(f) >= 4:
                    try:
                        asn = int(f[0])
                    except ValueError:
                        continue
                    if f[3]:
                        asn_org[asn] = f[3]
                    if n := _clean(f[2]):
                        asn_name[asn] = n

    out = dict(asn_name)
    for asn, oid in asn_org.items():
        if oid in org_names:
            out[asn] = org_names[oid]
    if not out:
        raise ValueError(f"{path}: no AS-to-organization entries found")
    log.info("as2org: %d ASNs, %d organizations from %s", len(out), len(org_names), path)
    return out


class AsnMapper:
    def __init__(self, ipasn_path: str | Path, as2org_path: str | Path) -> None:
        import pyasn

        self._db = pyasn.pyasn(str(ipasn_path))
        self._orgs = load_as2org(as2org_path)
        self._cache: dict[str, AsnInfo] = {}

    def org_name(self, asn: int | None) -> str | None:
        return None if asn is None else self._orgs.get(asn)

    def lookup(self, ip: str) -> AsnInfo:
        """Cached. Unknown IPs return AsnInfo(None, None, None), never raise."""
        hit = self._cache.get(ip)
        if hit is not None:
            return hit
        info = self._lookup(ip)
        self._cache[ip] = info
        return info

    def _lookup(self, ip: str) -> AsnInfo:
        try:
            addr = ipaddress.ip_address(ip.strip().strip("[]"))
        except (ValueError, AttributeError):
            return _UNKNOWN
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        try:
            asn, prefix = self._db.lookup(str(addr))
        except (ValueError, OSError):
            return _UNKNOWN
        if asn is None:
            return _UNKNOWN
        return AsnInfo(int(asn), prefix, self.org_name(int(asn)))


def _default_paths(data_dir: Path) -> tuple[Path, Path]:
    manifest = json.loads((data_dir / "manifest.json").read_text())
    return data_dir / manifest["ipasn"]["file"], data_dir / manifest["as2org"]["file"]


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="python -m dnssec_scan.asnmap")
    p.add_argument("ips", nargs="+")
    p.add_argument("--data-dir", type=Path, default=Path("data"))
    args = p.parse_args(argv)
    mapper = AsnMapper(*_default_paths(args.data_dir))
    for ip in args.ips:
        i = mapper.lookup(ip)
        print(f"{ip}\t{i.asn}\t{i.prefix}\t{i.org}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
