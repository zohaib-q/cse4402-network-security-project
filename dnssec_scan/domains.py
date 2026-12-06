"""Load, normalize and deduplicate domain lists (Tranco CSV or a plain list).

Normalization:
- trim whitespace, drop a URL scheme/path/port if someone pasted a URL
- lowercase, strip the trailing dot, IDNA (UTS #46) -> A-labels
- reduce to the registrable domain using the ICANN section of the Public
  Suffix List only, so ``user.github.io`` -> ``github.io``
- drop invalid names, IP addresses and bare public suffixes

Deduplication keeps the best (lowest) rank. Output is sorted by rank, or kept
in input order when the input has no ranks.

Usage: python -m dnssec_scan.domains top-1m.csv   (prints counts)
       python -m dnssec_scan.domains --download 94LZ2 data/
"""

from __future__ import annotations

import ipaddress
import logging
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import idna
import tldextract

log = logging.getLogger(__name__)

TRANCO_DOWNLOAD_URL = "https://tranco-list.eu/download/{list_id}/1000000"
USER_AGENT = "dnssec-scan/0.1"

# Bundled PSL snapshot, ICANN section only, no network, no disk cache:
# deterministic across machines and runs.
_EXTRACT = tldextract.TLDExtract(
    cache_dir=None, suffix_list_urls=(), include_psl_private_domains=False
)

_LDH_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass(frozen=True)
class DomainEntry:
    rank: int | None
    domain: str  # normalized, lowercase, A-label, no trailing dot


def _strip_url(name: str) -> str:
    if "://" in name:
        name = name.split("://", 1)[1]
    name = name.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in name:
        name = name.rsplit("@", 1)[1]
    # host:port (but don't touch IPv6 literals; they're dropped below anyway)
    if name.count(":") == 1:
        name = name.split(":", 1)[0]
    return name


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name.strip("[]"))
        return True
    except ValueError:
        return False


def _to_alabels(name: str) -> str | None:
    if name.isascii():
        return name.lower()
    try:
        return idna.encode(name, uts46=True, transitional=False).decode("ascii")
    except idna.IDNAError:
        return None


def _valid_hostname(name: str) -> bool:
    if not name or len(name) > 253:
        return False
    labels = name.split(".")
    if len(labels) < 2:
        return False
    return all(_LDH_LABEL.match(label) for label in labels)


def normalize_domain(raw: str) -> str | None:
    """Return the registrable domain for ``raw`` (A-labels, lowercase, no
    trailing dot), or None if it isn't a usable domain name."""
    name = _strip_url(raw.strip())
    name = name.strip().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or _is_ip(name):
        return None
    name = _to_alabels(name)
    if name is None:
        return None
    name = name.lower().rstrip(".")
    if not _valid_hostname(name):
        return None
    ext = _EXTRACT(name)
    # tldextract >= 5.3 renamed registered_domain to top_domain_under_public_suffix
    if hasattr(ext, "top_domain_under_public_suffix"):
        registrable = ext.top_domain_under_public_suffix
    else:
        registrable = ext.registered_domain
    if not registrable:  # a bare public suffix, or an unknown TLD
        return None
    return registrable


def _parse_line(line: str) -> tuple[int | None, str] | None:
    """Parse ``rank,domain`` or a bare ``domain``; None for blank/comment/header."""
    line = line.strip().lstrip("﻿")
    if not line or line.startswith("#"):
        return None
    if "," in line:
        first, rest = line.split(",", 1)
        first = first.strip()
        rest = rest.split(",", 1)[0].strip()
        if first.isdigit():
            return int(first), rest
        if first.lower() == "rank":  # header row
            return None
        # "domain,something" in a plain list
        return None, first
    return None, line


def load_domains(path: str | Path) -> list[DomainEntry]:
    """Load a Tranco CSV (``rank,domain``) or a plain list of domains.

    Returns normalized, deduplicated entries, sorted by rank; in input order
    if there are no ranks. Entries without a rank sort after ranked ones.
    """
    best: dict[str, tuple[int | None, int]] = {}  # domain -> (rank, first seen idx)
    total = dropped = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh):
            parsed = _parse_line(line)
            if parsed is None:
                continue
            total += 1
            rank, raw = parsed
            domain = normalize_domain(raw)
            if domain is None:
                dropped += 1
                log.debug("dropping invalid name %r (line %d)", raw, idx + 1)
                continue
            prev = best.get(domain)
            if prev is None:
                best[domain] = (rank, idx)
            elif rank is not None and (prev[0] is None or rank < prev[0]):
                best[domain] = (rank, prev[1])

    entries = sorted(
        best.items(),
        key=lambda kv: (kv[1][0] is None, kv[1][0] or 0, kv[1][1]),
    )
    log.info(
        "%s: %d names read, %d invalid, %d duplicates, %d domains",
        path, total, dropped, total - dropped - len(entries), len(entries),
    )
    return [DomainEntry(rank=r, domain=d) for d, (r, _) in entries]


def download_tranco(list_id: str, dest_dir: Path) -> Path:
    """Download Tranco list ``list_id`` (top 1M, ``rank,domain``) into
    ``dest_dir/tranco_<id>.csv`` and return the path. Skips the download if
    the file already exists."""
    if not re.fullmatch(r"[A-Z0-9]{3,10}", list_id):
        raise ValueError(f"invalid Tranco list ID: {list_id!r}")
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"tranco_{list_id}.csv"
    if dest.exists() and dest.stat().st_size > 0:
        log.info("Tranco list %s already at %s", list_id, dest)
        return dest

    url = TRANCO_DOWNLOAD_URL.format(list_id=list_id)
    tmp = dest.with_suffix(".csv.part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    log.info("downloading %s", url)
    with urllib.request.urlopen(req, timeout=120) as resp, open(tmp, "wb") as out:
        while chunk := resp.read(1 << 16):
            out.write(chunk)

    with open(tmp, encoding="utf-8", errors="replace") as fh:
        first = fh.readline().strip()
    if not re.fullmatch(r"1,\S+", first):
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"unexpected Tranco download (first line {first[:80]!r})")
    tmp.replace(dest)
    return dest


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="python -m dnssec_scan.domains")
    p.add_argument("path", nargs="?", help="domain list to load and summarize")
    p.add_argument("--download", metavar="LIST_ID", help="download a Tranco list")
    p.add_argument("--dest", default="data", help="download directory (default: data)")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    if args.download:
        print(download_tranco(args.download, Path(args.dest)))
    if args.path:
        entries = load_domains(args.path)
        for e in entries[:5]:
            print(e.rank, e.domain)
    if not (args.download or args.path):
        p.print_usage()
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
