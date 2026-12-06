"""Download and prepare the reference data the scan needs, into ``data/``.

    python -m dnssec_scan.prepare_data                  # everything
    python -m dnssec_scan.prepare_data --only iana,root_anchors
    python -m dnssec_scan.prepare_data --force          # re-download

Steps (each is skipped if its manifest entry and files already exist):

- tranco        Tranco list by ID (default 94LZ2) -> data/tranco_<id>.csv
- ipasn         latest RouteViews RIBs, IPv4 (route-views2) and IPv6
                (route-views6) -> data/ribs/, merged with pyasn into one
                data/ipasn.dat so IPv6 name server addresses get an ASN too
- as2org        latest CAIDA AS-to-organization file (JSONL, else txt)
                -> data/as2org/<date>.as-org2info.<fmt>.gz
- iana          IANA DNSSEC algorithm / DS digest / NSEC3 hash CSVs -> data/iana/
- root_anchors  IANA root-anchors.xml -> data/root-anchors.xml (checked)

Every download is recorded in data/manifest.json with its URL, SHA-256, size,
download time and data date, so the run metadata can say what was used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger(__name__)

USER_AGENT = "dnssec-scan/0.1"
DEFAULT_TRANCO_ID = "94LZ2"

ROUTEVIEWS_V4 = "https://archive.routeviews.org/bgpdata/{ym}/RIBS/"
ROUTEVIEWS_V6 = "https://archive.routeviews.org/route-views6/bgpdata/{ym}/RIBS/"
CAIDA_AS2ORG = "https://publicdata.caida.org/datasets/as-organizations/"
IANA_BASE = "https://www.iana.org/assignments/"
IANA_FILES = {
    "dns-sec-alg-numbers-1.csv": "dns-sec-alg-numbers/dns-sec-alg-numbers-1.csv",
    "ds-rr-types-1.csv": "ds-rr-types/ds-rr-types-1.csv",
    "dnssec-nsec3-parameters-3.csv": "dnssec-nsec3-parameters/dnssec-nsec3-parameters-3.csv",
}
ROOT_ANCHORS_URL = "https://data.iana.org/root-anchors/root-anchors.xml"

STEPS = ("tranco", "ipasn", "as2org", "iana", "root_anchors")

_RIB_RE = re.compile(r"rib\.(\d{8})\.(\d{4})\.bz2")
_AS2ORG_RE = re.compile(r"(\d{8})\.as-org2info\.(jsonl|txt)\.gz")


# --- network helpers (monkeypatched in tests) -------------------------------

def _http_get(url: str, timeout: float = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _download(url: str, dest: Path, timeout: float = 300) -> dict[str, Any]:
    """Stream ``url`` to ``dest`` (via a .part file); return sha256 and size."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    h = hashlib.sha256()
    size = 0
    log.info("downloading %s", url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:
        while chunk := resp.read(1 << 20):
            out.write(chunk)
            h.update(chunk)
            size += len(chunk)
    tmp.replace(dest)
    return {"sha256": h.hexdigest(), "bytes": size}


def _sha256_file(path: Path) -> dict[str, Any]:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return {"sha256": h.hexdigest(), "bytes": path.stat().st_size}


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --- manifest ----------------------------------------------------------------

class Manifest:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict[str, Any] = {}
        if path.exists():
            self.data = json.loads(path.read_text())

    def get(self, key: str) -> dict[str, Any] | None:
        return self.data.get(key)

    def set(self, key: str, entry: dict[str, Any]) -> None:
        self.data[key] = entry
        self.save()

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.part")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True) + "\n")
        tmp.replace(self.path)


def _entry(url: str, file: Path, data_dir: Path, info: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "url": url,
        "file": str(file.relative_to(data_dir)),
        "downloaded": _now().isoformat(timespec="seconds"),
        **info,
        **extra,
    }


def _have(manifest: Manifest, key: str, data_dir: Path) -> bool:
    e = manifest.get(key)
    if not e:
        return False
    files = e.get("files") or [e.get("file")]
    return all(f and (data_dir / f).is_file() for f in files)


# --- source discovery --------------------------------------------------------

def latest_rib_url(base_tmpl: str, now: datetime | None = None) -> tuple[str, str]:
    """Return (url, 'YYYYMMDD.HHMM') of the newest RIB, looking in this month's
    directory and then last month's."""
    now = now or _now()
    first = now.replace(day=1)
    for month in (now, first - timedelta(days=1)):
        base = base_tmpl.format(ym=month.strftime("%Y.%m"))
        try:
            listing = _http_get(base).decode("utf-8", "replace")
        except OSError as exc:
            log.warning("could not list %s: %s", base, exc)
            continue
        stamps = sorted({f"{d}.{t}" for d, t in _RIB_RE.findall(listing)})
        if stamps:
            return f"{base}rib.{stamps[-1]}.bz2", stamps[-1]
    raise RuntimeError(f"no RIB files found for {base_tmpl}")


def latest_as2org_url() -> tuple[str, str, str]:
    """Return (url, date YYYYMMDD, format 'jsonl'|'txt') of the newest CAIDA
    as2org file, preferring JSONL when both exist for that date."""
    listing = _http_get(CAIDA_AS2ORG).decode("utf-8", "replace")
    found: dict[str, set[str]] = {}
    for date, fmt in _AS2ORG_RE.findall(listing):
        found.setdefault(date, set()).add(fmt)
    if not found:
        raise RuntimeError("no as2org files in the CAIDA listing")
    date = max(found)
    fmt = "jsonl" if "jsonl" in found[date] else "txt"
    return f"{CAIDA_AS2ORG}{date}.as-org2info.{fmt}.gz", date, fmt


# --- processing --------------------------------------------------------------

def merge_ribs(rib_paths: list[Path], out: Path, source: str = "") -> dict[str, int]:
    """Parse RouteViews MRT RIBs with pyasn and write one combined ipasn.dat."""
    import pyasn.mrtx  # lazy: only this step needs pyasn

    prefixes: dict[str, Any] = {}
    for p in rib_paths:
        log.info("parsing %s (this takes a few minutes)", p)
        parsed = pyasn.mrtx.parse_mrt_file(str(p), print_progress=False, skip_record_on_error=True)
        log.info("  %d prefixes", len(parsed))
        prefixes.update(parsed)
    if not prefixes:
        raise RuntimeError("no prefixes parsed from the RIBs")
    tmp = out.with_name(out.name + ".part")
    pyasn.mrtx.dump_prefixes_to_file(prefixes, str(tmp), source)
    tmp.replace(out)
    v6 = sum(1 for k in prefixes if ":" in k)
    return {"prefixes_v4": len(prefixes) - v6, "prefixes_v6": v6}


_IANA_REQUIRED_COLUMNS = {
    "dns-sec-alg-numbers-1.csv": ("number", "mnemonic", "use for dnssec signing"),
    "ds-rr-types-1.csv": ("value", "description", "use for dnssec delegation"),
    "dnssec-nsec3-parameters-3.csv": ("value", "description"),
}


def check_iana_csv(path: Path) -> None:
    """Make sure an IANA CSV has the columns algorithms.py reads."""
    import csv

    with open(path, newline="", encoding="utf-8") as fh:
        header = {" ".join(h.split()).lower() for h in next(csv.reader(fh), [])}
    missing = [c for c in _IANA_REQUIRED_COLUMNS.get(path.name, ()) if c not in header]
    if missing:
        path.unlink(missing_ok=True)
        raise ValueError(f"{path.name}: missing columns {missing} (IANA format changed?)")


def check_root_anchors(path: Path, now: datetime | None = None) -> list[int]:
    """Check root-anchors.xml and return the key tags valid now."""
    now = now or _now()
    root = ET.parse(path).getroot()
    if root.tag != "TrustAnchor" or (root.findtext("Zone") or "").strip() != ".":
        raise ValueError(f"{path}: not a root TrustAnchor file")
    valid: list[int] = []
    for kd in root.findall("KeyDigest"):
        start = datetime.fromisoformat(kd.attrib["validFrom"])
        until = kd.attrib.get("validUntil")
        if start <= now and (until is None or now < datetime.fromisoformat(until)):
            if not (kd.findtext("Digest") or "").strip():
                raise ValueError(f"{path}: KeyDigest {kd.attrib.get('id')} has no Digest")
            valid.append(int(kd.findtext("KeyTag") or -1))
    if not valid:
        raise ValueError(f"{path}: no currently valid root key")
    return sorted(valid)


# --- steps -------------------------------------------------------------------

def step_tranco(data_dir: Path, manifest: Manifest, tranco_id: str) -> None:
    from dnssec_scan.domains import TRANCO_DOWNLOAD_URL, download_tranco

    path = download_tranco(tranco_id, data_dir)
    manifest.set("tranco", _entry(
        TRANCO_DOWNLOAD_URL.format(list_id=tranco_id), path, data_dir,
        _sha256_file(path), list_id=tranco_id,
    ))


def step_ipasn(data_dir: Path, manifest: Manifest) -> None:
    ribs: list[tuple[str, Path, str, dict[str, Any]]] = []
    for family, tmpl in (("v4", ROUTEVIEWS_V4), ("v6", ROUTEVIEWS_V6)):
        url, stamp = latest_rib_url(tmpl)
        dest = data_dir / "ribs" / f"rib.{family}.{stamp}.bz2"
        info = _download(url, dest) if not dest.is_file() else _sha256_file(dest)
        ribs.append((url, dest, stamp, info))

    out = data_dir / "ipasn.dat"
    source = "; ".join(url for url, *_ in ribs)
    counts = merge_ribs([p for _, p, _, _ in ribs], out, source)
    manifest.set("ipasn", {
        "file": str(out.relative_to(data_dir)),
        "built": _now().isoformat(timespec="seconds"),
        **_sha256_file(out),
        **counts,
        "sources": [
            {"family": fam, "url": url, "file": str(p.relative_to(data_dir)),
             "data_date": stamp, **info}
            for fam, (url, p, stamp, info) in zip(("v4", "v6"), ribs)
        ],
    })


def step_as2org(data_dir: Path, manifest: Manifest) -> None:
    url, date, fmt = latest_as2org_url()
    dest = data_dir / "as2org" / f"{date}.as-org2info.{fmt}.gz"
    info = _download(url, dest)
    manifest.set("as2org", _entry(url, dest, data_dir, info, data_date=date, format=fmt))


def step_iana(data_dir: Path, manifest: Manifest) -> None:
    files, items = [], []
    for name, rel in IANA_FILES.items():
        url = IANA_BASE + rel
        dest = data_dir / "iana" / name
        info = _download(url, dest)
        files.append(str(dest.relative_to(data_dir)))
        items.append({"url": url, "file": files[-1], **info})
        check_iana_csv(dest)
    manifest.set("iana", {
        "downloaded": _now().isoformat(timespec="seconds"),
        "files": files, "items": items,
    })


def step_root_anchors(data_dir: Path, manifest: Manifest) -> None:
    dest = data_dir / "root-anchors.xml"
    info = _download(ROOT_ANCHORS_URL, dest)
    try:
        tags = check_root_anchors(dest)
    except (ValueError, ET.ParseError, KeyError):
        dest.unlink(missing_ok=True)
        raise
    manifest.set("root_anchors", _entry(ROOT_ANCHORS_URL, dest, data_dir, info, valid_key_tags=tags))


def prepare(
    data_dir: Path,
    steps: tuple[str, ...] = STEPS,
    tranco_id: str = DEFAULT_TRANCO_ID,
    force: bool = False,
) -> Manifest:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    manifest = Manifest(data_dir / "manifest.json")
    runners: dict[str, Callable[[], None]] = {
        "tranco": lambda: step_tranco(data_dir, manifest, tranco_id),
        "ipasn": lambda: step_ipasn(data_dir, manifest),
        "as2org": lambda: step_as2org(data_dir, manifest),
        "iana": lambda: step_iana(data_dir, manifest),
        "root_anchors": lambda: step_root_anchors(data_dir, manifest),
    }
    failed: list[str] = []
    for step in steps:
        tranco_changed = step == "tranco" and (manifest.get("tranco") or {}).get("list_id") != tranco_id
        if not force and not tranco_changed and _have(manifest, step, data_dir):
            log.info("%s: already prepared, skipping (use --force to redo)", step)
            continue
        if step == "tranco" and force:
            (data_dir / f"tranco_{tranco_id}.csv").unlink(missing_ok=True)
        try:
            runners[step]()
            log.info("%s: done", step)
        except Exception as exc:  # keep going; report at the end
            log.error("%s: FAILED: %s", step, exc)
            failed.append(step)
    if failed:
        raise RuntimeError(f"failed steps: {', '.join(failed)}")
    return manifest


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m dnssec_scan.prepare_data", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--data-dir", default="data", type=Path)
    p.add_argument("--tranco-id", default=DEFAULT_TRANCO_ID)
    p.add_argument("--only", help=f"comma-separated steps: {','.join(STEPS)}")
    p.add_argument("--skip", help="comma-separated steps to skip")
    p.add_argument("--force", action="store_true", help="redo steps that are already done")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    steps = tuple(s.strip() for s in args.only.split(",")) if args.only else STEPS
    if args.skip:
        skip = {s.strip() for s in args.skip.split(",")}
        steps = tuple(s for s in steps if s not in skip)
    unknown = [s for s in steps if s not in STEPS]
    if unknown:
        p.error(f"unknown steps: {', '.join(unknown)}")
    try:
        prepare(args.data_dir, steps, args.tranco_id, args.force)
    except RuntimeError as exc:
        log.error("%s", exc)
        return 1
    log.info("manifest: %s", args.data_dir / "manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
