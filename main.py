"""DNSSEC deployment scan: python main.py domains.csv -o results.csv

Scans a Tranco CSV (rank,domain) or a plain list of domains, saves every result in
SQLite as it finishes (so a stopped run resumes where it left off), and writes the
results CSV. Run `python -m dnssec_scan.prepare_data` first: it downloads the routing
(ASN) data, the IANA algorithm tables and the root trust anchors into data/.

Examples:
    python main.py top-1k.csv -o results-1k.csv           # database: results-1k.sqlite
    python main.py top-1m.csv -o results.csv              # run it again to resume
    python main.py known.txt --db results.sqlite          # add domains to an existing run
    python main.py --export-only --db results.sqlite -o results.csv

Every export writes four files next to each other:
    results.csv                       every domain, one row each
    results-nameservers.csv           one row per name-server address of those domains
    results-signed.csv                only the domains with a DS at the parent
    results-signed-nameservers.csv    the name servers of those domains
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import random
import signal
import sys
from datetime import datetime, timezone
from pathlib import Path

import dns.version

log = logging.getLogger("main")

DEFAULT_TRANCO_ID = "94LZ2"


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Measure DNSSEC deployment for a list of domains.",
                                formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("input", nargs="?", type=Path, help="Tranco CSV (rank,domain) or one domain per line")
    p.add_argument("-o", "--output", type=Path, help="results CSV to write when the scan finishes")
    p.add_argument("--db", type=Path, help="SQLite database (default: the output path with .sqlite)")
    p.add_argument("--export-only", action="store_true", help="write the CSV from the database; no scan")

    g = p.add_argument_group("which domains")
    g.add_argument("--limit", type=int, help="only the first N domains (by rank)")
    g.add_argument("--sample", type=int, help="a random sample of N domains")
    g.add_argument("--seed", type=int, default=4402, help="seed for --sample")

    g = p.add_argument_group("speed and politeness")
    g.add_argument("--concurrency", type=int, default=50, help="domains scanned at once")
    g.add_argument("--max-in-flight", type=int, default=128, help="DNS queries in flight at once")
    g.add_argument("--qps-per-ip", type=float, default=20.0, help="queries per second to any one server IP")
    g.add_argument("--timeout", type=float, default=5.0, help="seconds to wait for one reply")
    g.add_argument("--retries", type=int, default=2, help="retries after a timeout")
    g.add_argument("--domain-timeout", type=float, default=300.0, help="give up on one domain after this")

    g = p.add_argument_group("network and data")
    g.add_argument("--ipv6", choices=["auto", "on", "off"], default="auto",
                   help="probe IPv6 name servers (auto: if a root server answers over IPv6)")
    g.add_argument("--no-tcp", action="store_true", help="skip the SOA-over-TCP check")
    g.add_argument("--resolver", action="append", metavar="IP",
                   help="recursive resolver for name-server addresses (default: the system's)")
    g.add_argument("--data-dir", type=Path, default=Path("data"), help="output of prepare_data")
    g.add_argument("--tranco-id", default=DEFAULT_TRANCO_ID, help="recorded in the run metadata")
    g.add_argument("--no-asn", action="store_true",
                   help="development only: leave ASN/prefix/org blank instead of requiring the routing data")
    g.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])

    args = p.parse_args(argv)
    if args.export_only:
        if args.output is None or args.db is None:
            p.error("--export-only needs --db and -o")
    elif args.input is None:
        p.error("give an input file (or --export-only)")
    if args.db is None:
        if args.output is None:
            p.error("give -o or --db")
        args.db = args.output.with_suffix(".sqlite")
    if args.sample is not None and args.limit is not None:
        p.error("use --sample or --limit, not both")
    return args


def signed_path(output: Path) -> Path:
    """results.csv -> results-signed.csv"""
    return output.with_name(f"{output.stem}-signed{output.suffix}")


def ns_path(output: Path) -> Path:
    """results.csv -> results-nameservers.csv"""
    return output.with_name(f"{output.stem}-nameservers{output.suffix}")


def export(store, output: Path, algs) -> None:
    """Write the full results and the DS-only results, each with its name-server file."""
    for path, signed_only in ((output, False), (signed_path(output), True)):
        n = store.export_csv(path, algs, signed_only=signed_only)
        store.export_ns_csv(ns_path(path), signed_only=signed_only)
        log.info("wrote %s and %s (%d domains)", path, ns_path(path), n)


class DataError(Exception):
    """Missing or unusable prepared data."""


def load_manifest(data_dir: Path) -> dict:
    path = data_dir / "manifest.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text())


def asn_mapper(args, manifest: dict):
    """The IP -> ASN mapper, or None with --no-asn. Fails loudly if the data is missing."""
    if args.no_asn:
        log.warning("--no-asn: ASN, prefix and org will be blank in every record")
        return None
    hint = "run `python -m dnssec_scan.prepare_data` first (or pass --no-asn for a development run)"
    if not manifest:
        raise DataError(f"{args.data_dir / 'manifest.json'} not found: {hint}")
    try:
        ipasn = args.data_dir / manifest["ipasn"]["file"]
        as2org = args.data_dir / manifest["as2org"]["file"]
    except (KeyError, TypeError):
        raise DataError(f"manifest has no ipasn/as2org entry: {hint}") from None
    for f in (ipasn, as2org):
        if not f.is_file():
            raise DataError(f"{f} not found: {hint}")
    from dnssec_scan.asnmap import AsnMapper

    log.info("ASN data: %s, %s", ipasn, as2org)
    return AsnMapper(ipasn, as2org)


def trust_anchor(args, manifest: dict, now: datetime) -> tuple[list, str]:
    from dnssec_scan.dnssec import load_trust_anchors

    entry = manifest.get("root_anchors") or {}
    path = args.data_dir / entry["file"] if entry.get("file") else args.data_dir / "root-anchors.xml"
    if path.is_file():
        anchors, source = load_trust_anchors(path, now), str(path)
    else:
        log.warning("%s not found; using the embedded root trust anchors", path)
        anchors, source = load_trust_anchors(None, now), "embedded"
    if not anchors:
        raise DataError(f"no root trust anchor valid at {now:%Y-%m-%d} in {source}")
    return anchors, source


def choose_entries(args) -> list:
    from dnssec_scan.domains import load_domains

    entries = load_domains(args.input)
    log.info("%s: %d domains", args.input, len(entries))
    if args.sample is not None:
        picked = random.Random(args.seed).sample(entries, min(args.sample, len(entries)))
        order = {id(e): i for i, e in enumerate(entries)}
        entries = sorted(picked, key=lambda e: order[id(e)])
    elif args.limit is not None:
        entries = entries[: args.limit]
    return entries


def decide_ipv6(choice: str) -> bool:
    if choice != "auto":
        return choice == "on"
    from dnssec_scan.check_network import ipv6_available

    ok = ipv6_available()
    log.info("IPv6: %s", "available, IPv6 name servers will be probed" if ok
             else "not available, IPv6 name servers are listed but not probed")
    return ok


def record_meta(store, args, *, started: datetime, entries: int, ipv6: bool, manifest: dict,
                anchor_source: str, anchors: list) -> None:
    first = store.get_meta("started") is None
    if first:
        store.set_meta("started", started.isoformat(timespec="seconds"))
        store.set_meta("tranco_id", args.tranco_id)
        store.set_meta("input", str(args.input))
    elif store.get_meta("tranco_id") not in (None, args.tranco_id):
        log.warning("this database was started with Tranco list %s, not %s",
                    store.get_meta("tranco_id"), args.tranco_id)
    runs = int(store.get_meta("runs") or 0) + 1
    store.set_meta("runs", str(runs))
    store.set_meta(f"run{runs}", json.dumps({
        "started": started.isoformat(timespec="seconds"), "input": str(args.input), "domains": entries,
        "limit": args.limit, "sample": args.sample, "seed": args.seed if args.sample else None,
        "ipv6": ipv6, "tcp": not args.no_tcp, "concurrency": args.concurrency, "qps_per_ip": args.qps_per_ip,
        "max_in_flight": args.max_in_flight, "timeout": args.timeout, "retries": args.retries,
        "resolver": args.resolver or "system",
    }))
    store.set_meta("asn_data", "none" if args.no_asn else json.dumps(
        {k: {f: manifest[k].get(f) for f in ("file", "built", "downloaded", "data_date", "sources") if f in manifest[k]}
         for k in ("ipasn", "as2org") if k in manifest}))
    store.set_meta("data_manifest", json.dumps(manifest) if manifest else "none")
    store.set_meta("trust_anchor", f"{anchor_source}: key tags {sorted(int(a.key_tag) for a in anchors)}")
    store.set_meta("dnspython", dns.version.version)


async def scan(args, store, entries: list, *, asn, anchors: list, ipv6: bool, started: datetime,
               transport=None, root_servers: list[str] | None = None, addresses=None, clock=None, algs=None):
    """Build the engine, resolver and context, then run scan_all. The keyword arguments
    after `started` exist so tests can run this over the fake network."""
    from dnssec_scan.delegation import ROOT_SERVERS, AddressCache, DelegationResolver, RecursiveLookup
    from dnssec_scan.query import QueryEngine
    from dnssec_scan.scan import ScanConfig, ScanContext, scan_all

    clock = clock or (lambda: datetime.now(timezone.utc))
    engine = QueryEngine(transport, qps_per_ip=args.qps_per_ip, max_in_flight=args.max_in_flight,
                         timeout=args.timeout, retries=args.retries)
    addresses = addresses or AddressCache(RecursiveLookup(args.resolver))
    roots = root_servers if root_servers is not None else [ip for _, ip in ROOT_SERVERS]
    resolver = DelegationResolver(engine, roots, anchors, clock, ipv6=ipv6, addresses=addresses)
    config = ScanConfig(concurrency=args.concurrency, ipv6=ipv6, tcp=not args.no_tcp,
                        domain_timeout=args.domain_timeout)
    stop = asyncio.Event()
    ctx = ScanContext(engine=engine, resolver=resolver, scan_time=started, algs=algs, asn=asn,
                      config=config, stop=stop, clock=clock)

    loop = asyncio.get_running_loop()

    def on_sigint() -> None:
        log.warning("stopping: finishing the domains in progress (Ctrl-C again to quit at once)")
        stop.set()
        loop.remove_signal_handler(signal.SIGINT)  # a second Ctrl-C is a plain KeyboardInterrupt

    try:
        loop.add_signal_handler(signal.SIGINT, on_sigint)
    except (NotImplementedError, RuntimeError, ValueError):
        pass  # not the main thread, or no signal support: Ctrl-C stops at once
    try:
        summary = await scan_all(entries, ctx, store)
    finally:
        try:
            loop.remove_signal_handler(signal.SIGINT)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
    log.info("engine: %s", dict(engine.stats))
    return summary


def main(argv: list[str] | None = None, **scan_kw) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=args.log_level, stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from dnssec_scan.algorithms import AlgorithmRegistry
    from dnssec_scan.store import Store

    algs = AlgorithmRegistry.load(args.data_dir)
    if args.export_only:
        if not args.db.is_file():
            log.error("%s not found", args.db)
            return 2
        with Store(args.db) as store:
            export(store, args.output, algs)
        return 0

    started = datetime.now(timezone.utc)
    try:
        manifest = load_manifest(args.data_dir)
        asn = asn_mapper(args, manifest)
        anchors, anchor_source = trust_anchor(args, manifest, started)
    except DataError as exc:
        log.error("%s", exc)
        return 2
    entries = choose_entries(args)
    ipv6 = scan_kw.pop("ipv6", None)
    ipv6 = decide_ipv6(args.ipv6) if ipv6 is None else ipv6

    with Store(args.db) as store:
        record_meta(store, args, started=started, entries=len(entries), ipv6=ipv6, manifest=manifest,
                    anchor_source=anchor_source, anchors=anchors)
        log.info("database %s: %d domains already done", args.db, store.count())
        summary = asyncio.run(scan(args, store, entries, asn=asn, anchors=anchors, ipv6=ipv6,
                                   started=started, algs=algs, **scan_kw))
        log.info("scanned %d, skipped %d (already done), errors %d, %.0fs | %s",
                 summary.scanned, summary.skipped, summary.errors, summary.seconds,
                 ", ".join(f"{k}={v}" for k, v in summary.statuses.most_common()))
        if summary.stopped:
            log.warning("stopped early: run the same command again to resume")
            return 130
        store.set_meta("finished", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        if args.output is not None:
            export(store, args.output, algs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
