"""Cross-validation against a public validating resolver and DNSViz.

About 300 random domains plus known test domains (e.g. dnssec-failed.org).
Run: python -m dnssec_scan.crossval

    python -m dnssec_scan.crossval --db scan.sqlite                 # resolver only
    python -m dnssec_scan.crossval --db scan.sqlite --dnsviz        # + DNSViz (slow)

Samples (fixed --seed, so reruns compare the same domains):
- "random": --sample domains drawn uniformly from the store (most are unsigned)
- "signed": --signed-extra more drawn only from signed domains, so the
  secure/broken comparison isn't just a handful of domains
- "known":  KNOWN_DOMAINS with expected statuses. They're compared to the store
  if they were scanned (python main.py known.txt ... into the same DB) and
  always checked live against the resolver.

Resolver classification, done separately for each of RESOLVERS (1.1.1.1 and
8.8.8.8), with an SOA query with DO+AD, RD:
  AD bit set -> secure; SERVFAIL that succeeds with CD -> bogus;
  NXDOMAIN -> nxdomain; other NOERROR -> insecure; SERVFAIL even with CD ->
  servfail; timeouts / REFUSED -> error.
The combined "resolver" column is the resolvers' common answer, "split" when
they disagree with each other, or error when none answered. Public resolvers
do disagree now and then (e.g. one treating some .gov zones as insecure), so
our status counts as agreeing when it matches at least one resolver that
answered; the summary also gives the agreement with each resolver alone.
DNSViz classification: the zone's delegation status from `dnsviz grok`
  (SECURE / BOGUS / INSECURE / ... lowercased).

Our status agrees when: secure <-> secure, broken <-> bogus, unsigned /
parent unsigned / signed but not anchored <-> insecure, inconsistent <->
secure or bogus (servers differ, so either can happen), unreachable <->
servfail / nxdomain / error.

Not compared: domains with no_zone_cut. They aren't zones of their own (the
name lives inside its parent's zone), so a resolver's answer for the name
reflects the parent, not anything we classified. They are still listed in
crossval_domains.csv, and counted in the summary.

Outputs (in --out): crossval_domains.csv, matrix_resolver.csv,
matrix_dnsviz.csv (with --dnsviz), known.csv, summary.txt.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import platform
import random
import shutil
import sqlite3
import subprocess
import sys
import warnings
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

warnings.filterwarnings("ignore", message="DSA is deprecated")  # noise from dnspython's imports

import dns.exception  # noqa: E402
import dns.flags  # noqa: E402
import dns.message  # noqa: E402
import dns.query  # noqa: E402
import dns.rcode  # noqa: E402

from .constants import STATUS_ORDER, Problem, Status  # noqa: E402

log = logging.getLogger(__name__)

RESOLVERS = ("1.1.1.1", "8.8.8.8")
SIGNED_STATUSES = (Status.SECURE, Status.BROKEN, Status.INCONSISTENT, Status.SIGNED_NOT_ANCHORED)

# Known test domains and the status we expect for each (checked at run time).
KNOWN_DOMAINS: dict[str, str] = {
    "dnssec-failed.org": Status.BROKEN,  # deliberately broken by Comcast
    "isc.org": Status.SECURE,
    "ietf.org": Status.SECURE,
    "cloudflare.com": Status.SECURE,
    "google.com": Status.UNSIGNED,
}

SECURE, BOGUS, INSECURE, NXDOMAIN, SERVFAIL, ERROR = (
    "secure", "bogus", "insecure", "nxdomain", "servfail", "error")
RESOLVER_CLASSES = (SECURE, BOGUS, INSECURE, NXDOMAIN, SERVFAIL, ERROR)
SPLIT = "split"  # combined column: the resolvers gave different answers

_AGREE: dict[str, set[str]] = {
    Status.SECURE: {SECURE},
    Status.BROKEN: {BOGUS},
    Status.UNSIGNED: {INSECURE},
    Status.PARENT_UNSIGNED: {INSECURE},
    Status.SIGNED_NOT_ANCHORED: {INSECURE},
    Status.INCONSISTENT: {SECURE, BOGUS},
    Status.UNREACHABLE: {SERVFAIL, NXDOMAIN, ERROR},
}


def comparable(problems: str | list[str]) -> bool:
    """False for domains that aren't zones of their own (no_zone_cut)."""
    codes = problems.split(";") if isinstance(problems, str) else problems
    return Problem.NO_ZONE_CUT not in codes


def agrees(our_status: str | None, other: str | None, problems: str | list[str] = ""
           ) -> bool | None:
    """None when either side has no answer to compare, or the domain isn't comparable."""
    if our_status is None or other is None or our_status not in _AGREE:
        return None
    if not comparable(problems):
        return None
    return other in _AGREE[our_status]


def combine(classes: dict[str, str]) -> str:
    """One label for several resolvers' answers: the common answer, SPLIT, or ERROR."""
    answered = {c for c in classes.values() if c != ERROR}
    if not answered:
        return ERROR
    return answered.pop() if len(answered) == 1 else SPLIT


def agrees_any(our_status: str | None, classes: dict[str, str], problems: str | list[str] = ""
               ) -> bool | None:
    """Our status matches at least one resolver that answered (or the error, if none did)."""
    answered = [c for c in classes.values() if c != ERROR] or ([ERROR] if classes else [])
    results = [agrees(our_status, c, problems) for c in answered]
    if not results or all(r is None for r in results):
        return None
    return any(results)


# --- public resolver ----------------------------------------------------------------

def _send(msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
    resp, _tcp = dns.query.udp_with_fallback(msg, ip, timeout=timeout)
    return resp


def _ask(domain: str, ip: str, timeout: float, cd: bool) -> dns.message.Message | None:
    msg = dns.message.make_query(domain, "SOA", want_dnssec=True, use_edns=0, payload=1232)
    msg.flags |= dns.flags.AD | dns.flags.RD
    if cd:
        msg.flags |= dns.flags.CD
    try:
        return _send(msg, ip, timeout)
    except (dns.exception.DNSException, OSError, EOFError):
        return None


def resolver_class(domain: str, ip: str, timeout: float = 5.0) -> str:
    """How one validating resolver sees ``domain``."""
    resp = _ask(domain, ip, timeout, cd=False)
    if resp is None:
        return ERROR
    rcode = resp.rcode()
    if rcode == dns.rcode.SERVFAIL:
        with_cd = _ask(domain, ip, timeout, cd=True)
        if with_cd is not None and with_cd.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            return BOGUS
        return SERVFAIL
    if rcode == dns.rcode.NXDOMAIN:
        return NXDOMAIN
    if rcode == dns.rcode.NOERROR:
        return SECURE if resp.flags & dns.flags.AD else INSECURE
    return ERROR  # REFUSED etc.


def resolver_classes(domain: str, resolvers: tuple[str, ...] = RESOLVERS, timeout: float = 5.0
                     ) -> dict[str, str]:
    """Ask every resolver, independently: {resolver IP: class}."""
    return {ip: resolver_class(domain, ip, timeout) for ip in resolvers}


# --- DNSViz ---------------------------------------------------------------------------

def _dnsviz_bin() -> str | None:
    local = Path(sys.executable).parent / "dnsviz"
    return str(local) if local.exists() else shutil.which("dnsviz")


DNSVIZ_MISSING = "dnsviz not installed: pip install -e \".[crossval]\" (see README)"


def probe_args(domains: list[str], threads: int, ipv6: bool, system: str | None = None) -> list[str]:
    """Arguments for `dnsviz probe`.

    DNSViz rejects -t on macOS (it only runs single-threaded there), and without
    -4 it fails every domain with "IPv6 network is unreachable" on IPv4-only hosts.
    """
    system = (system or platform.system()).lower()
    args = ["probe", "-A", "-a", "."]
    if system != "darwin":
        args += ["-t", str(threads)]
    if not ipv6:
        args.append("-4")
    return args + list(domains)


def _run_dnsviz(domains: list[str], threads: int, timeout: float, ipv6: bool = True) -> dict:
    exe = _dnsviz_bin()
    if exe is None:
        raise FileNotFoundError(DNSVIZ_MISSING)
    probe = subprocess.run([exe, *probe_args(domains, threads, ipv6)],
                           capture_output=True, timeout=timeout, check=True)
    grok = subprocess.run([exe, "grok"], input=probe.stdout, capture_output=True,
                          timeout=timeout, check=True)
    return json.loads(grok.stdout)


def dnsviz_classes(domains: list[str], batch: int = 20, threads: int = 8,
                   timeout: float = 900, ipv6: bool = True) -> dict[str, str]:
    out: dict[str, str] = {}
    for i in range(0, len(domains), batch):
        chunk = domains[i:i + batch]
        log.info("dnsviz: %d-%d of %d", i + 1, i + len(chunk), len(domains))
        try:
            data = _run_dnsviz(chunk, threads, timeout, ipv6=ipv6)
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:
            log.warning("dnsviz failed for %s: %s", chunk, exc)
            data = {}
        for d in chunk:
            entry = data.get(d.rstrip(".") + ".") or {}
            deleg = (entry.get("delegation") or {}).get("status")
            out[d] = deleg.lower() if deleg else ERROR
    return out


# --- sampling -----------------------------------------------------------------------------

@dataclass
class Row:
    domain: str
    rank: int | None
    sample: str  # random | signed | known
    status: str | None  # ours; None if not in the store
    problems: str = ""
    expected: str | None = None
    resolvers: dict[str, str] = field(default_factory=dict)  # resolver IP -> class
    dnsviz: str | None = None

    @property
    def resolver(self) -> str | None:
        """The resolvers' combined answer (see combine())."""
        return combine(self.resolvers) if self.resolvers else None

    @property
    def comparable(self) -> bool:
        return comparable(self.problems)

    def agree_resolver(self, ip: str | None = None) -> bool | None:
        """Agreement with any resolver, or with the one at ``ip``."""
        if ip is not None:
            return agrees(self.status, self.resolvers.get(ip), self.problems)
        return agrees_any(self.status, self.resolvers, self.problems)

    def agree_dnsviz(self) -> bool | None:
        return agrees(self.status, self.dnsviz, self.problems)


def sample_rows(db: Path, n: int, signed_extra: int, seed: int) -> list[Row]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT domain, rank, status, problems FROM records "
                           "WHERE status IS NOT NULL ORDER BY domain").fetchall()
    finally:
        con.close()
    rng = random.Random(seed)
    picked = rng.sample(rows, min(n, len(rows)))
    taken = {r[0] for r in picked}
    signed_pool = [r for r in rows if r[2] in SIGNED_STATUSES and r[0] not in taken]
    extra = rng.sample(signed_pool, min(signed_extra, len(signed_pool)))
    return ([Row(d, rk, "random", st, pr) for d, rk, st, pr in picked]
            + [Row(d, rk, "signed", st, pr) for d, rk, st, pr in extra])


def known_rows(db: Path, known: dict[str, str]) -> list[Row]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        found = {d: (rk, st, pr) for d, rk, st, pr in con.execute(
            f"SELECT domain, rank, status, problems FROM records WHERE domain IN "
            f"({','.join('?' * len(known))})", list(known))} if known else {}
    finally:
        con.close()
    return [Row(d, found.get(d, (None,))[0], "known", found.get(d, (None, None))[1],
                found.get(d, (None, None, ""))[2] or "", expected=exp)
            for d, exp in known.items()]


# --- reports ------------------------------------------------------------------------------

def matrix(rows: list[Row], label: Callable[[Row], str | None],
           agree: Callable[[Row], bool | None]) -> tuple[list[str], list[list]]:
    """Our status x the other side's label, over the comparable rows only."""
    used = [r for r in rows if r.status is not None and label(r) is not None
            and agree(r) is not None]
    cols = list(RESOLVER_CLASSES)
    cols += sorted({label(r) for r in used} - set(cols))  # e.g. "split", DNSViz extras
    counts: dict[str, Counter] = defaultdict(Counter)
    agreeing: Counter = Counter()
    for r in used:
        counts[r.status][label(r)] += 1
        agreeing[r.status] += bool(agree(r))
    out = []
    for st in [s for s in STATUS_ORDER if s in counts] + sorted(set(counts) - set(STATUS_ORDER)):
        c = counts[st]
        out.append([st, *(c[k] for k in cols), sum(c.values()), agreeing[st]])
    return ["our_status", *cols, "total", "agree"], out


def agreement(rows: list[Row], agree: Callable[[Row], bool | None]) -> tuple[int, int]:
    results = [agree(r) for r in rows]
    return sum(1 for a in results if a), sum(1 for a in results if a is not None)


def _ratio(a: int, t: int) -> str:
    return f"{a}/{t}" + (f" = {100 * a / t:.1f}%" if t else "")


def _write(path: Path, header: list[str], rows: list[list]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def run(db: Path, out: Path, n: int = 300, signed_extra: int = 100, seed: int = 4402,
        use_dnsviz: bool = False, workers: int = 8, known: dict[str, str] | None = None,
        dnsviz_limit: int | None = None, resolvers: tuple[str, ...] = RESOLVERS,
        dnsviz_ipv6: bool | None = None) -> str:
    known = KNOWN_DOMAINS if known is None else known
    if use_dnsviz and _dnsviz_bin() is None:
        raise FileNotFoundError(DNSVIZ_MISSING)
    out.mkdir(parents=True, exist_ok=True)
    rows = sample_rows(db, n, signed_extra, seed)
    krows = known_rows(db, known)
    everything = rows + krows

    log.info("resolver checks for %d domains x %d resolvers", len(everything), len(resolvers))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for r, classes in zip(everything,
                              pool.map(lambda r: resolver_classes(r.domain, resolvers), everything)):
            r.resolvers = classes

    if use_dnsviz:
        from .check_network import ipv6_available

        targets = [r.domain for r in everything][: dnsviz_limit or None]
        ipv6 = ipv6_available() if dnsviz_ipv6 is None else dnsviz_ipv6
        # Single-threaded on macOS: smaller batches with a longer timeout, so one
        # slow domain can't time out a whole batch.
        single = platform.system().lower() == "darwin"
        classes = dnsviz_classes(targets, batch=10 if single else 20,
                                 timeout=1800 if single else 900, ipv6=ipv6)
        for r in everything:
            r.dnsviz = classes.get(r.domain)
        if targets and all(classes.get(d) == ERROR for d in targets):
            log.error("DNSViz gave no result for any domain; see the warnings above")

    _write(out / "crossval_domains.csv",
           ["domain", "rank", "sample", "our_status", "problems", "expected", "compared",
            "resolver", *(f"resolver_{ip}" for ip in resolvers), "agree_resolver",
            "dnsviz", "agree_dnsviz"],
           [[r.domain, "" if r.rank is None else r.rank, r.sample, r.status or "", r.problems,
             r.expected or "", "yes" if r.comparable else "no (no_zone_cut)",
             r.resolver or "", *(r.resolvers.get(ip, "") for ip in resolvers),
             _yn(r.agree_resolver()), r.dnsviz or "", _yn(r.agree_dnsviz())]
            for r in everything])
    _write(out / "matrix_resolver.csv",
           *matrix(rows, lambda r: r.resolver, lambda r: r.agree_resolver()))
    if use_dnsviz:
        _write(out / "matrix_dnsviz.csv", *matrix(rows, lambda r: r.dnsviz, lambda r: r.agree_dnsviz()))

    known_out = []
    for r in krows:
        resolver_ok = agrees_any(r.expected, r.resolvers)
        ours_ok = None if r.status is None else r.status == r.expected
        known_out.append([r.domain, r.expected, r.status or "not scanned", _yn(ours_ok),
                          r.resolver, *(r.resolvers.get(ip, "") for ip in resolvers),
                          _yn(resolver_ok), r.dnsviz or ""])
    _write(out / "known.csv", ["domain", "expected", "our_status", "ours_ok", "resolver",
                               *(f"resolver_{ip}" for ip in resolvers),
                               "resolver_agrees_with_expected", "dnsviz"], known_out)

    lines = []
    for label, subset in (("random", [r for r in rows if r.sample == "random"]),
                          ("signed", [r for r in rows if r.sample == "signed"]),
                          ("all sampled", rows)):
        each = ", ".join(f"{ip} {_ratio(*agreement(subset, lambda r, ip=ip: r.agree_resolver(ip)))}"
                         for ip in resolvers)
        lines.append(f"resolver agreement ({label}): "
                     f"{_ratio(*agreement(subset, lambda r: r.agree_resolver()))}  [{each}]")
        if use_dnsviz:
            lines.append(f"dnsviz agreement   ({label}): "
                         f"{_ratio(*agreement(subset, lambda r: r.agree_dnsviz()))}")
    skipped = [r.domain for r in rows if not r.comparable]
    if skipped:
        lines.append(f"not compared (no_zone_cut, not a zone of its own): {len(skipped)}: "
                     + ", ".join(skipped[:10]) + (" ..." if len(skipped) > 10 else ""))
    split = [r.domain for r in everything if r.resolver == SPLIT]
    if split:
        lines.append(f"resolvers disagreed with each other on {len(split)}: "
                     + ", ".join(split[:10]) + (" ..." if len(split) > 10 else ""))
    for row in known_out:
        per = ", ".join(f"{ip} {c}" for ip, c in zip(resolvers, row[5:5 + len(resolvers)]))
        lines.append(f"known {row[0]}: expected {row[1]}, ours {row[2]}, resolvers {per}")
    not_scanned = [r.domain for r in krows if r.status is None]
    if not_scanned:
        (out / "known_domains.txt").write_text("\n".join(not_scanned) + "\n")
        lines.append(f"{len(not_scanned)} known domains not in the store; scan "
                     f"{out / 'known_domains.txt'} into the same DB to compare them")
    summary = "\n".join(lines)
    (out / "summary.txt").write_text(summary + "\n")
    return summary


def _yn(v: bool | None) -> str:
    return "" if v is None else ("yes" if v else "no")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m dnssec_scan.crossval", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--out", type=Path, default=Path("crossval_out"))
    p.add_argument("--sample", type=int, default=300)
    p.add_argument("--signed-extra", type=int, default=100)
    p.add_argument("--seed", type=int, default=4402)
    p.add_argument("--workers", type=int, default=8, help="parallel resolver queries")
    p.add_argument("--resolvers", default=",".join(RESOLVERS),
                   help="comma-separated validating resolvers to compare with")
    p.add_argument("--dnsviz", action="store_true", help="also run DNSViz (minutes per batch)")
    p.add_argument("--dnsviz-limit", type=int, help="only the first N domains through DNSViz")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if not args.db.is_file():
        p.error(f"{args.db} not found")
    resolvers = tuple(ip.strip() for ip in args.resolvers.split(",") if ip.strip())
    try:
        print(run(args.db, args.out, args.sample, args.signed_extra, args.seed, args.dnsviz,
                  args.workers, dnsviz_limit=args.dnsviz_limit, resolvers=resolvers))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
