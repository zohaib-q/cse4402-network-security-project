"""Summary tables (CSV) and PNG charts from a finished scan.

Status shares (and "strict secure"), top problems, per-ASN and per-org results,
algorithm usage, NSEC vs NSEC3 / opt-out / iterations, TCP support.
Run: python -m dnssec_scan.analysis

    python -m dnssec_scan.analysis --db scan.sqlite --out analysis_out/

Works on partial results too (a run still in progress), since it only reads
the SQLite store.

Definitions:
- "signed" = has a DS at the parent or a DNSKEY on some server, i.e. status is
  secure, broken, inconsistent or signed but not anchored.
- "strict secure" = secure without deprecated_algorithm / deprecated_digest.
- Per-ASN / per-org tables count a domain once for every network that hosts
  at least one of its name-server IPs, so a domain with name servers in two
  ASNs counts for both (columns don't sum to the domain total).
"""

from __future__ import annotations

import argparse
import csv
import logging
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .algorithms import (
    AlgorithmRegistry,
    used_digest_types,
    used_nsec3_hash_algorithms,
    used_sig_algorithms,
)
from .constants import STATUS_ORDER, TCP_NO, TCP_PARTIAL, TCP_YES, Problem, Status
from .record import DomainRecord, _fmt_tcp

log = logging.getLogger(__name__)

SIGNED_STATUSES = (Status.SECURE, Status.BROKEN, Status.INCONSISTENT, Status.SIGNED_NOT_ANCHORED)
DEPRECATED_PROBLEMS = {Problem.DEPRECATED_ALGORITHM, Problem.DEPRECATED_DIGEST}
RANK_BUCKETS = ((1, 1_000), (1_001, 10_000), (10_001, 100_000), (100_001, 1_000_000))
NETWORK_COLUMNS = ("domains", "signed", "with_ds", "secure", "strict_secure", "broken",
                   "inconsistent", "signed_not_anchored")


def rank_bucket(rank: int | None) -> str:
    if rank is None:
        return "unranked"
    for lo, hi in RANK_BUCKETS:
        if lo <= rank <= hi:
            return f"{lo:,}-{hi:,}"
    return f">{RANK_BUCKETS[-1][1]:,}"


def _denial_label(rec: DomainRecord) -> str | None:
    """How a domain's responsive servers do denial of existence (first one wins)."""
    for s in rec.servers:
        if s.probed and s.responsive and s.denial is not None:
            d = s.denial
            if d.kind == "NSEC3":
                return "NSEC3 opt-out" if d.opt_out else "NSEC3"
            return "NSEC (compact)" if d.compact else "NSEC"
    return None


def _nsec3_params(rec: DomainRecord) -> tuple[int | None, int | None] | None:
    for s in rec.servers:
        if s.probed and s.responsive and s.denial is not None and s.denial.kind == "NSEC3":
            return s.denial.iterations, s.denial.salt_length
    return None


@dataclass
class Summary:
    """Accumulates everything in one pass over the records."""

    total: int = 0
    status: Counter = field(default_factory=Counter)
    strict_secure: int = 0
    by_bucket: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    problems_all: Counter = field(default_factory=Counter)
    problems_signed: Counter = field(default_factory=Counter)
    sig_algs: Counter = field(default_factory=Counter)
    digests: Counter = field(default_factory=Counter)
    nsec3_hashes: Counter = field(default_factory=Counter)
    denial: Counter = field(default_factory=Counter)
    nsec3_iterations: Counter = field(default_factory=Counter)
    nsec3_salt: Counter = field(default_factory=Counter)
    tcp: Counter = field(default_factory=Counter)
    asn: dict[int, Counter] = field(default_factory=lambda: defaultdict(Counter))
    asn_org: dict[int, str] = field(default_factory=dict)
    org: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    errors: int = 0

    def add(self, rec: DomainRecord) -> None:
        self.total += 1
        status = rec.status or "unclassified"
        self.status[status] += 1
        self.by_bucket[rank_bucket(rec.rank)][status] += 1
        if rec.error:
            self.errors += 1

        signed = status in SIGNED_STATUSES
        strict = status == Status.SECURE and not DEPRECATED_PROBLEMS & set(rec.problems)
        self.strict_secure += strict
        self.problems_all.update(set(rec.problems))
        if signed:
            self.problems_signed.update(set(rec.problems))
            self.sig_algs.update(used_sig_algorithms(rec))
            self.digests.update(used_digest_types(rec))
            self.nsec3_hashes.update(used_nsec3_hash_algorithms(rec))
            if (label := _denial_label(rec)) is not None:
                self.denial[label] += 1
            if (params := _nsec3_params(rec)) is not None:
                self.nsec3_iterations[params[0]] += 1
                self.nsec3_salt[params[1]] += 1

        if status != Status.UNREACHABLE:
            self.tcp[_fmt_tcp(rec) or "untested"] += 1

        row = Counter(domains=1, signed=signed, with_ds=bool(rec.ds),
                      secure=status == Status.SECURE, strict_secure=strict,
                      broken=status == Status.BROKEN,
                      inconsistent=status == Status.INCONSISTENT,
                      signed_not_anchored=status == Status.SIGNED_NOT_ANCHORED)
        asns = {s.asn for s in rec.servers if s.asn is not None}
        orgs = {s.org or f"AS{s.asn}" for s in rec.servers if s.asn is not None}
        for s in rec.servers:
            if s.asn is not None and s.org:
                self.asn_org.setdefault(s.asn, s.org)
        for a in asns:
            self.asn[a].update(row)
        for o in orgs:
            self.org[o].update(row)

    @property
    def signed(self) -> int:
        return sum(self.status[s] for s in SIGNED_STATUSES)


def summarize(records: Iterable[DomainRecord]) -> Summary:
    s = Summary()
    for i, rec in enumerate(records, 1):
        s.add(rec)
        if i % 200_000 == 0:
            log.info("%d records read", i)
    return s


# --- tables ---------------------------------------------------------------------------

def _pct(n: int, d: int) -> str:
    return f"{100 * n / d:.2f}" if d else ""


def _write(path: Path, header: list[str], rows: Iterable[list]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def _status_names(s: Summary) -> list[str]:
    extra = sorted(k for k in s.status if k not in STATUS_ORDER)
    return list(STATUS_ORDER) + extra


def write_tables(s: Summary, reg: AlgorithmRegistry, out: Path, min_domains: int = 10) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    def w(name, header, rows):
        p = out / name
        _write(p, header, rows)
        written.append(p)

    signed = s.signed
    w("status.csv", ["status", "domains", "pct_of_all"],
      [[st, s.status[st], _pct(s.status[st], s.total)] for st in _status_names(s)]
      + [["strict secure", s.strict_secure, _pct(s.strict_secure, s.total)],
         ["signed (any)", signed, _pct(signed, s.total)],
         ["total", s.total, "100.00" if s.total else ""]])

    buckets = [b for b in [rank_bucket(lo) for lo, _ in RANK_BUCKETS] + ["unranked"]
               if b in s.by_bucket]
    w("status_by_rank.csv", ["rank_bucket", "domains", *(f"pct_{st}" for st in STATUS_ORDER)],
      [[b, sum(s.by_bucket[b].values()),
        *(_pct(s.by_bucket[b][st], sum(s.by_bucket[b].values())) for st in STATUS_ORDER)]
       for b in buckets])

    w("problems.csv", ["problem", "domains", "pct_of_all", "signed_domains", "pct_of_signed"],
      [[p, n, _pct(n, s.total), s.problems_signed[p], _pct(s.problems_signed[p], signed)]
       for p, n in s.problems_all.most_common()])

    alg_rows = (
        [["signature", n, reg.sig_alg_name(n), reg.is_deprecated_sig_alg(n), c, _pct(c, signed)]
         for n, c in sorted(s.sig_algs.items())]
        + [["ds_digest", n, reg.digest_name(n), reg.is_deprecated_digest(n), c, _pct(c, signed)]
           for n, c in sorted(s.digests.items())]
        + [["nsec3_hash", n, reg.nsec3_hash_name(n), False, c, _pct(c, signed)]
           for n, c in sorted(s.nsec3_hashes.items())])
    w("algorithms.csv", ["kind", "number", "name", "deprecated", "signed_domains", "pct_of_signed"],
      alg_rows)

    w("denial.csv", ["denial", "signed_domains", "pct_of_signed"],
      [[k, c, _pct(c, signed)] for k, c in s.denial.most_common()])
    n3 = sum(s.nsec3_iterations.values())
    w("nsec3_iterations.csv", ["iterations", "domains", "pct_of_nsec3"],
      [["" if k is None else k, c, _pct(c, n3)]
       for k, c in sorted(s.nsec3_iterations.items(), key=lambda kv: (kv[0] is None, kv[0] or 0))])
    w("nsec3_salt_length.csv", ["salt_length", "domains", "pct_of_nsec3"],
      [["" if k is None else k, c, _pct(c, n3)]
       for k, c in sorted(s.nsec3_salt.items(), key=lambda kv: (kv[0] is None, kv[0] or 0))])

    reachable = sum(s.tcp.values())
    w("tcp.csv", ["tcp", "domains", "pct_of_reachable"],
      [[k, s.tcp[k], _pct(s.tcp[k], reachable)]
       for k in (TCP_YES, TCP_PARTIAL, TCP_NO, "untested") if s.tcp[k]])

    net_header = [*NETWORK_COLUMNS, "pct_signed", "pct_secure_of_signed", "pct_failing_of_signed"]
    w("by_asn.csv", ["asn", "org", *net_header],
      _sorted_net([[a, s.asn_org.get(a, ""), *_net_values(c)]
                   for a, c in s.asn.items() if c["domains"] >= min_domains], 2))
    w("by_org.csv", ["org", *net_header],
      _sorted_net([[o, *_net_values(c)] for o, c in s.org.items() if c["domains"] >= min_domains], 1))
    return written


def _net_values(c: Counter) -> list:
    return [*(c[k] for k in NETWORK_COLUMNS), _pct(c["signed"], c["domains"]),
            _pct(c["secure"], c["signed"]), _pct(c["broken"] + c["inconsistent"], c["signed"])]


def _sorted_net(rows: list[list], domains_col: int) -> list[list]:
    return sorted(rows, key=lambda r: (-r[domains_col], str(r[0])))


# --- charts --------------------------------------------------------------------------

INK, INK_2, GRID, BASE, SURFACE = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#ffffff"
SERIES = ("#257de0", "#f47230", "#00b894", "#f2a600")  # validated slots 1-4, fixed order
PRIMARY = SERIES[0]


def _style(ax, title: str, subtitle: str | None = None) -> None:
    ax.set_facecolor(SURFACE)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(BASE)
    ax.tick_params(colors=INK_2, labelsize=9, length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_title(title, loc="left", color=INK, fontsize=12, fontweight="bold",
                 pad=22 if subtitle else 10)
    if subtitle:
        ax.text(0, 1.02, subtitle, transform=ax.transAxes, color=INK_2, fontsize=9)


def _hbar(path: Path, labels: list[str], values: list[float], title: str,
          subtitle: str, value_fmt, xlabel: str) -> None:
    import matplotlib.pyplot as plt

    n = max(len(labels), 1)
    fig, ax = plt.subplots(figsize=(8, 0.9 + 0.34 * n), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    y = list(range(n))[::-1]
    ax.barh(y, values, height=0.6, color=PRIMARY, edgecolor=SURFACE, linewidth=2)
    ax.set_yticks(y, labels)
    top = max(values, default=0) or 1
    for yi, v in zip(y, values):
        ax.text(v + top * 0.02, yi, value_fmt(v), va="center", fontsize=8.5, color=INK)
    ax.set_xlim(0, top * 1.28)
    ax.set_xlabel(xlabel, color=INK_2, fontsize=9)
    _style(ax, title, subtitle)
    fig.tight_layout()
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def _stacked_by_rank(path: Path, s: Summary) -> None:
    import matplotlib.pyplot as plt

    groups = [  # 4 series max, fixed slot order
        ("secure", (Status.SECURE,)),
        ("broken / inconsistent", (Status.BROKEN, Status.INCONSISTENT)),
        ("signed, not anchored", (Status.SIGNED_NOT_ANCHORED,)),
    ]
    buckets = [rank_bucket(lo) for lo, _ in RANK_BUCKETS if rank_bucket(lo) in s.by_bucket]
    fig, ax = plt.subplots(figsize=(8, 1.6 + 0.55 * max(len(buckets), 1)), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    y = list(range(len(buckets)))[::-1]
    series = []
    for label, statuses in groups:
        vals = []
        for b in buckets:
            tot = sum(s.by_bucket[b].values())
            vals.append(100 * sum(s.by_bucket[b][st] for st in statuses) / tot if tot else 0)
        series.append((label, vals))
    xmax = max((sum(col) for col in zip(*(v for _, v in series))), default=0) * 1.08 or 1
    left = [0.0] * len(buckets)
    for (label, vals), color in zip(series, SERIES):
        ax.barh(y, vals, left=left, height=0.6, color=color, edgecolor=SURFACE,
                linewidth=2, label=label)
        for yi, l0, v in zip(y, left, vals):
            if v >= 0.09 * xmax:  # label only segments wide enough to hold it
                ax.text(l0 + v / 2, yi, f"{v:.1f}%", ha="center", va="center", fontsize=8,
                        color="#0b0b0b" if color == SERIES[3] else "#ffffff")
        left = [a + b for a, b in zip(left, vals)]
    ax.set_yticks(y, [f"rank {b}" for b in buckets])
    ax.set_xlim(0, xmax)
    ax.set_xlabel("% of domains in the rank bucket (exact values in status_by_rank.csv)",
                  color=INK_2, fontsize=9)
    _style(ax, "Signed domains by Tranco rank",
           "the rest of each bucket is unsigned, parent unsigned or unreachable")
    ax.legend(loc="upper left", bbox_to_anchor=(0, -0.22), ncol=len(series), frameon=False,
              fontsize=8.5, labelcolor=INK_2)
    fig.tight_layout()
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def write_charts(s: Summary, reg: AlgorithmRegistry, out: Path, top: int = 20,
                 min_domains: int = 10) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    total, signed = s.total, s.signed

    def pct_of(d):
        return lambda v: f"{v:,.0f}  ({100 * v / d:.1f}%)" if d else f"{v:,.0f}"

    names = [st for st in _status_names(s) if s.status[st]]
    p = out / "status.png"
    _hbar(p, names, [s.status[n] for n in names], "Domains by DNSSEC status",
          f"{total:,} domains; strict secure (no deprecated algorithms): {s.strict_secure:,}",
          pct_of(total), "domains")
    written.append(p)

    if s.by_bucket:
        p = out / "status_by_rank.png"
        _stacked_by_rank(p, s)
        written.append(p)

    if signed:
        probs = s.problems_signed.most_common(15)
        p = out / "problems_signed.png"
        _hbar(p, [k for k, _ in probs], [v for _, v in probs], "Most common problems",
              f"among the {signed:,} signed domains", pct_of(signed), "signed domains")
        written.append(p)

        algs = sorted(s.sig_algs.items(), key=lambda kv: -kv[1])
        p = out / "signature_algorithms.png"
        _hbar(p, [f"{n} {reg.sig_alg_name(n)}" + (" (deprecated)" if reg.is_deprecated_sig_alg(n) else "")
                  for n, _ in algs], [c for _, c in algs], "Signature algorithms",
              f"signed domains using each algorithm (n={signed:,}; a domain can use several)",
              pct_of(signed), "signed domains")
        written.append(p)

        den = s.denial.most_common()
        p = out / "denial.png"
        _hbar(p, [k for k, _ in den], [c for _, c in den], "Denial of existence",
              f"NSEC vs NSEC3 among signed domains (n={signed:,})", pct_of(signed), "signed domains")
        written.append(p)

    orgs = [(o, c) for o, c in s.org.items() if c["domains"] >= min_domains]
    orgs = sorted(orgs, key=lambda kv: -kv[1]["domains"])[:top]
    if orgs:
        p = out / "orgs_signed_share.png"
        _hbar(p, [f"{o[:38]}  (n={c['domains']:,})" for o, c in orgs],
              [100 * c["signed"] / c["domains"] for _, c in orgs],
              f"DNSSEC adoption at the {len(orgs)} largest DNS hosts",
              "% of hosted domains that are signed",
              lambda v: f"{v:.1f}%", "% of hosted domains signed")
        written.append(p)
    return written


def print_summary(s: Summary) -> None:
    print(f"{s.total:,} domains ({s.errors:,} with scan errors)")
    for st in _status_names(s):
        if s.status[st]:
            print(f"  {st:<24} {s.status[st]:>9,}  {_pct(s.status[st], s.total):>6}%")
    print(f"  {'strict secure':<24} {s.strict_secure:>9,}  {_pct(s.strict_secure, s.total):>6}%")
    print(f"  {'signed (any)':<24} {s.signed:>9,}  {_pct(s.signed, s.total):>6}%")


def main(argv: list[str] | None = None) -> int:
    from .store import Store

    p = argparse.ArgumentParser(prog="python -m dnssec_scan.analysis")
    p.add_argument("--db", type=Path, required=True, help="SQLite store from the scan")
    p.add_argument("--out", type=Path, default=Path("analysis_out"))
    p.add_argument("--data-dir", type=Path, default=Path("data"), help="for the IANA CSVs")
    p.add_argument("--top", type=int, default=20, help="organizations in the provider chart")
    p.add_argument("--min-domains", type=int, default=10,
                   help="leave out ASNs/orgs hosting fewer domains than this")
    p.add_argument("--no-charts", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    if not args.db.is_file():
        p.error(f"{args.db} not found")
    reg = AlgorithmRegistry.load(args.data_dir)
    with Store(args.db) as store:
        s = summarize(store.iter_records())
        meta = store.all_meta()
    written = write_tables(s, reg, args.out, args.min_domains)
    if not args.no_charts:
        written += write_charts(s, reg, args.out, args.top, args.min_domains)
    if meta:
        _write(args.out / "run_meta.csv", ["key", "value"], sorted(meta.items()))
    print_summary(s)
    print(f"\n{len(written)} files in {args.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
