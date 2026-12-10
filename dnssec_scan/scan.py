"""The per-domain pipeline and the concurrent scan over many domains.

For one domain (scan_domain):
1. Delegation from the parent: NS set, glue, DS (delegation.py), and whether the
   parent zone is secure from the root.
2. NS names -> IPv4/IPv6 addresses -> ASN, prefix, org.
3. Per NS IP (each distinct IP once): SOA, DNSKEY and NS with the DO bit, SOA over TCP.
   If there is a DS or any server returned a DNSKEY, also the apex A and a random
   nonexistent name (most domains are unsigned and skip these two).
4. Validate each server's answers (dnssec.py / denial.py).

scan_domain only gathers evidence; scan_all classifies each record and saves it.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable, Protocol

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype

from . import denial
from .classify import classify
from .constants import Delegation, ServerError
from .delegation import DelegationInfo, DelegationResolver
from .dnssec import NODATA_PROBE_TYPE, ServerResponses, evaluate_server, find_rrset
from .query import QueryEngine, QueryResult
from .record import DomainRecord, DsInfo, ServerResult
from .tcp import TcpCache

log = logging.getLogger(__name__)

T = dns.rdatatype
Name = dns.name.Name


class AsnLookup(Protocol):
    def lookup(self, ip: str): ...  # -> AsnInfo(asn, prefix, org)


@dataclass
class ScanConfig:
    concurrency: int = 200  # domains in progress at once
    ipv6: bool = True  # probe IPv6 name-server addresses
    tcp: bool = True  # SOA over TCP to each responsive IP
    domain_timeout: float = 300.0  # seconds before one domain is abandoned with an error
    progress_every: float = 30.0  # seconds between progress log lines


@dataclass
class ScanContext:
    engine: QueryEngine
    resolver: DelegationResolver
    scan_time: datetime  # when the run started
    algs: object  # AlgorithmRegistry
    asn: AsnLookup | None = None  # None: ASN/prefix/org left blank
    config: ScanConfig = field(default_factory=ScanConfig)
    nx_label: Callable[[], str] = denial.nx_label
    stop: asyncio.Event | None = None  # set to finish in-flight domains and stop
    clock: Callable[[], datetime] | None = None  # None: validate everything at scan_time
    tcp_cache: TcpCache = field(default_factory=TcpCache)  # IPs already seen answering over TCP

    def now(self) -> datetime:
        """The time signatures are checked against. A full run lasts days and zones
        re-sign constantly, so real runs pass a clock rather than one fixed time."""
        return self.clock() if self.clock is not None else self.scan_time


def _txt(name: Name) -> str:
    return "." if name == dns.name.root else name.to_text(omit_final_dot=True).lower()


# ---- one server ----------------------------------------------------------------------------


@dataclass
class _Probe:
    """Everything gathered from one IP."""

    ip: str
    responsive: bool = False
    error: str | None = None
    responses: ServerResponses = field(default_factory=ServerResponses)
    soa_serial: int | None = None
    ns_set: list[str] = field(default_factory=list)
    ns_ttl: int | None = None
    dnskey_ttl: int | None = None
    tcp_ok: bool | None = None
    udp_ok: bool | None = None  # False: even a plain SOA over UDP comes back truncated (forces TCP)
    notes: list[str] = field(default_factory=list)
    queries: int = 0


def _reply(res: QueryResult, probe: _Probe):
    probe.queries += res.sent
    return res.response if res.ok else None


def _authoritative_soa(msg, zone: Name) -> bool:
    return (msg is not None and msg.rcode() == dns.rcode.NOERROR and bool(msg.flags & dns.flags.AA)
            and find_rrset(msg, "answer", zone, T.SOA) is not None)


async def _probe_basic(ctx: ScanContext, zone: Name, ip: str) -> _Probe:
    """SOA first (responsiveness), then DNSKEY, NS and SOA over TCP."""
    p = _Probe(ip)
    eng = ctx.engine
    soa = await eng.query(zone, T.SOA, ip)
    p.queries += soa.sent
    if soa.response is None or soa.error is not None:
        p.error = soa.error or ServerError.BADRESPONSE
        return p
    if not _authoritative_soa(soa.response, zone):
        p.error = ServerError.LAME
        p.notes.append(f"{ip}: no authoritative SOA for {_txt(zone)} "
                       f"(rcode {dns.rcode.to_text(soa.response.rcode())})")
        return p
    p.responsive = True
    p.responses.soa = soa.response
    p.udp_ok = True
    if soa.used_tcp:
        # The UDP reply was truncated (TC). A signed SOA can honestly exceed the UDP size
        # (several large RRSIGs during a key rollover), so ask once more without DNSSEC
        # records: a server that truncates even that ~100-byte answer only works over TCP.
        plain = await eng.query(zone, T.SOA, ip, dnssec=False)
        p.queries += plain.sent
        p.udp_ok = None if plain.response is None else not plain.used_tcp
        if p.udp_ok is False:
            p.notes.append(f"{ip}: truncates even a plain SOA over UDP, forcing TCP")
    p.soa_serial = int(find_rrset(soa.response, "answer", zone, T.SOA)[0].serial)

    jobs = [eng.query(zone, T.DNSKEY, ip), eng.query(zone, T.NS, ip)]
    if ctx.config.tcp:
        jobs.append(ctx.tcp_cache.check(eng, zone, ip))
    done = await asyncio.gather(*jobs)
    if done[0].error in (ServerError.TIMEOUT, ServerError.NETWORK):
        # No reply says nothing about the keys; judging this server as "no DNSKEY" would
        # make a healthy signed zone look broken or inconsistent. Count it as unreachable.
        p.queries += done[0].sent + done[1].sent + (done[2].queries if ctx.config.tcp else 0)
        p.responsive, p.error = False, done[0].error
        p.notes.append(f"{ip}: DNSKEY query failed ({done[0].error})")
        return p
    p.responses.dnskey = _reply(done[0], p)
    p.responses.ns = _reply(done[1], p)
    if ctx.config.tcp:
        tcp = done[2]
        p.queries += tcp.queries
        p.tcp_ok = tcp.ok
        if tcp.note:
            p.notes.append(tcp.note)
    dnskey = find_rrset(p.responses.dnskey, "answer", zone, T.DNSKEY)
    p.dnskey_ttl = dnskey.ttl if dnskey is not None else None
    ns = find_rrset(p.responses.ns, "answer", zone, T.NS)
    if ns is not None:
        p.ns_set = sorted(_txt(rd.target) for rd in ns)
        p.ns_ttl = ns.ttl
    return p


def _probe_name_exists(msg, qname: Name) -> bool:
    """The probe was answered with records signed as the probe name itself, as online
    signers do for any name. A wildcard expansion (RRSIG labels below the name's) is
    not this: it comes with its own denial proof."""
    if msg.rcode() != dns.rcode.NOERROR or not msg.answer:
        return False
    labels = [rd.labels for rr in msg.answer if rr.rdtype == T.RRSIG and rr.name == qname for rd in rr]
    return not labels or min(labels) >= len(qname) - 1


async def _probe_signed(ctx: ScanContext, zone: Name, p: _Probe, nx_qname: Name) -> None:
    """The apex A and the nonexistent-name probe, for signed zones.

    When the nonexistent-name probe gives no denial to check (the zone answers every
    name, or the query failed), the apex is asked for a type it doesn't have, so the
    zone's NSEC/NSEC3 denial is still checked and recorded.
    """
    a, nx = await asyncio.gather(ctx.engine.query(zone, T.A, p.ip), ctx.engine.query(nx_qname, T.A, p.ip))
    p.responses.a = _reply(a, p)
    p.responses.nx = _reply(nx, p)
    p.responses.nx_qname = nx_qname
    if p.responses.nx is None:
        p.notes.append(f"{p.ip}: nonexistent-name query failed ({nx.error})")
    elif not _probe_name_exists(p.responses.nx, nx_qname):
        return
    nodata = await ctx.engine.query(zone, NODATA_PROBE_TYPE, p.ip)
    p.responses.nodata = _reply(nodata, p)


# ---- one domain ----------------------------------------------------------------------------


def _base_record(entry, ctx: ScanContext) -> DomainRecord:
    return DomainRecord(rank=entry.rank, domain=entry.domain, scan_time=ctx.now(), delegation=Delegation.ERROR)


def _fill_delegation(rec: DomainRecord, info: DelegationInfo, resolver: DelegationResolver) -> None:
    rec.delegation = info.status
    rec.domain_problems = list(info.problems)
    rec.query_count += info.queries
    if info.parent is not None:
        rec.parent_zone = _txt(info.parent.name)
        rec.parent_secure = resolver.parent_secure(info)
    rec.parent_ns = [_txt(n) for n in info.ns_names]
    rec.ds = [DsInfo(key_tag=int(d.key_tag), algorithm=int(d.algorithm), digest_type=int(d.digest_type))
              for d in info.ds]
    rec.ds_rrsig_valid = info.ds_rrsig_valid
    if info.ds_ttl is not None:
        rec.ttls["DS"] = info.ds_ttl


async def scan_domain(entry, ctx: ScanContext) -> DomainRecord:
    """Gather the evidence for one domain. Never raises: failures go in rec.error."""
    rec = _base_record(entry, ctx)
    try:
        await asyncio.wait_for(_scan(entry, ctx, rec), ctx.config.domain_timeout)
    except asyncio.TimeoutError:
        rec.error = f"domain scan took longer than {ctx.config.domain_timeout:.0f}s"
        log.warning("%s: %s", entry.domain, rec.error)
    except Exception as exc:  # one bad domain must not stop the scan
        rec.error = f"{type(exc).__name__}: {exc}"
        log.exception("%s: unexpected error", entry.domain)
    return rec


async def _scan(entry, ctx: ScanContext, rec: DomainRecord) -> None:
    zone = dns.name.from_text(entry.domain)
    info = await ctx.resolver.get_delegation(zone)
    _fill_delegation(rec, info, ctx.resolver)
    if info.status != Delegation.OK:
        return

    # NS names -> addresses. Each (name, IP) pair gets a ServerResult; each IP is probed once.
    pairs: list[tuple[str, str, int]] = []
    for ns_name, v4, v6 in await ctx.resolver.ns_addresses(info):
        pairs += [(_txt(ns_name), ip, 4) for ip in v4] + [(_txt(ns_name), ip, 6) for ip in v6]
    if not pairs:
        rec.delegation = Delegation.NO_NS
        return
    probe_ips = sorted({ip for _, ip, ver in pairs if ver == 4 or ctx.config.ipv6})

    probes = dict(zip(probe_ips, await asyncio.gather(*(_probe_basic(ctx, zone, ip) for ip in probe_ips))))
    responsive = [p for p in probes.values() if p.responsive]
    signed = bool(info.ds) or any(find_rrset(p.responses.dnskey, "answer", zone, T.DNSKEY) for p in responsive)
    if signed:
        nx_qname = dns.name.from_text(ctx.nx_label(), origin=zone)
        await asyncio.gather(*(_probe_signed(ctx, zone, p, nx_qname) for p in responsive))

    evaluations = {p.ip: evaluate_server(zone, info.ds, p.responses, rec.scan_time) for p in responsive}
    rec.query_count += sum(p.queries for p in probes.values())

    for ns_name, ip, ver in pairs:
        rec.servers.append(_server_result(ctx, ns_name, ip, ver, probes.get(ip), evaluations.get(ip)))

    first = next((probes[ip] for ip in probe_ips if probes[ip].responsive), None)
    if first is not None:
        if first.ns_ttl is not None:
            rec.ttls["NS"] = first.ns_ttl
        dnskey_ttl = next((probes[ip].dnskey_ttl for ip in probe_ips if probes[ip].dnskey_ttl is not None), None)
        if dnskey_ttl is not None:
            rec.ttls["DNSKEY"] = dnskey_ttl


def _server_result(ctx: ScanContext, ns_name: str, ip: str, ver: int, p: _Probe | None, ev) -> ServerResult:
    a = ctx.asn.lookup(ip) if ctx.asn is not None else None
    s = ServerResult(ns_name=ns_name, ip=ip, ip_version=ver,
                     asn=a.asn if a else None, prefix=a.prefix if a else None, org=a.org if a else None,
                     probed=p is not None, responsive=bool(p and p.responsive), error=p.error if p else None)
    if p is None:
        s.notes.append("IPv6 not probed: no IPv6 connectivity")
        return s
    s.notes.extend(p.notes)
    s.udp_ok, s.tcp_ok = p.udp_ok, p.tcp_ok
    if not p.responsive:
        return s
    s.soa_serial, s.ns_set = p.soa_serial, list(p.ns_set)
    s.dnskeys = list(ev.dnskeys)
    s.has_dnskey = ev.has_dnskey
    s.dnskey_fingerprint = ev.dnskey_fingerprint
    s.chain_valid, s.self_valid = ev.chain_valid, ev.self_valid
    s.problems = list(ev.problems)
    s.notes.extend(ev.notes)
    s.rrsig_algorithms, s.dnskey_algorithms = list(ev.rrsig_algorithms), list(ev.dnskey_algorithms)
    s.earliest_expiration = ev.earliest_expiration
    s.denial = ev.denial
    return s


# ---- many domains ----------------------------------------------------------------------------


@dataclass
class ScanSummary:
    scanned: int = 0
    skipped: int = 0  # already in the store
    errors: int = 0
    statuses: Counter = field(default_factory=Counter)
    stopped: bool = False
    seconds: float = 0.0


async def scan_all(entries: Iterable, ctx: ScanContext, store) -> ScanSummary:
    """Scan every entry not already in the store; classify and save each as it finishes."""
    summary = ScanSummary()
    done = store.done_domains()
    todo = []
    for e in entries:
        if e.domain in done:
            summary.skipped += 1
        else:
            todo.append(e)
            done.add(e.domain)  # duplicates in the input are scanned once
    log.info("scan: %d to do, %d already done", len(todo), summary.skipped)

    start = time.monotonic()
    queue: asyncio.Queue = asyncio.Queue()
    for e in todo:
        queue.put_nowait(e)
    last_log = [start]

    def progress(force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - last_log[0] < ctx.config.progress_every:
            return
        last_log[0] = now
        elapsed = max(now - start, 1e-9)
        rate = summary.scanned / elapsed
        left = len(todo) - summary.scanned
        eta = left / rate / 3600 if rate > 0 else float("inf")
        st = ctx.engine.stats
        log.info("progress: %d/%d (%.1f/s, ETA %.1fh) errors=%d sent=%d timeouts=%d dead=%d | %s",
                 summary.scanned, len(todo), rate, eta, summary.errors, st["sent"], st["timeouts"],
                 st["dead_marked"], ", ".join(f"{k}={v}" for k, v in summary.statuses.most_common()))

    async def worker() -> None:
        while not (ctx.stop is not None and ctx.stop.is_set()):
            try:
                entry = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            rec = await scan_domain(entry, ctx)
            rec.status, rec.problems = classify(rec, ctx.algs)
            store.save(rec)
            summary.scanned += 1
            summary.statuses[rec.status] += 1
            if rec.error:
                summary.errors += 1
            progress()

    workers = max(1, min(ctx.config.concurrency, len(todo)))
    await asyncio.gather(*(worker() for _ in range(workers)))
    summary.stopped = bool(ctx.stop is not None and ctx.stop.is_set() and not queue.empty())
    summary.seconds = time.monotonic() - start
    progress(force=True)
    return summary
