"""Delegation: find each domain's parent zone, its NS and DS at the parent, and NS addresses.

The resolver walks down from the root one label at a time, asking each zone's
servers about the next name. A referral means a zone cut; an authoritative
answer means the name is inside the current zone. Cuts are cached, and lookups
already in progress are shared, so a TLD is discovered once for all its domains.

Each zone on the way is also validated: its DNSKEY RRset must be signed by a key
that the (validated) DS set from its parent points to, starting from the root
trust anchor. A domain's parent is "secure" only if every link holds.
"""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Protocol

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from . import dnssec as D
from .constants import Delegation as Deleg
from .constants import Problem
from .query import QueryEngine, QueryResult

T = dns.rdatatype
Name = dns.name.Name


# The root servers (https://www.iana.org/domains/root/servers). A live test checks them.
ROOT_SERVERS: list[tuple[str, str]] = [
    ("a.root-servers.net", "198.41.0.4"), ("a.root-servers.net", "2001:503:ba3e::2:30"),
    ("b.root-servers.net", "170.247.170.2"), ("b.root-servers.net", "2801:1b8:10::b"),
    ("c.root-servers.net", "192.33.4.12"), ("c.root-servers.net", "2001:500:2::c"),
    ("d.root-servers.net", "199.7.91.13"), ("d.root-servers.net", "2001:500:2d::d"),
    ("e.root-servers.net", "192.203.230.10"), ("e.root-servers.net", "2001:500:a8::e"),
    ("f.root-servers.net", "192.5.5.241"), ("f.root-servers.net", "2001:500:2f::f"),
    ("g.root-servers.net", "192.112.36.4"), ("g.root-servers.net", "2001:500:12::d0d"),
    ("h.root-servers.net", "198.97.190.53"), ("h.root-servers.net", "2001:500:1::53"),
    ("i.root-servers.net", "192.36.148.17"), ("i.root-servers.net", "2001:7fe::53"),
    ("j.root-servers.net", "192.58.128.30"), ("j.root-servers.net", "2001:503:c27::2:30"),
    ("k.root-servers.net", "193.0.14.129"), ("k.root-servers.net", "2001:7fd::1"),
    ("l.root-servers.net", "199.7.83.42"), ("l.root-servers.net", "2001:500:9f::42"),
    ("m.root-servers.net", "202.12.27.33"), ("m.root-servers.net", "2001:dc3::35"),
]


# ---- NS name -> addresses -----------------------------------------------------------------------


class AddressLookup(Protocol):
    async def lookup(self, name: Name, rdtype: int) -> list[str]: ...


class RecursiveLookup:
    """A/AAAA lookups through a recursive resolver (only for NS host names)."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 5.0) -> None:
        import dns.asyncresolver

        self.resolver = dns.asyncresolver.Resolver(configure=nameservers is None)
        if nameservers:
            self.resolver.nameservers = nameservers
        self.resolver.lifetime = timeout

    async def lookup(self, name: Name, rdtype: int) -> list[str]:
        import dns.exception
        import dns.resolver

        try:
            answer = await self.resolver.resolve(name, rdtype, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout,
                dns.resolver.NoAnswer, dns.name.LabelTooLong, dns.exception.DNSException):
            return []
        if answer.rrset is None:
            return []
        return [rd.address for rd in answer.rrset]


class AddressCache:
    """NS host name -> (IPv4 list, IPv6 list), shared by every domain.

    Glue from the parent is used for names inside the delegated zone; other names
    go to the recursive resolver once and are cached (negative answers too).
    """

    def __init__(self, lookup: AddressLookup) -> None:
        self.lookup_backend = lookup
        self.cache: dict[Name, tuple[list[str], list[str]]] = {}
        self._pending: dict[Name, asyncio.Future] = {}
        self.lookups = 0

    async def addresses(self, name: Name) -> tuple[list[str], list[str]]:
        hit = self.cache.get(name)
        if hit is not None:
            return hit
        pending = self._pending.get(name)
        if pending is not None:
            return await pending
        fut = asyncio.get_running_loop().create_future()
        self._pending[name] = fut
        try:
            self.lookups += 1
            v4, v6 = await asyncio.gather(self.lookup_backend.lookup(name, T.A),
                                          self.lookup_backend.lookup(name, T.AAAA))
            result = (sorted(set(v4)), sorted(set(v6)))
            self.cache[name] = result
            fut.set_result(result)
            return result
        except BaseException as exc:
            fut.set_exception(exc)
            raise
        finally:
            del self._pending[name]


# ---- zones --------------------------------------------------------------------------------------


@dataclass
class Zone:
    """A zone cut found while walking down from the root."""

    name: Name
    ns_names: list[Name]
    servers: list[str]  # IPs to query for this zone
    secure: bool | None = None  # True: chain from the root validates; False: insecure or broken
    bogus: bool = False  # the chain is broken (not merely unsigned)
    dnskeys: dns.rrset.RRset | None = None  # validated keys, when secure
    note: str = ""


@dataclass
class DelegationInfo:
    """What the parent says about one domain."""

    domain: Name
    status: str = Deleg.ERROR  # constants.Delegation
    parent: Zone | None = None
    ns_names: list[Name] = field(default_factory=list)
    ns_ttl: int | None = None
    glue: dict[Name, list[str]] = field(default_factory=dict)
    ds: list = field(default_factory=list)  # DS rdatas
    ds_ttl: int | None = None
    ds_rrsig_valid: bool | None = None
    problems: list[str] = field(default_factory=list)
    queries: int = 0
    notes: list[str] = field(default_factory=list)


class DelegationResolver:
    def __init__(
        self,
        engine: QueryEngine,
        root_servers: list[str],
        trust_anchor: list,
        now: datetime | Callable[[], datetime],
        *,
        ipv6: bool = True,
        addresses: AddressCache | None = None,
        rng: random.Random | None = None,
        max_servers_tried: int = 4,
    ) -> None:
        self.engine = engine
        self.ipv6 = ipv6
        self._now = now  # a fixed time, or a clock for long runs
        self.trust_anchor = list(trust_anchor)
        self.addresses = addresses
        self.rng = rng or random.Random(0)
        self.max_servers_tried = max_servers_tried
        root = Zone(dns.name.root, [], self._usable(root_servers))
        self.zones: dict[Name, Zone] = {dns.name.root: root}
        self.not_cut: set[Name] = set()  # names known to sit inside their parent zone
        self._pending: dict[Name, asyncio.Future] = {}
        self._root_validated = False
        self._root_lock = asyncio.Lock()

    @property
    def now(self) -> datetime:
        return self._now() if callable(self._now) else self._now

    def _usable(self, ips: list[str]) -> list[str]:
        return [ip for ip in ips if self.ipv6 or ":" not in ip]

    # ---- queries with failover --------------------------------------------------------------

    async def _ask(self, zone: Zone, qname: Name, rdtype: int, info: DelegationInfo | None = None
                   ) -> QueryResult | None:
        """Ask the zone's servers in random order until one gives a usable answer.

        Usable means authoritative (AA), or a referral to a zone below `zone` on the way
        to qname. Anything else (e.g. an upward referral to the root) is a lame server.
        """
        servers = list(zone.servers)
        self.rng.shuffle(servers)
        for ip in servers[: self.max_servers_tried]:
            res = await self.engine.query(qname, rdtype, ip)
            if info is not None:
                info.queries += res.sent
            if res.ok and _usable(res.response, zone.name, qname):
                return res
        return None

    # ---- zone security ------------------------------------------------------------------------

    async def _validate_root(self) -> None:
        async with self._root_lock:
            if self._root_validated:
                return
            root = self.zones[dns.name.root]
            res = await self._ask(root, dns.name.root, T.DNSKEY)
            await self._set_keys(root, self.trust_anchor, res)
            self._root_validated = True

    async def _set_keys(self, zone: Zone, ds: list, res: QueryResult | None) -> None:
        """Mark a zone secure if its DNSKEY RRset validates against `ds`."""
        if not ds:
            zone.secure, zone.note = False, "no DS: insecure delegation"
            return
        if res is None:
            zone.secure, zone.bogus, zone.note = False, True, "no DNSKEY answer"
            return
        keys = D.find_rrset(res.response, "answer", zone.name, T.DNSKEY)
        sigs = D.rrsigs_for(res.response, "answer", zone.name, T.DNSKEY)
        check = D.validate_dnskeys(zone.name, ds, keys, sigs, self.now)
        if check.valid:
            zone.secure, zone.dnskeys = True, keys
        elif check.valid is None:
            zone.secure, zone.note = False, "DS uses only unsupported algorithms"
        else:
            zone.secure, zone.bogus = False, True
            zone.note = "; ".join(check.problems + check.notes)

    def _validate_ds(self, parent: Zone, msg: dns.message.Message, child: Name) -> tuple[list, bool | None, int | None]:
        """DS set for child from a reply, whether its RRSIG verifies with the parent's keys, its TTL."""
        rr = D.find_rrset(msg, "answer", child, T.DS) or D.find_rrset(msg, "authority", child, T.DS)
        if rr is None:
            return [], None, None
        if not parent.secure or parent.dnskeys is None:
            return list(rr), None, rr.ttl
        section = "answer" if D.find_rrset(msg, "answer", child, T.DS) is not None else "authority"
        sigs = D.rrsigs_for(msg, section, child, T.DS)
        check = D.verify_rrset(rr, sigs, parent.dnskeys, parent.name, self.now, f"{child} DS")
        return list(rr), check.valid, rr.ttl

    # ---- walking down ------------------------------------------------------------------------------

    async def find_parent(self, domain: Name) -> tuple[Zone | None, str]:
        """The zone that delegates `domain` (its parent zone), and a constants.Delegation status.

        The status is OK when the walk reached the zone just above `domain`; NXDOMAIN or
        ERROR otherwise. Whether `domain` itself is a cut is decided by get_delegation.
        """
        await self._validate_root()
        zone = self.zones[dns.name.root]
        depth = len(domain.labels)
        # Ancestors of domain from the TLD down to its parent: com., example.com. ...
        for i in range(depth - 2, 0, -1):
            name = dns.name.Name(domain.labels[i:])
            if name in self.zones:
                zone = self.zones[name]
                continue
            if name in self.not_cut:
                continue
            child, status = await self._discover(zone, name)
            if status != Deleg.OK:
                return zone, status
            if child is not None:
                zone = child
        return zone, Deleg.OK

    async def _discover(self, zone: Zone, name: Name) -> tuple[Zone | None, str]:
        """Is `name` a zone cut below `zone`? Shared between concurrent callers."""
        pending = self._pending.get(name)
        if pending is not None:
            return await pending
        fut = asyncio.get_running_loop().create_future()
        self._pending[name] = fut
        try:
            result = await self._discover_uncached(zone, name)
            fut.set_result(result)
            return result
        except BaseException as exc:
            fut.set_exception(exc)
            raise
        finally:
            del self._pending[name]

    async def _discover_uncached(self, zone: Zone, name: Name) -> tuple[Zone | None, str]:
        res = await self._ask(zone, name, T.NS)
        if res is None:
            return None, Deleg.ERROR
        msg = res.response
        if msg.rcode() == dns.rcode.NXDOMAIN:
            return None, Deleg.NXDOMAIN
        ns = _cut_ns(msg, name)
        if ns is None:
            # No NS at this name (or a referral elsewhere): no cut here.
            self.not_cut.add(name)
            return None, Deleg.OK
        child = await self._make_zone(name, ns, msg)
        ds, ds_valid, _ = self._validate_ds(zone, msg, name)
        if zone.secure and not ds and not self._ds_in(msg, name):
            # Referrals don't always carry the DS; ask for it explicitly.
            ds_res = await self._ask(zone, name, T.DS)
            if ds_res is not None:
                ds, ds_valid, _ = self._validate_ds(zone, ds_res.response, name)
        if zone.secure and ds and ds_valid:
            dk = await self._ask(child, name, T.DNSKEY)
            await self._set_keys(child, ds, dk)
        else:
            child.secure = False
            child.bogus = bool(zone.bogus or (ds and ds_valid is False))
            child.note = zone.note or ("DS RRSIG invalid" if ds and ds_valid is False else "insecure")
        self.zones[name] = child
        return child, Deleg.OK

    @staticmethod
    def _ds_in(msg: dns.message.Message, name: Name) -> bool:
        return D.find_rrset(msg, "authority", name, T.DS) is not None

    async def _make_zone(self, name: Name, ns: dns.rrset.RRset, msg: dns.message.Message) -> Zone:
        names = sorted(rd.target for rd in ns)
        glue = _glue(msg, names)
        ips: list[str] = []
        for n in names:
            # Zone walking trusts any glue the parent sends (e.g. a.gtld-servers.net for com.).
            if n in glue:
                ips.extend(glue[n])
            elif self.addresses is not None:
                v4, v6 = await self.addresses.addresses(n)
                ips.extend(v4 + v6)
        return Zone(name, names, self._usable(sorted(set(ips))))

    # ---- one domain ---------------------------------------------------------------------------------

    async def get_delegation(self, domain: Name) -> DelegationInfo:
        info = DelegationInfo(domain=domain)
        parent, status = await self.find_parent(domain)
        info.parent = parent
        if status != Deleg.OK:
            info.status = status
            if status == Deleg.NXDOMAIN:
                info.problems.append(Problem.NXDOMAIN)
            return info
        if parent.bogus:
            info.problems.append(Problem.PARENT_CHAIN_INVALID)

        res = await self._ask(parent, domain, T.NS, info)
        if res is None:
            info.status = Deleg.ERROR
            info.notes.append(f"no server of {parent.name} answered")
            return info
        msg = res.response
        if msg.rcode() == dns.rcode.NXDOMAIN:
            info.status = Deleg.NXDOMAIN
            info.problems.append(Problem.NXDOMAIN)
            return info
        ns = _cut_ns(msg, domain)
        if ns is None:
            info.status = Deleg.NO_ZONE_CUT
            info.problems.append(Problem.NO_ZONE_CUT)
            return info

        info.ns_names = sorted(rd.target for rd in ns)
        info.ns_ttl = ns.ttl
        info.glue = _glue(msg, info.ns_names)
        if not info.ns_names:
            info.status = Deleg.NO_NS
            return info

        # The DS set, asked for explicitly: the parent answers it authoritatively.
        ds_res = await self._ask(parent, domain, T.DS, info)
        if ds_res is not None:
            info.ds, info.ds_rrsig_valid, info.ds_ttl = self._validate_ds(parent, ds_res.response, domain)
        if not info.ds:  # fall back to a DS carried in the referral
            info.ds, info.ds_rrsig_valid, info.ds_ttl = self._validate_ds(parent, msg, domain)
        if info.ds and info.ds_rrsig_valid is False:
            info.problems.append(Problem.DS_RRSIG_INVALID)
        info.status = Deleg.OK
        return info

    def parent_secure(self, info: DelegationInfo) -> bool:
        return bool(info.parent is not None and info.parent.secure)

    async def ns_addresses(self, info: DelegationInfo) -> list[tuple[Name, list[str], list[str]]]:
        """(NS name, IPv4s, IPv6s) per NS name: glue for in-zone names, else the recursive resolver."""
        out = []
        for n in info.ns_names:
            if n in info.glue and n.is_subdomain(info.domain):
                v4 = sorted(ip for ip in info.glue[n] if ":" not in ip)
                v6 = sorted(ip for ip in info.glue[n] if ":" in ip)
            elif self.addresses is not None:
                v4, v6 = await self.addresses.addresses(n)
            else:
                v4 = sorted(ip for ip in info.glue.get(n, []) if ":" not in ip)
                v6 = sorted(ip for ip in info.glue.get(n, []) if ":" in ip)
            out.append((n, v4, v6))
        return out


def _usable(msg: dns.message.Message, zone: Name, qname: Name) -> bool:
    if msg.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return False
    if msg.flags & dns.flags.AA:
        return True
    return msg.rcode() == dns.rcode.NOERROR and any(
        rr.rdtype == T.NS and rr.name != zone and rr.name.is_subdomain(zone) and qname.is_subdomain(rr.name)
        for rr in msg.authority
    )


def _cut_ns(msg: dns.message.Message, name: Name) -> dns.rrset.RRset | None:
    """The NS RRset showing `name` is a zone cut in a reply from the parent's servers, or None.

    Normally that is a referral (no AA, NS in the authority section). But when the parent's
    servers also serve the child zone (gov.br on the br servers), they answer from the child:
    AA with the NS RRset in the answer section. NS records only exist at a zone apex or a
    cut, so that is a cut too.
    """
    if msg.flags & dns.flags.AA:
        return D.find_rrset(msg, "answer", name, T.NS)
    return D.find_rrset(msg, "authority", name, T.NS)


def _glue(msg: dns.message.Message, names: list[Name]) -> dict[Name, list[str]]:
    wanted = set(names)
    out: dict[Name, list[str]] = {}
    for rr in msg.additional:
        if rr.name in wanted and rr.rdtype in (T.A, T.AAAA):
            out.setdefault(rr.name, []).extend(rd.address for rd in rr)
    return out
