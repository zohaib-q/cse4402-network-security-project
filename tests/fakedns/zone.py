"""Signed test zones built from scratch, with NSEC or NSEC3 chains and fault injection.

dnspython's sign_zone can't build NSEC3 chains, so this module does its own signing
with dns.dnssec.sign and builds both chain types itself. All names are absolute.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from dns.dnssectypes import Algorithm

T = dns.rdatatype
Name = dns.name.Name

# Keys are expensive to generate (RSA especially), so reuse them across tests.
_KEY_CACHE: dict[tuple[int, int, int], list] = {}


@dataclass
class Key:
    private: object
    dnskey: dns.rdata.Rdata

    @property
    def algorithm(self) -> int:
        return int(self.dnskey.algorithm)

    @property
    def key_tag(self) -> int:
        return dns.dnssec.key_id(self.dnskey)

    @property
    def is_ksk(self) -> bool:
        return bool(self.dnskey.flags & 0x0001)


def make_key(algorithm: int = Algorithm.ECDSAP256SHA256, ksk: bool = True, bits: int = 2048, slot: int = 0) -> Key:
    """A key; the same (algorithm, bits, slot) returns the same private key (fast, deterministic)."""
    cache_key = (int(algorithm), bits, slot)
    if cache_key not in _KEY_CACHE:
        if algorithm in (Algorithm.ECDSAP256SHA256,):
            priv = ec.generate_private_key(ec.SECP256R1())
        elif algorithm == Algorithm.ECDSAP384SHA384:
            priv = ec.generate_private_key(ec.SECP384R1())
        elif algorithm == Algorithm.ED25519:
            priv = ed25519.Ed25519PrivateKey.generate()
        elif algorithm in (Algorithm.RSASHA1, Algorithm.RSASHA1NSEC3SHA1, Algorithm.RSASHA256, Algorithm.RSASHA512):
            priv = rsa.generate_private_key(65537, bits)
        else:
            raise ValueError(f"no test key support for algorithm {algorithm}")
        _KEY_CACHE[cache_key] = [priv]
    priv = _KEY_CACHE[cache_key][0]
    flags = 257 if ksk else 256
    dnskey = dns.dnssec.make_dnskey(priv.public_key(), algorithm, flags=flags)
    return Key(priv, dnskey)


@dataclass
class Nsec3Params:
    iterations: int = 0
    salt: bytes = b""
    opt_out: bool = False
    hash_alg: int = 1

    @property
    def salt_text(self) -> str:
        return self.salt.hex() if self.salt else "-"


def nsec3_label(name: Name, p: Nsec3Params) -> str:
    return dns.dnssec.nsec3_hash(name, p.salt or None, p.iterations, p.hash_alg).lower()


@dataclass
class Zone:
    """One zone's data. Call sign() after adding records and delegations."""

    origin: Name
    keys: list[Key] = field(default_factory=list)  # empty = unsigned zone
    denial: str = "nsec"  # "nsec" | "nsec3"
    nsec3: Nsec3Params = field(default_factory=Nsec3Params)
    inception: datetime | None = None
    expiration: datetime | None = None
    ttl: int = 300
    # (name, type) -> RRset of data, including delegation NS, glue and DS
    rrsets: dict[tuple[Name, int], dns.rrset.RRset] = field(default_factory=dict)
    # (name, covered type) -> RRset of RRSIGs
    sigs: dict[tuple[Name, int], dns.rrset.RRset] = field(default_factory=dict)
    # owner -> NSEC or NSEC3 RRset
    denial_rrsets: dict[Name, dns.rrset.RRset] = field(default_factory=dict)
    nsec3_hash_to_name: dict[str, Name] = field(default_factory=dict)
    cuts: set[Name] = field(default_factory=set)

    # ---- building -------------------------------------------------------------

    @property
    def signed(self) -> bool:
        return bool(self.keys)

    def add(self, name: str | Name, rdtype: str | int, *rdatas: str, ttl: int | None = None) -> None:
        name = self._abs(name)
        rdtype = T.RdataType.make(rdtype)
        key = (name, rdtype)
        rrset = self.rrsets.get(key)
        if rrset is None:
            rrset = self.rrsets[key] = dns.rrset.RRset(name, dns.rdataclass.IN, rdtype)
        for text in rdatas:
            rd = dns.rdata.from_text(dns.rdataclass.IN, rdtype, text, origin=self.origin, relativize=False)
            rrset.add(rd, ttl or self.ttl)

    def remove(self, name: str | Name, rdtype: str | int) -> None:
        self.rrsets.pop((self._abs(name), T.RdataType.make(rdtype)), None)

    def delegate(self, child: str | Name, ns_names: list[str], glue: dict[str, list[str]] | None = None,
                 ds: list[dns.rdata.Rdata] | None = None, ttl: int = 3600) -> None:
        child = self._abs(child)
        self.cuts.add(child)
        self.add(child, "NS", *[_abs_text(n) for n in ns_names], ttl=ttl)
        for host, addrs in (glue or {}).items():
            for a in addrs:
                self.add(host, "AAAA" if ":" in a else "A", a, ttl=ttl)
        if ds:
            rrset = dns.rrset.RRset(child, dns.rdataclass.IN, T.DS)
            for d in ds:
                rrset.add(d, 86400)
            self.rrsets[(child, T.DS)] = rrset

    def _abs(self, name: str | Name) -> Name:
        if isinstance(name, Name):
            return name
        return dns.name.from_text(name, origin=None if name.endswith(".") else self.origin)

    # ---- structure -------------------------------------------------------------

    def cut_above(self, name: Name) -> Name | None:
        """The delegation cut at or above name (below the apex), if any."""
        n = name
        while n != self.origin and n.is_subdomain(self.origin):
            if n in self.cuts:
                return n
            n = n.parent()
        return None

    def names(self) -> set[Name]:
        return {n for (n, _) in self.rrsets}

    def authoritative_names(self) -> set[Name]:
        """Owner names this zone is authoritative for, plus delegation points (no glue)."""
        out = set()
        for n in self.names():
            cut = self.cut_above(n)
            if cut is None or cut == n:
                out.add(n)
        return out

    def types_at(self, name: Name) -> set[int]:
        return {t for (n, t) in self.rrsets if n == name}

    def empty_non_terminals(self) -> set[Name]:
        ents = set()
        for n in self.authoritative_names():
            p = n.parent() if n != self.origin else None
            while p is not None and p != self.origin and p.is_subdomain(self.origin):
                if p not in self.authoritative_names():
                    ents.add(p)
                p = p.parent()
        return ents

    def exists(self, name: Name) -> bool:
        """True if name owns data or is an empty non-terminal (no glue-only names)."""
        return name in self.authoritative_names() or name in self.empty_non_terminals()

    # ---- signing -------------------------------------------------------------

    def sign(self) -> None:
        self.sigs.clear()
        self.denial_rrsets.clear()
        self.nsec3_hash_to_name.clear()
        if not self.signed:
            return
        self.rrsets.pop((self.origin, T.DNSKEY), None)
        self.add(self.origin, "DNSKEY", *[k.dnskey.to_text() for k in self.keys])
        if self.denial == "nsec3":
            p = self.nsec3
            self.add(self.origin, "NSEC3PARAM", f"{p.hash_alg} 0 {p.iterations} {p.salt_text}")
        else:
            self.remove(self.origin, "NSEC3PARAM")
        for (name, rdtype), rrset in list(self.rrsets.items()):
            if self._is_signed_rrset(name, rdtype):
                self.sign_rrset(rrset)
        if self.denial == "nsec3":
            self._build_nsec3()
        else:
            self._build_nsec()

    def _is_signed_rrset(self, name: Name, rdtype: int) -> bool:
        cut = self.cut_above(name)
        if cut is None:
            return True
        return cut == name and rdtype == T.DS  # at a cut only DS is signed; glue never

    def ksks(self) -> list[Key]:
        return [k for k in self.keys if k.is_ksk] or self.keys

    def zsks(self) -> list[Key]:
        return [k for k in self.keys if not k.is_ksk] or self.keys

    def sign_rrset(self, rrset: dns.rrset.RRset, keys: list[Key] | None = None,
                   inception: datetime | None = None, expiration: datetime | None = None,
                   store: bool = True) -> dns.rrset.RRset:
        if keys is None:
            keys = self.ksks() if rrset.rdtype == T.DNSKEY else self.zsks()
        sigset = dns.rrset.RRset(rrset.name, dns.rdataclass.IN, T.RRSIG, rrset.rdtype)
        for k in keys:
            sig = dns.dnssec.sign(rrset, k.private, self.origin, k.dnskey,
                                  inception=inception or self.inception,
                                  expiration=expiration or self.expiration,
                                  policy=dns.dnssec.allow_all_policy)
            sigset.add(sig, rrset.ttl)
        if store:
            self.sigs[(rrset.name, rrset.rdtype)] = sigset
        return sigset

    def _bitmap(self, name: Name) -> list[str]:
        types = set(self.types_at(name))
        if name in self.cuts:
            types = {t for t in types if t in (T.NS, T.DS)}
        cut = self.cut_above(name)
        signed_here = cut is None or (cut == name and T.DS in types)
        types.add(T.NSEC if self.denial == "nsec" else T.NSEC3)
        if signed_here or self.denial == "nsec":
            types.add(T.RRSIG)
        if self.denial == "nsec3":
            types.discard(T.NSEC3)
        return sorted(T.to_text(t) for t in types)

    def _build_nsec(self) -> None:
        names = sorted(self.authoritative_names())
        for i, name in enumerate(names):
            nxt = names[(i + 1) % len(names)]
            rr = dns.rrset.from_text(name, self.ttl, "IN", "NSEC", f"{nxt} {' '.join(self._bitmap(name))}")
            self.denial_rrsets[name] = rr
            self.sign_rrset(rr)

    def _build_nsec3(self) -> None:
        p = self.nsec3
        include = set(self.authoritative_names()) | self.empty_non_terminals()
        if p.opt_out:
            include = {n for n in include if not (n in self.cuts and T.DS not in self.types_at(n))}
        hashed = sorted((nsec3_label(n, p), n) for n in include)
        flags = 1 if p.opt_out else 0
        for i, (h, name) in enumerate(hashed):
            nxt = hashed[(i + 1) % len(hashed)][0]
            types = self._bitmap(name) if name in self.authoritative_names() else []
            types = [t for t in types if t != "NSEC3"]
            owner = dns.name.from_text(h, origin=self.origin)
            text = f"{p.hash_alg} {flags} {p.iterations} {p.salt_text} {nxt.upper()} {' '.join(types)}"
            rr = dns.rrset.from_text(owner, self.ttl, "IN", "NSEC3", text.strip())
            self.denial_rrsets[owner] = rr
            self.nsec3_hash_to_name[h] = name
            self.sign_rrset(rr)

    # ---- lookups used by the fake server --------------------------------------------

    def get(self, name: Name, rdtype: int) -> dns.rrset.RRset | None:
        return self.rrsets.get((name, rdtype))

    def sig(self, name: Name, rdtype: int) -> dns.rrset.RRset | None:
        return self.sigs.get((name, rdtype))

    def nsec_covering(self, name: Name) -> dns.rrset.RRset | None:
        """The NSEC whose owner < name < next (canonical order, with wrap-around)."""
        owners = sorted(self.denial_rrsets)
        if not owners:
            return None
        best = None
        for o in owners:
            if o <= name:
                best = o
        if best is None:
            best = owners[-1]
        return self.denial_rrsets[best]

    def nsec3_matching(self, name: Name) -> dns.rrset.RRset | None:
        owner = dns.name.from_text(nsec3_label(name, self.nsec3), origin=self.origin)
        return self.denial_rrsets.get(owner)

    def nsec3_covering(self, name: Name) -> dns.rrset.RRset | None:
        h = nsec3_label(name, self.nsec3)
        labels = sorted(self.nsec3_hash_to_name)
        if not labels:
            return None
        prev = None
        for lbl in labels:
            if lbl < h:
                prev = lbl
        if prev is None:
            prev = labels[-1]
        return self.denial_rrsets[dns.name.from_text(prev, origin=self.origin)]

    # ---- fault injection ------------------------------------------------------------

    def resign(self, name: str | Name, rdtype: str | int, inception: datetime, expiration: datetime) -> None:
        name, rdtype = self._abs(name), T.RdataType.make(rdtype)
        rrset = self.rrsets[(name, rdtype)] if (name, rdtype) in self.rrsets else self.denial_rrsets[name]
        self.sign_rrset(rrset, inception=inception, expiration=expiration)

    def resign_all(self, inception: datetime, expiration: datetime) -> None:
        for (name, rdtype), _ in list(self.sigs.items()):
            rrset = self.rrsets.get((name, rdtype)) or self.denial_rrsets[name]
            keys = self.ksks() if rdtype == T.DNSKEY else self.zsks()
            self.sign_rrset(rrset, keys=keys, inception=inception, expiration=expiration)

    def corrupt_sig(self, name: str | Name, rdtype: str | int) -> None:
        key = (self._abs(name), T.RdataType.make(rdtype))
        old = self.sigs[key]
        new = dns.rrset.RRset(old.name, dns.rdataclass.IN, T.RRSIG, old.covers)
        for rd in old:
            sig = bytearray(rd.signature)
            sig[len(sig) // 2] ^= 0xFF
            new.add(rd.replace(signature=bytes(sig)), old.ttl)
        self.sigs[key] = new

    def corrupt_all_sigs(self, rdtype: str | int) -> None:
        rdtype = T.RdataType.make(rdtype)
        for (name, t) in list(self.sigs):
            if t == rdtype:
                self.corrupt_sig(name, t)

    def strip_sig(self, name: str | Name, rdtype: str | int) -> None:
        self.sigs.pop((self._abs(name), T.RdataType.make(rdtype)), None)

    def strip_all_sigs(self) -> None:
        self.sigs.clear()


def make_ds(child: Name | str, key: Key, digest: str = "SHA256") -> dns.rdata.Rdata:
    return dns.dnssec.make_ds(child, key.dnskey, digest, policy=dns.dnssec.allow_all_policy)


def bogus_ds(key: Key, digest_type: int = 2) -> dns.rdata.Rdata:
    """A DS with the right key tag and algorithm but a digest that matches nothing."""
    size = {1: 20, 2: 32, 4: 48}[digest_type]
    return dns.rdata.from_text("IN", "DS", f"{key.key_tag} {key.algorithm} {digest_type} {os.urandom(size).hex()}")


def window(scan_time: datetime, start_days: float, end_days: float) -> tuple[datetime, datetime]:
    return scan_time + timedelta(days=start_days), scan_time + timedelta(days=end_days)


def _abs_text(name: str) -> str:
    return name if name.endswith(".") else name + "."
