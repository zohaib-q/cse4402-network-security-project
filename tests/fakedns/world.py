"""The test world: a signed root, TLDs, and one domain per status and per problem.

    world = build_world(SCAN_TIME)
    world.network          # query.Transport over every fake server
    world.recursive        # fake recursive resolver for NS-name addresses
    world.root_hints       # [(name, ip), ...] for the root servers
    world.trust_anchor     # root DS rdatas
    world.expect[domain]   # Expect(status, problems) as classify should report them
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import dns.name
import dns.rdata
import dns.rdatatype
from dns.dnssectypes import Algorithm

from dnssec_scan.constants import Problem as P
from dnssec_scan.constants import Status as S

from .network import FakeNetwork, FakeRecursive
from .server import FakeAuthServer
from .zone import Key, Nsec3Params, Zone, bogus_ds, make_ds, make_key

T = dns.rdatatype


@dataclass(frozen=True)
class Expect:
    status: str
    problems: frozenset[str] = frozenset()
    note: str = ""


@dataclass
class _Spec:
    origin: str
    parent: str | None
    ns: dict[str, list[str]]
    keys: list[Key]
    denial: str
    nsec3: Nsec3Params
    serial: int
    ds_digests: tuple[str, ...]
    ds: Callable[["World", Zone], list] | None
    anchored: bool
    parent_ns: list[str] | None
    server_opts: dict[int, dict]
    variants: dict[int, Callable[["World", Zone], Zone]]
    extra: Callable[[Zone], None] | None
    after: Callable[["World", Zone], None] | None
    zone: Zone | None = None
    variant_zones: dict[int, Zone] = field(default_factory=dict)


class World:
    def __init__(self, scan_time: datetime) -> None:
        self.scan_time = scan_time
        self.inception = scan_time - timedelta(days=1)
        self.expiration = scan_time + timedelta(days=14)
        self.network = FakeNetwork()
        self.specs: dict[str, _Spec] = {}
        self.zones: list[Zone] = []  # base zones, for the fake recursive resolver
        self.expect: dict[str, Expect] = {}
        self.root_hints: list[tuple[str, str]] = []
        self.trust_anchor: list[dns.rdata.Rdata] = []
        self._slot = 0
        self._net = 0
        self.recursive = FakeRecursive(self.zones)

    # ---- building blocks --------------------------------------------------------------

    def key(self, alg: int = Algorithm.ECDSAP256SHA256, ksk: bool = True, bits: int = 2048) -> Key:
        self._slot += 1
        return make_key(alg, ksk=ksk, bits=bits, slot=self._slot)

    def keys(self, kind: str | None, alg: int = Algorithm.ECDSAP256SHA256, bits: int = 2048) -> list[Key]:
        if kind is None:
            return []
        if kind == "csk":
            return [self.key(alg, True, bits)]
        if kind == "kskzsk":
            return [self.key(alg, True, bits), self.key(alg, False, bits)]
        raise ValueError(kind)

    def next_ips(self, n: int = 2) -> list[str]:
        self._net += 1
        return [f"10.2.{self._net}.{i + 1}" for i in range(n)]

    def make_zone(self, spec: _Spec) -> Zone:
        origin = dns.name.from_text(spec.origin)
        z = Zone(origin=origin, keys=list(spec.keys), denial=spec.denial, nsec3=spec.nsec3,
                 inception=self.inception, expiration=self.expiration)
        first_ns = next(iter(spec.ns))
        rname = "hostmaster." + ("" if spec.origin == "." else spec.origin)
        z.add(origin, "SOA", f"{first_ns} {rname} {spec.serial} 7200 3600 1209600 300")
        z.add(origin, "NS", *spec.ns.keys())
        for host, ips in spec.ns.items():
            hn = dns.name.from_text(host)
            if hn.is_subdomain(origin):
                for ip in ips:
                    z.add(hn, "AAAA" if ":" in ip else "A", ip)
        if spec.parent is not None:  # every domain zone gets apex and www data
            z.add(origin, "A", "192.0.2.80")
            z.add("www", "A", "192.0.2.80")
        if spec.extra:
            spec.extra(z)
        return z

    def add_zone(
        self,
        origin: str,
        parent: str | None,
        ns: dict[str, list[str]],
        *,
        keys: str | list[Key] | None = "csk",
        alg: int = Algorithm.ECDSAP256SHA256,
        bits: int = 2048,
        denial: str = "nsec",
        nsec3: Nsec3Params | None = None,
        serial: int = 2026120701,
        ds_digests: tuple[str, ...] = ("SHA256",),
        ds: Callable[["World", Zone], list] | None = None,
        anchored: bool = True,
        parent_ns: list[str] | None = None,
        server_opts: dict[int, dict] | None = None,
        variants: dict[int, Callable[["World", Zone], Zone]] | None = None,
        extra: Callable[[Zone], None] | None = None,
        after: Callable[["World", Zone], None] | None = None,
        expect: Expect | None = None,
    ) -> _Spec:
        origin = origin if origin.endswith(".") else origin + "."
        key_list = keys if isinstance(keys, list) else self.keys(keys, alg, bits)
        spec = _Spec(origin, parent, {(n if n.endswith(".") else n + "."): v for n, v in ns.items()},
                     key_list, denial, nsec3 or Nsec3Params(), serial, ds_digests, ds, anchored,
                     parent_ns, server_opts or {}, variants or {}, extra, after)
        spec.zone = self.make_zone(spec)
        self.specs[origin] = spec
        self.zones.append(spec.zone)
        if expect is not None:
            self.expect[origin.rstrip(".")] = expect
        return spec

    def domain(self, name: str, expect: Expect, *, ns: dict[str, list[str]] | None = None,
               parent: str = "test.", **kw) -> _Spec:
        if ns is None:
            ip1, ip2 = self.next_ips(2)
            ns = {f"ns1.{name}.": [ip1], f"ns2.{name}.": [ip2]}
        return self.add_zone(name, parent, ns, expect=expect, **kw)

    def variant(self, spec: _Spec) -> Zone:
        """A fresh, unsigned copy of a spec's zone (same records and keys), for per-server variants."""
        return self.make_zone(spec)

    # ---- finishing ----------------------------------------------------------------------

    def finalize(self) -> "World":
        for spec in self.specs.values():
            if spec.parent is None:
                continue
            parent = self.specs[spec.parent].zone
            child = spec.zone
            if spec.ds is not None:
                ds = spec.ds(self, child)
            elif spec.anchored and child.signed:
                ds = [make_ds(child.origin, k, d) for k in child.ksks() for d in spec.ds_digests]
            else:
                ds = None
            names = spec.parent_ns or list(spec.ns)
            glue = {n: spec.ns[n] for n in names
                    if n in spec.ns and dns.name.from_text(n).is_subdomain(child.origin)}
            parent.delegate(child.origin, names, glue, ds)

        for spec in self.specs.values():
            spec.zone.sign()
            for idx, make in spec.variants.items():
                vz = make(self, self.variant(spec))
                vz.sign()
                spec.variant_zones[idx] = vz
        for spec in self.specs.values():
            if spec.after:
                spec.after(self, spec.zone)

        for spec in self.specs.values():
            ips = [ip for addrs in spec.ns.values() for ip in addrs]
            for idx, ip in enumerate(ips):
                server = self.network.servers.get(ip)
                if server is None:
                    server = FakeAuthServer(**spec.server_opts.get(idx, {}))
                    self.network.add(ip, server)
                server.zones.append(spec.variant_zones.get(idx, spec.zone))

        root = self.specs["."]
        self.root_hints = [(n.rstrip("."), ip) for n, ips in root.ns.items() for ip in ips]
        self.trust_anchor = [make_ds(dns.name.root, k, "SHA256") for k in root.zone.ksks()]
        return self

    def zone(self, name: str) -> Zone:
        return self.specs[name if name.endswith(".") else name + "."].zone

    def ns_ips(self, domain: str) -> list[str]:
        spec = self.specs[domain if domain.endswith(".") else domain + "."]
        return [ip for addrs in spec.ns.values() for ip in addrs]


# ---- faults used by scenarios -----------------------------------------------------------


def _expire(w: World, z: Zone) -> None:
    z.resign_all(w.scan_time - timedelta(days=30), w.scan_time - timedelta(days=2))


def _future(w: World, z: Zone) -> None:
    z.resign_all(w.scan_time + timedelta(days=2), w.scan_time + timedelta(days=30))


def _break_nsec_coverage(w: World, z: Zone) -> None:
    """Point every NSEC's next name at its own owner's first child: nothing is covered."""
    import dns.rrset

    for owner, rr in list(z.denial_rrsets.items()):
        rd = rr[0]
        bogus_next = dns.name.Name((b"\x00",) + owner.labels)
        new = dns.rrset.from_text(owner, rr.ttl, "IN", "NSEC",
                                  f"{bogus_next} {' '.join(T.to_text(t) for w_ in rd.windows for t in _types(w_))}")
        z.denial_rrsets[owner] = new
        z.sign_rrset(new)


def _types(window) -> list[int]:
    base, bitmap = window
    out = []
    for i, byte in enumerate(bitmap):
        for bit in range(8):
            if byte & (0x80 >> bit):
                out.append(base * 256 + i * 8 + bit)
    return out


def _unsupported_alg_zone(z: Zone) -> None:
    # A GOST (algorithm 12) DNSKEY: no Python library can verify it.
    z.add(z.origin, "DNSKEY", "257 3 12 " + "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==")


def _unsupported_ds(w: World, z: Zone) -> list:
    return [dns.dnssec.make_ds(z.origin, z.get(z.origin, T.DNSKEY)[0], "SHA256",
                               policy=dns.dnssec.allow_all_policy)]


# ---- the world ---------------------------------------------------------------------------


_CACHE: dict[datetime, World] = {}


def cached_world(scan_time: datetime) -> World:
    """A shared world for read-only tests (build_world takes about a second)."""
    if scan_time not in _CACHE:
        _CACHE[scan_time] = build_world(scan_time)
    return _CACHE[scan_time]


def build_world(scan_time: datetime) -> World:
    import dns.dnssec  # noqa: F401  (used by _unsupported_ds)

    w = World(scan_time)

    # Root and TLDs.
    w.add_zone(".", None, {"a.root-servers.test.": ["10.0.0.1"], "b.root-servers.test.": ["10.0.0.2", "fd00::2"]},
               keys="kskzsk")
    w.add_zone("test.", ".", {"ns1.nic.test.": ["10.1.0.1"], "ns2.nic.test.": ["10.1.0.2"]},
               denial="nsec3", nsec3=Nsec3Params(opt_out=True),
               extra=lambda z: (z.add("a.root-servers.test.", "A", "10.0.0.1"),
                                z.add("b.root-servers.test.", "A", "10.0.0.2"),
                                z.add("b.root-servers.test.", "AAAA", "fd00::2"),
                                z.add("inzone", "A", "192.0.2.7")))
    w.add_zone("example.", ".", {"ns1.nic.example.": ["10.1.1.1"]})
    w.add_zone("unsig.", ".", {"ns1.nic.unsig.": ["10.1.2.1"]}, keys=None)
    w.add_zone("brokentld.", ".", {"ns1.nic.brokentld.": ["10.1.3.1"]},
               ds=lambda w_, z: [bogus_ds(z.ksks()[0])])
    w.add_zone("co.test.", "test.", {"ns.co.test.": ["10.1.4.1"]})
    w.add_zone("provider.test.", "test.", {"ns1.provider.test.": ["10.3.0.1"],
                                            "ns2.provider.test.": ["10.3.0.2", "fd00:3::2"]})

    sec = Expect(S.SECURE)

    # ---- secure, in all the shapes ----
    w.domain("secure.test", sec)
    w.domain("secure-nsec3.test", sec, denial="nsec3")
    w.domain("optout.test", sec, denial="nsec3", nsec3=Nsec3Params(opt_out=True),
             extra=lambda z: z.add("sub", "NS", "ns.elsewhere.example."))
    w.domain("kskzsk.test", sec, keys="kskzsk")
    w.domain("ed25519.test", sec, alg=Algorithm.ED25519)
    w.domain("p384.test", sec, alg=Algorithm.ECDSAP384SHA384, ds_digests=("SHA384",))
    w.domain("rsasha256.test", sec, alg=Algorithm.RSASHA256, bits=2048)
    w.domain("compact.test", sec, server_opts={0: {"compact": True}, 1: {"compact": True}})
    w.domain("wildcard.test", sec, extra=lambda z: z.add("*", "A", "192.0.2.99"))
    w.domain("wildcard3.test", sec, denial="nsec3", extra=lambda z: z.add("*", "A", "192.0.2.99"))
    w.domain("multids.test", sec, ds_digests=("SHA256", "SHA384"))
    # Four RSA KSKs make the DNSKEY answer larger than 1232 bytes, so it needs TCP.
    w.domain("bigkeys.test", sec, keys=[w.key(Algorithm.RSASHA256, True, 2048) for _ in range(4)])
    w.domain("noapexa.test", sec, extra=lambda z: z.remove(z.origin, "A"))
    w.domain("uni.ac.test", sec)
    w.domain("shop.co.test", sec, parent="co.test.")
    w.domain("hosted1.test", sec, ns={"ns1.provider.test.": ["10.3.0.1"], "ns2.provider.test.": ["10.3.0.2", "fd00:3::2"]})
    w.domain("hosted2.test", sec, ns={"ns1.provider.test.": ["10.3.0.1"], "ns2.provider.test.": ["10.3.0.2", "fd00:3::2"]})
    w.domain("v6only.test", Expect(S.UNREACHABLE, note="IPv6 off; secure with IPv6 on"),
             ns={"ns1.v6only.test.": ["fd00:4::1"]})
    w.domain("nsec.example", sec, parent="example.")
    # The NX probe answered with a CNAME: from a wildcard (pki.goog, qualtrics.com) or
    # synthesized and signed at the probe name itself (live.com, jamfcloud.com).
    w.domain("wildcname.test", sec, extra=lambda z: z.add("*", "CNAME", "target.example."))
    w.domain("wildcname3.test", sec, denial="nsec3", extra=lambda z: z.add("*", "CNAME", "target.example."))
    w.domain("synthcname.test", sec, server_opts={0: {"synth_cname": "target.example."},
                                                   1: {"synth_cname": "target.example."}})
    # A zone served by its parent's own servers answers NS authoritatively instead of
    # with a referral (gov.br on the br servers): still a zone cut.
    nic = {"ns1.nic.test.": ["10.1.0.1"], "ns2.nic.test.": ["10.1.0.2"]}
    w.add_zone("gov.test.", "test.", nic)
    w.domain("agency.gov.test", sec, parent="gov.test.")
    w.domain("samehost.test", sec, ns=nic)

    # ---- informational problems: status stays secure ----
    w.domain("rsasha1.test", Expect(S.SECURE, frozenset({P.DEPRECATED_ALGORITHM})), alg=Algorithm.RSASHA1, bits=1024)
    w.domain("sha1ds.test", Expect(S.SECURE, frozenset({P.DEPRECATED_DIGEST})), ds_digests=("SHA1",))
    w.domain("nsec3iter.test", Expect(S.SECURE, frozenset({P.NSEC3_PARAMS_NOT_RECOMMENDED})),
             denial="nsec3", nsec3=Nsec3Params(iterations=10, salt=bytes.fromhex("aabbccdd")))
    w.domain("serial.test", Expect(S.SECURE, frozenset({P.SOA_SERIAL_MISMATCH})),
             variants={1: lambda w_, z: _with_serial(z, 2026120702)})
    w.domain("childns.test", Expect(S.SECURE, frozenset({P.NS_PARENT_CHILD_MISMATCH})),
             ns={"ns1.childns.test.": w.next_ips(1), "ns2.childns.test.": w.next_ips(1),
                 "ns3.childns.test.": ["10.9.9.9"]},
             parent_ns=["ns1.childns.test.", "ns2.childns.test."])
    w.domain("nsrrset.test", Expect(S.SECURE, frozenset({P.NS_RRSET_MISMATCH, P.NS_PARENT_CHILD_MISMATCH})),
             variants={1: lambda w_, z: (z.add(z.origin, "NS", "ns9.elsewhere.example."), z)[1]})
    w.domain("onedown.test", Expect(S.SECURE, frozenset({P.NS_UNREACHABLE})), server_opts={1: {"mode": "timeout"}})
    # A DNSKEY query that times out says nothing about the keys: that server is
    # unreachable, not missing its DNSKEYs (cloudflare.com under load).
    w.domain("keytimeout.test", Expect(S.SECURE, frozenset({P.NS_UNREACHABLE})),
             server_opts={1: {"drop_qtypes": frozenset({"DNSKEY"})}})
    w.domain("lame.test", Expect(S.SECURE, frozenset({P.LAME_DELEGATION})), server_opts={1: {"mode": "lame"}})
    w.domain("notcp.test", Expect(S.SECURE, frozenset({P.TCP_UNSUPPORTED})),
             server_opts={0: {"tcp": False}, 1: {"tcp": False}})
    w.domain("partialtcp.test", Expect(S.SECURE, frozenset({P.TCP_UNSUPPORTED})), server_opts={1: {"tcp": False}})
    # One server truncates every UDP answer, forcing TCP: reported in the TCP_forced column only.
    w.domain("truncall.test", Expect(S.SECURE, frozenset()), server_opts={1: {"udp_limit": 12}})

    # ---- not signed / not anchored ----
    w.domain("unsigned.test", Expect(S.UNSIGNED), keys=None)
    w.domain("oldserver.test", Expect(S.UNSIGNED), keys=None,
             server_opts={0: {"mode": "formerr_edns"}, 1: {"mode": "formerr_edns"}})
    w.domain("island.test", Expect(S.SIGNED_NOT_ANCHORED), anchored=False)
    # GOST is both unsupported here and deprecated (IANA).
    w.domain("gost.test", Expect(S.SIGNED_NOT_ANCHORED, frozenset({P.UNSUPPORTED_ALGORITHM, P.DEPRECATED_ALGORITHM})),
             keys=None, extra=_unsupported_alg_zone, ds=_unsupported_ds)
    w.domain("foo.unsig", Expect(S.PARENT_UNSIGNED), parent="unsig.", anchored=False)
    w.domain("foo.brokentld", Expect(S.PARENT_UNSIGNED, frozenset({P.PARENT_CHAIN_INVALID})), parent="brokentld.")

    # ---- broken ----
    w.domain("expired.test", Expect(S.BROKEN, frozenset({P.RRSIG_EXPIRED})), after=_expire)
    w.domain("future.test", Expect(S.BROKEN, frozenset({P.RRSIG_NOT_YET_VALID})), after=_future)
    w.domain("badsig.test", Expect(S.BROKEN, frozenset({P.RRSIG_INVALID})),
             after=lambda w_, z: z.corrupt_sig(z.origin, "SOA"))
    w.domain("nosig.test", Expect(S.BROKEN, frozenset({P.RRSIG_MISSING})),
             after=lambda w_, z: z.strip_sig(z.origin, "SOA"))
    w.domain("dsmismatch.test", Expect(S.BROKEN, frozenset({P.DS_NO_MATCHING_KEY})),
             ds=lambda w_, z: [bogus_ds(z.ksks()[0])])
    w.domain("dsnokey.test", Expect(S.BROKEN, frozenset({P.DNSKEY_MISSING})),
             keys=None, ds=lambda w_, z: [bogus_ds(w_.key())])
    w.domain("zskonly.test", Expect(S.BROKEN, frozenset({P.DNSKEY_NOT_SIGNED_BY_DS_KEY})), keys="kskzsk",
             after=lambda w_, z: z.sign_rrset(z.get(z.origin, T.DNSKEY), keys=z.zsks()))
    w.domain("baddenial.test", Expect(S.BROKEN, frozenset({P.DENIAL_INVALID, P.RRSIG_INVALID})),
             after=lambda w_, z: z.corrupt_all_sigs("NSEC"))
    w.domain("nodenial.test", Expect(S.BROKEN, frozenset({P.DENIAL_MISSING})),
             after=lambda w_, z: z.denial_rrsets.clear())
    w.domain("wrongnsec.test", Expect(S.BROKEN, frozenset({P.DENIAL_INVALID})), after=_break_nsec_coverage)
    w.domain("dsrrsig.test", Expect(S.BROKEN, frozenset({P.DS_RRSIG_INVALID})))

    # ---- inconsistent ----
    w.domain("inconsistent.test", Expect(S.INCONSISTENT, frozenset({P.NS_INCONSISTENT, P.DS_NO_MATCHING_KEY})),
             variants={1: lambda w_, z: _with_keys(z, [w_.key()])})
    w.domain("halfunsigned.test", Expect(S.INCONSISTENT, frozenset({P.NS_INCONSISTENT, P.DNSKEY_MISSING})),
             variants={1: lambda w_, z: _with_keys(z, [])})
    w.domain("keyset.test", Expect(S.INCONSISTENT, frozenset({P.NS_INCONSISTENT})),
             variants={1: lambda w_, z: _with_keys(z, z.keys + [w_.key(ksk=False)])})
    w.domain("halfexpired.test", Expect(S.INCONSISTENT, frozenset({P.NS_INCONSISTENT, P.RRSIG_EXPIRED})),
             variants={1: lambda w_, z: _expire_later(w_, z)})

    # ---- unreachable ----
    w.domain("alldown.test", Expect(S.UNREACHABLE, frozenset({P.NS_UNREACHABLE})),
             server_opts={0: {"mode": "timeout"}, 1: {"mode": "timeout"}})
    w.domain("refused.test", Expect(S.UNREACHABLE, frozenset({P.NS_UNREACHABLE})),
             server_opts={0: {"mode": "refused"}, 1: {"mode": "refused"}})
    w.domain("servfail.test", Expect(S.UNREACHABLE, frozenset({P.NS_UNREACHABLE})),
             server_opts={0: {"mode": "servfail"}, 1: {"mode": "servfail"}})
    w.domain("alllame.test", Expect(S.UNREACHABLE, frozenset({P.LAME_DELEGATION})),
             server_opts={0: {"mode": "lame"}, 1: {"mode": "lame"}})
    w.expect["nonexistent.test"] = Expect(S.UNREACHABLE, frozenset({P.NXDOMAIN}))
    w.expect["inzone.test"] = Expect(S.UNREACHABLE, frozenset({P.NO_ZONE_CUT}))

    w.finalize()
    # Faults on the parent side need the parent signed first.
    w.zone("test.").corrupt_sig("dsrrsig.test.", "DS")
    return w


def _with_serial(z: Zone, serial: int) -> Zone:
    soa = z.get(z.origin, T.SOA)[0]
    z.remove(z.origin, "SOA")
    z.add(z.origin, "SOA", soa.replace(serial=serial).to_text())
    return z


def _with_keys(z: Zone, keys: list[Key]) -> Zone:
    z.keys = keys
    return z


def _expire_later(w: World, z: Zone) -> Zone:
    z.inception = w.scan_time - timedelta(days=30)
    z.expiration = w.scan_time - timedelta(days=2)
    return z
