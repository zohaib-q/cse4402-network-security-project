"""A fake authoritative DNS server that answers from one or more test zones."""

from __future__ import annotations

from dataclasses import dataclass, field

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .zone import Zone, nsec3_label

T = dns.rdatatype
Name = dns.name.Name


@dataclass
class FakeAuthServer:
    """Answers queries like an authoritative server.

    mode: "ok" | "timeout" | "refused" | "servfail" | "lame" | "formerr_edns"
    tcp: False makes TCP connections fail (connection refused).
    compact: answer nonexistent names with NODATA + an on-the-fly NSEC at the qname
             (RFC 9824 compact denial / "black lies").
    synth_cname: answer every nonexistent name with this CNAME target, owned by and
             signed at the qname itself, like online signers (live.com, Route 53).
    drop_qtypes: query types this server never answers (they time out).
    """

    zones: list[Zone] = field(default_factory=list)
    mode: str = "ok"
    tcp: bool = True
    compact: bool = False
    synth_cname: str | None = None
    drop_qtypes: frozenset[str] = frozenset()
    udp_limit: int | None = None  # force truncation above this many bytes
    queries: list[tuple[str, str, str]] = field(default_factory=list)  # (proto, qname, qtype)

    def zone_for(self, qname: Name, qtype: int) -> Zone | None:
        best = None
        for z in self.zones:
            if qname.is_subdomain(z.origin) and (best is None or len(z.origin) > len(best.origin)):
                best = z
        # DS lives in the parent: if this server also serves the parent, answer from there.
        if best is not None and qtype == T.DS and qname == best.origin:
            parent = None
            for z in self.zones:
                if z is not best and qname.is_subdomain(z.origin) and qname != z.origin:
                    if parent is None or len(z.origin) > len(parent.origin):
                        parent = z
            if parent is not None:
                return parent
        return best

    def handle(self, query: dns.message.Message, proto: str) -> dns.message.Message | None:
        """Return the reply, or None for "no reply" (timeout)."""
        q = query.question[0]
        self.queries.append((proto, q.name.to_text(), T.to_text(q.rdtype)))
        if self.mode == "timeout" or T.to_text(q.rdtype) in self.drop_qtypes:
            return None
        resp = dns.message.make_response(query)
        resp.flags &= ~dns.flags.AA
        if self.mode == "formerr_edns" and query.edns >= 0:
            resp.set_rcode(dns.rcode.FORMERR)
            return resp
        if self.mode == "refused":
            resp.set_rcode(dns.rcode.REFUSED)
            return resp
        if self.mode == "servfail":
            resp.set_rcode(dns.rcode.SERVFAIL)
            return resp
        zone = self.zone_for(q.name, q.rdtype)
        if self.mode == "lame" or zone is None:
            # A lame server: not authoritative, upward referral to the root.
            resp.authority.append(dns.rrset.from_text(".", 3600, "IN", "NS", "a.root-servers.test."))
            return resp
        do = bool(query.ednsflags & dns.flags.DO) and zone.signed
        Answerer(zone, q.name, q.rdtype, do, self.compact, self.synth_cname).fill(resp)
        return resp


class Answerer:
    def __init__(self, zone: Zone, qname: Name, qtype: int, do: bool, compact: bool,
                 synth_cname: str | None = None) -> None:
        self.z, self.qname, self.qtype, self.do, self.compact = zone, qname, qtype, do, compact
        self.synth_cname = synth_cname
        self._wild_owner: Name | None = None

    # ---- helpers -------------------------------------------------------------------

    def _add(self, section: list, rrset: dns.rrset.RRset | None, name: Name | None = None) -> None:
        if rrset is None:
            return
        if name is not None and name != rrset.name:
            renamed = dns.rrset.RRset(name, rrset.rdclass, rrset.rdtype, rrset.covers)
            renamed.update(rrset)
            rrset = renamed
        if rrset not in section:
            section.append(rrset)
        if self.do and rrset.rdtype != T.RRSIG:
            sig = self.z.sig(rrset.name if name is None else self._orig_owner(rrset), rrset.rdtype)
            if sig is not None:
                if name is not None and name != sig.name:
                    renamed = dns.rrset.RRset(name, sig.rdclass, sig.rdtype, sig.covers)
                    renamed.update(sig)
                    sig = renamed
                if sig not in section:
                    section.append(sig)

    def _orig_owner(self, rrset):
        return self._wild_owner if getattr(self, "_wild_owner", None) else rrset.name

    def _add_denial(self, section: list, rrset: dns.rrset.RRset | None) -> None:
        if rrset is None or not self.do:
            return
        if rrset not in section:
            section.append(rrset)
        sig = self.z.sig(rrset.name, rrset.rdtype)
        if sig is not None and sig not in section:
            section.append(sig)

    def _soa(self, resp) -> None:
        self._add(resp.authority, self.z.get(self.z.origin, T.SOA))

    # ---- main --------------------------------------------------------------------

    def fill(self, resp: dns.message.Message) -> None:
        z, qname, qtype = self.z, self.qname, self.qtype
        cut = z.cut_above(qname)
        if cut is not None and not (cut == qname and qtype == T.DS):
            return self._referral(resp, cut)

        resp.flags |= dns.flags.AA
        if qname in z.authoritative_names():
            rrset = z.get(qname, qtype)
            if rrset is not None:
                self._add(resp.answer, rrset)
                return
            cname = z.get(qname, T.CNAME)
            if cname is not None:
                self._add(resp.answer, cname)
                return
            return self._nodata(resp, qname)
        if qname in z.empty_non_terminals():
            return self._nodata(resp, qname)

        ce = self._closest_encloser(qname)
        wildcard = dns.name.Name((b"*",) + ce.labels)
        if wildcard in z.authoritative_names():
            return self._wildcard(resp, ce, wildcard)
        if self.synth_cname and z.signed:
            return self._synth_cname(resp)
        if self.compact and z.signed:
            return self._compact(resp)
        return self._nxdomain(resp, ce, wildcard)

    def _closest_encloser(self, qname: Name) -> Name:
        n = qname
        while n != self.z.origin:
            n = n.parent()
            if self.z.exists(n) or n == self.z.origin:
                return n
        return self.z.origin

    def _referral(self, resp, cut: Name) -> None:
        z = self.z
        ns = z.get(cut, T.NS)
        resp.authority.append(ns)
        ds = z.get(cut, T.DS)
        if ds is not None:
            self._add(resp.authority, ds)
        elif self.do:
            if z.denial == "nsec":
                self._add_denial(resp.authority, z.denial_rrsets.get(cut))
            else:
                match = z.nsec3_matching(cut)
                if match is not None:
                    self._add_denial(resp.authority, match)
                else:  # opt-out: closest provable encloser + covering NSEC3
                    self._add_denial(resp.authority, z.nsec3_matching(self._closest_encloser(cut)))
                    self._add_denial(resp.authority, z.nsec3_covering(cut))
        for rd in ns:
            for t in (T.A, T.AAAA):
                glue = z.get(rd.target, t)
                if glue is not None and rd.target.is_subdomain(z.origin):
                    resp.additional.append(glue)

    def _nodata(self, resp, name: Name) -> None:
        z = self.z
        self._soa(resp)
        if z.denial == "nsec":
            self._add_denial(resp.authority, z.denial_rrsets.get(name) or z.nsec_covering(name))
            return
        match = z.nsec3_matching(name)
        if match is not None:
            self._add_denial(resp.authority, match)
            return
        # Opt-out (RFC 5155 7.2.4): closest provable encloser + opt-out NSEC3 covering the next closer.
        ce = self._closest_encloser(name)
        next_closer = dns.name.Name(name.labels[-(len(ce.labels) + 1):])
        self._add_denial(resp.authority, z.nsec3_matching(ce))
        self._add_denial(resp.authority, z.nsec3_covering(next_closer))

    def _nxdomain(self, resp, ce: Name, wildcard: Name) -> None:
        z = self.z
        resp.set_rcode(dns.rcode.NXDOMAIN)
        self._soa(resp)
        if z.denial == "nsec":
            self._add_denial(resp.authority, z.nsec_covering(self.qname))
            self._add_denial(resp.authority, z.nsec_covering(wildcard))
        else:
            next_closer = dns.name.Name(self.qname.labels[-(len(ce.labels) + 1):])
            self._add_denial(resp.authority, z.nsec3_matching(ce))
            self._add_denial(resp.authority, z.nsec3_covering(next_closer))
            self._add_denial(resp.authority, z.nsec3_covering(wildcard))

    def _wildcard(self, resp, ce: Name, wildcard: Name) -> None:
        z = self.z
        rrset = z.get(wildcard, self.qtype) or z.get(wildcard, T.CNAME)
        if rrset is None:  # wildcard NODATA
            self._soa(resp)
            if z.denial == "nsec":
                self._add_denial(resp.authority, z.nsec_covering(self.qname))
                self._add_denial(resp.authority, z.denial_rrsets.get(wildcard))
            else:
                next_closer = dns.name.Name(self.qname.labels[-(len(ce.labels) + 1):])
                self._add_denial(resp.authority, z.nsec3_matching(ce))
                self._add_denial(resp.authority, z.nsec3_covering(next_closer))
                self._add_denial(resp.authority, z.nsec3_matching(wildcard))
            return
        self._wild_owner = wildcard
        self._add(resp.answer, rrset, name=self.qname)
        self._wild_owner = None
        if z.denial == "nsec":
            self._add_denial(resp.authority, z.nsec_covering(self.qname))
        else:
            next_closer = dns.name.Name(self.qname.labels[-(len(ce.labels) + 1):])
            self._add_denial(resp.authority, z.nsec3_covering(next_closer))

    def _synth_cname(self, resp) -> None:
        """NOERROR + a CNAME at the qname, signed on the fly (RRSIG labels = the qname's)."""
        z = self.z
        rr = dns.rrset.from_text(self.qname, z.ttl, "IN", "CNAME", self.synth_cname)
        resp.answer.append(rr)
        if self.do:
            resp.answer.append(z.sign_rrset(rr, store=False))

    def _compact(self, resp) -> None:
        """NOERROR + NSEC owned by the qname, signed on the fly (RFC 9824)."""
        z = self.z
        self._soa(resp)
        if not self.do:
            return
        nxt = dns.name.Name((b"\x00",) + self.qname.labels)
        rr = dns.rrset.from_text(self.qname, z.ttl, "IN", "NSEC", f"{nxt} RRSIG NSEC NXNAME")
        resp.authority.append(rr)
        resp.authority.append(z.sign_rrset(rr, store=False))


def nsec3_owner(zone: Zone, name: Name) -> Name:
    return dns.name.from_text(nsec3_label(name, zone.nsec3), origin=zone.origin)
