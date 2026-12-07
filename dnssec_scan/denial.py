"""Authenticated denial of existence: verify NSEC and NSEC3 proofs.

check_nonexistent() checks the reply to a query for a random, nonexistent label.
It accepts every form a correct zone may use:
- NXDOMAIN with NSEC (RFC 4035 5.4) or NSEC3 (RFC 5155 8.4) proofs,
- compact denial / "black lies" (RFC 9824): NOERROR + an NSEC owned by the qname
  whose type bitmap lacks the queried type (often with NXNAME),
- a wildcard-synthesized answer plus proof that the qname itself doesn't exist.
check_nodata() checks a NOERROR/NODATA reply (RFC 4035 5.4, RFC 5155 8.5-8.7),
including empty non-terminals and opt-out.

NSEC3 hashes are compared as raw bytes, which is the same order as base32hex text.
"""

from __future__ import annotations

import base64
import secrets
import string
from dataclasses import dataclass, field
from datetime import datetime

import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from .constants import Problem
from .dnssec import find_rrset, rrsigs_for, verify_rrset
from .record import DenialInfo

T = dns.rdatatype
Name = dns.name.Name
NXNAME = 128
_LABEL_CHARS = string.ascii_lowercase + string.digits


def nx_label(length: int = 12) -> str:
    """A random label for the nonexistent-name probe, e.g. "nx-k3j9a0qz7mbt"."""
    return "nx-" + "".join(secrets.choice(_LABEL_CHARS) for _ in range(length))


@dataclass
class DenialResult:
    ok: bool = False
    info: DenialInfo | None = None
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    algorithms: set[int] = field(default_factory=set)
    earliest_expiration: datetime | None = None


# ---- shared helpers -----------------------------------------------------------------------


def _types(rd) -> set[int]:
    out = set()
    for base, bitmap in rd.windows:
        for i, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    out.add(base * 256 + i * 8 + bit)
    return out


def _covers(owner: Name, nxt: Name, name: Name, zone: Name) -> bool:
    """NSEC owner..next covers name (strictly between, canonical order, with wrap-around)."""
    if owner < nxt:
        return owner < name < nxt
    # The last NSEC in the zone points back to the apex.
    return name > owner or (name < nxt and name != nxt)


def _common_ancestor(a: Name, b: Name) -> Name:
    n = 0
    for la, lb in zip(reversed(a.labels), reversed(b.labels)):
        if la.lower() != lb.lower():
            break
        n += 1
    return dns.name.Name(a.labels[len(a.labels) - n:])


def _b32hex_to_bytes(label: bytes) -> bytes | None:
    text = label.decode("ascii").upper()
    try:
        return base64.b32hexdecode(text + "=" * (-len(text) % 8))
    except (ValueError, base64.binascii.Error):
        return None


def _hash(name: Name, rd) -> bytes:
    text = dns.dnssec.nsec3_hash(name, rd.salt or None, rd.iterations, rd.algorithm)
    return base64.b32hexdecode(text)


@dataclass
class _Records:
    nsec: list[tuple[Name, object]] = field(default_factory=list)  # (owner, rdata)
    nsec3: list[tuple[bytes, object]] = field(default_factory=list)  # (owner hash, rdata)
    sig_problems: set[str] = field(default_factory=set)
    sig_breaks_proof: bool = False


def _collect(msg: dns.message.Message, zone: Name, keys, now: datetime, res: DenialResult) -> _Records:
    """NSEC/NSEC3 records from the authority section, with their signatures checked."""
    recs = _Records()
    for rr in msg.authority:
        if rr.rdtype not in (T.NSEC, T.NSEC3) or not rr.name.is_subdomain(zone):
            continue
        check = verify_rrset(rr, rrsigs_for(msg, "authority", rr.name, rr.rdtype), keys, zone, now)
        res.algorithms |= check.algorithms
        if check.earliest_expiration and (res.earliest_expiration is None
                                          or check.earliest_expiration < res.earliest_expiration):
            res.earliest_expiration = check.earliest_expiration
        if not check.valid and not check.unsupported:
            recs.sig_problems.update(check.problems)
            res.notes.extend(check.notes)
            if Problem.RRSIG_INVALID in check.problems or Problem.RRSIG_MISSING in check.problems:
                recs.sig_breaks_proof = True
        for rd in rr:
            if rr.rdtype == T.NSEC:
                recs.nsec.append((rr.name, rd))
            elif rr.name.parent() == zone:
                h = _b32hex_to_bytes(rr.name.labels[0])
                if h is not None:
                    recs.nsec3.append((h, rd))
    return recs


def _finish(res: DenialResult, recs: _Records, proof_ok: bool, why: str = "") -> DenialResult:
    problems = set(recs.sig_problems)
    if not proof_ok:
        problems.add(Problem.DENIAL_INVALID)
        if why:
            res.notes.append(why)
    elif recs.sig_breaks_proof:
        problems.add(Problem.DENIAL_INVALID)
    res.problems = sorted(problems)
    res.ok = proof_ok and not problems
    return res


def _nsec3_info(recs: _Records, **kw) -> DenialInfo:
    rd = recs.nsec3[0][1]
    return DenialInfo(kind="NSEC3", nsec3_hash_alg=int(rd.algorithm), iterations=int(rd.iterations),
                      salt_length=len(rd.salt), opt_out=any(r.flags & 1 for _, r in recs.nsec3), **kw)


# ---- NSEC3 proof pieces ----------------------------------------------------------------------


class _Nsec3:
    def __init__(self, recs: _Records) -> None:
        usable = [(h, rd) for h, rd in recs.nsec3 if rd.algorithm == 1]
        self.records = usable
        self.params_consistent = len({(rd.iterations, rd.salt) for _, rd in usable}) <= 1

    def _h(self, name: Name) -> bytes:
        return _hash(name, self.records[0][1])

    def matching(self, name: Name):
        h = self._h(name)
        return next((rd for oh, rd in self.records if oh == h), None)

    def covering(self, name: Name):
        h = self._h(name)
        for oh, rd in self.records:
            nxt = rd.next
            if (oh < h < nxt) if oh < nxt else (h > oh or h < nxt):
                return rd
        return None

    def closest_encloser(self, qname: Name, zone: Name) -> tuple[Name | None, Name | None]:
        """(closest encloser, next closer name), or (None, None) without a proof."""
        n = qname
        while n != zone:
            parent = n.parent()
            if self.matching(parent) is not None:
                return parent, n
            n = parent
        return None, None


# ---- public checks ---------------------------------------------------------------------------


def check_nonexistent(msg: dns.message.Message, qname: Name, zone: Name, keys, now: datetime,
                      qtype: int = T.A) -> DenialResult:
    """Check the reply to a query for a name that shouldn't exist."""
    res = DenialResult()
    recs = _collect(msg, zone, keys, now, res)
    rcode = msg.rcode()

    # A positive answer, often a CNAME (a wildcard CNAME, or one an online signer made up).
    answer = find_rrset(msg, "answer", qname, qtype) or find_rrset(msg, "answer", qname, T.CNAME)
    if answer is not None and rcode == dns.rcode.NOERROR:
        return _check_wildcard_answer(msg, answer, qname, zone, keys, now, res, recs)

    if not recs.nsec and not recs.nsec3:
        res.problems = [Problem.DENIAL_MISSING]
        res.notes.append(f"{qname}: {dns.rcode.to_text(rcode)} without NSEC/NSEC3")
        return res

    if rcode == dns.rcode.NOERROR:
        # Compact denial / black lies: NODATA at the (nonexistent) qname.
        res2 = check_nodata(msg, qname, qtype, zone, keys, now, _res=res, _recs=recs)
        if res2.info is not None and res2.info.kind == "NSEC":
            nsec = next((rd for o, rd in recs.nsec if o == qname), None)
            res2.info.compact = nsec is not None
        return res2
    if rcode != dns.rcode.NXDOMAIN:
        res.notes.append(f"{qname}: unexpected rcode {dns.rcode.to_text(rcode)}")
        return _finish(res, recs, False)

    if recs.nsec:
        res.info = DenialInfo(kind="NSEC")
        return _nsec_nxdomain(res, recs, qname, zone)
    res.info = _nsec3_info(recs)
    return _nsec3_nxdomain(res, recs, qname, zone)


def check_nodata(msg: dns.message.Message, qname: Name, qtype: int, zone: Name, keys, now: datetime,
                 _res: DenialResult | None = None, _recs: _Records | None = None) -> DenialResult:
    """Check a NOERROR reply with no data for qname/qtype."""
    res = _res or DenialResult()
    recs = _recs or _collect(msg, zone, keys, now, res)
    if not recs.nsec and not recs.nsec3:
        res.problems = [Problem.DENIAL_MISSING]
        res.notes.append(f"{qname} {T.to_text(qtype)}: NODATA without NSEC/NSEC3")
        return res

    if recs.nsec:
        res.info = DenialInfo(kind="NSEC")
        for owner, rd in recs.nsec:
            if owner == qname:
                types = _types(rd)
                if qtype in types or T.CNAME in types:
                    return _finish(res, recs, False, f"{qname}: NSEC bitmap includes {T.to_text(qtype)}")
                return _finish(res, recs, True)
        # Empty non-terminal: an NSEC covering qname whose next name is below qname.
        for owner, rd in recs.nsec:
            if _covers(owner, rd.next, qname, zone) and rd.next.is_subdomain(qname):
                return _finish(res, recs, True)
        # Wildcard NODATA: qname is covered, and the wildcard at the closest encloser
        # exists but lacks the type.
        cover = next(((o, rd) for o, rd in recs.nsec if _covers(o, rd.next, qname, zone)), None)
        if cover is not None:
            ce = max(_common_ancestor(qname, cover[0]), _common_ancestor(qname, cover[1].next), key=len)
            wildcard = dns.name.Name((b"*",) + ce.labels)
            wild = next((rd for o, rd in recs.nsec if o == wildcard), None)
            if wild is not None:
                types = _types(wild)
                ok = qtype not in types and T.CNAME not in types
                res.info.wildcard = True
                return _finish(res, recs, ok, "" if ok else f"{wildcard}: NSEC bitmap includes {T.to_text(qtype)}")
        return _finish(res, recs, False, f"{qname}: no NSEC proves NODATA")

    n3 = _Nsec3(recs)
    res.info = _nsec3_info(recs)
    if not n3.records:
        res.notes.append("NSEC3 with unknown hash algorithm only")
        return _finish(res, recs, True)
    if not n3.params_consistent:
        return _finish(res, recs, False, "NSEC3 records disagree on iterations/salt")
    match = n3.matching(qname)
    if match is not None:
        types = _types(match)
        if qtype in types or T.CNAME in types:
            return _finish(res, recs, False, f"{qname}: NSEC3 bitmap includes {T.to_text(qtype)}")
        return _finish(res, recs, True)
    ce, next_closer = n3.closest_encloser(qname, zone)
    cover = n3.covering(next_closer) if next_closer is not None else None
    if qtype == T.DS and ce is not None and cover is not None and cover.flags & 1:
        return _finish(res, recs, True)  # RFC 5155 8.6: opt-out insecure delegation
    if ce is not None and cover is not None:
        # RFC 5155 8.7: wildcard NODATA, the wildcard at the closest encloser lacks the type.
        wild = n3.matching(dns.name.Name((b"*",) + ce.labels))
        if wild is not None:
            types = _types(wild)
            ok = qtype not in types and T.CNAME not in types
            res.info.wildcard = True
            return _finish(res, recs, ok, "" if ok else f"*.{ce}: NSEC3 bitmap includes {T.to_text(qtype)}")
    return _finish(res, recs, False, f"{qname}: no NSEC3 matches the name")


def _nsec_nxdomain(res: DenialResult, recs: _Records, qname: Name, zone: Name) -> DenialResult:
    cover = None
    for owner, rd in recs.nsec:
        if owner == qname:
            return _finish(res, recs, False, f"{qname}: NSEC shows the name exists")
        if _covers(owner, rd.next, qname, zone):
            types = _types(rd)
            if T.NS in types and T.SOA not in types and qname.is_subdomain(owner):
                return _finish(res, recs, False, f"{qname}: covering NSEC is from a delegation point")
            cover = (owner, rd)
            break
    if cover is None:
        return _finish(res, recs, False, f"{qname}: no NSEC covers the name")
    owner, rd = cover
    ce = max(_common_ancestor(qname, owner), _common_ancestor(qname, rd.next), key=len)
    if not ce.is_subdomain(zone):
        ce = zone
    wildcard = dns.name.Name((b"*",) + ce.labels)
    for o, r in recs.nsec:
        if o == wildcard:
            return _finish(res, recs, False, f"{qname}: wildcard {wildcard} exists")
        if _covers(o, r.next, wildcard, zone):
            return _finish(res, recs, True)
    return _finish(res, recs, False, f"{qname}: no NSEC denies the wildcard {wildcard}")


def _nsec3_nxdomain(res: DenialResult, recs: _Records, qname: Name, zone: Name) -> DenialResult:
    n3 = _Nsec3(recs)
    if not n3.records:
        res.notes.append("NSEC3 with unknown hash algorithm only")
        return _finish(res, recs, True)
    if not n3.params_consistent:
        return _finish(res, recs, False, "NSEC3 records disagree on iterations/salt")
    if n3.matching(qname) is not None:
        return _finish(res, recs, False, f"{qname}: an NSEC3 matches the name, so it exists")
    ce, next_closer = n3.closest_encloser(qname, zone)
    if ce is None:
        return _finish(res, recs, False, f"{qname}: no closest-encloser proof")
    if n3.covering(next_closer) is None:
        return _finish(res, recs, False, f"{qname}: next closer {next_closer} not covered")
    wildcard = dns.name.Name((b"*",) + ce.labels)
    if n3.covering(wildcard) is None:
        return _finish(res, recs, False, f"{qname}: wildcard {wildcard} not denied")
    return _finish(res, recs, True)


def _check_wildcard_answer(msg, answer, qname, zone, keys, now, res: DenialResult, recs: _Records) -> DenialResult:
    sigs = rrsigs_for(msg, "answer", qname, answer.rdtype)
    labels = min((s.labels for s in sigs), default=len(qname) - 1)
    if labels >= len(qname) - 1:
        # A record at the probe name itself (online signers make one up for any name):
        # there is nothing to deny, but its signature must still verify.
        res.notes.append(f"{qname}: the probe name exists")
        check = verify_rrset(answer, sigs, keys, zone, now, f"{qname} {T.to_text(answer.rdtype)}")
        res.algorithms |= check.algorithms
        if check.earliest_expiration and (res.earliest_expiration is None
                                          or check.earliest_expiration < res.earliest_expiration):
            res.earliest_expiration = check.earliest_expiration
        if not check.valid and not check.unsupported:
            res.problems = sorted(check.problems)
            res.notes.extend(check.notes)
        res.ok = not res.problems
        return res
    check = verify_rrset(answer, sigs, keys, zone, now, f"{qname} (wildcard)")
    res.algorithms |= check.algorithms
    if check.earliest_expiration and (res.earliest_expiration is None
                                      or check.earliest_expiration < res.earliest_expiration):
        res.earliest_expiration = check.earliest_expiration
    if not check.valid and not check.unsupported:
        recs.sig_problems.update(check.problems)
        res.notes.extend(check.notes)
        if Problem.RRSIG_INVALID in check.problems or Problem.RRSIG_MISSING in check.problems:
            recs.sig_breaks_proof = True
    if not recs.nsec and not recs.nsec3:
        res.problems = sorted(recs.sig_problems | {Problem.DENIAL_MISSING})
        res.notes.append(f"{qname}: wildcard answer without NSEC/NSEC3")
        return res
    # The closest encloser is the wildcard's parent: qname cut to `labels` labels (plus root).
    ce = dns.name.Name(qname.labels[-(labels + 1):])
    next_closer = dns.name.Name(qname.labels[-(labels + 2):])
    if recs.nsec:
        res.info = DenialInfo(kind="NSEC", wildcard=True)
        ok = any(_covers(o, rd.next, qname, zone) for o, rd in recs.nsec)
        return _finish(res, recs, ok, "" if ok else f"{qname}: wildcard answer, but no NSEC covers the name")
    res.info = _nsec3_info(recs, wildcard=True)
    n3 = _Nsec3(recs)
    if not n3.records:
        return _finish(res, recs, True)
    ok = n3.covering(next_closer) is not None and ce.is_subdomain(zone)
    return _finish(res, recs, ok, "" if ok else f"{qname}: wildcard answer, next closer not covered")
