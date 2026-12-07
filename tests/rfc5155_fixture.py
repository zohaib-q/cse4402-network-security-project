"""Read RFC 5155 (tests/fixtures/rfc5155.txt) as test data, with no network.

RFC 5155 is the NSEC3 specification. Its Appendix A is a complete signed example zone
("example.", NSEC3 salt aabbccdd, 12 iterations, RSASHA1-NSEC3-SHA1 keys 40430 and 12708,
signatures valid 2005-10-21 to 2015-04-20). Appendix B lists the exact responses a server
gives for seven cases (name error, no data, opt-out referral, wildcards, DS at the apex).
Those signatures and proofs were published by the RFC authors, so they check this code
against data it did not produce.
"""

from __future__ import annotations

import re
import textwrap
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.zone

PATH = Path(__file__).parent / "fixtures" / "rfc5155.txt"
ORIGIN = dns.name.from_text("example.")
# Inside every signature's validity window in the RFC (20051021000000 to 20150420235959).
SIG_TIME = datetime(2010, 1, 1, tzinfo=timezone.utc)
SECTIONS = ("B.1.", "B.2.", "B.2.1.", "B.3.", "B.4.", "B.5.", "B.6.")

_PAGE_BREAK = re.compile(r"^(Laurie, et al\.|RFC 5155 )")


@lru_cache(maxsize=1)
def text() -> str:
    return PATH.read_text(encoding="ascii")


def _heading(title: str) -> int:
    """Offset of a heading line in the body (the table of contents has the same titles)."""
    return re.search(rf"^{re.escape(title)}\s*$", text(), flags=re.M).start()


def _appendices(last: str) -> str:
    return text()[_heading("Appendix A.  Example Zone"):_heading(last)]


def _lines() -> list[str]:
    return [line for line in text().splitlines() if not _PAGE_BREAK.match(line) and "\f" not in line]


def appendix_a_hashes() -> dict[str, str]:
    """The '; H(name) = hash' list at the top of Appendix A, as {absolute name: hash}."""
    found = re.findall(r";\s*H\(([^)]+)\)\s*(?:;\s*)?=\s*([0-9a-v]{32})", _appendices("Appendix B.  Example Responses"))
    return {name + ".": h for name, h in found}


def all_hash_comments() -> dict[str, str]:
    """Every 'H(name) = hash' written anywhere in Appendices A and B."""
    body = _appendices("Appendix C.  Special Considerations")
    return {name + ".": h for name, h in re.findall(r"H\(([^)]+)\)\s*(?:;\s*)?=\s*([0-9a-v]{32})", body)}


def nsec3_records() -> list[tuple[str, str, frozenset[str]]]:
    """Every NSEC3 record printed in Appendices A and B: (owner hash, next hash, types)."""
    body = _appendices("Appendix C.  Special Considerations")
    pattern = r"([0-9a-v]{32})\.example\.\s+NSEC3\s+1\s+1\s+12\s+aabbccdd\s+\(\s*([0-9a-v]{32})([^)]*)\)"
    out = []
    for owner, nxt, types in re.findall(pattern, body):
        types = re.sub(r"(Laurie, et al\..*|RFC 5155 .*)", "", types)
        out.append((owner, nxt, frozenset(types.split())))
    return out


@lru_cache(maxsize=1)
def zone() -> dns.zone.Zone:
    """The Appendix A zone, parsed as a zone file (records and their RFC signatures)."""
    lines = _lines()
    start = next(i for i, line in enumerate(lines) if line.startswith("   example. 3600  IN SOA"))
    end = next(i for i, line in enumerate(lines) if line.startswith("Appendix B."))
    return dns.zone.from_text(textwrap.dedent("\n".join(lines[start:end])), origin=ORIGIN, relativize=False)


def dnskeys():
    return zone().find_rrset(ORIGIN, dns.rdatatype.DNSKEY)


def _section(title: str) -> list[str]:
    lines = _lines()
    start = next(i for i, line in enumerate(lines) if line.startswith(title))
    end = next(i for i in range(start + 1, len(lines)) if re.match(r"^(B\.\d|Appendix C)", lines[i]))
    return lines[start:end]


def _part(sec: list[str], begin: str, stop: str) -> str:
    i = next(k for k, line in enumerate(sec) if line.strip().startswith(begin))
    j = next(k for k in range(i + 1, len(sec)) if sec[k].strip().startswith(stop))
    body = textwrap.dedent("\n".join(sec[i + 1:j]))
    # B.6 prints "RRSIG NSEC3 7 2 3600" without the "(" that its closing ")" needs.
    return re.sub(r"(RRSIG NSEC3 7 2 3600)[ \t]*$", r"\1 (", body, flags=re.M)


def response(title: str) -> tuple[dns.message.Message, dns.name.Name, int]:
    """An Appendix B response as a DNS message: (message, qname, qtype)."""
    sec = _section(title)
    rcode = int(re.search(r"RCODE=(\d)", "\n".join(sec)).group(1))
    qname, _cls, qtype = _part(sec, ";; Question", ";; Answer").split()
    msg = dns.message.make_response(dns.message.make_query(qname, qtype, want_dnssec=True))
    msg.set_rcode(rcode)
    for section, (begin, stop) in (("answer", (";; Answer", ";; Authority")),
                                   ("authority", (";; Authority", ";; Additional"))):
        body = _part(sec, begin, stop)
        if not re.search(r"^[^;\s]", body, flags=re.M):
            continue
        records = dns.zone.from_text("$TTL 3600\n" + body, origin=ORIGIN, relativize=False, check_origin=False)
        for name, node in records.nodes.items():
            for rds in node.rdatasets:
                rr = msg.find_rrset(getattr(msg, section), name, dns.rdataclass.IN, rds.rdtype, rds.covers,
                                    create=True)
                rr.update(rds)
    return msg, dns.name.from_text(qname), dns.rdatatype.from_text(qtype)
