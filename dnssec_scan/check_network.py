"""Pre-flight network test before a real run.

Detects DNS interception, tests UDP and TCP port 53 to real authoritative servers,
and tests IPv6. Run: python -m dnssec_scan.check_network

    python -m dnssec_scan.check_network                 # human-readable table
    python -m dnssec_scan.check_network --require-ipv6  # on EC2: no IPv6 is a FAIL
    python -m dnssec_scan.check_network --json

Checks (exit code 1 if any FAILs):
  blackhole      a DNS query to 192.0.2.1 (TEST-NET-1, routes nowhere) must time
                 out; any answer means a middlebox intercepts port 53
  root_udp/tcp   root servers must answer "com. NS" with a non-authoritative
                 referral; NXDOMAIN or an authoritative answer = interception
  tld_udp/tcp    a .com server must refer "google.com." the same way
  root_dnskey    the root DNSKEY RRset (over TCP) is self-signed and contains a
                 KSK matching the IANA trust anchor (data/root-anchors.xml, or
                 the embedded 20326/38696 digests)
  udp_large      a ~1.2 KB UDP answer (root DNSKEY, EDNS 1232) gets through
  ipv6_udp/tcp   the same root referral over IPv6 (WARN, or FAIL with --require-ipv6)
  resolver       the system recursive resolver resolves a.root-servers.net
  nofile         the open-files limit is high enough (ulimit -n 65535)
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import warnings
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

warnings.filterwarnings("ignore", message="DSA is deprecated")  # noise from dnspython's imports

import dns.dnssec  # noqa: E402
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

PASS, WARN, FAIL = "PASS", "WARN", "FAIL"

BLACKHOLE_IP = "192.0.2.1"
ROOTS_V4 = {"a.root-servers.net": "198.41.0.4", "k.root-servers.net": "193.0.14.129"}
ROOTS_V6 = {"a.root-servers.net": "2001:503:ba3e::2:30", "k.root-servers.net": "2001:7fd::1"}
GTLD_V4 = {"a.gtld-servers.net": "192.5.6.30"}
ROOT_V4_EXPECTED = "198.41.0.4"  # a.root-servers.net, for the resolver check

# IANA root KSK SHA-256 digests (fallback when data/root-anchors.xml is missing).
EMBEDDED_ANCHORS = {
    20326: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    38696: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
}
MIN_NOFILE = 65535


@dataclass
class Check:
    name: str
    result: str  # PASS | WARN | FAIL
    detail: str


# --- transport (monkeypatched in tests) ----------------------------------------

def _udp(msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
    return dns.query.udp(msg, ip, timeout=timeout)


def _tcp(msg: dns.message.Message, ip: str, timeout: float) -> dns.message.Message:
    return dns.query.tcp(msg, ip, timeout=timeout)


def _resolve_a(name: str, timeout: float) -> list[str]:
    ans = dns.resolver.resolve(name, "A", lifetime=timeout)
    return [r.address for r in ans]


def _query(qname: str, rdtype: str) -> dns.message.Message:
    msg = dns.message.make_query(qname, rdtype, want_dnssec=True, use_edns=0, payload=1232)
    msg.flags &= ~dns.flags.RD  # iterative, like the scanner
    return msg


Sender = Callable[[dns.message.Message, str, float], dns.message.Message]


def _ask(send: Sender, qname: str, rdtype: str, ip: str, timeout: float
         ) -> tuple[dns.message.Message | None, str | None]:
    try:
        return send(_query(qname, rdtype), ip, timeout), None
    except dns.exception.Timeout:
        return None, "timeout"
    except (OSError, EOFError, dns.exception.DNSException) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _referral_problem(resp: dns.message.Message, zone: str) -> str | None:
    """None if resp is a proper non-authoritative referral to ``zone``."""
    rcode = dns.rcode.to_text(resp.rcode())
    if resp.rcode() != dns.rcode.NOERROR:
        return f"rcode {rcode} (interception?)"
    if resp.flags & dns.flags.AA:
        return "authoritative answer where a referral was expected (interception?)"
    if resp.answer:
        return "answer section where a referral was expected (interception?)"
    zname = dns.name.from_text(zone)
    if not any(rr.rdtype == dns.rdatatype.NS and rr.name == zname for rr in resp.authority):
        return f"no NS for {zone} in the authority section"
    return None


# --- checks -----------------------------------------------------------------------

def check_blackhole(timeout: float) -> list[Check]:
    out = []
    for proto, send in (("udp", _udp), ("tcp", _tcp)):
        resp, err = _ask(send, "com.", "NS", BLACKHOLE_IP, timeout)
        if resp is not None:
            out.append(Check(f"blackhole_{proto}", FAIL,
                             f"{BLACKHOLE_IP} answered over {proto.upper()}: DNS is intercepted"))
        else:
            out.append(Check(f"blackhole_{proto}", PASS, f"no answer from {BLACKHOLE_IP} ({err})"))
    return out


def check_referrals(label: str, servers: dict[str, str], qname: str, zone: str,
                    timeout: float, missing: str = FAIL) -> list[Check]:
    """Each protocol passes if every server that answers gives a proper referral
    and at least one answers. ``missing`` is the result when none answers."""
    out = []
    for proto, send in (("udp", _udp), ("tcp", _tcp)):
        oks, bad, errors = [], [], []
        for host, ip in servers.items():
            resp, err = _ask(send, qname, "NS", ip, timeout)
            if resp is None:
                errors.append(f"{host} {ip}: {err}")
            elif (problem := _referral_problem(resp, zone)) is not None:
                bad.append(f"{host} {ip}: {problem}")
            else:
                oks.append(host)
        name = f"{label}_{proto}"
        if bad:
            out.append(Check(name, FAIL, "; ".join(bad)))
        elif not oks:
            out.append(Check(name, missing, "no server answered: " + "; ".join(errors)))
        else:
            detail = f"referral to {zone} from {', '.join(oks)}"
            if errors:
                detail += f" (unanswered: {'; '.join(errors)})"
            out.append(Check(name, PASS, detail))
    return out


def load_anchors(path: Path | None) -> dict[int, str]:
    """Root KSK digests (SHA-256 only) from root-anchors.xml, else embedded."""
    if path is not None and path.is_file():
        try:
            root = ET.parse(path).getroot()
            anchors = {
                int(kd.findtext("KeyTag") or -1): (kd.findtext("Digest") or "").strip().upper()
                for kd in root.findall("KeyDigest")
                if (kd.findtext("DigestType") or "").strip() == "2"
            }
            if anchors:
                return anchors
        except (ET.ParseError, ValueError):
            pass
    return dict(EMBEDDED_ANCHORS)


def check_root_dnskey(timeout: float, anchors: dict[int, str]) -> Check:
    ip = next(iter(ROOTS_V4.values()))
    resp, err = _ask(_tcp, ".", "DNSKEY", ip, timeout)
    if resp is None:
        return Check("root_dnskey", FAIL, f"no DNSKEY answer over TCP from {ip}: {err}")
    root = dns.name.root
    try:
        keys = resp.find_rrset(resp.answer, root, dns.rdataclass.IN, dns.rdatatype.DNSKEY)
        sigs = resp.find_rrset(resp.answer, root, dns.rdataclass.IN, dns.rdatatype.RRSIG,
                               dns.rdatatype.DNSKEY)
    except KeyError:
        return Check("root_dnskey", FAIL, "DNSKEY or its RRSIG missing (DO bit stripped?)")
    matched = []
    for key in keys:
        tag = dns.dnssec.key_id(key)
        if tag in anchors:
            ds = dns.dnssec.make_ds(root, key, "SHA256", policy=dns.dnssec.allow_all_policy)
            if ds.digest.hex().upper() == anchors[tag]:
                matched.append(tag)
    if not matched:
        return Check("root_dnskey", FAIL, "no root KSK matches the trust anchor (tampering?)")
    try:
        dns.dnssec.validate(keys, sigs, {root: keys}, policy=dns.dnssec.allow_all_policy)
    except dns.dnssec.ValidationFailure as exc:
        return Check("root_dnskey", FAIL, f"root DNSKEY RRSIG does not validate: {exc} "
                                          "(is the clock right?)")
    return Check("root_dnskey", PASS, f"self-signed, KSK {sorted(matched)} matches the anchor")


def check_udp_large(timeout: float) -> Check:
    ip = next(iter(ROOTS_V4.values()))
    resp, err = _ask(_udp, ".", "DNSKEY", ip, timeout)
    if resp is None:
        return Check("udp_large", WARN, f"large UDP answer lost ({err}); fragments blocked? "
                                        "The scanner will fall back to TCP more often")
    if resp.flags & dns.flags.TC:
        return Check("udp_large", PASS, "answer truncated (TC), TCP fallback needed")
    return Check("udp_large", PASS, f"{len(resp.to_wire())}-byte answer received over UDP")


def check_resolver(timeout: float) -> Check:
    try:
        addrs = _resolve_a("a.root-servers.net", timeout)
    except Exception as exc:  # any resolver failure is reported, not raised
        return Check("resolver", FAIL, f"system resolver failed: {type(exc).__name__}: {exc}")
    if ROOT_V4_EXPECTED not in addrs:
        return Check("resolver", FAIL, f"a.root-servers.net -> {addrs}, expected "
                                       f"{ROOT_V4_EXPECTED} (resolver rewrites answers?)")
    return Check("resolver", PASS, f"a.root-servers.net -> {ROOT_V4_EXPECTED}")


def check_nofile() -> Check:
    soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == resource.RLIM_INFINITY or soft >= MIN_NOFILE:
        return Check("nofile", PASS, f"open-files limit {soft}")
    return Check("nofile", WARN, f"open-files limit {soft} < {MIN_NOFILE}; run `ulimit -n {MIN_NOFILE}`")


def ipv6_available(timeout: float = 3.0) -> bool:
    """True if a root server answers over IPv6 (UDP). For the scanner to decide
    whether to probe IPv6 name servers."""
    for ip in ROOTS_V6.values():
        resp, _ = _ask(_udp, "com.", "NS", ip, timeout)
        if resp is not None and _referral_problem(resp, "com.") is None:
            return True
    return False


def run_checks(timeout: float = 3.0, require_ipv6: bool = False,
               anchors_path: Path | None = Path("data/root-anchors.xml")) -> list[Check]:
    checks: list[Check] = []
    checks += check_blackhole(min(timeout, 2.0))
    checks += check_referrals("root", ROOTS_V4, "com.", "com.", timeout)
    checks += check_referrals("tld", GTLD_V4, "google.com.", "google.com.", timeout)
    checks.append(check_root_dnskey(timeout, load_anchors(anchors_path)))
    checks.append(check_udp_large(timeout))
    checks += check_referrals("ipv6", ROOTS_V6, "com.", "com.", timeout,
                              missing=FAIL if require_ipv6 else WARN)
    checks.append(check_resolver(timeout))
    checks.append(check_nofile())
    return checks


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m dnssec_scan.check_network",
                                description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--require-ipv6", action="store_true", help="treat missing IPv6 as a failure")
    p.add_argument("--anchors", type=Path, default=Path("data/root-anchors.xml"))
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    checks = run_checks(args.timeout, args.require_ipv6, args.anchors)
    failed = any(c.result == FAIL for c in checks)
    if args.json:
        print(json.dumps({"ok": not failed, "checks": [asdict(c) for c in checks]}, indent=2))
    else:
        for c in checks:
            print(f"{c.result:4}  {c.name:<12} {c.detail}")
        print("\nOK to scan." if not failed else "\nNOT OK: fix the FAIL lines before scanning.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
