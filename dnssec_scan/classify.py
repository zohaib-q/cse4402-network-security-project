"""Evidence -> one status + the full problem list.

See README.md "Statuses" and "Problems" for the definitions. Classify adds the
codes that compare servers ("Comparisons across servers, and informational codes").

Servers that weren't probed (IPv6 without v6 connectivity) are ignored here.
Statuses are decided by the *responsive* probed servers only; unresponsive
ones add ns_unreachable / lame_delegation.

Statuses, first match wins:
  unreachable              delegation not ok, or no probed server is responsive
  parent unsigned          the parent zone isn't secure from the root
                           (parent_secure is not True)
  unsigned                 no DS and no DNSKEY on any responsive server
  signed but not anchored  DNSKEY present but no DS; also a DS whose algorithms
                           this tool can't verify on any server (chain_valid is
                           None everywhere, unsupported_algorithm): validators
                           treat such zones as unsigned
  broken                   DS present and the chain fails on every responsive
                           server (or the DS RRset's own signature is invalid)
  inconsistent             servers disagree on the validation outcome or the
                           DNSKEY set (adds ns_inconsistent)
  secure                   everything validates on every responsive server
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Iterable

from .algorithms import algorithm_problems
from .constants import Delegation, Problem, ServerError, Status

if TYPE_CHECKING:
    from .algorithms import AlgorithmRegistry
    from .record import DomainRecord, ServerResult


def _name_set(names: Iterable[str]) -> frozenset[str]:
    return frozenset(n.lower().rstrip(".") for n in names)


def _server_problems(rec: "DomainRecord", probed: list["ServerResult"],
                     responsive: list["ServerResult"]) -> set[str]:
    """Problems classify derives by comparing servers."""
    out: set[str] = set()

    for s in probed:
        if s.responsive:
            continue
        if s.error == ServerError.LAME:
            out.add(Problem.LAME_DELEGATION)
        else:  # timeout, refused, servfail, network, badresponse, or unknown
            out.add(Problem.NS_UNREACHABLE)

    ns_sets = {_name_set(s.ns_set) for s in responsive if s.ns_set}
    if len(ns_sets) > 1:
        out.add(Problem.NS_RRSET_MISMATCH)
    if rec.parent_ns and ns_sets and any(ns != _name_set(rec.parent_ns) for ns in ns_sets):
        out.add(Problem.NS_PARENT_CHILD_MISMATCH)

    serials = {s.soa_serial for s in responsive if s.soa_serial is not None}
    if len(serials) > 1:
        out.add(Problem.SOA_SERIAL_MISMATCH)

    if any(s.tcp_ok is False for s in responsive):
        out.add(Problem.TCP_UNSUPPORTED)
    return out


def _status(rec: "DomainRecord", responsive: list["ServerResult"]) -> tuple[str, bool]:
    """Return (status, whether to add ns_inconsistent)."""
    if rec.delegation != Delegation.OK or not responsive:
        return Status.UNREACHABLE, False
    if rec.parent_secure is not True:
        return Status.PARENT_UNSIGNED, False

    has_ds = bool(rec.ds)
    any_dnskey = any(s.has_dnskey for s in responsive)
    if not has_ds:
        return (Status.SIGNED_NOT_ANCHORED if any_dnskey else Status.UNSIGNED), False

    # DS at the parent from here on.
    if rec.ds_rrsig_valid is False or Problem.DS_RRSIG_INVALID in rec.domain_problems:
        return Status.BROKEN, False

    outcomes = [s.chain_valid for s in responsive if s.chain_valid is not None]
    if not outcomes:
        # No server's chain could be evaluated: every DS/DNSKEY algorithm is
        # one we can't verify (unsupported_algorithm). Validators treat the
        # zone as unsigned, so it's never broken for that reason.
        return Status.SIGNED_NOT_ANCHORED, False
    if not any(outcomes):
        return Status.BROKEN, False
    if not all(outcomes):
        return Status.INCONSISTENT, True

    fingerprints = {s.dnskey_fingerprint for s in responsive}
    if len(fingerprints) > 1:
        return Status.INCONSISTENT, True
    return Status.SECURE, False


def classify(rec: "DomainRecord", reg: "AlgorithmRegistry") -> tuple[str, list[str]]:
    """Return (status, sorted list of all problems). Does not modify rec."""
    probed = [s for s in rec.servers if s.probed]
    responsive = [s for s in probed if s.responsive]

    problems: set[str] = set(rec.domain_problems)
    for s in probed:
        problems.update(s.problems)
    problems |= _server_problems(rec, probed, responsive)
    problems.update(algorithm_problems(rec, reg))

    status, ns_inconsistent = _status(rec, responsive)
    if ns_inconsistent:
        problems.add(Problem.NS_INCONSISTENT)
    return status, sorted(problems)
