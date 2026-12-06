"""Shared constants: statuses, problem codes, server error codes, delegation outcomes.

SHARED FILE: change it only in a small PR that both Zohaib and Krish approve,
and update CLAUDE.md in the same PR.
"""

from __future__ import annotations


class Status:
    """The one status each domain gets (PDF wording, plus UNREACHABLE)."""

    UNREACHABLE = "unreachable"
    PARENT_UNSIGNED = "parent unsigned"
    UNSIGNED = "unsigned"
    SIGNED_NOT_ANCHORED = "signed but not anchored"
    BROKEN = "broken"
    INCONSISTENT = "inconsistent"
    SECURE = "secure"


# Precedence order: classify() returns the first status whose condition holds.
STATUS_ORDER: tuple[str, ...] = (
    Status.UNREACHABLE,
    Status.PARENT_UNSIGNED,
    Status.UNSIGNED,
    Status.SIGNED_NOT_ANCHORED,
    Status.BROKEN,
    Status.INCONSISTENT,
    Status.SECURE,
)


class Problem:
    """Problem codes. See CLAUDE.md, "Who emits which problem code"."""

    # Per server (ServerResult.problems), from dnssec.py / denial.py
    RRSIG_EXPIRED = "rrsig_expired"
    RRSIG_NOT_YET_VALID = "rrsig_not_yet_valid"
    RRSIG_INVALID = "rrsig_invalid"
    RRSIG_MISSING = "rrsig_missing"
    DS_NO_MATCHING_KEY = "ds_no_matching_key"
    DNSKEY_MISSING = "dnskey_missing"
    DNSKEY_NOT_SIGNED_BY_DS_KEY = "dnskey_not_signed_by_ds_key"
    DENIAL_MISSING = "denial_missing"
    DENIAL_INVALID = "denial_invalid"
    # Every DS/DNSKEY algorithm in use is one this tool can't verify (e.g. GOST).
    # Validators treat such zones as unsigned, so this never counts as broken.
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"

    # Per domain (DomainRecord.domain_problems), from delegation.py / dnssec.py
    NXDOMAIN = "nxdomain"
    NO_ZONE_CUT = "no_zone_cut"
    DS_RRSIG_INVALID = "ds_rrsig_invalid"
    # The parent zone's own chain from the root fails (rare; e.g. a broken TLD).
    PARENT_CHAIN_INVALID = "parent_chain_invalid"

    # Across servers, from classify.py
    NS_UNREACHABLE = "ns_unreachable"
    LAME_DELEGATION = "lame_delegation"
    NS_INCONSISTENT = "ns_inconsistent"
    NS_RRSET_MISMATCH = "ns_rrset_mismatch"
    SOA_SERIAL_MISMATCH = "soa_serial_mismatch"
    NS_PARENT_CHILD_MISMATCH = "ns_parent_child_mismatch"
    TCP_UNSUPPORTED = "tcp_unsupported"
    # From algorithms.algorithm_problems() (called by classify.py)
    DEPRECATED_ALGORITHM = "deprecated_algorithm"
    DEPRECATED_DIGEST = "deprecated_digest"
    NSEC3_PARAMS_NOT_RECOMMENDED = "nsec3_params_not_recommended"


ALL_PROBLEMS: frozenset[str] = frozenset(
    value for name, value in vars(Problem).items() if name.isupper()
)

# Problems that mean a server's chain of trust failed (chain_valid=False).
# The others are informational: they never change the status on their own.
CHAIN_BREAKING_PROBLEMS: frozenset[str] = frozenset(
    {
        Problem.RRSIG_EXPIRED,
        Problem.RRSIG_NOT_YET_VALID,
        Problem.RRSIG_INVALID,
        Problem.RRSIG_MISSING,
        Problem.DS_NO_MATCHING_KEY,
        Problem.DNSKEY_MISSING,
        Problem.DNSKEY_NOT_SIGNED_BY_DS_KEY,
        Problem.DENIAL_MISSING,
        Problem.DENIAL_INVALID,
    }
)


class ServerError:
    """Values for ServerResult.error (None means the server answered normally)."""

    TIMEOUT = "timeout"
    REFUSED = "refused"
    SERVFAIL = "servfail"
    LAME = "lame"  # answered, but not authoritatively for the zone
    NETWORK = "network"  # e.g. connection refused, unreachable network
    BADRESPONSE = "badresponse"  # malformed or mismatched reply


ALL_SERVER_ERRORS: frozenset[str] = frozenset(
    value for name, value in vars(ServerError).items() if name.isupper()
)


class Delegation:
    """Values for DomainRecord.delegation."""

    OK = "ok"
    NXDOMAIN = "nxdomain"  # the parent says the name doesn't exist
    NO_ZONE_CUT = "no_zone_cut"  # the name lives inside the parent's zone
    NO_NS = "no_ns"  # delegated, but no usable NS names/addresses
    ERROR = "error"  # no parent server answered


ALL_DELEGATION_OUTCOMES: frozenset[str] = frozenset(
    value for name, value in vars(Delegation).items() if name.isupper()
)

# TTL keys in DomainRecord.ttls
TTL_KEYS: tuple[str, ...] = ("NS", "DNSKEY", "DS")

# TCP column values
TCP_YES, TCP_NO, TCP_PARTIAL = "yes", "no", "partial"
