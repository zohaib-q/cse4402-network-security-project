"""Shared contract tests: statuses and problem codes match CLAUDE.md and the PDF."""

from __future__ import annotations

import re
from pathlib import Path

from dnssec_scan.constants import (
    ALL_DELEGATION_OUTCOMES,
    ALL_PROBLEMS,
    ALL_SERVER_ERRORS,
    CHAIN_BREAKING_PROBLEMS,
    STATUS_ORDER,
    Status,
)

CLAUDE_MD = Path(__file__).resolve().parent.parent / "CLAUDE.md"


def test_status_wording_and_precedence():
    assert STATUS_ORDER == (
        "unreachable",
        "parent unsigned",
        "unsigned",
        "signed but not anchored",
        "broken",
        "inconsistent",
        "secure",
    )
    assert Status.SIGNED_NOT_ANCHORED == "signed but not anchored"


def test_every_problem_code_listed_in_claude_md_exists():
    text = CLAUDE_MD.read_text()
    line = next(l for l in text.splitlines() if l.startswith("Problem codes (semicolon-separated):"))
    listed = set(re.findall(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b|\bnxdomain\b", line.split(":", 1)[1]))
    listed.discard("snake_case")
    missing = listed - ALL_PROBLEMS
    assert not missing, f"in CLAUDE.md but not in constants.py: {sorted(missing)}"
    extra = ALL_PROBLEMS - listed
    assert not extra, f"in constants.py but not in CLAUDE.md's list: {sorted(extra)}"


def test_problem_codes_are_snake_case_and_unique():
    for code in ALL_PROBLEMS:
        assert re.fullmatch(r"[a-z0-9]+(_[a-z0-9]+)*", code), code


def test_chain_breaking_problems_are_known_problems():
    assert CHAIN_BREAKING_PROBLEMS <= ALL_PROBLEMS
    # Informational codes must never break the chain on their own.
    for informational in (
        "deprecated_algorithm",
        "deprecated_digest",
        "nsec3_params_not_recommended",
        "soa_serial_mismatch",
        "ns_rrset_mismatch",
        "tcp_unsupported",
        "unsupported_algorithm",
    ):
        assert informational not in CHAIN_BREAKING_PROBLEMS


def test_server_errors_and_delegation_outcomes():
    assert ALL_SERVER_ERRORS == {"timeout", "refused", "servfail", "lame", "network", "badresponse"}
    assert ALL_DELEGATION_OUTCOMES == {"ok", "nxdomain", "no_zone_cut", "no_ns", "error"}
