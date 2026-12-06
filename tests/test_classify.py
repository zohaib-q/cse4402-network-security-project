import copy

import pytest
from conftest import make_denial, make_domain_record, make_ds, make_server_result

from dnssec_scan.algorithms import AlgorithmRegistry
from dnssec_scan.classify import classify
from dnssec_scan.constants import STATUS_ORDER, Delegation, Problem, ServerError, Status


@pytest.fixture(scope="module")
def reg():
    return AlgorithmRegistry()  # embedded table


def unsigned_server(**kw):
    fields = dict(has_dnskey=False, dnskey_fingerprint=None, chain_valid=None,
                  rrsig_algorithms=[], dnskey_algorithms=[], denial=None,
                  earliest_expiration=None)
    return make_server_result(**{**fields, **kw})


def ns2(**kw):
    return make_server_result(ns_name="ns2.example.com", ip="198.51.100.53", **kw)


def run(reg, **kw):
    return classify(make_domain_record(**kw), reg)


# --- statuses ------------------------------------------------------------------

def test_secure(reg):
    assert run(reg) == (Status.SECURE, [])


@pytest.mark.parametrize("delegation", [Delegation.NXDOMAIN, Delegation.NO_ZONE_CUT,
                                        Delegation.NO_NS, Delegation.ERROR])
def test_unreachable_delegation(reg, delegation):
    status, _ = run(reg, delegation=delegation, servers=[], domain_problems=[])
    assert status == Status.UNREACHABLE


def test_nxdomain_keeps_domain_problem(reg):
    assert run(reg, delegation=Delegation.NXDOMAIN, servers=[],
               domain_problems=[Problem.NXDOMAIN]) == (Status.UNREACHABLE, [Problem.NXDOMAIN])


def test_unreachable_no_responsive_server(reg):
    servers = [make_server_result(responsive=False, error=ServerError.TIMEOUT),
               ns2(responsive=False, error=ServerError.LAME)]
    assert run(reg, servers=servers) == (
        Status.UNREACHABLE, [Problem.LAME_DELEGATION, Problem.NS_UNREACHABLE])


def test_unreachable_only_unprobed_v6(reg):
    servers = [make_server_result(ip="2001:db8::53", ip_version=6, probed=False, responsive=False)]
    assert run(reg, servers=servers) == (Status.UNREACHABLE, [])


@pytest.mark.parametrize("parent_secure", [False, None])
def test_parent_unsigned(reg, parent_secure):
    status, _ = run(reg, parent_secure=parent_secure)
    assert status == Status.PARENT_UNSIGNED


def test_parent_chain_invalid(reg):
    assert run(reg, parent_secure=False, domain_problems=[Problem.PARENT_CHAIN_INVALID]) == (
        Status.PARENT_UNSIGNED, [Problem.PARENT_CHAIN_INVALID])


def test_unsigned(reg):
    servers = [unsigned_server(), unsigned_server(ns_name="ns2.example.com", ip="198.51.100.53")]
    assert run(reg, ds=[], ds_rrsig_valid=None, servers=servers) == (Status.UNSIGNED, [])


def test_signed_but_not_anchored(reg):
    servers = [make_server_result(chain_valid=None, self_valid=True), ns2(chain_valid=None)]
    assert run(reg, ds=[], ds_rrsig_valid=None, servers=servers)[0] == Status.SIGNED_NOT_ANCHORED


def test_not_anchored_even_if_dnskey_on_one_server_only(reg):
    servers = [make_server_result(chain_valid=None), unsigned_server(ns_name="ns2.example.com")]
    assert run(reg, ds=[], servers=servers)[0] == Status.SIGNED_NOT_ANCHORED


def test_broken_everywhere(reg):
    bad = [Problem.RRSIG_EXPIRED]
    servers = [make_server_result(chain_valid=False, problems=bad), ns2(chain_valid=False, problems=bad)]
    assert run(reg, servers=servers) == (Status.BROKEN, [Problem.RRSIG_EXPIRED])


def test_broken_ds_without_dnskey(reg):
    servers = [unsigned_server(chain_valid=False, problems=[Problem.DNSKEY_MISSING])]
    assert run(reg, servers=servers) == (Status.BROKEN, [Problem.DNSKEY_MISSING])


def test_broken_ds_rrsig_invalid(reg):
    assert run(reg, ds_rrsig_valid=False, domain_problems=[Problem.DS_RRSIG_INVALID]) == (
        Status.BROKEN, [Problem.DS_RRSIG_INVALID])


def test_unsupported_algorithm_is_not_broken(reg):
    s = dict(chain_valid=None, problems=[Problem.UNSUPPORTED_ALGORITHM],
             rrsig_algorithms=[12], dnskey_algorithms=[12])
    rec = dict(ds=[make_ds(algorithm=12, digest_type=3)],
               servers=[make_server_result(**s), ns2(**s)])
    assert run(reg, **rec) == (Status.SIGNED_NOT_ANCHORED, [
        Problem.DEPRECATED_ALGORITHM, Problem.DEPRECATED_DIGEST, Problem.UNSUPPORTED_ALGORITHM])


def test_inconsistent_validation(reg):
    servers = [make_server_result(), ns2(chain_valid=False, problems=[Problem.RRSIG_INVALID])]
    assert run(reg, servers=servers) == (
        Status.INCONSISTENT, [Problem.NS_INCONSISTENT, Problem.RRSIG_INVALID])


def test_inconsistent_dnskey_missing_on_one_server(reg):
    servers = [make_server_result(),
               unsigned_server(ns_name="ns2.example.com", chain_valid=False,
                               problems=[Problem.DNSKEY_MISSING])]
    assert run(reg, servers=servers)[0] == Status.INCONSISTENT


def test_inconsistent_dnskey_sets(reg):
    servers = [make_server_result(), ns2(dnskey_fingerprint="fp-b")]
    assert run(reg, servers=servers) == (Status.INCONSISTENT, [Problem.NS_INCONSISTENT])


def test_precedence_matches_constants():
    assert STATUS_ORDER == (Status.UNREACHABLE, Status.PARENT_UNSIGNED, Status.UNSIGNED,
                            Status.SIGNED_NOT_ANCHORED, Status.BROKEN, Status.INCONSISTENT,
                            Status.SECURE)


# --- cross-server problems (status unchanged) ------------------------------------

def test_unresponsive_server_among_responsive(reg):
    servers = [make_server_result(), ns2(responsive=False, error=ServerError.TIMEOUT,
                                         dnskey_fingerprint=None, chain_valid=None)]
    assert run(reg, servers=servers) == (Status.SECURE, [Problem.NS_UNREACHABLE])


def test_lame_server_among_responsive(reg):
    servers = [make_server_result(), ns2(responsive=False, error=ServerError.LAME)]
    assert run(reg, servers=servers) == (Status.SECURE, [Problem.LAME_DELEGATION])


def test_unprobed_v6_not_counted(reg):
    servers = [make_server_result(),
               make_server_result(ip="2001:db8::53", ip_version=6, probed=False,
                                  responsive=False, chain_valid=None,
                                  problems=[Problem.RRSIG_INVALID])]
    assert run(reg, servers=servers) == (Status.SECURE, [])


def test_soa_serial_mismatch_only_a_problem(reg):
    servers = [make_server_result(), ns2(soa_serial=2026120702)]
    assert run(reg, servers=servers) == (Status.SECURE, [Problem.SOA_SERIAL_MISMATCH])


def test_ns_rrset_mismatch_only_a_problem(reg):
    servers = [make_server_result(), ns2(ns_set=["ns1.example.com", "ns3.example.com"])]
    assert run(reg, servers=servers) == (
        Status.SECURE, [Problem.NS_PARENT_CHILD_MISMATCH, Problem.NS_RRSET_MISMATCH])


def test_ns_parent_child_mismatch(reg):
    rec = dict(parent_ns=["ns1.example.com", "ns2.example.com", "ns3.example.com"])
    assert run(reg, **rec) == (Status.SECURE, [Problem.NS_PARENT_CHILD_MISMATCH])


def test_ns_names_compared_case_and_dot_insensitive(reg):
    servers = [make_server_result(ns_set=["NS1.example.com.", "ns2.EXAMPLE.com"]), ns2()]
    assert run(reg, servers=servers) == (Status.SECURE, [])


def test_tcp_unsupported(reg):
    servers = [make_server_result(), ns2(tcp_ok=False)]
    assert run(reg, servers=servers) == (Status.SECURE, [Problem.TCP_UNSUPPORTED])
    # untested (None) is not a failure
    assert run(reg, servers=[make_server_result(tcp_ok=None), ns2()]) == (Status.SECURE, [])


def test_algorithm_problems_included_status_unchanged(reg):
    s = dict(rrsig_algorithms=[8], dnskey_algorithms=[8, 5],
             denial=make_denial("NSEC3", iterations=10, salt_length=8))
    rec = dict(ds=[make_ds(algorithm=8, digest_type=1)], servers=[make_server_result(**s), ns2(**s)])
    assert run(reg, **rec) == (Status.SECURE, [
        Problem.DEPRECATED_ALGORITHM, Problem.DEPRECATED_DIGEST,
        Problem.NSEC3_PARAMS_NOT_RECOMMENDED])


def test_problems_sorted_unique_and_rec_unchanged(reg):
    rec = make_domain_record(
        domain_problems=[Problem.DS_RRSIG_INVALID],
        ds_rrsig_valid=False,
        servers=[make_server_result(chain_valid=False, problems=[Problem.RRSIG_MISSING, Problem.DENIAL_MISSING]),
                 ns2(chain_valid=False, problems=[Problem.RRSIG_MISSING])],
    )
    before = copy.deepcopy(rec)
    status, problems = classify(rec, reg)
    assert status == Status.BROKEN
    assert problems == sorted({Problem.DS_RRSIG_INVALID, Problem.RRSIG_MISSING, Problem.DENIAL_MISSING})
    assert rec == before
