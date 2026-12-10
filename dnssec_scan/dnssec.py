"""Chain-of-trust checks: DS -> DNSKEY, signatures on SOA/NS/A, validity windows.

Pure functions over dnspython messages and RRsets; no network I/O. The scanner
collects replies and calls evaluate_server() once per name-server IP.

Signature checks keep timing and cryptography apart: each RRSIG's crypto is
verified with the clock set inside its own validity window, and the window is
then compared with the scan time. That way an expired signature is reported as
rrsig_expired, not as a generic validation failure.
"""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import dns.dnssec
import dns.dnssecalgs
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .constants import CHAIN_BREAKING_PROBLEMS, Problem
from .record import DenialInfo, KeyInfo

T = dns.rdatatype
Name = dns.name.Name

# Asked at the apex of a zone that answers every name, so it still has to prove
# a denial: NULL (10) is obsolete and no zone publishes it.
NODATA_PROBE_TYPE = T.NULL
POLICY = dns.dnssec.allow_all_policy

# Current root KSKs (from IANA's root-anchors.xml), used when no file is available.
EMBEDDED_ROOT_ANCHORS = [
    ("2017-02-02T00:00:00+00:00", None, "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
    ("2024-07-18T00:00:00+00:00", None, "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
]


def _supported_algorithms() -> frozenset[int]:
    out = set()
    for alg in range(256):
        try:
            dns.dnssecalgs.get_algorithm_cls(alg)
            out.add(alg)
        except Exception:  # noqa: BLE001  (dnspython raises several types here)
            pass
    return frozenset(out)


SUPPORTED_ALGORITHMS = _supported_algorithms()
SUPPORTED_DIGESTS = frozenset({1, 2, 4})


def algorithm_supported(alg: int) -> bool:
    return alg in SUPPORTED_ALGORITHMS


def digest_supported(digest_type: int) -> bool:
    return digest_type in SUPPORTED_DIGESTS


# ---- trust anchors ------------------------------------------------------------------------


def load_trust_anchors(path: str | Path | None = None, now: datetime | None = None) -> list[dns.rdata.Rdata]:
    """Root DS records valid at `now`, from an IANA root-anchors.xml (or the embedded copy)."""
    now = now or datetime.now(timezone.utc)
    entries: list[tuple[str | None, str | None, str]] = []
    if path is not None and Path(path).is_file():
        root = ET.parse(path).getroot()
        for kd in root.iter("KeyDigest"):
            text = " ".join(kd.findtext(f, "").strip() for f in ("KeyTag", "Algorithm", "DigestType", "Digest"))
            entries.append((kd.get("validFrom"), kd.get("validUntil"), text))
    else:
        entries = list(EMBEDDED_ROOT_ANCHORS)
    out = []
    for valid_from, valid_until, text in entries:
        if valid_from and datetime.fromisoformat(valid_from) > now:
            continue
        if valid_until and datetime.fromisoformat(valid_until) <= now:
            continue
        out.append(dns.rdata.from_text(dns.rdataclass.IN, T.DS, text))
    return out


# ---- signatures -----------------------------------------------------------------------------


@dataclass
class SigCheck:
    """The outcome of checking one RRset's signatures."""

    valid: bool = False  # at least one RRSIG verifies and is within its window
    problems: list[str] = field(default_factory=list)  # set only when not valid
    unsupported: bool = False  # every RRSIG uses an algorithm this tool can't verify
    algorithms: set[int] = field(default_factory=set)
    earliest_expiration: datetime | None = None
    notes: list[str] = field(default_factory=list)


def _ts(value: int) -> datetime:
    return datetime.fromtimestamp(value, tz=timezone.utc)


def verify_rrset(
    rrset: dns.rrset.RRset,
    rrsigs: list[dns.rdata.Rdata] | dns.rrset.RRset | None,
    keys: dns.rrset.RRset | list[dns.rdata.Rdata] | None,
    signer: Name,
    now: datetime,
    what: str | None = None,
) -> SigCheck:
    """Check rrset's RRSIGs against keys (a DNSKEY RRset or list) for the zone `signer`.

    One RRSIG that verifies and is within its window is enough (RFC 4035 5.3).
    """
    what = what or f"{rrset.name} {T.to_text(rrset.rdtype)}"
    out = SigCheck()
    sigs = list(rrsigs or [])
    if not sigs:
        out.problems.append(Problem.RRSIG_MISSING)
        out.notes.append(f"{what}: no RRSIG")
        return out

    keyset = _as_rrset(signer, keys)
    now_ts = now.timestamp()
    supported_seen = False
    time_problems: set[str] = set()
    crypto_failed = False

    for sig in sigs:
        out.algorithms.add(int(sig.algorithm))
        exp = _ts(sig.expiration)
        if out.earliest_expiration is None or exp < out.earliest_expiration:
            out.earliest_expiration = exp
        if not algorithm_supported(sig.algorithm):
            out.notes.append(f"{what}: RRSIG algorithm {sig.algorithm} unsupported")
            continue

        crypto_ok = False
        if sig.signer != signer:
            out.notes.append(f"{what}: RRSIG signer {sig.signer} is not {signer}")
        elif keyset is None or not any(_key_matches(k, sig) for k in keyset):
            out.notes.append(f"{what}: no DNSKEY with tag {sig.key_tag} alg {sig.algorithm}")
        else:
            mid = (sig.inception + sig.expiration) / 2
            try:
                dns.dnssec.validate_rrsig(rrset, sig, {signer: keyset}, now=mid, policy=POLICY)
                crypto_ok = True
            except dns.dnssec.UnsupportedAlgorithm:
                out.notes.append(f"{what}: algorithm {sig.algorithm} unsupported by the crypto library")
                continue
            except (dns.dnssec.ValidationFailure, dns.exception.DNSException, ValueError) as exc:
                out.notes.append(f"{what}: RRSIG tag {sig.key_tag} does not verify ({exc})")
        supported_seen = True
        if not crypto_ok:
            crypto_failed = True

        in_window = True
        if sig.expiration < now_ts:
            in_window = False
            time_problems.add(Problem.RRSIG_EXPIRED)
            out.notes.append(f"{what}: RRSIG tag {sig.key_tag} expired {exp:%Y-%m-%d %H:%M}Z")
        elif sig.inception > now_ts:
            in_window = False
            time_problems.add(Problem.RRSIG_NOT_YET_VALID)
            out.notes.append(f"{what}: RRSIG tag {sig.key_tag} not valid until {_ts(sig.inception):%Y-%m-%d %H:%M}Z")
        if crypto_ok and in_window:
            out.valid = True

    if out.valid:
        out.notes = []
        return out
    if not supported_seen:
        out.unsupported = True
        return out
    if crypto_failed:
        out.problems.append(Problem.RRSIG_INVALID)
    out.problems.extend(sorted(time_problems))
    return out


def _key_matches(key: dns.rdata.Rdata, sig: dns.rdata.Rdata) -> bool:
    return key.algorithm == sig.algorithm and dns.dnssec.key_id(key) == sig.key_tag


def _as_rrset(owner: Name, keys) -> dns.rrset.RRset | None:
    if keys is None:
        return None
    if isinstance(keys, dns.rrset.RRset):
        return keys
    rr = dns.rrset.RRset(owner, dns.rdataclass.IN, T.DNSKEY)
    for k in keys:
        rr.add(k, 0)
    return rr


# ---- DS <-> DNSKEY ------------------------------------------------------------------------


def usable_ds(ds_rdatas) -> list[dns.rdata.Rdata]:
    """DS records with an algorithm and digest type this tool can check (RFC 4035 5.2)."""
    return [d for d in ds_rdatas if algorithm_supported(d.algorithm) and digest_supported(d.digest_type)]


def match_ds(owner: Name, ds_rdatas, dnskeys) -> list[dns.rdata.Rdata]:
    """DNSKEYs that some usable DS record matches."""
    matched = []
    for key in dnskeys or []:
        tag = dns.dnssec.key_id(key)
        for ds in usable_ds(ds_rdatas):
            if ds.key_tag != tag or ds.algorithm != key.algorithm:
                continue
            try:
                if dns.dnssec.make_ds(owner, key, ds.digest_type, policy=POLICY, validating=True) == ds:
                    matched.append(key)
                    break
            except (dns.dnssec.UnsupportedAlgorithm, dns.exception.DNSException, ValueError):
                continue
    return matched


@dataclass
class KeysCheck:
    """Is a zone's DNSKEY RRset trusted through its DS records?"""

    valid: bool | None = None  # None: no usable DS (unsigned, or only unsupported algorithms)
    problems: list[str] = field(default_factory=list)
    matched: list[dns.rdata.Rdata] = field(default_factory=list)
    sig: SigCheck | None = None
    notes: list[str] = field(default_factory=list)


def validate_dnskeys(owner: Name, ds_rdatas, dnskey_rrset: dns.rrset.RRset | None,
                     dnskey_sigs, now: datetime) -> KeysCheck:
    out = KeysCheck()
    ds_rdatas = list(ds_rdatas or [])
    if not ds_rdatas:
        return out
    if not usable_ds(ds_rdatas):
        out.problems.append(Problem.UNSUPPORTED_ALGORITHM)
        out.notes.append("no DS record uses a supported algorithm and digest")
        return out
    if not dnskey_rrset:
        out.valid = False
        out.problems.append(Problem.DNSKEY_MISSING)
        out.notes.append("DS at the parent but no DNSKEY RRset")
        return out
    out.matched = match_ds(owner, ds_rdatas, dnskey_rrset)
    if not out.matched:
        out.valid = False
        out.problems.append(Problem.DS_NO_MATCHING_KEY)
        tags = sorted({d.key_tag for d in ds_rdatas})
        keys = sorted({dns.dnssec.key_id(k) for k in dnskey_rrset})
        out.notes.append(f"DS tags {tags} match none of the DNSKEYs {keys}")
        return out
    sigs = list(dnskey_sigs or [])
    matched_tags = {(dns.dnssec.key_id(k), k.algorithm) for k in out.matched}
    by_ds_key = [s for s in sigs if (s.key_tag, s.algorithm) in matched_tags]
    if sigs and not by_ds_key:
        out.valid = False
        out.problems.append(Problem.DNSKEY_NOT_SIGNED_BY_DS_KEY)
        out.notes.append(f"DNSKEY RRset is signed only by tags {sorted({s.key_tag for s in sigs})}")
        out.sig = verify_rrset(dnskey_rrset, sigs, dnskey_rrset, owner, now, "DNSKEY")
        return out
    out.sig = verify_rrset(dnskey_rrset, by_ds_key, out.matched, owner, now, "DNSKEY")
    out.valid = out.sig.valid
    if not out.sig.valid:
        if out.sig.unsupported:
            out.valid = None
            out.problems.append(Problem.UNSUPPORTED_ALGORITHM)
        else:
            out.problems.extend(out.sig.problems)
        out.notes.extend(out.sig.notes)
    return out


def dnskey_fingerprint(rrset: dns.rrset.RRset | None) -> str | None:
    if not rrset:
        return None
    h = hashlib.sha256()
    for wire in sorted(rd.to_digestable() for rd in rrset):
        h.update(len(wire).to_bytes(2, "big") + wire)
    return h.hexdigest()[:16]


# ---- message helpers ----------------------------------------------------------------------


def find_rrset(msg: dns.message.Message | None, section: str, name: Name, rdtype: int,
               covers: int = T.NONE) -> dns.rrset.RRset | None:
    if msg is None:
        return None
    for rr in getattr(msg, section):
        if rr.name == name and rr.rdtype == rdtype and rr.covers == covers:
            return rr
    return None


def rrsigs_for(msg: dns.message.Message | None, section: str, name: Name, covered: int) -> list:
    rr = find_rrset(msg, section, name, T.RRSIG, covered)
    return list(rr) if rr is not None else []


# ---- per-server evaluation ----------------------------------------------------------------


@dataclass
class ServerResponses:
    """Replies from one name-server IP (None when the query failed or was skipped)."""

    dnskey: dns.message.Message | None = None
    soa: dns.message.Message | None = None
    ns: dns.message.Message | None = None
    a: dns.message.Message | None = None
    nx: dns.message.Message | None = None
    nx_qname: Name | None = None
    nodata: dns.message.Message | None = None  # apex NODATA_PROBE_TYPE, when nx proves nothing


@dataclass
class ServerEvaluation:
    has_dnskey: bool = False
    dnskey_fingerprint: str | None = None
    dnskey_algorithms: list[int] = field(default_factory=list)
    rrsig_algorithms: list[int] = field(default_factory=list)
    chain_valid: bool | None = None
    self_valid: bool | None = None
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    earliest_expiration: datetime | None = None
    denial: DenialInfo | None = None
    dnskeys: list[KeyInfo] = field(default_factory=list)


def evaluate_server(zone: Name, ds_rdatas, r: ServerResponses, now: datetime) -> ServerEvaluation:
    """Validate one server's answers for `zone` against the parent's DS set."""
    from . import denial  # denial.py uses this module's helpers
    from .algorithms import dnskey_infos

    ev = ServerEvaluation()
    dnskey_rrset = find_rrset(r.dnskey, "answer", zone, T.DNSKEY)
    ev.has_dnskey = bool(dnskey_rrset)
    ev.dnskey_fingerprint = dnskey_fingerprint(dnskey_rrset)
    ev.dnskeys = dnskey_infos(dnskey_rrset)
    if dnskey_rrset:
        ev.dnskey_algorithms = sorted({int(k.algorithm) for k in dnskey_rrset})
    has_ds = bool(ds_rdatas)
    if not has_ds and not ev.has_dnskey:
        return ev  # unsigned: nothing to validate

    problems: set[str] = set()
    sig_algs: set[int] = set()

    def absorb(check: SigCheck | None) -> None:
        if check is None:
            return
        sig_algs.update(check.algorithms)
        if check.earliest_expiration and (ev.earliest_expiration is None
                                          or check.earliest_expiration < ev.earliest_expiration):
            ev.earliest_expiration = check.earliest_expiration
        if not check.valid and not check.unsupported:
            problems.update(check.problems)
            ev.notes.extend(check.notes)

    dnskey_sigs = rrsigs_for(r.dnskey, "answer", zone, T.DNSKEY)
    if has_ds:
        keys_check = validate_dnskeys(zone, ds_rdatas, dnskey_rrset, dnskey_sigs, now)
        if keys_check.valid is None and Problem.UNSUPPORTED_ALGORITHM in keys_check.problems:
            ev.problems = [Problem.UNSUPPORTED_ALGORITHM]
            ev.notes = keys_check.notes
            ev.rrsig_algorithms = sorted({int(s.algorithm) for s in dnskey_sigs})
            return ev
        problems.update(keys_check.problems)
        ev.notes.extend(keys_check.notes)
        if keys_check.sig:
            sig_algs.update(keys_check.sig.algorithms)
            ev.earliest_expiration = keys_check.sig.earliest_expiration
        if not dnskey_rrset:
            ev.problems = sorted(problems)
            ev.chain_valid = False
            return ev
    else:
        # No DS: does the zone validate against its own keys (an unanchored "island")?
        self_check = verify_rrset(dnskey_rrset, dnskey_sigs, dnskey_rrset, zone, now, "DNSKEY")
        absorb(self_check)

    # Data signed with the zone's full key set.
    for msg, rdtype in ((r.soa, T.SOA), (r.ns, T.NS)):
        rrset = find_rrset(msg, "answer", zone, rdtype)
        if rrset is None:
            continue
        absorb(verify_rrset(rrset, rrsigs_for(msg, "answer", zone, rdtype), dnskey_rrset, zone, now))

    if r.a is not None:
        a_rrset = find_rrset(r.a, "answer", zone, T.A)
        if a_rrset is not None:
            absorb(verify_rrset(a_rrset, rrsigs_for(r.a, "answer", zone, T.A), dnskey_rrset, zone, now))
        elif r.a.rcode() == 0:
            nodata = denial.check_nodata(r.a, zone, T.A, zone, dnskey_rrset, now)
            _absorb_denial(ev, nodata, problems, sig_algs)

    if r.nx is not None and r.nx_qname is not None:
        nx = denial.check_nonexistent(r.nx, r.nx_qname, zone, dnskey_rrset, now)
        _absorb_denial(ev, nx, problems, sig_algs)
        ev.denial = nx.info

    nd = r.nodata
    if ev.denial is None and nd is not None and nd.rcode() == dns.rcode.NOERROR and not nd.answer:
        nodata = denial.check_nodata(nd, zone, NODATA_PROBE_TYPE, zone, dnskey_rrset, now)
        _absorb_denial(ev, nodata, problems, sig_algs)
        ev.denial = nodata.info

    ev.rrsig_algorithms = sorted(sig_algs)
    ev.problems = sorted(problems)
    broken = any(p in CHAIN_BREAKING_PROBLEMS for p in problems)
    if has_ds:
        ev.chain_valid = not broken
    else:
        ev.self_valid = not broken
    return ev


def _absorb_denial(ev: ServerEvaluation, result, problems: set[str], sig_algs: set[int]) -> None:
    problems.update(result.problems)
    ev.notes.extend(result.notes)
    sig_algs.update(result.algorithms)
    if result.earliest_expiration and (ev.earliest_expiration is None
                                       or result.earliest_expiration < ev.earliest_expiration):
        ev.earliest_expiration = result.earliest_expiration
