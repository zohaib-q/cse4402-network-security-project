# DNSSEC Measurement Tool — Project Handoff

Authors: Zohaib Quraishi, Krish Sawant. The full spec is `Project-Revised.pdf` in the repo root.
This file records every decision made while planning, so work can start without re-asking.

## Goal

A Python library and CLI that measures DNSSEC deployment across the Tranco top-1M:
how many domains are signed, how many are signed correctly, what mistakes signed domains make,
and how deployment and errors differ across DNS hosting networks (ASN / AS organization).

This is a passion project, not a graded submission. The deliverables are the code, the full-1M results CSV, and the analysis tables and charts.

**Scope: the full 1M domains (not a sample). Everything (build, test, full scan, analysis) must be done within one week, by Wed Dec 9, 2026.**

## Who owns what (read this first)

Zohaib and Krish each build half, in parallel, and each works with their own Claude Code session.

**Find out whose session this is before editing anything:** `git config user.name` = `zohaib-q` means Zohaib. For any other name, ask the user once.
Then:

- Create and edit **only** the files in your person's column below, plus their tests (`tests/test_<module>.py`).
- If you need a change in the other person's file, or in a shared file, **don't make it**. Describe the exact change in your PR description or in a GitHub issue, and use a stub or fake in your own tests until it lands.
- Shared files (`pyproject.toml`, `tests/conftest.py`, `README.md`, the dataclasses in `record.py`, `dnssec_scan/constants.py`): change them only in a small PR of their own that the other person approves.
- `CLAUDE.md` goes straight to main. Keep it current when a decision or interface changes.

| Zohaib: scanner core (DNS on the wire + chain of trust) | Krish: data, classification and results |
|---|---|
| **Contracts PR, first, on day 1:** package skeleton, `pyproject.toml`, `record.py` dataclasses, `constants.py` (statuses + problem codes), stubs with the signatures below | `prepare_data.py`: download Tranco by ID, RouteViews RIBs (**IPv4 and IPv6**) → one combined `ipasn.dat`, CAIDA as2org, IANA algorithm CSVs, root-anchors.xml; record dates in `data/manifest.json` |
| `query.py`: async DNS engine | `domains.py`: load + normalize + dedupe |
| `delegation.py`: zone cuts, parent NS/DS, child NS, NS name → IPs | `asnmap.py`: IP → ASN, prefix, org |
| `dnssec.py`: DS↔DNSKEY, signatures, validity windows, the parent's chain from the root | `algorithms.py`: algorithm names + deprecation flags from IANA |
| `denial.py`: NSEC/NSEC3 proofs | `classify.py`: evidence → one status + domain-level problems |
| `tcp.py`: SOA over TCP | `record.py`: CSV serialization only (`CSV_HEADER`, `to_csv_row`) |
| `scan.py`: per-domain pipeline, global concurrency, ties all modules together | `store.py`: SQLite, resume, CSV export |
| `main.py` (repo root): the CLI | `analysis.py`: summary tables + PNG charts |
| `tests/fakedns/`: simulated signed hierarchy + fake authoritative servers | `crossval.py`: DNSViz + public resolver + known domains |
| Live test runs on Zohaib's Mac (≤ ~1k domains); fixes scanner bugs found in the EC2 runs | `check_network.py`, `AWS_SETUP.md`; **all EC2 work** (it's Krish's AWS account): launch, IPv6, setup, the 1k/10k test runs and the full 1M run, monitoring, copying results off, cleanup |

Krish's `prepare_data`, `domains`, `asnmap`, `algorithms` and `check_network` don't depend on the contracts PR, so Krish starts on those immediately. `classify`, `store`, the CSV code and `analysis` start once the contracts PR is merged (target: day 1).

### Git workflow

- One branch and one PR per module (closely related small modules may share a PR). Name branches `zohaib/<module>` or `krish/<module>`.
- `pytest` must pass before you open a PR. The other person reviews it, and the author merges after approval. Claude never merges.
- `gh` is not installed on Zohaib's Mac. Push the branch and give the user the "create a pull request" link that git prints.
- Never commit `data/` (RIB dumps, ipasn.dat, as2org, IANA CSVs), `*.sqlite`, or results files. They are gitignored. The exception is `top-1m.csv`, which is committed on purpose (see Tranco below).

## Run environment

- The scan runs on **AWS EC2, in Krish's AWS account** (free-tier credits). Krish owns the instance, the costs and the cleanup. So Zohaib can debug runs too, Krish adds Zohaib's SSH public key to the instance's `~/.ssh/authorized_keys`. Never put AWS credentials or keys in the repo.
- Instance: Ubuntu 24.04, a t3.small (a t3.micro may get CPU-throttled), a US region, **IPv6 enabled** on the VPC/subnet, the run inside `tmux`, and `ulimit -n 65535`.
- Don't send heavy traffic through the VPC resolver. Query authoritative servers directly. Use a recursive resolver only for NS-hostname A/AAAA lookups, and cache them.
- Sandboxed dev environments may intercept DNS (a root server "answering" NXDOMAIN for `com.`). So:
  - Unit tests must not need the network.
  - `check_network.py` detects interception, tests UDP and TCP port 53, and tests IPv6 before a real run.
- **Zohaib's Mac** (checked Dec 3): real DNS over IPv4 UDP and TCP works with no interception, and there is **no IPv6**. Live test runs from it are approved, using `top-1m.csv`, up to about 1k domains plus known test domains, with rate limits. Run larger runs on EC2 only.
- `AWS_SETUP.md` covers: launching the instance, enabling IPv6, installing the tool, running the network check, running in tmux, copying results off, and terminating the instance and deleting its disk. It also says to avoid Elastic IPs and to set a budget alarm.

## Stack and layout

Python 3.11+ (EC2 Ubuntu 24.04 ships 3.12), dnspython 2.9+, cryptography, pyasn (RouteViews RIB → ipasn.dat), tldextract (Public Suffix List), SQLite, matplotlib, pytest.

```
main.py                  # python main.py domains.csv -o results.csv
dnssec_scan/             # every module from the PDF, plus scan.py, constants.py, analysis.py, prepare_data.py, check_network.py
tests/                   # test_<module>.py per module; tests/fakedns/ = simulated DNS
data/                    # gitignored downloaded data + manifest.json
top-1m.csv               # Tranco 94LZ2, committed
```
Run the other tools as `python -m dnssec_scan.<module>` (prepare_data, check_network, analysis, crossval).

## Modules (PDF modules + additions)

| File | Job |
|---|---|
| domains.py | Load a Tranco CSV (`rank,domain`) or a plain list; normalize to registrable domains using the **ICANN section of the PSL only** (so `user.github.io` → `github.io`); lowercase, IDNA → A-labels, strip the trailing dot, drop invalid names; dedupe keeping the best rank; download a Tranco list by ID |
| query.py | Async DNS (dnspython asyncquery). Per-NS-IP token-bucket rate limit, global concurrency cap, retries with backoff, EDNS 1232 + DO bit, UDP→TCP fallback on TC. All network I/O goes through a `Transport` interface so tests can plug in fake servers |
| delegation.py | Find the parent zone iteratively from the root, caching zone cuts (so the TLD servers are found once). Get parent NS + glue + DS from the parent's servers and child NS from the child's servers. Resolve NS names to v4/v6 |
| dnssec.py | DS↔DNSKEY match (make_ds), DNSKEY RRset signed by a DS-matched key, SOA/NS/A RRSIGs verify, validity windows, and the parent's DS RRSIG verifies with the parent's keys |
| denial.py | Query a random nonexistent label. Verify an NSEC or NSEC3 NXDOMAIN proof (closest encloser, next closer, wildcard). Record the NSEC3 hash alg, iterations, salt length and opt-out flag |
| algorithms.py | Signature algorithms (DNSKEY + served RRSIGs) and hash algorithms (DS digest types + the NSEC3 hash). Flag deprecated ones using the IANA registries (data/ copy, with an embedded fallback) |
| tcp.py | SOA over TCP to each NS IP |
| asnmap.py | IP → origin ASN + BGP prefix (pyasn), ASN → org name (CAIDA as2org, JSONL or txt format) |
| record.py | Per-domain dataclasses + CSV row serialization |
| classify.py | One status + domain-level problems per domain |
| store.py | SQLite (WAL), resume (skip finished domains), run metadata (Tranco ID and data-file dates), CSV export ordered by rank |
| scan.py | Runs the per-domain pipeline below for many domains concurrently and saves each result as it finishes |
| crossval.py | Compare against a public validating resolver (AD bit / SERVFAIL) and DNSViz (`dnsviz probe` + `grok`), plus known test domains |
| analysis.py | Status shares (and "strict secure"), top problems, per-ASN and per-org results, algorithm usage, NSEC vs NSEC3 / opt-out / iterations, TCP support. Writes summary tables (CSV) + PNG charts |
| prepare_data.py | Download Tranco, the RouteViews RIBs for IPv4 and IPv6 (merged → one ipasn.dat, so IPv6 NS addresses get an ASN too), CAIDA as2org, the IANA algorithm CSVs, and the root trust anchors (root-anchors.xml); record the dates |
| check_network.py | Pre-flight network test (see above) |

## Shared contracts (the interfaces between the two halves)

The contracts PR turns this into code: dataclasses in `record.py`, constants in `constants.py`, and stubs with these signatures. Once it's merged, **the code is the source of truth**. Change it only through a shared-file PR, and update this section in the same PR.

```python
# record.py  (dataclasses: shared; CSV functions: Krish)
@dataclass class DsInfo:        key_tag: int; algorithm: int; digest_type: int
@dataclass class DenialInfo:    kind: str            # "NSEC" | "NSEC3"
                                nsec3_hash_alg: int | None; iterations: int | None
                                salt_length: int | None; opt_out: bool | None
                                compact: bool        # NODATA-style "black lies" answer
@dataclass class ServerResult:  # one per NS IP, filled by Zohaib's modules
    ns_name: str; ip: str; asn: int | None; prefix: str | None; org: str | None
    responsive: bool             # gave an authoritative answer to SOA
    error: str | None            # "timeout" | "refused" | "servfail" | "lame" | "network" | None
    probed: bool                 # False when this IP wasn't probed (e.g. IPv6 with no v6 connectivity)
    soa_serial: int | None
    ns_set: list[str]            # the child's NS RRset as served by this IP
    has_dnskey: bool
    dnskey_fingerprint: str | None   # stable hash of the sorted DNSKEY rdata set
    chain_valid: bool | None     # None = no DS at the parent; else DS→DNSKEY→SOA/NS/A + denial all OK here
    problems: list[str]          # per-server problem codes (see the table below)
    rrsig_algorithms: list[int]
    dnskey_algorithms: list[int]
    earliest_expiration: datetime | None
    denial: DenialInfo | None
    tcp_ok: bool | None          # None = not tested
@dataclass class DomainRecord:
    rank: int | None; domain: str; scan_time: datetime   # one fixed timestamp per run
    parent_zone: str | None; parent_secure: bool | None
    delegation: str              # "ok" | "nxdomain" | "no_zone_cut" | "error"
    parent_ns: list[str]; ds: list[DsInfo]; ds_rrsig_valid: bool | None
    ttls: dict[str, int]         # keys "NS", "DNSKEY", "DS"
    servers: list[ServerResult]
    domain_problems: list[str]   # from delegation/dnssec at the domain level (e.g. ds_rrsig_invalid, nxdomain)
    status: str | None = None    # set by classify
    problems: list[str] = []     # set by classify: final sorted union of all problems
    error: str | None = None     # unexpected exception text, if any
CSV_HEADER: list[str];  def to_csv_row(rec: DomainRecord, algs: AlgorithmRegistry) -> list[str]

# domains.py (Krish)
@dataclass class DomainEntry: rank: int | None; domain: str
def load_domains(path: str | Path) -> list[DomainEntry]   # sorted by rank; input order if there are no ranks
def download_tranco(list_id: str, dest_dir: Path) -> Path

# asnmap.py (Krish)
@dataclass class AsnInfo: asn: int | None; prefix: str | None; org: str | None
class AsnMapper:  def __init__(self, ipasn_path, as2org_path); def lookup(self, ip: str) -> AsnInfo   # cached

# algorithms.py (Krish)
class AlgorithmRegistry:
    @classmethod def load(cls, data_dir: Path | None = None) -> "AlgorithmRegistry"   # falls back to the embedded table
    def sig_alg_name(self, n: int) -> str; def digest_name(self, n: int) -> str; def nsec3_hash_name(self, n: int) -> str
    def is_deprecated_sig_alg(self, n: int) -> bool; def is_deprecated_digest(self, n: int) -> bool
def algorithm_problems(rec: DomainRecord, reg: AlgorithmRegistry) -> list[str]
    # deprecated_algorithm, deprecated_digest, nsec3_params_not_recommended

# classify.py (Krish)
def classify(rec: DomainRecord, reg: AlgorithmRegistry) -> tuple[str, list[str]]   # (status, all problems)

# store.py (Krish)
class Store:
    def __init__(self, path: Path); def set_meta(self, key: str, value: str); def get_meta(self, key: str) -> str | None
    def done_domains(self) -> set[str]; def save(self, rec: DomainRecord)   # upsert; full record as JSON + key columns
    def iter_records(self) -> Iterator[DomainRecord]; def export_csv(self, out: Path, algs: AlgorithmRegistry)

# scan.py (Zohaib)
async def scan_domain(entry: DomainEntry, ctx: ScanContext) -> DomainRecord   # evidence only; classify is applied by the caller
async def scan_all(entries, ctx, store: Store) -> None                         # skips store.done_domains()
```

**Who emits which problem code**, so no code is produced twice:

| Emitted by | Codes |
|---|---|
| dnssec.py / denial.py, per server (`ServerResult.problems`) | rrsig_expired, rrsig_not_yet_valid, rrsig_invalid, rrsig_missing, ds_no_matching_key, dnskey_missing, dnskey_not_signed_by_ds_key, denial_missing, denial_invalid |
| delegation.py / dnssec.py, per domain (`DomainRecord.domain_problems`) | nxdomain, no_zone_cut, ds_rrsig_invalid |
| classify.py, across servers | ns_unreachable, lame_delegation, ns_inconsistent, ns_rrset_mismatch, soa_serial_mismatch, ns_parent_child_mismatch, tcp_unsupported, plus `algorithm_problems()` (deprecated_algorithm, deprecated_digest, nsec3_params_not_recommended) |

## Per-domain pipeline

1. Delegation from the parent: the NS set (and TTL), glue, and DS (and its TTL and RRSIG). Check whether the parent zone itself is secure: validate its chain from the root trust anchor once per zone and cache the result.
2. Resolve the NS names → IPs → ASN/prefix/org. Cache NS names globally, since a few huge providers are shared by many domains.
3. Per NS IP, with the DO bit set: DNSKEY, SOA, NS, A, the NX probe, and SOA over TCP.
   - **Optimization:** if there is no DS and no server returns a DNSKEY, skip the A and NX probes. Most domains are unsigned.
   - The apex often has no A record. Then the A query's NODATA answer is checked as a signed denial instead.
4. Validate per server, then compare across servers (classify).

## dnspython gotchas

- `dns.dnssec.default_policy` is the **RFC 9904 policy and rejects SHA-1 algorithms**. Pass `policy=dns.dnssec.allow_all_policy` to `validate_rrsig`/`make_ds` (with `validating=True`) so RSASHA1 zones validate, and flag them separately.
- Keep expired signatures separate from bad crypto: check inception/expiration yourself, then verify the crypto with `now` set inside the signature window.
- Handle **compact denial / "black lies"** (Cloudflare, NS1 and others). The NX probe returns NOERROR/NODATA with an NSEC owned by the qname, whose type bitmap lacks the queried type. That is a valid proof, not an error. Accept both NXDOMAIN and NODATA proofs (NSEC or NSEC3).
- Handle NSEC wrap-around (the last NSEC's next name is the apex), and compare NSEC3 hashes in base32hex order.
- `dns.dnssec.sign_zone(..., nsec3=NSEC3PARAM)` can build signed test zones.

## Statuses (PDF wording + one addition), in precedence order

1. `unreachable` (**added**): the domain doesn't exist at the parent (NXDOMAIN), isn't its own zone (no zone cut), has no NS, or no NS IP answers (timeouts, REFUSED, lame)
2. `parent unsigned`: the parent zone isn't secure from the root
3. `unsigned`: no DS and no DNSKEY on any server
4. `signed but not anchored`: DNSKEY present, no DS at the parent
5. `broken`: a DS is present but the chain fails on every responsive server (this includes a DS with no DNSKEY, and a bad denial proof)
6. `inconsistent`: the servers differ in signed/unsigned state, validation outcome, or DNSKEY set
7. `secure`: every check passes on every responsive server

Decisions:
- **Deprecated algorithms (RSASHA1 5/7, RSAMD5 1, DSA 3/6, GOST 12) do NOT change the status.** A correctly chained RSASHA1 zone stays `secure` with a `deprecated_algorithm` problem. Reasons: public resolvers and DNSViz mostly still validate these zones, which keeps cross-validation clean, and RFC 9905 makes them "insecure", not bogus. The analysis also reports a "strict secure" count that excludes them.
- SHA-1 DS digest (type 1) → `deprecated_digest` problem; status unchanged.
- NSEC3 iterations > 0 or a non-empty salt → `nsec3_params_not_recommended` (RFC 9276); status unchanged.
- An SOA serial mismatch between servers → `soa_serial_mismatch` problem only (propagation lag is normal), NOT `inconsistent`.
- Servers returning different NS RRsets → `ns_rrset_mismatch` problem only. `ns_inconsistent` is reserved for disagreements that change validation, and it always comes with the `inconsistent` status.
- Unresponsive servers among responsive ones → `ns_unreachable` problem; the status comes from the responsive servers.
- IPv6 NS addresses are always listed. They are probed only when the machine has IPv6 (`probed=False` otherwise, and they don't count toward `ns_unreachable`).

Problem codes (semicolon-separated): rrsig_expired, rrsig_not_yet_valid, rrsig_invalid, rrsig_missing, ds_no_matching_key, ds_rrsig_invalid, dnskey_missing, dnskey_not_signed_by_ds_key, denial_missing, denial_invalid, deprecated_algorithm, deprecated_digest, nsec3_params_not_recommended, ns_inconsistent, ns_rrset_mismatch, soa_serial_mismatch, ns_parent_child_mismatch, ns_unreachable, lame_delegation, tcp_unsupported, nxdomain, no_zone_cut. Extend the list as needed (through `constants.py`), but keep codes snake_case.

## Output CSV (PDF format + TCP column; one row per domain)

| Column | Format |
|---|---|
| Rank | Tranco rank; blank if the input has no ranks |
| Domain | the domain name |
| Status | one of the statuses above (PDF wording, with spaces) |
| Nameservers | `name\|IP\|ASN\|prefix\|org` per NS IP, separated by `;` (org added; strip `\|` and `;` from org names) |
| Signature_algorithms | e.g. `13 ECDSAP256SHA256` |
| Hash_algorithms | DS digest types + the NSEC3 hash, e.g. `2 SHA-256` |
| Problems | `;`-separated codes |
| Denial | `NSEC`, or `NSEC3 opt-out=yes iterations=0 salt_length=0` |
| TTLs | `NS=…; DNSKEY=…; DS=…` |
| Signature_validity | earliest RRSIG expiration (UTC) + days remaining |
| TCP | **added**: `yes` / `no` / `partial` (all / none / some of the responsive NS IPs answer over TCP) |

Also store the full per-domain record as JSON in SQLite, for analysis.

## Cross-validation

- About 300 random domains through DNSViz and a public resolver (1.1.1.1 / 8.8.8.8). AD bit → secure; SERVFAIL that succeeds with CD → broken; otherwise insecure. Report an agreement matrix.
- Plus known domains, e.g. `dnssec-failed.org` (broken). Verify the expected statuses at run time.

## Testing

- No network in unit tests. Each owner writes the tests for their own modules.
- Zohaib: `tests/fakedns/` builds a simulated signed hierarchy (synthetic root → TLD → domains, ECDSA P-256 keys), served by fake in-process authoritative servers behind query.py's `Transport`. It includes one domain per status and per major problem (expired RRSIG, DS mismatch, NSEC3 opt-out, compact denial, an inconsistent server, RSASHA1).
- Krish: `classify`, `store`, `analysis` and the CSV code are tested on hand-built `DomainRecord`s. `asnmap` and `algorithms` use tiny fixture files in `tests/fixtures/`.
- Live tests: on Zohaib's Mac, ≤ ~1k domains. Then Krish runs 1k and 10k Tranco samples on EC2 before the full run. Those are the first runs that probe IPv6 name servers.

## Scale and schedule

- About 25–40M queries in total. Target ~250+ qps, with per-NS-IP limits (~20 qps per IP, configurable).
- The full 1M should take ~1–2 days. SQLite resume makes it safe to stop and restart.

| Day | Zohaib | Krish |
|---|---|---|
| 1 Thu Dec 3 | Contracts PR (merge ASAP), query.py | prepare_data, domains, algorithms |
| 2 Fri Dec 4 | delegation, dnssec, denial, tests/fakedns | asnmap, classify, record CSV, store |
| 3 Sat Dec 5 | tcp, scan.py, main.py, live ≤1k run on the Mac | check_network, AWS_SETUP, launch EC2 (IPv6 on), prepare_data on EC2, analysis |
| 4–5 Sun–Mon | Fix whatever the EC2 test runs turn up; watch the full run's logs | 1k + 10k test runs on EC2 → start the full 1M in tmux; crossval; analysis on partial results |
| 6 Tue Dec 8 | Cross-validation + final analysis (together) | |
| 7 Wed Dec 9 | Buffer | Copy results off EC2, then terminate the instance and delete its disk |

## Tranco list

- **List ID: `94LZ2`** (https://tranco-list.eu/list/94LZ2). **`top-1m.csv` is committed in the repo root** (22 MB, so cloning on EC2 brings it along): 1,000,000 rows in `rank,domain` format with no header; row 1 is `1,google.com`. About 105k rows have 3+ labels, but nearly all are already registrable (`bbc.co.uk`), so deduplication removes few rows.
- Record the list ID (and the download date if fetched) in the run metadata.
