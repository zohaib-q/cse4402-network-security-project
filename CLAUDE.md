# DNSSEC Measurement Tool — Project Handoff

Authors: Zohaib Quraishi, Krish Sawant. The full spec is `Project-Revised.pdf` in the repo root.
This file records every decision made while planning, so work can start without re-asking.

## Goal

A Python library and CLI that measures DNSSEC deployment across the Tranco top-1M:
how many domains are signed, how many are signed correctly, what mistakes signed domains make,
and how deployment and errors differ across DNS hosting networks (ASN / AS organization).

This is a passion project, not a graded submission. The deliverables are the code, the full-1M results CSV, and the analysis tables and charts.

**Scope: the full 1M domains (not a sample). Plan (revised Dec 6): code finished Sun Dec 6, testing Mon Dec 7, full run starts Tue Dec 8, everything (scan + cross-validation + analysis) done by Fri Dec 11, 2026.**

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

The contracts are on main: `constants.py`, the `record.py` dataclasses, `tests/conftest.py` builders, and stubs (signatures + docstrings, raising `NotImplementedError`) for every Krish module. **Krish: replace the stub bodies in your files; keep the signatures.** Krish's `prepare_data`, `domains`, `asnmap`, `algorithms` and `check_network` don't depend on anything of Zohaib's.

### Git workflow

- **Zohaib's session never commits, pushes or opens PRs.** It prepares the working tree, runs the tests, and stops with a list of files to stage; Zohaib runs the git commands. Shared/contract files and CLAUDE.md go straight to main; all of Zohaib's other code goes on **one branch, `zohaibbranch`**, merged through one PR. `zohaibbranch` was fast-forwarded to `krish-all` on Dec 6, so it also carries Krish's modules; merging it into main lands both halves.
- Krish: one branch and one PR per module (closely related small modules may share a PR), named `krish/<module>`.
- `pytest` must pass before a PR is opened. The other person reviews it, and the author merges after approval. Claude never merges.
- `gh` is not installed on Zohaib's Mac.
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

These are now code on main: dataclasses in `dnssec_scan/record.py`, constants in `dnssec_scan/constants.py`, and stubs with these signatures. **The code is the source of truth**; this is a summary. Change it only through a shared-file PR, and update this section in the same PR.

```python
# record.py  (dataclasses + to_json/from_json: shared; to_csv_row: Krish). All list/dict fields default to empty.
@dataclass class DsInfo:        key_tag: int; algorithm: int; digest_type: int
@dataclass class DenialInfo:    kind: str            # "NSEC" | "NSEC3"
                                nsec3_hash_alg, iterations, salt_length: int | None; opt_out: bool | None
                                compact: bool        # NODATA-style "black lies" / RFC 9824 answer
                                wildcard: bool       # the NX probe was answered from a wildcard
@dataclass class ServerResult:  # one per NS IP, filled by Zohaib's modules
    ns_name: str; ip: str; ip_version: int (4|6); asn: int | None; prefix: str | None; org: str | None
    probed: bool                 # False when this IP wasn't probed (e.g. IPv6 with no v6 connectivity)
    responsive: bool             # gave an authoritative answer to SOA
    error: str | None            # constants.ServerError: timeout | refused | servfail | lame | network | badresponse
    soa_serial: int | None
    ns_set: list[str]            # the child's NS RRset as served by this IP
    has_dnskey: bool
    dnskey_fingerprint: str | None   # stable hash of the sorted DNSKEY rdata set
    chain_valid: bool | None     # None = no DS at the parent; else DS→DNSKEY→SOA/NS/A + denial all OK here
    self_valid: bool | None      # only when there's no DS: do the records validate against the zone's own keys?
    problems: list[str]          # per-server problem codes (see the table below)
    notes: list[str]             # human-readable details, e.g. "SOA RRSIG tag 1234 expired 2026-11-30"
    rrsig_algorithms: list[int]; dnskey_algorithms: list[int]
    earliest_expiration: datetime | None
    denial: DenialInfo | None
    tcp_ok: bool | None          # None = not tested
    udp_ok: bool | None          # False = even a plain SOA (no DO bit) comes back truncated over UDP, so the server
                                 # forces TCP; True = complete UDP answer; None = not tested / unresponsive
    dnskeys: list[KeyInfo]       # the DNSKEY RRset served here: algorithms.dnskey_infos(rrset)
@dataclass class KeyInfo:       key_tag: int; algorithm: int; flags: int (257 KSK / 256 ZSK); bits: int | None
@dataclass class DomainRecord:
    rank: int | None; domain: str; scan_time: datetime   # when this domain was scanned; its signatures are checked against this time
    parent_zone: str | None; parent_secure: bool | None
    delegation: str              # constants.Delegation: ok | nxdomain | no_zone_cut | no_ns | error
    parent_ns: list[str]; ds: list[DsInfo]; ds_rrsig_valid: bool | None
    ttls: dict[str, int]         # keys "NS" (child's authoritative NS TTL), "DNSKEY", "DS"
    servers: list[ServerResult]
    domain_problems: list[str]   # from delegation/dnssec at the domain level (e.g. ds_rrsig_invalid, nxdomain)
    status: str | None = None    # set by classify
    problems: list[str]          # set by classify: final sorted union of all problems
    error: str | None = None     # unexpected exception text, if any
    query_count: int = 0
CsvLayout(sig_algs); csv_layout(records) -> CsvLayout; csv_header(layout) -> list[str]
CSV_HEADER = csv_header(CsvLayout())   # the narrowest layout
def to_csv_row(rec: DomainRecord, algs: AlgorithmRegistry, layout: CsvLayout | None = None) -> list[str]
def has_ds(rec) -> bool   # a DS at the parent: the filter for the signed-only files
NS_HEADER: list[str]; def ns_rows(rec) -> list[list[str]]   # the name-server file: one row per NS address
# constants.CHAIN_BREAKING_PROBLEMS: the per-server codes that make chain_valid False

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
def key_bits(algorithm: int, key: bytes) -> int | None; def dnskey_infos(dnskey_rrset) -> list[KeyInfo]
def rsa_short_keys(rec) -> list[KeyInfo]   # RSA keys under RSA_MIN_BITS (2048): a CSV flag, not a problem code

# classify.py (Krish)
def classify(rec: DomainRecord, reg: AlgorithmRegistry) -> tuple[str, list[str]]   # (status, all problems)

# store.py (Krish)
class Store:
    def __init__(self, path: Path); def set_meta(self, key: str, value: str); def get_meta(self, key: str) -> str | None
    def done_domains(self) -> set[str]; def save(self, rec: DomainRecord)   # upsert; full record as JSON + key columns
    def iter_records(self) -> Iterator[DomainRecord]; def close(self)
    def export_csv(self, out: Path, algs: AlgorithmRegistry, *, signed_only: bool = False) -> int   # rows written
    def export_ns_csv(self, out: Path, *, signed_only: bool = False) -> int   # domains written

# scan.py (Zohaib)
async def scan_domain(entry: DomainEntry, ctx: ScanContext) -> DomainRecord   # evidence only; never raises (errors go in rec.error)
async def scan_all(entries, ctx, store: Store) -> ScanSummary                  # skips store.done_domains(); classifies + saves each record
```

**Who emits which problem code**, so no code is produced twice:

| Emitted by | Codes |
|---|---|
| dnssec.py / denial.py, per server (`ServerResult.problems`) | rrsig_expired, rrsig_not_yet_valid, rrsig_invalid, rrsig_missing, ds_no_matching_key, dnskey_missing, dnskey_not_signed_by_ds_key, denial_missing, denial_invalid, unsupported_algorithm |
| delegation.py / dnssec.py, per domain (`DomainRecord.domain_problems`) | nxdomain, no_zone_cut, ds_rrsig_invalid, parent_chain_invalid |
| classify.py, across servers | ns_unreachable, lame_delegation, ns_inconsistent, ns_rrset_mismatch, soa_serial_mismatch, ns_parent_child_mismatch, tcp_unsupported, plus `algorithm_problems()` (deprecated_algorithm, deprecated_digest, nsec3_params_not_recommended) |

## Per-domain pipeline

1. Delegation from the parent: the NS set (and TTL), glue, and DS (and its TTL and RRSIG). Check whether the parent zone itself is secure: validate its chain from the root trust anchor once per zone and cache the result.
2. Resolve the NS names → IPs → ASN/prefix/org. Cache NS names globally, since a few huge providers are shared by many domains.
3. Per NS IP, with the DO bit set: DNSKEY, SOA, NS, A, the NX probe, and SOA over TCP.
   - **Optimization:** if there is no DS and no server returns a DNSKEY, skip the A and NX probes. Most domains are unsigned.
   - The apex often has no A record. Then the A query's NODATA answer is checked as a signed denial instead.
   - Some zones answer every name (online signers such as Cloudflare and Route 53 sign a made-up answer for any name), so the NX probe proves nothing. When that happens, or the NX query gets no reply, the apex is asked for type NULL (no zone has it) and that NODATA proof is checked and recorded as the denial.
4. Validate per server, then compare across servers (classify).

## CLI (main.py)

- `python main.py top-1k.csv -o results-1k.csv`: the database defaults to the output path with `.sqlite` (`results-1k.sqlite`), so each test run gets its own. Running the same command again resumes. `--db` names it explicitly; `python main.py known.txt --db results.sqlite` adds domains to an existing run (crossval's known domains). `--export-only --db … -o …` rewrites the CSV.
- It fails (exit 2) if `data/manifest.json`, `ipasn.dat` or the as2org file is missing: run `python -m dnssec_scan.prepare_data` first. `--no-asn` (blank ASN/prefix/org, recorded as `asn_data=none` in the metadata) is for development runs only.
- `--ipv6 auto` (default) probes IPv6 name servers only if `check_network.ipv6_available()` succeeds. Other flags: `--limit`, `--sample N --seed`, `--concurrency` (50 domains), `--qps-per-ip` (20), `--max-in-flight` (128), `--timeout` (5 s), `--retries`, `--no-tcp`, `--resolver IP`. See `python main.py --help`.
- Ctrl-C once: finish the domains in progress, save, exit 130 (resume later). Twice: quit at once (every finished domain is already saved).
- Run metadata in the `meta` table: started, finished, tranco_id, input, runs and `run<N>` (each run's settings as JSON), asn_data, data_manifest, trust_anchor, dnspython.
- Progress is logged to stderr every 30 s (rate, ETA, status counts, timeouts).

Scanner behavior worth knowing when reading results:
- Signatures are checked against the clock at the time each domain is scanned (a full run lasts days and zones re-sign constantly), and that time is the record's `scan_time`.
- A parent server that answers neither authoritatively nor with a referral toward the domain (e.g. an upward referral) is lame; the next parent server is tried.
- Each distinct NS IP is probed once per domain; NS names sharing an IP each get a `ServerResult` with the same evidence.
- SOA over TCP: once an IP has answered over TCP, later domains on it reuse that success (`tcp.TcpCache`). One TCP connection per domain to a shared provider IP trips its connection limits and reported false `tcp_unsupported` (Cloudflare, Route 53). Failures are never reused.
- The defaults (50 domains at once, 128 queries in flight, 5 s timeout) come from the Dec 7 1k runs on the Mac: at 200/512/3 s, 9% of NS IPs timed out and 41% of domains got `tcp_unsupported`; at the defaults, 0.2% and 4%.
- Network errors from this machine (`query.LOCAL_ERRNOS`: network down, no buffers, no local port, too many open files) and reset connections are retried like timeouts and never mark an IP dead. On the Mac, "Network is down" blips were recorded as false `tcp_unsupported`. A refused connection is final.
- Only UDP timeouts count toward the engine's dead-IP shortcut (6 in a row → skipped for 5 min). Servers that drop TCP stay reachable over UDP.
- `responsive` = an authoritative SOA answer (NOERROR + AA + the SOA). A non-authoritative reply is `error=lame`.

## dnspython gotchas

- (Verified on dnspython 2.9.2.) `dns.dnssec.default_policy` refuses to **validate** RSAMD5 (1), DSA (3) and DSA-NSEC3-SHA1 (6), and refuses to **create** SHA-1/GOST DS. It does validate RSASHA1 and SHA-1 DS. Always pass `policy=dns.dnssec.allow_all_policy` to `validate_rrsig`/`make_ds` (with `validating=True`) and flag deprecated algorithms separately.
- `cryptography` warns that DSA is deprecated and may drop it; GOST (12) isn't supported at all. Zones that use only such algorithms get `unsupported_algorithm` (validators treat them as unsigned).
- Keep expired signatures separate from bad crypto: check inception/expiration yourself, then verify the crypto with `now` set inside the signature window. (`validate_rrsig` raises `ValidationFailure("expired")` otherwise.)
- **`dns.dnssec.sign_zone` cannot build NSEC3 zones in 2.9.2** ("Signing with NSEC3 not yet implemented"). `tests/fakedns/` has its own signer that builds NSEC and NSEC3 chains with `dns.dnssec.sign` and `nsec3_hash`.
- Records from `zone.find_rrset()` have relative names: pass `origin=` to `validate_rrsig`.
- Handle **compact denial / "black lies"** (Cloudflare, NS1 and others). The NX probe returns NOERROR/NODATA with an NSEC owned by the qname, whose type bitmap lacks the queried type. That is a valid proof, not an error. Accept both NXDOMAIN and NODATA proofs (NSEC or NSEC3).
- Handle NSEC wrap-around (the last NSEC's next name is the apex), and compare NSEC3 hashes in base32hex order.

## Statuses (PDF wording + one addition), in precedence order

1. `unreachable` (**added**): `delegation` is not `ok` (NXDOMAIN at the parent, no zone cut, no usable NS, or no parent server answered), or no probed NS IP is responsive (timeouts, REFUSED, lame)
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
- A DS whose algorithms are all unsupported (e.g. GOST) → `unsupported_algorithm`, and validators treat the zone as unsigned, so it is never `broken` for that reason (`chain_valid=None`).
- The parent zone's own chain from the root fails → `parent_chain_invalid` (domain problem) and `parent_secure=False`, so the status is `parent unsigned`.

Problem codes (semicolon-separated): rrsig_expired, rrsig_not_yet_valid, rrsig_invalid, rrsig_missing, ds_no_matching_key, ds_rrsig_invalid, dnskey_missing, dnskey_not_signed_by_ds_key, denial_missing, denial_invalid, unsupported_algorithm, deprecated_algorithm, deprecated_digest, nsec3_params_not_recommended, ns_inconsistent, ns_rrset_mismatch, soa_serial_mismatch, ns_parent_child_mismatch, ns_unreachable, lame_delegation, tcp_unsupported, nxdomain, no_zone_cut, parent_chain_invalid. Extend the list as needed (through `constants.py`), but keep codes snake_case.

## Output CSV (one row per domain; revised Dec 9 after the professor's feedback)

Every export writes four files (`main.export`): `results.csv` (every domain, for the deployment rate),
`results-signed.csv` (only domains with a DS at the parent; signed-but-not-anchored ones are left out), and for each
of them a name-server file (`results-nameservers.csv`, `results-signed-nameservers.csv`). Column definitions for
readers are in `README.md`; keep them in step.

Domain file columns, in order: Rank, Domain, Status, NS_IPv4_count, NS_IPv6_count (distinct addresses),
Signature_algorithm_count, Signature_algorithm_1..N (one per column),
Hash_algorithms, RSA_key_sizes (`KSK 33751 2048 bits;ZSK 18303 1280 bits`, RSA keys only), RSA_key_below_2048 (yes/no),
Problems, Denial, TTLs, Signature_validity, TCP_supported (yes/no/partial), TCP_forced (yes/no/partial: servers that
truncate even a plain SOA over UDP).

Name-server file columns: Rank, Domain, NS_serial (1, 2, … restarting per domain), NS_name, IP_version, IP, ASN,
Prefix, Org. One row per (NS name, address); a name with no address gets one row with `-` for the address fields.

- The number of Signature_algorithm_N columns is the widest record in that file (`csv_layout`), so `export_csv` reads the store twice.
- Short RSA keys and forced TCP are columns only, not problem codes; the problem list is unchanged.
- TCP_forced: when the DO-bit SOA over UDP is truncated, scan.py asks a plain SOA (no DO); only a server that truncates that too forces TCP. A signed SOA over 1232 bytes (e.g. during a rollover) is normal.
- Every empty cell is written as `-`.

Also store the full per-domain record as JSON in SQLite, for analysis.

## Cross-validation

- About 300 random domains through DNSViz and a public resolver (1.1.1.1 / 8.8.8.8). AD bit → secure; SERVFAIL that succeeds with CD → broken; otherwise insecure. Report an agreement matrix.
- Plus known domains, e.g. `dnssec-failed.org` (broken). Verify the expected statuses at run time.

## Testing

- No network in unit tests. Each owner writes the tests for their own modules.
- Zohaib: `tests/fakedns/` builds a simulated signed hierarchy (synthetic root → TLD → domains, ECDSA P-256 keys), served by fake in-process authoritative servers behind query.py's `Transport`. It includes one domain per status and per major problem (expired RRSIG, DS mismatch, NSEC3 opt-out, compact denial, an inconsistent server, RSASHA1).
- Krish: `classify`, `store`, `analysis` and the CSV code are tested on hand-built `DomainRecord`s. `asnmap` and `algorithms` use tiny fixture files in `tests/fixtures/`.
- `tests/fixtures/rfc5155.txt` is the RFC 5155 text, unchanged from rfc-editor.org. `tests/rfc5155_fixture.py` parses its example zone and example responses (with their original signatures) for test_denial.py and the NSEC3 checks.
- `python -m pytest -m live -q`: a few live checks (root server list, cloudflare.com/isc.org secure, dnssec-failed.org broken, google.com unsigned, agreement with 1.1.1.1). Excluded from the normal run.
- Live tests: on Zohaib's Mac, ≤ ~1k domains. Then Krish runs 1k and 10k Tranco samples on EC2 before the full run. Those are the first runs that probe IPv6 name servers.

## Scale and schedule

- About 25–40M queries in total. Target ~250+ qps, with per-NS-IP limits (~20 qps per IP, configurable).
- The full 1M should take ~1–2 days. SQLite resume makes it safe to stop and restart.

Revised Dec 6 (the original Dec 3–9 plan slipped by three days):

| Day | Zohaib | Krish |
|---|---|---|
| Sun Dec 6 | Contracts on main; then all scanner code + unit tests on `zohaibbranch` | All Krish modules (start with prepare_data, domains, algorithms, classify, store, record CSV) |
| Mon Dec 7 | Testing: full test suite, live ≤1k run on the Mac, fix bugs, merge `zohaibbranch` | Finish modules + tests; launch EC2 (IPv6 on), check_network, prepare_data on EC2 |
| Tue Dec 8 | Watch the 1k/10k logs, fix what they find | 1k + 10k test runs on EC2 → start the full 1M in tmux |
| Wed–Thu Dec 9–10 | Watch the full run; crossval + analysis on partial results | Monitor the run; crossval; analysis |
| Fri Dec 11 | Final cross-validation + analysis (together) | Copy results off EC2, then terminate the instance and delete its disk |

## Tranco list

- **List ID: `94LZ2`** (https://tranco-list.eu/list/94LZ2). **`top-1m.csv` is committed in the repo root** (22 MB, so cloning on EC2 brings it along): 1,000,000 rows in `rank,domain` format with no header; row 1 is `1,google.com`. About 105k rows have 3+ labels, but nearly all are already registrable (`bbc.co.uk`), so deduplication removes few rows.
- Record the list ID (and the download date if fetched) in the run metadata.
