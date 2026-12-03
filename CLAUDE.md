# DNSSEC Measurement Tool — Project Handoff

Authors: Zohaib Quraishi, Krish Sawant. The full spec is in `Project-Revised.pdf` (keep a copy in the repo root).
This file records every decision made while planning, so work can start without re-asking.

## Goal

A Python library and CLI that measures DNSSEC deployment across the Tranco top-1M:
how many domains are signed, how many are signed correctly, what mistakes signed domains make,
and how deployment and errors differ across DNS hosting networks (ASN / AS organization).

**Scope: the full 1M domains (not a sample). Everything — build, test, full scan, analysis — must be done within one week.**

## Run environment

- The scan runs on **AWS EC2** (free-tier credits): Ubuntu, a t3.small (t3.micro may get CPU-throttled), a US region, **IPv6 enabled** on the VPC/subnet, the run inside `tmux`, and `ulimit -n 65535`.
- Do NOT rely on the VPC resolver for heavy traffic. Query authoritative servers directly; use a recursive resolver only for NS-hostname A/AAAA lookups (cached).
- Sandboxed dev environments may intercept DNS (a root server "answering" NXDOMAIN for `com.`). So:
  - Unit tests must not need the network.
  - Include `check_network.py` to detect interception, test UDP+TCP port 53, and test IPv6 before a real run.
- Deliver `AWS_SETUP.md`: launch the instance, enable IPv6, install, run the network check, run in tmux, copy results off, and terminate the instance and delete its disk. Avoid Elastic IPs, and set a budget alarm.

## Stack

Python 3.11+, dnspython (2.9+), cryptography, pyasn (RouteViews RIB → ipasn.dat), tldextract (Public Suffix List), SQLite, matplotlib, pytest.
Code goes in a GitHub repo (name TBD by the user). Tranco list ID: 94LZ2 (see below). The tool should also be able to download a list by ID.

## Modules (from the PDF; root `main.py` per spec: `python main.py domains.csv -o results.csv`)

| File | Job |
|---|---|
| domains.py | Load a Tranco CSV (`rank,domain`) or a plain list; normalize to registrable domains via the PSL; dedupe keeping the best rank; download Tranco by list ID |
| query.py | Async DNS (dnspython asyncquery). Per-NS-IP token-bucket rate limit, global concurrency cap, retries/backoff, EDNS 1232 + DO bit, UDP→TCP fallback on TC |
| delegation.py | Find the parent zone iteratively from the root, caching zone cuts (so TLD servers are found once). Get parent NS + glue + DS from the parent servers and child NS from the child servers. Resolve NS names to v4/v6 |
| dnssec.py | DS↔DNSKEY match (make_ds), DNSKEY RRset signed by a DS-matched key, SOA/NS/A RRSIGs verify, validity windows, and the parent's DS RRSIG verifies with the parent's keys |
| denial.py | Query a random nonexistent label. Verify an NSEC or NSEC3 NXDOMAIN proof (closest encloser, next closer, wildcard). Record NSEC3 hash alg, iterations, salt length, and opt-out flag |
| algorithms.py | Signature algs (DNSKEY + served RRSIGs) and hash algs (DS digest types + NSEC3 hash). Flag deprecated ones using the IANA registries (download at run time, with an embedded fallback) |
| tcp.py | SOA over TCP to each NS IP |
| asnmap.py | IP → origin ASN + BGP prefix (pyasn), ASN → org name (CAIDA as2org, JSONL or txt format) |
| record.py | Per-domain dataclass + CSV row serialization |
| classify.py | One status + a problem list per domain |
| store.py | SQLite (WAL), resume (skip finished domains), run metadata (Tranco ID and data-file dates), CSV export ordered by rank |
| crossval.py | Compare against a public validating resolver (AD bit / SERVFAIL) and DNSViz (`dnsviz probe` + `grok`), plus known test domains |
| analysis.py | Status shares, top problems, per-ASN and per-org results, algorithm usage, NSEC vs NSEC3 / opt-out / iterations, TCP support. Writes summary tables (CSV) + PNG charts |
| prepare_data.py | Download Tranco, the RouteViews RIB (→ ipasn.dat), CAIDA as2org, the IANA algorithm CSVs, and the root trust anchors (root-anchors.xml); record the dates |
| check_network.py | Pre-flight network test (see above) |

## Per-domain pipeline

1. Delegation from the parent: NS set (and TTL), glue, DS (and TTL + RRSIG). Is the parent zone itself secure? Validate the chain from the root trust anchor once per zone and cache it.
2. Resolve the NS names → IPs → ASN/prefix/org (cache NS names globally; huge providers are shared).
3. Per NS IP, with the DO bit set: DNSKEY, SOA, NS, A, NX probe, and SOA over TCP.
   - **Optimization:** if there is no DS and no server returns a DNSKEY, skip the A and NX probes. Most domains are unsigned.
4. Validate per server, then compare across servers.

## dnspython gotchas

- `dns.dnssec.default_policy` is the **RFC 9904 policy and rejects SHA-1 algorithms**. Pass `policy=dns.dnssec.allow_all_policy` to `validate_rrsig`/`make_ds` (with `validating=True`) so RSASHA1 zones validate; flag them separately.
- Separate expired signatures from bad crypto: check inception/expiration yourself, then verify the crypto with `now` set inside the signature window.
- Handle **compact denial / "black lies"** (Cloudflare, NS1, and others). The NX probe returns NOERROR/NODATA with an NSEC owned by the qname whose type bitmap lacks the queried type. That is a valid proof, not an error. Accept NXDOMAIN proofs and NODATA proofs (NSEC or NSEC3).
- Handle NSEC wrap-around (the last NSEC's next name is the apex); compare NSEC3 hashes in base32hex order.
- `dns.dnssec.sign_zone(..., nsec3=NSEC3PARAM)` can build signed test zones.

## Statuses (PDF wording + one addition), in precedence order

1. `unreachable` — **added**: the domain doesn't exist at the parent (NXDOMAIN), has no NS, or no NS IP answers (timeouts, REFUSED, lame)
2. `parent unsigned` — the parent zone isn't secure from the root
3. `unsigned` — no DS and no DNSKEY on any server
4. `signed but not anchored` — DNSKEY present, no DS at the parent
5. `broken` — DS present but the chain fails on every responsive server (including DS present with no DNSKEY, and a bad denial proof)
6. `inconsistent` — servers differ in signed/unsigned state, validation outcome, or DNSKEY set
7. `secure` — every check passes on every responsive server

Decisions:
- **Deprecated algorithms (RSASHA1 5/7, RSAMD5 1, DSA 3/6, GOST 12) do NOT change the status.** A correctly chained RSASHA1 zone stays `secure` with a `deprecated_algorithm` problem. Reasons: public resolvers and DNSViz mostly still validate these, which keeps cross-validation clean, and RFC 9905 makes them "insecure", not bogus. The analysis also reports a "strict secure" count that excludes them.
- SHA-1 DS digest (type 1) → `deprecated_digest` problem; status unchanged.
- NSEC3 iterations > 0 or a non-empty salt → `nsec3_params_not_recommended` (RFC 9276); status unchanged.
- An SOA serial mismatch between servers → `soa_serial_mismatch` problem only (propagation lag is normal), NOT `inconsistent`.
- Unresponsive servers among responsive ones → `ns_unreachable` problem; the status comes from the responsive ones.

Problem codes (semicolon-separated): rrsig_expired, rrsig_not_yet_valid, rrsig_invalid, rrsig_missing, ds_no_matching_key, ds_rrsig_invalid, dnskey_missing, dnskey_not_signed_by_ds_key, denial_missing, denial_invalid, deprecated_algorithm, deprecated_digest, nsec3_params_not_recommended, ns_inconsistent, soa_serial_mismatch, ns_parent_child_mismatch, ns_unreachable, lame_delegation, tcp_unsupported, nxdomain. Extend as needed but keep them snake_case.

## Output CSV (PDF format + TCP column; one row per domain)

| Column | Format |
|---|---|
| Rank | Tranco rank, blank if the input has no ranks |
| Domain | the domain name |
| Status | one of the statuses above (PDF wording, with spaces) |
| Nameservers | `name\|IP\|ASN\|prefix\|org` per NS IP, separated by `;` (org added; strip `\|` and `;` from org names) |
| Signature_algorithms | e.g. `13 ECDSAP256SHA256` |
| Hash_algorithms | DS digest types + the NSEC3 hash, e.g. `2 SHA-256` |
| Problems | `;`-separated codes |
| Denial | `NSEC`, or `NSEC3 opt-out=yes iterations=0 salt_length=0` |
| TTLs | `NS=…; DNSKEY=…; DS=…` |
| Signature_validity | earliest RRSIG expiration (UTC) + days remaining |
| TCP | **added**: `yes` / `no` / `partial` (all / no / some NS IPs answer over TCP) |

Store the full per-domain record as JSON in SQLite too, for analysis.

## Cross-validation

- About 300 random domains through DNSViz and a public resolver (1.1.1.1 / 8.8.8.8): AD → secure, SERVFAIL (that succeeds with CD) → broken, otherwise insecure. Report an agreement matrix.
- Plus known domains, e.g. `dnssec-failed.org` (broken). Verify the expected statuses at run time.

## Testing

No network in tests. Build a simulated signed hierarchy (synthetic root → TLD → domains, ECDSA P-256 keys) served by fake in-process authoritative servers behind the transport interface in query.py. Include one domain per status and per major problem (expired RRSIG, DS mismatch, NSEC3 opt-out, compact denial, an inconsistent server, RSASHA1). Then run a 1k and a 10k Tranco sample on EC2 before the full run.

## Scale / schedule

- About 25–40M queries total. Target ~250+ qps with per-NS-IP limits (~20 qps per IP, configurable).
- The full 1M should take ~1–2 days; SQLite resume makes it safe to stop and restart.
- Week plan: days 1–2 build + tests; day 3 EC2 setup + network check + 10k test run; days 4–5 full 1M scan; day 6 cross-validation + analysis; day 7 buffer.

## Tranco list

- **List ID: `94LZ2`** (https://tranco-list.eu/list/94LZ2). The user has the file `tranco_94LZ2-1m.csv.zip`, which contains `top-1m.csv`: 1,000,000 rows in `rank,domain` format with no header (row 1 is `1,google.com`).
- Record the list ID and the download date in the run metadata. Don't commit the 22 MB CSV to git: download it on EC2 or upload it there.

## Open items

- GitHub repo name (the user is creating it).
