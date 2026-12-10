# cse4402-network-security-project

Measures DNSSEC deployment and correctness across the Tranco top-1M. See `CLAUDE.md` for the design and `Project-Revised.pdf` for the spec.

## Setup

Needs Python 3.11 or newer (`python3 --version`; if it is older, use e.g. `python3.11` in the first venv line).

```sh
git clone https://github.com/zohaib-q/cse4402-network-security-project.git
cd cse4402-network-security-project
python3 -m venv .venv            # Python 3.11+
./.venv/bin/pip install -e ".[dev,crossval]"   # crossval = DNSViz, for cross-validation
./.venv/bin/python -m pytest     # offline unit tests
./.venv/bin/python -m pytest -m live   # sends real DNS queries; run only where allowed
./.venv/bin/dnsviz probe -h      # check that DNSViz is installed (prints its usage)
```

## Run

```sh
source .venv/bin/activate
python -m dnssec_scan.prepare_data          # once: Tranco, RouteViews, CAIDA, IANA, root anchors -> data/
python -m dnssec_scan.check_network         # UDP/TCP port 53, interception, IPv6
python main.py top-1m.csv -o results.csv    # writes 4 CSV files (see Columns) + results.sqlite; rerun to resume
```

`prepare_data` downloads about 160 MB and takes 1–2 minutes. `top-1m.csv` (Tranco list 94LZ2) is in the repo.

Test on a slice first: `python main.py top-1m.csv --limit 1000 -o results-1k.csv`. The full 1M scan takes many
hours; `AWS_SETUP.md` describes running it on an EC2 instance.

## Cross-validation and analysis

```sh
# Known test domains (dnssec-failed.org etc.) into the same database:
python -m dnssec_scan.crossval --db results-1k.sqlite --out crossval-1k   # first run writes crossval-1k/known_domains.txt
python main.py crossval-1k/known_domains.txt --db results-1k.sqlite -o results-1k.csv

# Compare with 1.1.1.1, 8.8.8.8 and DNSViz:
python -m dnssec_scan.crossval --db results-1k.sqlite --out crossval-1k --dnsviz

# Tables and charts:
python -m dnssec_scan.analysis --db results-1k.sqlite
```

crossval samples 300 random domains plus 100 extra signed ones (`--sample`,
`--signed-extra`), plus the known test domains, and writes
`crossval_domains.csv`, `matrix_resolver.csv`, `matrix_dnsviz.csv`, `known.csv`
and `summary.txt`.

DNSViz notes:
- `--dnsviz` stops with an error if DNSViz isn't installed (`pip install -e ".[crossval]"`).
- DNSViz runs one domain at a time on macOS (about 10–15 s each, so ~1.5 h for
  400 domains) and in parallel on Linux. `--dnsviz-limit N` caps how many it checks.
- On a machine without IPv6, DNSViz is run with `-4` automatically.
- Graphviz is not needed: crossval uses only `dnsviz probe` and `dnsviz grok`.

## Results file: statuses, problems and columns

This section defines every value in the results CSV files: one row per domain.

### How a domain is measured

For each domain the scanner:

1. Walks down from the root to the domain's parent zone (e.g. `com`) and asks the parent's authoritative servers for the domain's NS records, glue and DS records. It also checks that the parent zone is itself validly signed from the root trust anchor (IANA `root-anchors.xml`).
2. Resolves every NS name to all of its IPv4 and IPv6 addresses. It maps each address to its BGP prefix and origin AS (RouteViews RIBs) and the AS to its organization (CAIDA AS-to-Organization).
3. Queries **each name-server address separately**. It sends no recursion, uses EDNS0 with a 1232-byte buffer and sets the DO bit. Each address is asked for:
   - the apex SOA, over UDP and then over TCP
   - the apex DNSKEY
   - the apex NS
   - if the zone is signed (a DS at the parent, or a DNSKEY on any server):
     - the apex A record
     - a random nonexistent name (`<12 random letters>.<domain>`)
     - when that name is answered with a synthesized record, the apex for type NULL, to obtain a NODATA proof.

   IPv6 addresses are probed only when the measurement machine has IPv6 connectivity. Otherwise they are listed but not probed.
4. Validates each server's answers on their own, then compares the servers (see Statuses).

"Responsive server" means a name-server address that returned an **authoritative** answer (rcode NOERROR, AA flag set, the zone's SOA in the answer section) to the SOA query over UDP. If the UDP reply was truncated, the answer was taken from the TCP retry. Timeouts are retried twice, with backoff, before an address counts as unresponsive.

Signatures are checked against the time the domain was scanned, not the start of the run.

TCP support belongs to a server address, and large providers serve thousands of domains from one address. So once an address has answered the SOA query over TCP, later domains on it reuse that result instead of opening a new connection (which trips providers' connection limits). TCP failures are never reused: each domain tests again.

### Statuses

Each domain gets exactly one status: the first one in this list whose condition holds.

| Status | Definition |
|---|---|
| `unreachable` | The domain could not be measured. Either the parent answered NXDOMAIN for it (`nxdomain`), or it is not delegated (`no_zone_cut`), or it has no NS name with a usable address, or no server of the parent zone answered. Or none of its probed name-server addresses is responsive. |
| `parent unsigned` | The parent zone is not validly signed from the root (an insecure delegation somewhere above, or `parent_chain_invalid`). A validator cannot reach this domain securely, whatever the domain does. |
| `unsigned` | No DS at the parent, and no responsive server returns a DNSKEY RRset. |
| `signed but not anchored` | At least one responsive server returns a DNSKEY RRset, but the parent has no DS for the domain. Validators treat the domain as insecure. Also used when every DS uses an algorithm or digest that cannot be verified (`unsupported_algorithm`), because validators treat that as insecure too. |
| `broken` | A DS is at the parent and validation fails on **every** responsive server, or the DS RRset's own signature is invalid (`ds_rrsig_invalid`). A validating resolver returns SERVFAIL for the domain. |
| `inconsistent` | A DS is at the parent and the responsive servers disagree: validation succeeds on some and fails on others, or they serve different DNSKEY RRsets. Always comes with `ns_inconsistent`. A validator succeeds or fails depending on which server it asks. |
| `secure` | A DS is at the parent, and on every responsive server the full chain validates: DS → DNSKEY → SOA, NS, A and the denial-of-existence proofs. Every server serves the same DNSKEY RRset. |

Deprecated algorithms, SOA serial differences and the other informational problems below never change the status. For example, a correctly chained RSASHA1 zone is `secure` with the problem `deprecated_algorithm`.

### Problems

The `Problems` column lists every code that applies, `;`-separated. A per-server code applies to the domain when **at least one** responsive server shows it.

#### Chain-of-trust failures (per server)

A server is "chain-invalid" if it has any of these. The status is then `broken` (all servers) or `inconsistent` (some servers).

| Code | Precise definition |
|---|---|
| `dnskey_missing` | The parent has a DS for the domain, but the server returns no DNSKEY RRset at the apex. |
| `ds_no_matching_key` | The parent has a DS (with an algorithm and digest type that can be verified) and the server returns DNSKEYs, but no DNSKEY matches any DS. A match needs the same key tag and algorithm, and a digest of the DNSKEY (RFC 4034 §5.1.4) equal to the DS digest. |
| `dnskey_not_signed_by_ds_key` | A DNSKEY matches a DS, but none of the RRSIGs over the DNSKEY RRset was made by a DS-matched key (the RRset is signed only by other keys). |
| `rrsig_missing` | An RRset that must be signed comes with no RRSIG. The RRsets checked are the DNSKEY RRset, the apex SOA, NS and A RRsets, the NSEC/NSEC3 records of each negative answer, and any positive answer to the nonexistent-name query. |
| `rrsig_invalid` | An RRset has RRSIGs, but none is cryptographically valid: the signature does not verify with the DNSKEY of the same key tag and algorithm, or no such DNSKEY exists, or the signer name is not the zone's apex. Reported only when no RRSIG over the RRset is both valid and inside its validity window. |
| `rrsig_expired` | No RRSIG over an RRset is valid and current, and at least one has an expiration time before the scan time. |
| `rrsig_not_yet_valid` | No RRSIG over an RRset is valid and current, and at least one has an inception time after the scan time. |
| `denial_missing` | A negative answer carries no NSEC or NSEC3 records in its authority section. The negative answers checked are NXDOMAIN for the random nonexistent name, NODATA for the apex A record when the apex has none, and NODATA for apex type NULL. A wildcard-synthesized answer, which must also prove the original name doesn't exist, counts too. |
| `denial_invalid` | NSEC/NSEC3 records are present but do not prove the denial, or their own signatures are missing or invalid. For NXDOMAIN with NSEC, the proof must cover the name and the source-of-synthesis wildcard, and must not come from a delegation point. For NXDOMAIN with NSEC3 (RFC 5155 §8.4), it needs a closest-encloser match, a next-closer cover and a wildcard cover. For NODATA, the matching NSEC/NSEC3 type bitmap must not contain the queried type or CNAME. NSEC3 records that disagree on iterations or salt also fail. Compact denial ("black lies", RFC 9824) is accepted as a valid NODATA proof. |

#### Other per-server code

| Code | Precise definition |
|---|---|
| `unsupported_algorithm` | Every DS for the domain uses a signing algorithm or digest type that the tool's crypto library cannot verify (e.g. ECC-GOST 12, GOST digest 3). Validators treat such a domain as insecure, so this never makes it `broken`. |

#### Per-domain codes (from the delegation)

| Code | Precise definition |
|---|---|
| `nxdomain` | A server of the parent zone (or of a zone above it) answers NXDOMAIN for the domain: it is not registered or has been removed. |
| `no_zone_cut` | The parent zone answers authoritatively for the domain name instead of referring to name servers: there is no delegation, so the domain is not a zone of its own. |
| `ds_rrsig_invalid` | The parent zone is signed and returns a DS RRset for the domain, but the DS RRset's RRSIG does not validate with the parent's DNSKEYs (invalid, missing, expired or not yet valid). The status is `broken`. |
| `parent_chain_invalid` | The parent zone, or a zone above it, fails validation from the root: it has a DS but its DNSKEY RRset does not validate from that DS, no DNSKEY answer was obtained, or its DS RRset's signature is invalid. The status is `parent unsigned`. |

#### Comparisons across servers, and informational codes

| Code | Precise definition |
|---|---|
| `ns_unreachable` | At least one probed name-server address is not responsive. The SOA query over UDP timed out after retries, was answered REFUSED or SERVFAIL, failed with a network error, or was malformed. Or the SOA was answered but the following DNSKEY query timed out. |
| `lame_delegation` | At least one probed name-server address replies, but not authoritatively for the domain: no AA flag, no SOA for the zone in the answer, or e.g. NXDOMAIN. |
| `ns_inconsistent` | The responsive servers disagree on the validation outcome or on the DNSKEY RRset (always with status `inconsistent`). |
| `ns_rrset_mismatch` | The responsive servers return different apex NS RRsets (compared as sets of names). |
| `ns_parent_child_mismatch` | The NS set in the parent's delegation differs from the apex NS RRset returned by at least one responsive server. |
| `soa_serial_mismatch` | The responsive servers return different SOA serial numbers (usually propagation delay between primary and secondaries). |
| `tcp_unsupported` | At least one responsive server does not give an authoritative SOA answer over TCP (no connection, timeout, error rcode or a non-authoritative reply). DNSSEC answers too large for UDP then cannot be fetched from it. |
| `deprecated_algorithm` | A DNSKEY or RRSIG on any server uses a signing algorithm that the IANA registry marks MUST NOT for DNSSEC signing (RFC 9904/9905): RSAMD5 (1), DSA (3), RSASHA1 (5), DSA-NSEC3-SHA1 (6), RSASHA1-NSEC3-SHA1 (7) or ECC-GOST (12). |
| `deprecated_digest` | A DS at the parent uses a digest type that the IANA registry marks MUST NOT for DNSSEC delegation: SHA-1 (1) or GOST R 34.11-94 (3). |
| `nsec3_params_not_recommended` | The zone's NSEC3 records use more than 0 additional iterations or a non-empty salt, against RFC 9276. |

### Columns

Every run writes four files:

| File | Contents |
|---|---|
| `results.csv` | One row per domain, every domain scanned (it gives the deployment rate). |
| `results-nameservers.csv` | One row per name-server address of those domains (see Name-server file). |
| `results-signed.csv` | Only the domains protected by DNSSEC: the parent has a DS record for them. Domains that publish DNSKEYs without a DS (status `signed but not anchored`) are not included: validators treat them as unsigned. They are counted by status in `results.csv`. |
| `results-signed-nameservers.csv` | The name servers of the domains in `results-signed.csv`. |

Every empty cell is written as `-`, meaning "not applicable" (e.g. no signatures, no rank). Lists inside a cell are `;`-separated.

#### Domain files (`results.csv`, `results-signed.csv`)

| Column | Meaning |
|---|---|
| `Rank` | Tranco rank (list `94LZ2`); `-` if the input list had no ranks. |
| `Domain` | The registrable domain (Public Suffix List, ICANN section). |
| `Status` | See Statuses. |
| `NS_IPv4_count`, `NS_IPv6_count` | The number of distinct IPv4 / IPv6 addresses of all the domain's name servers. `0` when names were found but none has an address of that version; `-` when no name server was found (e.g. `nxdomain`). Each address is listed in the name-server file. |
| `Signature_algorithm_count` | How many distinct signing algorithms the domain uses: the union of the DNSKEY algorithms and the RRSIG algorithms seen on any server. |
| `Signature_algorithm_1` … `_N` | One algorithm per column, as `number name` (e.g. `8 RSASHA256`), in increasing number. A domain uses more than one during an algorithm rollover or when it signs with two algorithms. The number of these columns is the largest count in the file. |
| `Hash_algorithms` | The DS digest types at the parent (e.g. `2 SHA-256`), plus the NSEC3 hash algorithm marked `(NSEC3)`. |
| `RSA_key_sizes` | Each distinct RSA DNSKEY (algorithms 1, 5, 7, 8, 10): role (`KSK` = SEP flag set, flags 257; `ZSK` = flags 256), key tag and modulus size, e.g. `KSK 33751 2048 bits;ZSK 18303 1280 bits`. `-` if the domain has no RSA key. |
| `RSA_key_below_2048` | `yes` if any RSA DNSKEY is shorter than 2048 bits; `no` if the domain has RSA keys and all are at least 2048 bits; `-` if it has no RSA key. |
| `Problems` | See Problems. |
| `Denial` | How the zone proves nonexistence: `NSEC`, or `NSEC3 opt-out=… iterations=… salt_length=…`. `compact=yes` marks compact denial (black lies); `wildcard=yes` marks a wildcard answer. Several values appear only when servers differ. |
| `TTLs` | `NS=` TTL of the apex NS RRset from the child's servers, `DNSKEY=`, `DS=` (from the parent). |
| `Signature_validity` | The earliest RRSIG expiration seen on the responsive servers (UTC), and the days left at scan time. |
| `TCP_supported` | Whether the responsive name servers **support** TCP: `yes` = every one gives an authoritative SOA answer over TCP; `no` = none does; `partial` = some do. `yes` does not mean the servers use only TCP: see the next column. |
| `TCP_forced` | Whether the responsive name servers **force** TCP by truncating their UDP replies: `yes` = every one does, `no` = none does, `partial` = some do. A server forces TCP when even a plain SOA answer (asked without DNSSEC records, about 100 bytes) comes back over UDP with the TC flag set. A signed SOA that is truncated only because its signatures exceed the 1232-byte UDP buffer is normal and does not count. |

#### Name-server files (`results-nameservers.csv`, `results-signed-nameservers.csv`)

One row per name-server address of each domain, in the same domain order as the domain file.

| Column | Meaning |
|---|---|
| `Rank`, `Domain` | The domain, as in the domain file. |
| `NS_serial` | The row number within the domain: 1, 2, … restarting at 1 for the next domain. |
| `NS_name` | The NS name. Names from the parent's delegation come first (sorted), then any other name the domain's own servers list. |
| `IP_version` | `4` or `6`. IPv4 addresses come before IPv6 addresses for each name. |
| `IP` | One address of that name. A name with no address gets one row with `-` here. An address shared by two names appears under each. |
| `ASN`, `Prefix` | The origin AS number of the address and the most specific announced BGP prefix that contains it (RouteViews). |
| `Org` | The organization of that AS (CAIDA AS-to-Organization). |
