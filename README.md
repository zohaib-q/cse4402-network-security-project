# cse4402-network-security-project

Measures DNSSEC deployment and correctness across the Tranco top-1M. See `CLAUDE.md` for the design and `Project-Revised.pdf` for the spec.

## Setup

```sh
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
python main.py top-1m.csv -o results.csv    # writes results.csv + results.sqlite; rerun to resume
```

Test on a slice first: `python main.py top-1m.csv --limit 1000 -o results-1k.csv`.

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
