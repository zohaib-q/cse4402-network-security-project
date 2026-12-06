# cse4402-network-security-project

Measures DNSSEC deployment and correctness across the Tranco top-1M. See `CLAUDE.md` for the design and `Project-Revised.pdf` for the spec.

## Setup

```sh
python3 -m venv .venv            # Python 3.11+
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/python -m pytest     # offline unit tests
./.venv/bin/python -m pytest -m live   # sends real DNS queries; run only where allowed
```

## Run

```sh
python main.py top-1m.csv -o results.csv
```
