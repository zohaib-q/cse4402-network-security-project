"""Download the input data and record its dates in data/manifest.json.

Tranco (by list ID), RouteViews RIBs for IPv4 and IPv6 (merged into one ipasn.dat),
CAIDA as2org, the IANA algorithm CSVs, and the root trust anchors (root-anchors.xml).
Run: python -m dnssec_scan.prepare_data
"""

from __future__ import annotations


def main(argv: list[str] | None = None) -> int:
    raise NotImplementedError


if __name__ == "__main__":
    raise SystemExit(main())
