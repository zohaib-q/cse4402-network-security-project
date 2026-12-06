"""Summary tables (CSV) and PNG charts from a finished scan (Krish).

Status shares (and "strict secure"), top problems, per-ASN and per-org results,
algorithm usage, NSEC vs NSEC3 / opt-out / iterations, TCP support.
Run: python -m dnssec_scan.analysis
"""

from __future__ import annotations


def main(argv: list[str] | None = None) -> int:
    raise NotImplementedError("Krish: analysis")


if __name__ == "__main__":
    raise SystemExit(main())
