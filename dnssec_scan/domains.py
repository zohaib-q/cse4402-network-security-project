"""Load and normalize domain lists (Krish).

- A Tranco CSV (`rank,domain`, no header) or a plain list (one domain per line).
- Normalize to registrable domains with the ICANN section of the PSL only
  (so `user.github.io` -> `github.io`); lowercase, IDNA -> A-labels, strip the
  trailing dot, drop invalid names.
- Dedupe, keeping the best (lowest) rank.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class DomainEntry:
    rank: int | None
    domain: str  # normalized, lowercase, A-label, no trailing dot


def load_domains(path: str | Path) -> list[DomainEntry]:
    """Sorted by rank; in input order if the input has no ranks."""
    raise NotImplementedError("Krish: domains.load_domains")


def download_tranco(list_id: str, dest_dir: Path) -> Path:
    """Download the Tranco list with this ID; return the path of the CSV."""
    raise NotImplementedError("Krish: domains.download_tranco")
