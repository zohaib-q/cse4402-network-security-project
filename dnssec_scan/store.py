"""SQLite checkpointing, resume and CSV export (Krish).

WAL mode; the full record is stored as JSON (DomainRecord.to_json) plus key columns.
scan.py calls save() from a single asyncio thread, once per finished domain.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .algorithms import AlgorithmRegistry
    from .record import DomainRecord


class Store:
    def __init__(self, path: Path) -> None:
        raise NotImplementedError("Krish: Store")

    def set_meta(self, key: str, value: str) -> None:
        raise NotImplementedError

    def get_meta(self, key: str) -> str | None:
        raise NotImplementedError

    def done_domains(self) -> set[str]:
        raise NotImplementedError

    def save(self, rec: "DomainRecord") -> None:
        """Upsert by domain."""
        raise NotImplementedError

    def iter_records(self) -> Iterator["DomainRecord"]:
        raise NotImplementedError

    def export_csv(self, out: Path, algs: "AlgorithmRegistry") -> None:
        """Write CSV_HEADER + one row per domain, ordered by rank."""
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError
