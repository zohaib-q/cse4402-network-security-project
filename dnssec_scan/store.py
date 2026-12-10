"""SQLite checkpointing, resume and CSV export.

WAL mode; the full record is stored as JSON (DomainRecord.to_json) plus key columns.
scan.py calls save() from a single asyncio thread, once per finished domain.

Each save() commits, so a killed run loses at most the domain in flight;
rerunning skips everything in done_domains().
"""

from __future__ import annotations

import csv
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

from .record import DomainRecord, csv_header, csv_layout, deploys_dnssec, to_csv_row

if TYPE_CHECKING:
    from .algorithms import AlgorithmRegistry

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
    domain    TEXT PRIMARY KEY,
    rank      INTEGER,
    status    TEXT,
    problems  TEXT NOT NULL,      -- ";"-joined, for quick SQL queries
    error     TEXT,
    scan_time TEXT NOT NULL,
    saved_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    record    TEXT NOT NULL       -- DomainRecord.to_json()
);
CREATE INDEX IF NOT EXISTS records_rank ON records (rank);
CREATE INDEX IF NOT EXISTS records_status ON records (status);
"""

# Ranked domains first, by rank; then unranked ones in the order they were saved.
_ORDER = "ORDER BY rank IS NULL, rank, rowid"


class Store:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    # --- run metadata ---------------------------------------------------------

    def set_meta(self, key: str, value: str) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get_meta(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def all_meta(self) -> dict[str, str]:
        return dict(self._db.execute("SELECT key, value FROM meta ORDER BY key"))

    # --- records --------------------------------------------------------------

    def done_domains(self) -> set[str]:
        return {row[0] for row in self._db.execute("SELECT domain FROM records")}

    def save(self, rec: DomainRecord) -> None:
        """Upsert by domain."""
        with self._db:
            self._db.execute(
                "INSERT INTO records (domain, rank, status, problems, error, scan_time, record) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(domain) DO UPDATE SET rank = excluded.rank, "
                "status = excluded.status, problems = excluded.problems, "
                "error = excluded.error, scan_time = excluded.scan_time, "
                "saved_at = excluded.saved_at, record = excluded.record",
                (
                    rec.domain,
                    rec.rank,
                    rec.status,
                    ";".join(rec.problems),
                    rec.error,
                    rec.to_dict()["scan_time"],
                    rec.to_json(),
                ),
            )

    def iter_records(self) -> Iterator[DomainRecord]:
        """All records, ordered by rank (unranked last)."""
        cur = self._db.execute(f"SELECT record FROM records {_ORDER}")
        for (blob,) in cur:
            yield DomainRecord.from_json(blob)

    def count(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM records").fetchone()[0]

    def status_counts(self) -> dict[str | None, int]:
        """Records per status, for progress monitoring."""
        return dict(self._db.execute(
            "SELECT status, COUNT(*) FROM records GROUP BY status ORDER BY COUNT(*) DESC"))

    def export_csv(self, out: Path, algs: "AlgorithmRegistry", *, signed_only: bool = False) -> int:
        """Write the header + one row per domain, ordered by rank; return the row count.

        Two passes: the first sizes the variable column groups (signature
        algorithms, name servers) to the widest record. signed_only keeps the
        domains that deploy DNSSEC (a DS at the parent or a DNSKEY on any server).
        """
        def records() -> Iterator[DomainRecord]:
            return (r for r in self.iter_records() if not signed_only or deploys_dnssec(r))

        layout = csv_layout(records())
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(out.name + ".part")
        rows = 0
        with open(tmp, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(csv_header(layout))
            for rec in records():
                w.writerow(to_csv_row(rec, algs, layout))
                rows += 1
        tmp.replace(out)
        return rows

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
