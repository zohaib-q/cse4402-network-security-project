"""DNSSEC algorithm names and deprecation flags from the IANA registries (Krish).

Reads the IANA CSVs from data/ (downloaded by prepare_data.py) and falls back to
an embedded table when they're missing.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .record import DomainRecord


class AlgorithmRegistry:
    @classmethod
    def load(cls, data_dir: Path | None = None) -> "AlgorithmRegistry":
        """Load from data_dir; use the embedded table when files are missing."""
        raise NotImplementedError("Krish: AlgorithmRegistry.load")

    def sig_alg_name(self, n: int) -> str:
        """e.g. 13 -> "ECDSAP256SHA256"."""
        raise NotImplementedError

    def digest_name(self, n: int) -> str:
        """DS digest type, e.g. 2 -> "SHA-256"."""
        raise NotImplementedError

    def nsec3_hash_name(self, n: int) -> str:
        """e.g. 1 -> "SHA-1"."""
        raise NotImplementedError

    def is_deprecated_sig_alg(self, n: int) -> bool:
        raise NotImplementedError

    def is_deprecated_digest(self, n: int) -> bool:
        raise NotImplementedError


def algorithm_problems(rec: "DomainRecord", reg: AlgorithmRegistry) -> list[str]:
    """deprecated_algorithm, deprecated_digest and nsec3_params_not_recommended."""
    raise NotImplementedError("Krish: algorithms.algorithm_problems")
