"""Evidence -> one status + the full problem list (Krish).

See CLAUDE.md "Statuses" for the precedence order and decisions, and
"Who emits which problem code" for which codes classify adds itself.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .algorithms import AlgorithmRegistry
    from .record import DomainRecord


def classify(rec: "DomainRecord", reg: "AlgorithmRegistry") -> tuple[str, list[str]]:
    """Return (status, sorted list of all problems). Does not modify rec."""
    raise NotImplementedError("Krish: classify.classify")
