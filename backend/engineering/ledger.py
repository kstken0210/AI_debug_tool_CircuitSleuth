"""[B12b] Shared Evidence Ledger for Deterministic Solvers (single numbering helper).

- ID: B12b | Job: Provide sequential E01/E02/... EvidenceItem allocation shared across Zone A/B/C/D solvers
- Depends on: B04 (schemas)
- Test: pytest tests/test_i2c_pipeline.py -v
"""

from __future__ import annotations

from typing import Any

from context.schemas import EvidenceItem


class EvidenceLedger:
    """Collects sequential EvidenceItem records (E01, E02, ...) for one solver invocation."""

    def __init__(self) -> None:
        self.items: list[EvidenceItem] = []

    def add(self, **kwargs: Any) -> str:
        eid = f"E{len(self.items) + 1:02d}"
        self.items.append(EvidenceItem(id=eid, **kwargs))
        return eid
