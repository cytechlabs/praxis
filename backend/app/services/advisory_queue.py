"""The durable per-host recompute queue and the host assessment lock.

Writers that only need to request or serialize a host computation use this leaf
module instead of depending on the advisory service that performs it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from sqlalchemy import case, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import PatchAdvisoryRecomputeQueue

HOST_ASSESSMENT_LOCK_NAMESPACE = 0x4148  # ASCII "AH"

# Queue reasons that ask for part of a host's work. Coverage is a coverage-only
# assessment; enrichment refreshes the CVE record evidence; the combined reason
# is both. Every other reason (catalog, scope, import) is a full recompute of the
# host and already includes both parts.
COVERAGE_REASON = "coverage"
ENRICHMENT_QUEUE_REASON = "enrichment"
COVERAGE_AND_ENRICHMENT_REASON = "coverage+enrichment"

PARTIAL_REASONS = (
    COVERAGE_REASON,
    ENRICHMENT_QUEUE_REASON,
    COVERAGE_AND_ENRICHMENT_REASON,
)


def lock_host_assessment(db: Session, system_id: int) -> None:
    """Serialize the computations of one host for the rest of the transaction.

    A computation reads the catalog after it holds the lock and commits its rows
    and assessment together, so a slower, older computation can never commit
    over a newer one: whichever runs second reads the state the first left.
    """
    db.execute(
        text("SELECT pg_advisory_xact_lock(:ns, :sid)"),
        {"ns": HOST_ASSESSMENT_LOCK_NAMESPACE, "sid": system_id},
    )


def enqueue_hosts(
    db: Session, system_ids: Iterable[int], reason: str = "catalog"
) -> int:
    """Queue hosts for recomputation. Does not commit: the caller commits it
    together with the change that made the recomputation necessary, so the work
    is recorded if and only if the change is."""
    ids = sorted(set(system_ids))
    if not ids:
        return 0
    now = datetime.utcnow()
    for start in range(0, len(ids), 1000):
        chunk = ids[start : start + 1000]
        stmt = pg_insert(PatchAdvisoryRecomputeQueue).values(
            [
                {
                    "system_id": sid,
                    "reason": reason,
                    "generation": 1,
                    "queued_at": now,
                    "attempts": 0,
                    "created_at": now,
                    "updated_at": now,
                }
                for sid in chunk
            ]
        )
        queue = PatchAdvisoryRecomputeQueue.__table__
        # An already queued host gets a new generation, so a recompute that is
        # running against the older catalog cannot acknowledge this work. A full
        # reason (catalog, scope or import) replaces whatever is queued and is
        # never narrowed by a partial one. Two different partial requests, in
        # either arrival order, are kept together as both.
        incoming, queued = stmt.excluded.reason, queue.c.reason
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=["system_id"],
                set_={
                    "generation": queue.c.generation + 1,
                    "reason": case(
                        (incoming.notin_(PARTIAL_REASONS), incoming),
                        (queued.notin_(PARTIAL_REASONS), queued),
                        (incoming == queued, queued),
                        else_=COVERAGE_AND_ENRICHMENT_REASON,
                    ),
                    "attempts": 0,
                    "last_error": None,
                    "updated_at": now,
                },
            )
        )
    return len(ids)
