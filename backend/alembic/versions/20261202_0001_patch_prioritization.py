"""Record finding timelines and reasoned reviews for patch prioritization.

* ``patch_finding_timelines``: when Praxis first detected a finding on a host
  and when it first observed a fix offered by that host's own repositories.
* ``patch_finding_reviews``: an operator's reasoned review of a potential match,
  scoped to the evidence fingerprint it was written against.
* ``patch_finding_review_events``: the append-only history of every review, so
  replacing a review keeps the earlier decision, reason and evidence.

Neither table holds a verdict. Both are recomputable-adjacent history: the
downgrade drops them with the observations they hold, and advisories,
applicability and CVE evidence are untouched.

Revision ID: patch_prioritization
Revises: vulnerability_enrichment
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "patch_prioritization"
down_revision: Union[str, None] = "vulnerability_enrichment"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _timestamps() -> list:
    return [
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "patch_finding_timelines",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_key", sa.String(160), nullable=False),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("package_arch", sa.String(32), nullable=False, server_default=""),
        sa.Column("episode", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_detected_at", sa.DateTime(), nullable=False),
        sa.Column("episode_started_at", sa.DateTime(), nullable=True),
        sa.Column("fix_first_available_at", sa.DateTime(), nullable=True),
        sa.Column("fix_available_version", sa.String(255), nullable=True),
        sa.Column("fix_last_observed_at", sa.DateTime(), nullable=True),
        sa.Column("episode_fix_first_available_at", sa.DateTime(), nullable=True),
        sa.Column("episode_fix_available_version", sa.String(255), nullable=True),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint(
            "system_id",
            "finding_key",
            "package_name",
            "package_arch",
            name="uq_patch_finding_timelines_target",
        ),
        sa.CheckConstraint("episode >= 1", name="patch_finding_timelines_episode_min"),
    )
    op.create_index("ix_patch_finding_timelines_id", "patch_finding_timelines", ["id"])
    op.create_index(
        "ix_patch_finding_timelines_system", "patch_finding_timelines", ["system_id"]
    )
    op.create_index(
        "ix_patch_finding_timelines_key", "patch_finding_timelines", ["finding_key"]
    )

    op.create_table(
        "patch_finding_reviews",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_key", sa.String(160), nullable=False),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("package_arch", sa.String(32), nullable=False, server_default=""),
        sa.Column("decision", sa.String(24), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_fingerprint", postgresql.JSONB(), nullable=False),
        sa.Column(
            "reviewed_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("reviewer_username", sa.String(150), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint(
            "system_id",
            "finding_key",
            "package_name",
            "package_arch",
            name="uq_patch_finding_reviews_target",
        ),
        sa.CheckConstraint(
            "decision IN ('likely_affected', 'likely_not_affected', "
            "'needs_investigation')",
            name="patch_finding_reviews_decision_vocab",
        ),
    )
    op.create_index("ix_patch_finding_reviews_id", "patch_finding_reviews", ["id"])
    op.create_index(
        "ix_patch_finding_reviews_system", "patch_finding_reviews", ["system_id"]
    )

    op.create_table(
        "patch_finding_review_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_key", sa.String(160), nullable=False),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("package_arch", sa.String(32), nullable=False, server_default=""),
        sa.Column("decision", sa.String(24), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_fingerprint", postgresql.JSONB(), nullable=False),
        sa.Column("evidence_basis", sa.String(64), nullable=False),
        sa.Column("supersedes_event_id", sa.Integer(), nullable=True),
        sa.Column(
            "reviewed_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("reviewer_username", sa.String(150), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(), nullable=False),
        *_timestamps(),
        sa.CheckConstraint(
            "decision IN ('likely_affected', 'likely_not_affected', "
            "'needs_investigation')",
            name="patch_finding_review_events_decision_vocab",
        ),
    )
    op.create_index(
        "ix_patch_finding_review_events_id", "patch_finding_review_events", ["id"]
    )
    op.create_index(
        "ix_patch_finding_review_events_target",
        "patch_finding_review_events",
        ["system_id", "finding_key", "package_name", "package_arch"],
    )


def downgrade() -> None:
    op.drop_table("patch_finding_review_events")
    op.drop_table("patch_finding_reviews")
    op.drop_table("patch_finding_timelines")
