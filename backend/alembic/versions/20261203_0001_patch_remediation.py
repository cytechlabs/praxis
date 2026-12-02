"""Record remediation rules and the per-host package changes they or operators raise.

* ``patch_remediation_rules``: operator-enabled rules that stage or dispatch
  governed package updates for matching findings. A rule has no policy of its
  own; every host keeps its effective patch policy.
* ``patch_remediation_items``: one reviewable package change on one host. A
  partial unique index allows a single active item per host and package, which
  deduplicates overlapping rules, repeated evaluations, retries and restarts.

Neither table holds a verdict, and neither alters plans, executions or
applicability. The downgrade drops both with the coordination state they hold.

Revision ID: patch_remediation
Revises: patch_prioritization
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "patch_remediation"
down_revision: Union[str, None] = "patch_prioritization"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_ACTIVE = (
    "status IN ('staged', 'awaiting_approval', 'approved', "
    "'in_progress', 'verifying', 'held')"
)


def _timestamps() -> list:
    return [
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    ]


def _user(name: str) -> sa.Column:
    return sa.Column(
        name,
        sa.Integer(),
        sa.ForeignKey("user.id", ondelete="SET NULL"),
        nullable=True,
    )


def upgrade() -> None:
    op.create_table(
        "patch_remediation_rules",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("mode", sa.String(16), nullable=False, server_default="stage"),
        sa.Column("scope_kind", sa.String(16), nullable=False, server_default="all"),
        sa.Column("scope_id", sa.Integer(), nullable=True),
        sa.Column(
            "criteria",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        _user("created_by"),
        _user("updated_by"),
        _user("enabled_by"),
        sa.Column("enabled_at", sa.DateTime(), nullable=True),
        sa.Column("disabled_at", sa.DateTime(), nullable=True),
        sa.Column("last_evaluated_at", sa.DateTime(), nullable=True),
        sa.Column("last_evaluation", postgresql.JSONB(), nullable=True),
        *_timestamps(),
        sa.UniqueConstraint("name", name="uq_patch_remediation_rules_name"),
        sa.CheckConstraint(
            "mode IN ('stage', 'dispatch')", name="patch_remediation_rules_mode_vocab"
        ),
        sa.CheckConstraint(
            "scope_kind IN ('all', 'system', 'group', 'smart_group')",
            name="patch_remediation_rules_scope_kind_vocab",
        ),
    )
    op.create_index("ix_patch_remediation_rules_id", "patch_remediation_rules", ["id"])

    op.create_table(
        "patch_remediation_items",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column(
            "rule_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        _user("actor_user_id"),
        sa.Column("actor_username", sa.String(150), nullable=True),
        sa.Column(
            "plan_id",
            sa.Integer(),
            sa.ForeignKey("patch_update_plans.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "plan_host_id",
            sa.Integer(),
            sa.ForeignKey("patch_update_plan_hosts.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "execution_id",
            sa.Integer(),
            sa.ForeignKey("patch_update_executions.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("installed_version", sa.String(255), nullable=True),
        sa.Column("candidate_version", sa.String(255), nullable=True),
        sa.Column(
            "cves",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "rationale",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("waiting", postgresql.JSONB(), nullable=True),
        sa.Column("verification", postgresql.JSONB(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_evaluated_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            "status IN ('staged', 'awaiting_approval', 'approved', 'in_progress', "
            "'verifying', 'held', 'verified_fixed', 'still_affected', 'failed', "
            "'canceled', 'superseded')",
            name="patch_remediation_items_status_vocab",
        ),
        sa.CheckConstraint(
            "origin IN ('manual', 'rule')", name="patch_remediation_items_origin_vocab"
        ),
    )
    op.create_index("ix_patch_remediation_items_id", "patch_remediation_items", ["id"])
    op.create_index(
        "uq_patch_remediation_items_active",
        "patch_remediation_items",
        ["system_id", "package_name"],
        unique=True,
        postgresql_where=sa.text(_ACTIVE),
    )
    op.create_index(
        "ix_patch_remediation_items_plan", "patch_remediation_items", ["plan_id"]
    )
    op.create_index(
        "ix_patch_remediation_items_status", "patch_remediation_items", ["status"]
    )


def downgrade() -> None:
    op.drop_table("patch_remediation_items")
    op.drop_table("patch_remediation_rules")
