"""Run queued reboots automatically and record operator controls.

* ``patch_update_execution_reboots`` gains attempt counters, the verification
  deadline and retry time, the time the background worker last considered the
  row, and a bounded history of sends, verifications and operator actions.

* ``patch_reboot_batch_controls``: the pause or cancellation of one
  execution's pending reboots.

* ``patch_reboot_worker_status``: health of the background reboot worker.

* ``patch_update_plans`` gains the reboot window, by id and definition, that
  approval of the plan covers.

Existing reboot rows keep their state. A row already claimed for sending is
counted as one attempt. Existing plans get no approved window: what their
approval covered cannot be established, so their unsent reboots wait for a new
approved plan. The downgrade drops the new columns and tables, which loses
approved windows, pauses, cancellations and row history. Skipped rows an
operator decided stay skipped.

Revision ID: reboot_automation
Revises: direct_package_operations
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "reboot_automation"
down_revision: Union[str, None] = "direct_package_operations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_ROWS = "patch_update_execution_reboots"
_CONTROLS = "patch_reboot_batch_controls"
_WORKER = "patch_reboot_worker_status"
_PLANS = "patch_update_plans"

_ROW_COLUMNS = (
    "attempt_count",
    "verification_attempt_count",
    "verification_deadline_at",
    "next_verification_at",
    "last_automation_at",
    "history",
)


def _timestamps() -> Sequence[sa.Column]:
    return (
        sa.Column(
            "created_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
    )


def _jsonb(name: str, empty: str) -> sa.Column:
    return sa.Column(
        name,
        postgresql.JSONB(),
        nullable=False,
        server_default=sa.text(f"'{empty}'::jsonb"),
    )


def _counter(name: str) -> sa.Column:
    return sa.Column(name, sa.Integer(), nullable=False, server_default="0")


def upgrade() -> None:
    op.add_column(_PLANS, sa.Column("approval_reboot_window", postgresql.JSONB()))
    op.add_column(_ROWS, _counter("attempt_count"))
    op.add_column(_ROWS, _counter("verification_attempt_count"))
    op.add_column(_ROWS, sa.Column("verification_deadline_at", sa.DateTime()))
    op.add_column(_ROWS, sa.Column("next_verification_at", sa.DateTime()))
    op.add_column(_ROWS, sa.Column("last_automation_at", sa.DateTime()))
    op.add_column(_ROWS, _jsonb("history", "[]"))
    op.execute(f"UPDATE {_ROWS} SET attempt_count = 1 WHERE started_at IS NOT NULL")
    op.create_index(
        "ix_patch_update_execution_reboots_state_due",
        _ROWS,
        ["state", "scheduled_for_at"],
    )

    op.create_table(
        _CONTROLS,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "execution_id",
            sa.Integer(),
            sa.ForeignKey("patch_update_executions.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "actor_user_id",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
        ),
        sa.Column("actor_username", sa.String(255)),
        _jsonb("acknowledged_attempts", "{}"),
        _jsonb("details", "{}"),
        sa.Column("changed_at", sa.DateTime(), nullable=False),
        *_timestamps(),
        sa.UniqueConstraint("execution_id", name="uq_patch_reboot_batch_controls_exec"),
        sa.CheckConstraint(
            "state IN ('active', 'paused', 'canceled')",
            name="patch_reboot_batch_controls_state_vocab",
        ),
        sa.CheckConstraint(
            "source IN ('operator', 'threshold')",
            name="patch_reboot_batch_controls_source_vocab",
        ),
    )
    op.create_index("ix_patch_reboot_batch_controls_id", _CONTROLS, ["id"])

    op.create_table(
        _WORKER,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(32), nullable=False),
        sa.Column("last_started_at", sa.DateTime()),
        sa.Column("last_succeeded_at", sa.DateTime()),
        sa.Column("last_failed_at", sa.DateTime()),
        sa.Column("last_error", sa.Text()),
        _counter("consecutive_failures"),
        _jsonb("last_report", "{}"),
        *_timestamps(),
        sa.UniqueConstraint("name", name="uq_patch_reboot_worker_status_name"),
    )
    op.create_index("ix_patch_reboot_worker_status_id", _WORKER, ["id"])


def downgrade() -> None:
    op.drop_table(_WORKER)
    op.drop_table(_CONTROLS)
    op.drop_index("ix_patch_update_execution_reboots_state_due", table_name=_ROWS)
    for column in _ROW_COLUMNS:
        op.drop_column(_ROWS, column)
    op.drop_column(_PLANS, "approval_reboot_window")
