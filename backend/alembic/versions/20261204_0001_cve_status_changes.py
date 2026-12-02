"""Keep a durable history of CVE status changes and announce feed outages once.

* ``patch_cve_transitions``: one row per host, CVE, meaning and occurrence of a
  change Praxis observed (exposure confirmed, vendor fix published, qualifying
  update offered, post-update verification). A unique key makes a repeated
  evaluation or inventory scan a no-op, so the history keeps the time and
  meaning of each original transition. ``notified_at`` records the single
  dispatcher run that announced a row.
* ``operator_notices`` and ``operator_notice_hosts``: one announcement about
  fleet state and the hosts it concerns. Each operator's notification points at
  its notice (``notifications.notice_id``) and is read through the operator's
  current fleet scope. A unique key makes a repeated announcement a no-op.
* ``operator_notice_deliveries``: one row per notice and external channel, with
  an exclusive claim and its own attempt count, so a failed channel is retried
  alone and a delivered one never again.
* ``advisory_feed_outages``: one row per stretch during which an enabled feed
  was stale, so each outage is announced once and a recovery follows only an
  announced outage.

The new column is nullable and unused by existing rows. The downgrade drops all
of it, including the notices.

Revision ID: cve_status_changes
Revises: patch_remediation_fair_scan
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "cve_status_changes"
down_revision: Union[str, None] = "patch_remediation_fair_scan"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "patch_cve_transitions",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_key", sa.String(160), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("basis", sa.String(255), nullable=False, server_default=""),
        sa.Column("episode", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("occurred_at", sa.DateTime(), nullable=False),
        sa.Column("detail", postgresql.JSONB(), nullable=True),
        sa.Column("baseline", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("notified_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "system_id",
            "finding_key",
            "kind",
            "basis",
            "episode",
            name="uq_patch_cve_transitions_occurrence",
        ),
        sa.CheckConstraint(
            "kind IN ('host_baseline', 'exposure_confirmed', "
            "'vendor_fix_published', 'update_available', 'verification_pending', "
            "'verified_fixed', 'still_affected')",
            name="patch_cve_transitions_kind_vocab",
        ),
        sa.CheckConstraint("episode >= 1", name="patch_cve_transitions_episode_min"),
    )
    op.create_index("ix_patch_cve_transitions_id", "patch_cve_transitions", ["id"])
    op.create_index(
        "ix_patch_cve_transitions_key",
        "patch_cve_transitions",
        ["finding_key", "occurred_at"],
    )
    op.create_index(
        "ix_patch_cve_transitions_system", "patch_cve_transitions", ["system_id"]
    )
    op.create_index(
        "ix_patch_cve_transitions_unnotified",
        "patch_cve_transitions",
        ["created_at"],
        postgresql_where=sa.text("notified_at IS NULL AND baseline = false"),
    )
    op.create_table(
        "operator_notices",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("event_type", sa.String(50), nullable=False),
        sa.Column("dedupe_key", sa.String(255), nullable=False),
        sa.Column("source_kind", sa.String(32), nullable=True),
        sa.Column("payload", postgresql.JSONB(), nullable=True),
        sa.Column("fanned_out_at", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("dedupe_key", name="uq_operator_notices_dedupe"),
        sa.CheckConstraint(
            "kind IN ('cve', 'feed')", name="operator_notices_kind_vocab"
        ),
    )
    op.create_index("ix_operator_notices_id", "operator_notices", ["id"])
    op.create_index(
        "ix_operator_notices_unfanned",
        "operator_notices",
        ["created_at"],
        postgresql_where=sa.text("fanned_out_at IS NULL"),
    )
    op.create_table(
        "operator_notice_deliveries",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "notice_id",
            sa.Integer(),
            sa.ForeignKey("operator_notices.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "alert_config_id",
            sa.Integer(),
            sa.ForeignKey("alert_configs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("claimed_at", sa.DateTime(), nullable=True),
        sa.Column("claim_token", sa.String(36), nullable=True),
        sa.Column("last_error", sa.String(255), nullable=True),
        sa.Column(
            "alert_history_id",
            sa.Integer(),
            sa.ForeignKey("alert_history.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "notice_id", "alert_config_id", name="uq_operator_notice_deliveries"
        ),
        sa.CheckConstraint(
            "state IN ('pending', 'in_flight', 'handed_off', 'abandoned')",
            name="operator_notice_deliveries_state_vocab",
        ),
    )
    op.create_index(
        "ix_operator_notice_deliveries_id", "operator_notice_deliveries", ["id"]
    )
    op.create_index(
        "ix_operator_notice_deliveries_open",
        "operator_notice_deliveries",
        ["state", "claimed_at"],
        postgresql_where=sa.text("state IN ('pending', 'in_flight')"),
    )
    op.create_table(
        "operator_notice_hosts",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "notice_id",
            sa.Integer(),
            sa.ForeignKey("operator_notices.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_key", sa.String(160), nullable=False, server_default=""),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "notice_id", "finding_key", "system_id", name="uq_operator_notice_hosts"
        ),
    )
    op.create_index("ix_operator_notice_hosts_id", "operator_notice_hosts", ["id"])
    op.create_index(
        "ix_operator_notice_hosts_system", "operator_notice_hosts", ["system_id"]
    )
    op.create_table(
        "advisory_feed_outages",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("source_kind", sa.String(32), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("last_success_at", sa.DateTime(), nullable=True),
        sa.Column("notified_at", sa.DateTime(), nullable=True),
        sa.Column("closed_at", sa.DateTime(), nullable=True),
        sa.Column("closed_by", sa.String(16), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "source_kind", "started_at", name="uq_advisory_feed_outages_start"
        ),
        sa.CheckConstraint(
            "closed_by IS NULL OR closed_by IN ('recovered', 'disabled', "
            "'offline', 'unannounced', 'superseded')",
            name="advisory_feed_outages_closed_by_vocab",
        ),
    )
    op.create_index("ix_advisory_feed_outages_id", "advisory_feed_outages", ["id"])
    op.add_column(
        "notifications",
        sa.Column(
            "notice_id",
            sa.Integer(),
            sa.ForeignKey("operator_notices.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_notifications_notice_id", "notifications", ["notice_id"])


def downgrade() -> None:
    op.drop_index("ix_notifications_notice_id", table_name="notifications")
    op.drop_column("notifications", "notice_id")
    op.drop_table("advisory_feed_outages")
    op.drop_table("operator_notice_deliveries")
    op.drop_table("operator_notice_hosts")
    op.drop_table("operator_notices")
    op.drop_table("patch_cve_transitions")
