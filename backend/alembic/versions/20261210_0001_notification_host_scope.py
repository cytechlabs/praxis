"""Scope host notifications to fleet access and keep read state per reader.

* ``notifications`` gains ``system_id`` (the host a notification is about),
  ``credential_id`` (the credential it reports on, cleared if the credential is
  deleted) and ``host_scoped`` (the row may be shown only to readers whose fleet scope covers
  that host; the id is not a foreign key, so a notification outlives its host
  and then goes to tenant-wide readers only).

* ``notification_hosts``: the hosts a multi-host notification (a job run, a
  bulk operation, a credential change) concerns, one row per host. Such a
  notification is shown only while every one of its hosts is in the reader's
  fleet scope, as the job, operation or credential itself is.

* ``notification_reads``: one reader's read mark on a notification addressed to
  every user, unique per notification and reader.

Existing rows keep their content and read state. A notification, addressed to
one user or to everyone, whose event type always concerns a host or the hosts of
an execution (host key change, connectivity, inventory, package scan, command
and patch approval outcomes, job runs, bulk operations, credential changes,
patch execution and rollback, compliance and remediation events) cannot be tied
to its host after the fact, and its text is never read to find one, so it is
marked ``host_scoped`` without a host: tenant-wide readers still see it, and a
reader with a fleet scope no longer does, even its addressee. A credential
change is also marked ``credential_scoped``. Other existing rows and notices
stay as they are. A broadcast already marked read stays read for everyone, as
that mark did not record who made it. The downgrade drops the
new table and columns, which loses per-reader marks and the host links; the
rows themselves remain.

Revision ID: notification_host_scope
Revises: reboot_automation
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "notification_host_scope"
down_revision: Union[str, None] = "reboot_automation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Event types raised about a single host before notifications recorded one.
_HOST_EVENT_TYPES = (
    "host_key_changed",
    "system_recovered",
    "system_unreachable",
    "system_added",
    "system_removed",
    "package_scan_complete",
    "security_updates",
    "approval_requested",
    "command_approved",
    "command_rejected",
    "command_expired",
    "job_completed",
    "job_failed",
    "job_cancelled",
    "job_rollback",
    "bulk_operation_complete",
    "security",
    "credential_change",
    "patch_approval_approved",
    "patch_approval_rejected",
    "patch.executed",
    "patch.rollback_started",
    "patch.rollback_completed",
    "patch.reboot_required",
    "patch.reboot_completed",
    "compliance.evaluated",
    "remediation.requested",
    "remediation.ready",
    "remediation.executed",
    "remediation.failed",
)


def upgrade() -> None:
    op.add_column(
        "notifications",
        sa.Column("system_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "notifications",
        sa.Column(
            "credential_id",
            sa.Integer(),
            sa.ForeignKey("credentials.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index(
        "ix_notifications_credential_id", "notifications", ["credential_id"]
    )
    op.add_column(
        "notifications",
        sa.Column(
            "credential_scoped",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "notifications",
        sa.Column(
            "host_scoped",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.create_index("ix_notifications_system_id", "notifications", ["system_id"])

    types = sa.text(
        "UPDATE notifications SET host_scoped = true "
        "WHERE notice_id IS NULL AND (type IN :types OR related_job_id IS NOT NULL)"
    ).bindparams(sa.bindparam("types", expanding=True))
    op.get_bind().execute(types, {"types": list(_HOST_EVENT_TYPES)})
    op.execute(
        "UPDATE notifications SET credential_scoped = true "
        "WHERE type IN ('security', 'credential_change')"
    )

    op.create_table(
        "notification_hosts",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "notification_id",
            sa.Integer(),
            sa.ForeignKey("notifications.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("system_id", sa.Integer(), nullable=False),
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
        sa.UniqueConstraint(
            "notification_id", "system_id", name="uq_notification_hosts"
        ),
    )
    op.create_index("ix_notification_hosts_id", "notification_hosts", ["id"])
    op.create_index("ix_notification_hosts_system", "notification_hosts", ["system_id"])

    op.create_table(
        "notification_reads",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "notification_id",
            sa.Integer(),
            sa.ForeignKey("notifications.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "read_at",
            sa.DateTime(),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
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
        sa.UniqueConstraint("notification_id", "user_id", name="uq_notification_reads"),
    )
    op.create_index("ix_notification_reads_id", "notification_reads", ["id"])
    op.create_index("ix_notification_reads_user", "notification_reads", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_notification_hosts_system", table_name="notification_hosts")
    op.drop_index("ix_notification_hosts_id", table_name="notification_hosts")
    op.drop_table("notification_hosts")
    op.drop_index("ix_notification_reads_user", table_name="notification_reads")
    op.drop_index("ix_notification_reads_id", table_name="notification_reads")
    op.drop_table("notification_reads")
    op.drop_index("ix_notifications_system_id", table_name="notifications")
    op.drop_column("notifications", "host_scoped")
    op.drop_column("notifications", "credential_scoped")
    op.drop_index("ix_notifications_credential_id", table_name="notifications")
    op.drop_column("notifications", "credential_id")
    op.drop_column("notifications", "system_id")
