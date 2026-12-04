"""Record direct and bulk package updates as governed operations.

* ``direct_package_operations``: one row per accepted direct or bulk update
  request. It holds the frozen request, the per-host evidence the caller was
  shown, and the ids of the patch plans generated to carry the work.

* ``direct_package_request_keys``: which operation answered each caller's
  request key, including a submission that joined work already open. The unique
  key on caller and request key makes a retried submission a no-op.

* ``direct_package_audit_outbox``: audit events of those operations, stored with
  the state change they describe until they reach the audit log.

Update history versions are widened so a listed version still fits with an RPM
epoch in front of it.

All three tables are new. Plans, executions and reboot rows keep their own state, so
the downgrade drops only the operation records and any undelivered events. It
narrows the history versions again, which the database refuses, changing nothing,
while a longer value is stored.

Revision ID: direct_package_operations
Revises: package_acquisition_revocations
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "direct_package_operations"
down_revision: Union[str, None] = "package_acquisition_revocations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_HISTORY_VERSIONS = ("old_version", "new_version")


def _resize_history_versions(length: int, existing: int) -> None:
    for column in _HISTORY_VERSIONS:
        op.alter_column(
            "package_history",
            column,
            type_=sa.String(length),
            existing_type=sa.String(existing),
            existing_nullable=True,
        )


def upgrade() -> None:
    _resize_history_versions(64, 50)
    op.create_table(
        "direct_package_operations",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "requested_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("requested_username", sa.String(150), nullable=True),
        sa.Column("actor_ip", sa.String(64), nullable=True),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column(
            "request",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "hosts",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "plan_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index(
        "ix_direct_package_operations_id", "direct_package_operations", ["id"]
    )
    op.create_table(
        "direct_package_request_keys",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "requested_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("request_key", sa.String(64), nullable=False),
        sa.Column("request_digest", sa.String(64), nullable=False),
        sa.Column(
            "operation_id",
            sa.Integer(),
            sa.ForeignKey("direct_package_operations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint(
            "requested_by",
            "request_key",
            name="uq_direct_package_request_keys_caller_key",
        ),
    )
    op.create_index(
        "ix_direct_package_request_keys_id", "direct_package_request_keys", ["id"]
    )
    op.create_index(
        "ix_direct_package_request_keys_operation_id",
        "direct_package_request_keys",
        ["operation_id"],
    )
    op.create_table(
        "direct_package_audit_outbox",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "operation_id",
            sa.Integer(),
            sa.ForeignKey("direct_package_operations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_index(
        "ix_direct_package_audit_outbox_id", "direct_package_audit_outbox", ["id"]
    )
    op.create_index(
        "ix_direct_package_audit_outbox_operation_id",
        "direct_package_audit_outbox",
        ["operation_id"],
    )


def downgrade() -> None:
    _resize_history_versions(50, 64)
    op.drop_index(
        "ix_direct_package_audit_outbox_operation_id",
        table_name="direct_package_audit_outbox",
    )
    op.drop_index(
        "ix_direct_package_audit_outbox_id", table_name="direct_package_audit_outbox"
    )
    op.drop_table("direct_package_audit_outbox")
    op.drop_index(
        "ix_direct_package_request_keys_operation_id",
        table_name="direct_package_request_keys",
    )
    op.drop_index(
        "ix_direct_package_request_keys_id", table_name="direct_package_request_keys"
    )
    op.drop_table("direct_package_request_keys")
    op.drop_index(
        "ix_direct_package_operations_id", table_name="direct_package_operations"
    )
    op.drop_table("direct_package_operations")
