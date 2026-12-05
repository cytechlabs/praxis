"""Record the origin of package update candidates and operator repository trust.

* ``package_updates``: ``origin_repo``, ``origin_channel`` and
  ``origin_priority`` say which repository, channel and effective priority
  offered the candidate, and ``origin_instances`` how many distinct instances
  offer exactly that version ``origin_sources`` every one of them (to a cap) and
  ``origin_sources_complete`` whether that is the whole set. Existing rows start NULL (not collected) until
  the next scan.
* ``packages``: ``install_origin_repo``, ``install_origin_evidence`` and
  ``install_origin_identity`` record where the installed revision came from
  when the package manager recorded it, and for which exact identity.
  Existing rows start NULL (unknown).
* ``update_origin_trusts``: repositories an administrator trusts as sources of
  package updates, and whether an unknown or different installed origin is
  accepted for candidates from the repository. Nothing is trusted by default.

The downgrade drops the added columns and the table, and the recorded origins
and trust entries with them.

Revision ID: update_origin_trust
Revises: advisory_feed_sync
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "update_origin_trust"
down_revision: Union[str, None] = "advisory_feed_sync"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "package_updates", sa.Column("origin_repo", sa.String(500), nullable=True)
    )
    op.add_column(
        "package_updates", sa.Column("origin_channel", sa.String(255), nullable=True)
    )
    op.add_column(
        "package_updates", sa.Column("origin_priority", sa.Integer(), nullable=True)
    )
    op.add_column(
        "package_updates", sa.Column("origin_instances", sa.Integer(), nullable=True)
    )
    op.add_column(
        "package_updates",
        sa.Column("origin_sources", postgresql.JSONB(), nullable=True),
    )
    op.add_column(
        "package_updates",
        sa.Column("origin_sources_complete", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "packages", sa.Column("install_origin_identity", sa.String(300), nullable=True)
    )
    op.add_column(
        "packages", sa.Column("install_origin_repo", sa.String(500), nullable=True)
    )
    op.add_column(
        "packages", sa.Column("install_origin_evidence", sa.String(32), nullable=True)
    )
    op.create_table(
        "update_origin_trusts",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("label", sa.String(120), nullable=False),
        sa.Column("package_manager", sa.String(8), nullable=False),
        sa.Column("origin", sa.String(500), nullable=False),
        sa.Column("channels", postgresql.JSONB(), nullable=True),
        sa.Column(
            "enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column(
            "allow_installed_origin_change",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("notes", sa.String(500), nullable=True),
        sa.Column(
            "created_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "updated_by",
            sa.Integer(),
            sa.ForeignKey("user.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "package_manager", "origin", name="uq_update_origin_trusts_origin"
        ),
        sa.CheckConstraint(
            "package_manager IN ('apt', 'rpm')",
            name="update_origin_trusts_manager_vocab",
        ),
    )
    op.create_index(
        "ix_update_origin_trusts_id", "update_origin_trusts", ["id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_update_origin_trusts_id", table_name="update_origin_trusts")
    op.drop_table("update_origin_trusts")
    op.drop_column("packages", "install_origin_identity")
    op.drop_column("package_updates", "origin_sources_complete")
    op.drop_column("package_updates", "origin_sources")
    op.drop_column("package_updates", "origin_instances")
    op.drop_column("packages", "install_origin_evidence")
    op.drop_column("packages", "install_origin_repo")
    op.drop_column("package_updates", "origin_priority")
    op.drop_column("package_updates", "origin_channel")
    op.drop_column("package_updates", "origin_repo")
