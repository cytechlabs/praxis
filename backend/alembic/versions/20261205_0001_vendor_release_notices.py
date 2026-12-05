"""Keep official vendor release notices beside the vendor's CVE records.

* ``vendor_release_notices``: one row per announced patch release, with the
  versions and editions it announces and one statement per security fix. A
  unique key on the vendor and the notice's own id makes a repeated import a
  no-op, and ``origin`` separates a notice retrieved from the vendor (which may
  corroborate a fix) from an unsigned operator import (which never does).

The table is new and nothing reads it until an operator imports a notice. The
downgrade drops it.

Revision ID: vendor_release_notices
Revises: cve_status_changes
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "vendor_release_notices"
down_revision: Union[str, None] = "cve_status_changes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "vendor_release_notices",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("vendor", sa.String(32), nullable=False),
        sa.Column("notice_id", sa.String(512), nullable=False),
        sa.Column("title", sa.String(512), nullable=False),
        sa.Column("url", sa.String(1024), nullable=False),
        sa.Column("published_at", sa.DateTime(), nullable=False),
        sa.Column("effective_at", sa.DateTime(), nullable=False),
        sa.Column("revision", sa.String(64), nullable=True),
        sa.Column("versions", postgresql.JSONB(), nullable=False),
        sa.Column("editions", postgresql.JSONB(), nullable=False),
        sa.Column("fixes", postgresql.JSONB(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("vendor", "notice_id", name="uq_vendor_release_notices_id"),
        sa.CheckConstraint(
            "origin IN ('import', 'fetch')", name="vendor_release_notices_origin_vocab"
        ),
    )
    op.create_index(
        "ix_vendor_release_notices_id", "vendor_release_notices", ["id"], unique=False
    )
    op.create_index(
        "ix_vendor_release_notices_effective",
        "vendor_release_notices",
        ["vendor", "effective_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_vendor_release_notices_effective", "vendor_release_notices")
    op.drop_index("ix_vendor_release_notices_id", "vendor_release_notices")
    op.drop_table("vendor_release_notices")
