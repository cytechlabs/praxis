"""Keep a durable record of governed installations that stopped vouching.

* ``package_acquisition_revocations``: one row per governed run whose installed
  revision was later observed to be another revision or gone. It is keyed by the
  run, not by the package row, so it outlives the row being recreated, and a
  unique key on the run makes a repeated observation a no-op.

The table is new and nothing reads it until a package scan writes one. The
downgrade drops it.

Revision ID: package_acquisition_revocations
Revises: vendor_release_notices
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "package_acquisition_revocations"
down_revision: Union[str, None] = "vendor_release_notices"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "package_acquisition_revocations",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column(
            "system_id",
            sa.Integer(),
            sa.ForeignKey("systems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("architecture", sa.String(32), nullable=True),
        sa.Column(
            "execution_package_id",
            sa.Integer(),
            sa.ForeignKey(
                "patch_update_execution_host_packages.id", ondelete="CASCADE"
            ),
            nullable=False,
        ),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("observed_identity", sa.String(300), nullable=True),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "execution_package_id", name="uq_package_acquisition_revocations_run"
        ),
        sa.CheckConstraint(
            "reason IN ('different_revision', 'removed')",
            name="package_acquisition_revocations_reason_vocab",
        ),
    )
    op.create_index(
        "ix_package_acquisition_revocations_id",
        "package_acquisition_revocations",
        ["id"],
        unique=False,
    )
    op.create_index(
        "ix_package_acquisition_revocations_system",
        "package_acquisition_revocations",
        ["system_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_package_acquisition_revocations_system", "package_acquisition_revocations"
    )
    op.drop_index(
        "ix_package_acquisition_revocations_id", "package_acquisition_revocations"
    )
    op.drop_table("package_acquisition_revocations")
