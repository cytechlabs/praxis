"""Remember when a remediation item was last looked at by the reconcile pass.

``patch_remediation_items.reconcile_checked_at`` is the time the background pass
last examined an item in a bounded scan. The scans order by it, oldest first and
never-examined first, so a few items that cannot make progress (an offline host,
a kernel waiting for a reboot) move to the back of the line instead of using up
every pass and starving the items behind them.

The column is nullable and unused by existing rows. The downgrade drops it.

Revision ID: patch_remediation_fair_scan
Revises: patch_remediation_intent
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "patch_remediation_fair_scan"
down_revision: Union[str, None] = "patch_remediation_intent"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "patch_remediation_items",
        sa.Column("reconcile_checked_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("patch_remediation_items", "reconcile_checked_at")
