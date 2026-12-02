"""Record the mutation a host dispatch is about to submit before it is submitted.

``patch_update_execution_hosts.mutation_intent`` holds the exact package
identities and command a dispatcher is about to send to a host, written and
committed together with the claim on the host. A crash after the remote
submission therefore leaves a durable record that a mutation may have happened,
so the host is resolved from fresh package evidence and never dispatched twice.

The column is nullable and unused by existing rows. The downgrade drops it.

Revision ID: patch_remediation_intent
Revises: patch_remediation
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "patch_remediation_intent"
down_revision: Union[str, None] = "patch_remediation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "patch_update_execution_hosts",
        sa.Column("mutation_intent", postgresql.JSONB(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("patch_update_execution_hosts", "mutation_intent")
