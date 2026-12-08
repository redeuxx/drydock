"""Security alerts: the notification target told about new critical and high findings in
the hosts' images (installation.security_target_id; NULL: only the bell).

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Native ADD COLUMN: installation is not rebuilt.
    op.add_column("installation", sa.Column("security_target_id", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.execute("ALTER TABLE installation DROP COLUMN security_target_id")
