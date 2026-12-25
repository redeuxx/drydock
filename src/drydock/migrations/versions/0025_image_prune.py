"""Scheduled image prune: when drydock prunes every enabled host's images
(installation.image_prune_cron; NULL: never by itself) and which images go.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-25
"""

import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Native ADD COLUMN: installation is not rebuilt.
    op.add_column("installation", sa.Column("image_prune_cron", sa.String(100), nullable=True))
    op.add_column(
        "installation",
        sa.Column("image_prune_mode", sa.String(16), nullable=False, server_default="dangling"),
    )


def downgrade() -> None:
    op.execute("ALTER TABLE installation DROP COLUMN image_prune_mode")
    op.execute("ALTER TABLE installation DROP COLUMN image_prune_cron")
