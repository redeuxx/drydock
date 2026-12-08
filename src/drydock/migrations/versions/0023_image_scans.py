"""Security scans: what Trivy and Grype found in each image the hosts' containers use, and
how often drydock scans them, in hours (0: only when asked).

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-07
"""

import sqlalchemy as sa
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Native ADD COLUMN: installation is not rebuilt.
    op.add_column(
        "installation",
        sa.Column("security_scan_hours", sa.Integer(), nullable=False, server_default="24"),
    )
    op.create_table(
        "image_scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "host_id",
            sa.Integer(),
            sa.ForeignKey("hosts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("image_id", sa.String(71), nullable=False),
        sa.Column("image", sa.String(500), nullable=False),
        sa.Column("containers", sa.Text(), nullable=False),
        sa.Column("findings", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("scanned_at", sa.DateTime(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.UniqueConstraint("host_id", "image_id", name="uq_image_scans_image"),
    )


def downgrade() -> None:
    op.drop_table("image_scans")
    op.execute("ALTER TABLE installation DROP COLUMN security_scan_hours")
