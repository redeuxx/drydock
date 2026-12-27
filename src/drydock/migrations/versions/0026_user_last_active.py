"""When each user was last active (users.last_active_at; NULL: never, as far as known).
Sessions hold it only until they are purged.

Revision ID: 0026
Revises: 0025
Create Date: 2026-12-27
"""

import sqlalchemy as sa
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Native ADD COLUMN: users is not rebuilt.
    op.add_column("users", sa.Column("last_active_at", sa.DateTime(), nullable=True))
    # The best that is known: a session's last use, or the last login. Logins from before
    # the account was created are an older account's with the same name.
    op.execute(
        "UPDATE users SET last_active_at = (SELECT max(t) FROM ("
        "SELECT last_seen_at AS t FROM sessions WHERE user_id = users.id"
        " UNION ALL SELECT ts FROM audit_events WHERE action = 'auth.login'"
        " AND outcome = 'success' AND users.username = actor AND ts >= users.created_at))"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE users DROP COLUMN last_active_at")
