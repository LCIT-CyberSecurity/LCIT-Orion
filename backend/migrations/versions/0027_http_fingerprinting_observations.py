"""Persist optional, bounded HTTP response header observations separately from crypto grades."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0027_http_fingerprinting_observations"
down_revision = "0026_ssh_no_service_status"
branch_labels = None
depends_on = None
JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("scan_runs", sa.Column("http_observations", JSON, nullable=True))


def downgrade() -> None:
    has_observations = op.get_bind().execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM scan_runs WHERE http_observations IS NOT NULL)")
    ).scalar_one()
    if has_observations:
        raise RuntimeError("Cannot downgrade while HTTP fingerprinting observations exist")
    op.drop_column("scan_runs", "http_observations")
