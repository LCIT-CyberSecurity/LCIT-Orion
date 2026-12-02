"""Persist optional UDP discovery observations separately from TCP and TLS results."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0028_udp_discovery_observations"
down_revision = "0027_host_discovery_observations"
branch_labels = None
depends_on = None
JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("scan_runs", sa.Column("udp_observations", JSON, nullable=True))


def downgrade() -> None:
    has_observations = op.get_bind().execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM scan_runs WHERE udp_observations IS NOT NULL)")
    ).scalar_one()
    if has_observations:
        raise RuntimeError("Cannot downgrade while UDP discovery observations exist")
    op.drop_column("scan_runs", "udp_observations")
