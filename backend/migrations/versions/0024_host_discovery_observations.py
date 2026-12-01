"""Persist optional ICMP and local-link host discovery observations."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0024_host_discovery_observations"
down_revision = "0023_endpoint_exposure_context"
branch_labels = None
depends_on = None
JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column("scan_runs", sa.Column("host_discovery_observations", JSON, nullable=True))


def downgrade() -> None:
    op.drop_column("scan_runs", "host_discovery_observations")
