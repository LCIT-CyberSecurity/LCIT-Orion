"""Allow explicit no-service SSH probe outcomes."""

import sqlalchemy as sa
from alembic import op

revision = "0026_ssh_no_service_status"
down_revision = "0025_remote_probe_management"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_ssh_observation_status", "run_ssh_observations", type_="check")
    op.create_check_constraint(
        "ck_ssh_observation_status",
        "run_ssh_observations",
        "status IN ('observed','no_service','timeout','filtered','error')",
    )


def downgrade() -> None:
    bind = op.get_bind()
    has_no_service = bind.execute(
        sa.text("SELECT EXISTS (SELECT 1 FROM run_ssh_observations WHERE status = 'no_service')")
    ).scalar_one()
    if has_no_service:
        raise RuntimeError("Cannot downgrade while no_service SSH observations exist")
    op.drop_constraint("ck_ssh_observation_status", "run_ssh_observations", type_="check")
    op.create_check_constraint(
        "ck_ssh_observation_status",
        "run_ssh_observations",
        "status IN ('observed','timeout','filtered','error')",
    )
