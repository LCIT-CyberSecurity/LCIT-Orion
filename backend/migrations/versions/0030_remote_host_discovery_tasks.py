"""Allow remote probe tasks to run bounded host discovery."""

import sqlalchemy as sa
from alembic import op

revision = "0030_remote_host_discovery_tasks"
down_revision = "0029_http_obs"
branch_labels = None
depends_on = None

OLD_KINDS = "kind IN ('tls', 'ssh', 'ipsec', 'dns')"
NEW_KINDS = "kind IN ('tls', 'ssh', 'ipsec', 'dns', 'host_discovery')"


def _replace_sqlite_constraint(expression: str) -> None:
    # Rebuilding the parent table fires ON DELETE SET NULL on imported event links.
    op.execute(
        sa.text(
            "CREATE TEMP TABLE _orion_probe_task_links AS "
            "SELECT id, task_id FROM remote_probe_events WHERE task_id IS NOT NULL"
        )
    )
    with op.batch_alter_table("remote_probe_tasks") as batch:
        batch.drop_constraint("ck_remote_probe_task_kind", type_="check")
        batch.create_check_constraint("ck_remote_probe_task_kind", expression)
    op.execute(
        sa.text(
            "UPDATE remote_probe_events SET task_id = ("
            "SELECT task_id FROM _orion_probe_task_links "
            "WHERE _orion_probe_task_links.id = remote_probe_events.id) "
            "WHERE id IN (SELECT id FROM _orion_probe_task_links)"
        )
    )
    op.execute(sa.text("DROP TABLE _orion_probe_task_links"))


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        # SQLite does not enforce VARCHAR lengths; batch mode safely replaces the check.
        _replace_sqlite_constraint(NEW_KINDS)
    else:
        op.drop_constraint(
            "ck_remote_probe_task_kind", "remote_probe_tasks", type_="check"
        )
        op.create_check_constraint(
            "ck_remote_probe_task_kind", "remote_probe_tasks", NEW_KINDS
        )
        op.alter_column(
            "remote_probe_tasks",
            "kind",
            existing_type=sa.String(length=12),
            type_=sa.String(length=16),
            existing_nullable=False,
        )


def downgrade() -> None:
    bind = op.get_bind()
    has_host_discovery_tasks = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM remote_probe_tasks "
            "WHERE kind = 'host_discovery')"
        )
    ).scalar_one()
    if has_host_discovery_tasks:
        raise RuntimeError(
            "Cannot downgrade while host discovery probe tasks exist"
        )

    if bind.dialect.name == "sqlite":
        _replace_sqlite_constraint(OLD_KINDS)
    else:
        op.drop_constraint(
            "ck_remote_probe_task_kind", "remote_probe_tasks", type_="check"
        )
        op.create_check_constraint(
            "ck_remote_probe_task_kind", "remote_probe_tasks", OLD_KINDS
        )
        op.alter_column(
            "remote_probe_tasks",
            "kind",
            existing_type=sa.String(length=16),
            type_=sa.String(length=12),
            existing_nullable=False,
        )
