"""Schema regression coverage for durable remote probe task kinds."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

MIGRATION_PATH = (
    Path(__file__).parents[2]
    / "backend"
    / "migrations"
    / "versions"
    / "0030_remote_host_discovery_tasks.py"
)
SPEC = importlib.util.spec_from_file_location("migration_0030", MIGRATION_PATH)
assert SPEC is not None and SPEC.loader is not None
MIGRATION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MIGRATION)


def _task_table(connection: sa.Connection) -> None:
    connection.exec_driver_sql("PRAGMA foreign_keys=ON")
    connection.execute(sa.text("CREATE TABLE remote_probes (id CHAR(32) PRIMARY KEY)"))
    connection.execute(
        sa.text(
            "CREATE TABLE remote_probe_tasks ("
            "id CHAR(32) PRIMARY KEY, probe_id CHAR(32) NOT NULL, "
            "kind VARCHAR(12) NOT NULL, "
            "CONSTRAINT ck_remote_probe_task_kind "
            "CHECK (kind IN ('tls', 'ssh', 'ipsec', 'dns')), "
            "FOREIGN KEY(probe_id) REFERENCES remote_probes(id))"
        )
    )
    connection.execute(
        sa.text(
            "CREATE TABLE remote_probe_events ("
            "id CHAR(32) PRIMARY KEY, task_id CHAR(32), "
            "FOREIGN KEY(task_id) REFERENCES remote_probe_tasks(id) ON DELETE SET NULL)"
        )
    )


def test_remote_probe_task_migration_is_reversible_and_preserves_task_kinds() -> None:
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection:
        _task_table(connection)
        with Operations.context(MigrationContext.configure(connection)):
            MIGRATION.upgrade()
        connection.execute(sa.text("INSERT INTO remote_probes VALUES ('probe')"))
        for kind in ("tls", "ssh", "ipsec", "dns", "host_discovery"):
            connection.execute(
                sa.text(
                    "INSERT INTO remote_probe_tasks VALUES (:id, 'probe', :kind)"
                ),
                {"id": kind, "kind": kind},
            )
        connection.execute(
            sa.text("INSERT INTO remote_probe_events VALUES ('event', 'tls')")
        )
        assert connection.scalar(
            sa.text("SELECT task_id FROM remote_probe_events WHERE id = 'event'")
        ) == "tls"
        assert connection.scalar(
            sa.text("SELECT count(*) FROM remote_probe_tasks")
        ) == 5


def test_upgrade_preserves_existing_event_task_links() -> None:
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection:
        _task_table(connection)
        connection.execute(sa.text("INSERT INTO remote_probes VALUES ('probe')"))
        connection.execute(
            sa.text("INSERT INTO remote_probe_tasks VALUES ('task', 'probe', 'tls')")
        )
        connection.execute(
            sa.text("INSERT INTO remote_probe_events VALUES ('event', 'task')")
        )
        with Operations.context(MigrationContext.configure(connection)):
            MIGRATION.upgrade()
        assert connection.scalar(
            sa.text("SELECT task_id FROM remote_probe_events WHERE id = 'event'")
        ) == "task"


def test_remote_probe_task_downgrade_refuses_to_drop_host_discovery_tasks() -> None:
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection:
        _task_table(connection)
        with Operations.context(MigrationContext.configure(connection)):
            MIGRATION.upgrade()
        connection.execute(sa.text("INSERT INTO remote_probes VALUES ('probe')"))
        connection.execute(
            sa.text(
                "INSERT INTO remote_probe_tasks VALUES "
                "('task', 'probe', 'host_discovery')"
            )
        )
        connection.execute(
            sa.text("INSERT INTO remote_probe_events VALUES ('event', 'task')")
        )
        with (
            Operations.context(MigrationContext.configure(connection)),
            pytest.raises(RuntimeError, match="host discovery probe tasks exist"),
        ):
            MIGRATION.downgrade()
        assert connection.scalar(
            sa.text("SELECT count(*) FROM remote_probe_tasks")
        ) == 1
        assert connection.scalar(
            sa.text("SELECT task_id FROM remote_probe_events WHERE id = 'event'")
        ) == "task"


def test_downgrade_restores_legacy_constraint_when_no_new_tasks_exist() -> None:
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection:
        _task_table(connection)
        connection.execute(sa.text("INSERT INTO remote_probes VALUES ('probe')"))
        with Operations.context(MigrationContext.configure(connection)):
            MIGRATION.upgrade()
            connection.execute(
                sa.text("INSERT INTO remote_probe_tasks VALUES ('task', 'probe', 'tls')")
            )
            connection.execute(
                sa.text("INSERT INTO remote_probe_events VALUES ('event', 'task')")
            )
            MIGRATION.downgrade()
        assert connection.scalar(
            sa.text("SELECT task_id FROM remote_probe_events WHERE id = 'event'")
        ) == "task"
        with pytest.raises(sa.exc.IntegrityError):
            connection.execute(
                sa.text(
                    "INSERT INTO remote_probe_tasks VALUES "
                    "('task', 'probe', 'host_discovery')"
                )
            )
