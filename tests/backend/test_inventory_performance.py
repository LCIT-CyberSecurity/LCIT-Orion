"""Controlled large-inventory measurement; fixtures are synthetic and removed afterward."""
from __future__ import annotations

import os
import time
import tracemalloc
import uuid
from datetime import UTC, datetime

from sqlalchemy import create_engine, delete, event
from sqlalchemy.orm import Session as DbSession

from orion_app.models import ScanRun, Target
from orion_app.services.technical_inventory import list_services


def test_large_inventory_page_is_bounded_and_measured(user):
    engine = create_engine(os.environ["ORION_DATABASE_URL"])
    prefix = f"lst76-perf-{uuid.uuid4().hex[:10]}"
    targets = [
        Target(name=f"{prefix}-{index:04d}", value=f"{prefix}-{index:04d}.example.test", kind="fqdn", ports="443")
        for index in range(1000)
    ]
    now = datetime.now(UTC)
    run = ScanRun(
        fingerprint=uuid.uuid4().hex,
        status="completed",
        name="LST-76 synthetic inventory benchmark",
        config_snapshot={"remote_probe_ids": []},
        queued_at=now,
        finished_at=now,
        service_observations=[
            {"target": target.value, "transport": "tcp", "port": 443, "service": "https",
             "product": "benchmark", "version": "1.0", "status": "observed", "method": "synthetic"}
            for target in targets
        ],
    )
    query_count = 0

    def count_query(*_args, **_kwargs):
        nonlocal query_count
        query_count += 1

    try:
        with DbSession(engine) as db:
            db.add_all(targets)
            db.add(run)
            db.commit()

            event.listen(engine, "before_cursor_execute", count_query)
            tracemalloc.start()
            started = time.perf_counter()
            page = list_services(
                db, q=prefix, protocol=None, port=None, target_id=None, os_query="", technology_query="",
                status=None, si_id=None, zone_id=None, limit=50, offset=0,
            )
            service_seconds = time.perf_counter() - started
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            event.remove(engine, "before_cursor_execute", count_query)

        api_started = time.perf_counter()
        response = user.get("/api/inventory/services", params={"q": prefix, "limit": 50})
        api_seconds = time.perf_counter() - api_started

        print(
            "LST-76 benchmark: assets=1000 observations=1000 page=50 "
            f"service_seconds={service_seconds:.4f} api_seconds={api_seconds:.4f} "
            f"queries={query_count} peak_mib={peak_bytes / (1024 * 1024):.2f}"
        )
        assert page["pagination"]["total"] == 1000
        assert len(page["items"]) == 50
        assert query_count < 50
        assert peak_bytes < 256 * 1024 * 1024
        assert response.status_code == 200, response.text
        assert response.json()["pagination"]["total"] == 1000
        assert len(response.json()["items"]) == 50
        assert service_seconds < 15 and api_seconds < 15
    finally:
        with DbSession(engine) as db:
            db.execute(delete(ScanRun).where(ScanRun.id == run.id))
            db.execute(delete(Target).where(Target.value.like(f"{prefix}-%")))
            db.commit()
        engine.dispose()
