"""Asset detail exposes only its exact registered target and sanitized observations."""
from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import Session as DbSession

from orion_app.models import ScanRun

engine = create_engine(os.environ["ORION_DATABASE_URL"])


def test_target_inventory_detail_is_exact_read_only_and_bounded(user):
    value = f"asset-detail-{uuid.uuid4().hex[:10]}.example.org"
    target_response = user.post("/api/targets", json={
        "name": "asset detail fixture", "value": value, "ports": "443", "description": "must not be exposed",
    })
    assert target_response.status_code == 201, target_response.text
    target_id = target_response.json()["id"]
    run_id = None
    try:
        now = datetime.now(UTC)
        run = ScanRun(
            fingerprint=uuid.uuid4().hex, status="completed", name="asset-detail-test",
            config_snapshot={"remote_probe_ids": []}, queued_at=now, finished_at=now,
            service_observations=[{"target": value, "transport": "tcp", "port": 443,
                                   "service": "https", "status": "observed", "method": "fixture"}],
        )
        with DbSession(engine) as db:
            db.add(run)
            db.commit()
            run_id = run.id

        response = user.get(f"/api/targets/{target_id}/inventory")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["asset"]["id"] == target_id
        assert body["asset"]["observations"][0]["value"]["service"] == "https"
        assert "must not be exposed" not in response.text and "owner_id" not in body["asset"]
        assert user.get("/api/targets/00000000-0000-4000-8000-000000000000/inventory").status_code == 404
    finally:
        if run_id:
            with DbSession(engine) as db:
                db.query(ScanRun).filter(ScanRun.id == run_id).delete(synchronize_session=False)
                db.commit()
        assert user.delete(f"/api/targets/{target_id}").status_code == 204
