"""The inventory service catalog reads bounded, persisted evidence only."""
from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as DbSession

from conftest import API
from orion_app.models import ScanRun

engine = create_engine(os.environ["ORION_DATABASE_URL"])


def test_observed_service_catalog_filters_paginates_and_keeps_indeterminate_state(user):
    value = f"service-catalog-{uuid.uuid4().hex[:10]}.example.org"
    created = user.post("/api/targets", json={"name": "Catalog fixture", "value": value, "ports": "443,8443"})
    assert created.status_code == 201, created.text
    target_id = created.json()["id"]
    run_id = None
    try:
        now = datetime.now(UTC)
        run = ScanRun(
            fingerprint=uuid.uuid4().hex, status="completed", name="inventory-service-catalog-test",
            config_snapshot={"remote_probe_ids": []}, queued_at=now, finished_at=now,
            service_observations=[
                {"target": value, "transport": "tcp", "port": 443, "service": "https",
                 "product": "nginx", "version": "1.27", "status": "observed", "method": "fixture", "confidence": 0.8},
                {"target": value, "transport": "udp", "port": 8443, "service": "unknown",
                 "status": "filtered", "method": "fixture", "coverage": "No response"},
            ],
        )
        with DbSession(engine) as db:
            db.add(run)
            db.commit()
            run_id = run.id

        page = user.get("/api/inventory/services", params={"target_id": target_id, "limit": 1})
        assert page.status_code == 200, page.text
        body = page.json()
        assert body["pagination"]["total"] == 2 and body["pagination"]["offset"] == 0
        assert len(body["items"]) == 1 and body["items"][0]["asset_id"] == target_id
        assert body["items"][0]["protocol"] == "tcp" and body["items"][0]["value"]["version"] == "1.27"
        next_page = user.get("/api/inventory/services", params={"target_id": target_id, "limit": 1, "offset": 1})
        assert next_page.status_code == 200 and next_page.json()["items"][0]["status"] == "filtered"
        assert user.get("/api/inventory/services", params={"q": "NGINX", "protocol": "tcp"}).json()["pagination"]["total"] == 1
        assert user.get("/api/inventory/services", params={"port": 0}).status_code == 422
        assert user.get("/api/inventory/services", params={"protocol": "icmp"}).status_code == 422
        assert httpx.get(f"{API}/api/inventory/services").status_code == 401
    finally:
        if run_id:
            with DbSession(engine) as db:
                db.query(ScanRun).filter(ScanRun.id == run_id).delete(synchronize_session=False)
                db.commit()
        assert user.delete(f"/api/targets/{target_id}").status_code == 204


def test_observed_service_conflicts_keep_each_source_and_do_not_merge_ambiguous_identity(user):
    value = f"service-conflicts-{uuid.uuid4().hex[:10]}.example.org"
    created = user.post("/api/targets", json={"name": "Conflict fixture", "value": value, "ports": "443"})
    assert created.status_code == 201, created.text
    target_id = created.json()["id"]
    run_id = None
    try:
        now = datetime.now(UTC)
        run = ScanRun(fingerprint=uuid.uuid4().hex, status="completed", name="inventory-conflict-test",
                      config_snapshot={"remote_probe_ids": []}, queued_at=now, finished_at=now,
                      service_observations=[
                          {"target": value, "transport": "tcp", "port": 443, "service": "https", "product": "nginx", "version": "1.27", "source": "scanner A", "method": "source A", "status": "observed", "confidence": 0.9},
                          {"target": value, "transport": "tcp", "port": 443, "service": "https", "product": "apache", "version": "2.4", "source": "scanner B", "method": "source B", "status": "observed", "confidence": 0.7},
                      ])
        with DbSession(engine) as db:
            db.add(run)
            db.commit()
            run_id = run.id

        response = user.get("/api/inventory/services", params={"target_id": target_id})
        assert response.status_code == 200, response.text
        rows = response.json()["items"]
        assert len(rows) == 2 and all(not row["identity_ambiguous"] for row in rows)
        product_conflict = rows[0]["conflicts"]["product"]
        assert {entry["value"] for entry in product_conflict} == {"nginx", "apache"}
        sources = {observation["source"] for entry in product_conflict for observation in entry["observations"]}
        assert sources == {"scanner A", "scanner B"}
        methods = {observation["method"] for entry in product_conflict for observation in entry["observations"]}
        assert methods == {"source A", "source B"}
        assert {observation["confidence"] for entry in product_conflict for observation in entry["observations"]} == {0.7, 0.9}
    finally:
        if run_id:
            with DbSession(engine) as db:
                db.query(ScanRun).filter(ScanRun.id == run_id).delete(synchronize_session=False)
                db.commit()
        assert user.delete(f"/api/targets/{target_id}").status_code == 204
