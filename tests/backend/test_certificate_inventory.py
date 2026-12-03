"""The central certificate registry is a bounded view of persisted scan evidence."""
from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as DbSession

from conftest import API
from orion_app.models import RunEndpoint, ScanRun

engine = create_engine(os.environ["ORION_DATABASE_URL"])


def test_certificate_inventory_deduplicates_by_fingerprint_and_keeps_run_sources(auditor):
    now = datetime.now(UTC)
    run_id = None
    try:
        run = ScanRun(fingerprint=uuid.uuid4().hex, status="completed", name="certificate-registry-fixture",
                      config_snapshot={"remote_probe_ids": []}, queued_at=now, finished_at=now)
        with DbSession(engine) as db:
            db.add(run)
            db.flush()
            run_id = run.id
            db.add_all([
                RunEndpoint(run_id=run.id, endpoint_id="host-a:443/tcp", hostname="host-a.example", ip_address="192.0.2.10",
                            port="443", certificate={"fingerprint": "AA:11", "subject": "CN=host-a.example", "issuer": "CN=Test CA",
                                                        "valid_until": "2031-01-01T00:00:00+00:00", "trust_classification": "PUBLIC_TRUSTED",
                                                        "chain_validation_status": "validated", "trust_anchor": "CN=Test Root", "trusted_by": ["private-lab"],
                                                        "trust_store_results": [{"store_name": "private-lab", "status": "trusted",
                                                                                 "trust_anchor_subject": "CN=Test Root", "validation_error": "must-not-be-returned"}],
                                                        "pem": "must-not-be-returned"}),
                RunEndpoint(run_id=run.id, endpoint_id="host-b:443/tcp", hostname="host-b.example", ip_address="192.0.2.11",
                            port="443", certificate={"fingerprint": "aa:11", "subject": "CN=host-a.example", "issuer": "CN=Test CA",
                                                        "valid_until": "2031-01-01T00:00:00+00:00"}),
                RunEndpoint(run_id=run.id, endpoint_id="host-c:443/tcp", hostname="host-c.example", ip_address="192.0.2.12",
                            port="443", certificate={"subject": "CN=unknown", "issuer": "CN=Unknown CA"}),
                RunEndpoint(run_id=run.id, endpoint_id="host-d:443/tcp", hostname="host-d.example", ip_address="192.0.2.13",
                            port="443", certificate={"fingerprint": "bb:22", "subject": "CN=expired.example", "issuer": "CN=Test CA",
                                                        "valid_until": "2020-01-01T00:00:00+00:00"}),
            ])
            db.commit()

        response = auditor.get("/api/certificate-inventory", params={"q": "host-a", "limit": 1})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == 1 and len(body["items"]) == 1
        item = body["items"][0]
        assert len(item["observations"]) == 2
        assert {observation["run_id"] for observation in item["observations"]} == {str(run_id)}
        assert "pem" not in item and "pem" not in item["observations"][0]
        assert item["fingerprint"] == "AA:11"
        assert item["chain_validation_status"] == "validated" and item["trust_anchor"] == "CN=Test Root"
        assert item["trust_store_results"] == [{"store_name": "private-lab", "status": "trusted", "trust_anchor_subject": "CN=Test Root"}]
        assert auditor.get("/api/certificate-inventory", params={"validity": "7"}).status_code == 200
        expired = auditor.get("/api/certificate-inventory", params={"validity": "expired"}).json()
        assert expired["total"] == 1 and expired["items"][0]["fingerprint"] == "bb:22"
        assert auditor.get("/api/certificate-inventory", params={"validity": "365"}).status_code == 422
        assert auditor.get("/api/certificate-inventory", params={"limit": 101}).status_code == 422
        assert httpx.get(f"{API}/api/certificate-inventory").status_code == 401
    finally:
        if run_id:
            with DbSession(engine) as db:
                db.query(ScanRun).filter(ScanRun.id == run_id).delete(synchronize_session=False)
                db.commit()
