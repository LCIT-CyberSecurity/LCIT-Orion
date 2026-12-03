"""Cross-run findings remain source-linked observations with no inferred resolution."""
from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as DbSession

from conftest import API
from orion_app.models import RunFinding, ScanRun

engine = create_engine(os.environ["ORION_DATABASE_URL"])


def test_finding_worklist_groups_per_endpoint_and_preserves_run_state(auditor):
    now = datetime.now(UTC)
    run_ids: list[uuid.UUID] = []
    try:
        runs = [
            ScanRun(fingerprint=uuid.uuid4().hex, status="completed", name="finding-old-run",
                    config_snapshot={"remote_probe_ids": []}, queued_at=now - timedelta(days=2),
                    finished_at=now - timedelta(days=2)),
            ScanRun(fingerprint=uuid.uuid4().hex, status="partial", name="finding-recent-run",
                    config_snapshot={"remote_probe_ids": []}, queued_at=now, finished_at=now),
        ]
        with DbSession(engine) as db:
            db.add_all(runs)
            db.flush()
            run_ids = [run.id for run in runs]
            db.add_all([
                RunFinding(run_id=runs[0].id, finding_id="TLS_WEAK_CIPHER", title="Weak cipher",
                           category="TLS", severity="medium", status="active", evidence="old evidence",
                           remediation="Use an approved cipher", affected_endpoint_ids=["host.example:443/tcp"]),
                RunFinding(run_id=runs[1].id, finding_id="TLS_WEAK_CIPHER", title="Weak cipher updated",
                           category="TLS", severity="high", status="active", evidence="recent evidence",
                           remediation="Use an approved cipher", affected_endpoint_ids=["host.example:443/tcp"]),
                RunFinding(run_id=runs[1].id, finding_id="TLS_WEAK_CIPHER", title="Weak cipher updated",
                           category="TLS", severity="high", status="active", evidence="other endpoint",
                           remediation="Use an approved cipher", affected_endpoint_ids=["other.example:443/tcp"]),
            ])
            db.commit()

        response = auditor.get("/api/finding-worklist", params={"q": "host.example", "severity": "high", "limit": 1})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == 1 and body["resolution_inferred"] is False
        item = body["items"][0]
        assert item["endpoint_id"] == "host.example:443/tcp"
        assert item["occurrence_count"] == 2 and item["run_count"] == 2
        assert item["severity"] == "high" and item["latest_status"] == "active"
        assert {source["run_id"] for source in item["sources"]} == {str(run_ids[0]), str(run_ids[1])}
        assert {source["finding_status"] for source in item["sources"]} == {"active"}
        assert auditor.get("/api/finding-worklist", params={"status": "fixed"}).json()["total"] == 0
        assert auditor.get("/api/finding-worklist", params={"limit": 101}).status_code == 422
        assert httpx.get(f"{API}/api/finding-worklist").status_code == 401
    finally:
        if run_ids:
            with DbSession(engine) as db:
                db.query(ScanRun).filter(ScanRun.id.in_(run_ids)).delete(synchronize_session=False)
                db.commit()
