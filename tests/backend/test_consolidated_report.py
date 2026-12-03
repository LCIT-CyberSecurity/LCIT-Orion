"""Consolidated exports preserve per-run provenance and neutralize CSV formulas."""
from __future__ import annotations

import csv
import io
import os
import uuid
from datetime import UTC, datetime

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as DbSession

from conftest import API
from orion_app.models import RunEndpoint, RunFinding, ScanRun

engine = create_engine(os.environ["ORION_DATABASE_URL"])


def test_consolidated_report_is_bounded_source_linked_and_csv_safe(auditor):
    now = datetime.now(UTC)
    run = ScanRun(fingerprint=uuid.uuid4().hex, status="partial", name="Consolidated source",
                  config_snapshot={"remote_probe_ids": []}, queued_at=now, started_at=now, finished_at=now)
    with DbSession(engine) as db:
        db.add(run)
        db.flush()
        run_id = run.id
        db.add(RunEndpoint(run_id=run.id, endpoint_id="host:443/tcp", hostname="=HYPERLINK(\"x\")",
                           ip_address="192.0.2.3", port="443", grade="B", compliance_status="non_compliant",
                           supported_tls_versions=["TLS1.2"], cipher_suites=["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]))
        db.add(RunFinding(run_id=run.id, finding_id="TLS_WEAK_CIPHER", title="Weak cipher", category="TLS",
                          severity="high", status="active", evidence="Observed evidence", remediation="Rotate config",
                          affected_endpoint_ids=["host:443/tcp"]))
        db.commit()
    try:
        response = auditor.get(f"/api/consolidated-report?run_ids={run_id}&format=json&limit=1")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["run_ids"] == [str(run_id)] and body["total"] == 2 and body["limit"] == 1
        assert body["items"][0]["run_status"] == "partial" and body["items"][0]["observed_at"]
        assert "no cross-run current state" in body["state_semantics"]
        csv_response = auditor.get(f"/api/consolidated-report?run_ids={run_id}&format=csv")
        assert csv_response.status_code == 200
        rows = list(csv.DictReader(io.StringIO(csv_response.text)))
        assert len(rows) == 2
        endpoint = next(row for row in rows if row["record_type"] == "tls_endpoint")
        assert endpoint["hostname"].startswith("'=")
        finding = next(row for row in rows if row["record_type"] == "finding")
        assert finding["evidence"] == "Observed evidence" and finding["observed_status"] == "active"
        assert auditor.get(f"/api/consolidated-report?run_ids={run_id}&limit=1001").status_code == 422
        assert auditor.get(f"/api/consolidated-report?run_ids={run_id}&run_ids={run_id}").status_code == 422
        many = "&".join(f"run_ids={uuid.uuid4()}" for _ in range(51))
        assert auditor.get(f"/api/consolidated-report?{many}").status_code == 422
        assert httpx.get(f"{API}/api/consolidated-report?run_ids={uuid.uuid4()}").status_code == 401
        assert auditor.get(f"/api/consolidated-report?run_ids={uuid.uuid4()}").status_code == 404
    finally:
        with DbSession(engine) as db:
            db.query(ScanRun).filter(ScanRun.id == run_id).delete(synchronize_session=False)
            db.commit()
