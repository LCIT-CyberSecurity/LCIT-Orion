"""The cross-protocol view keeps persisted TLS, SSH and IPsec semantics separate."""
from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as DbSession

from conftest import API
from orion_app.models import RunEndpoint, RunIpsecObservation, RunSshObservation, ScanRun

engine = create_engine(os.environ["ORION_DATABASE_URL"])


def test_crypto_posture_preserves_per_protocol_results_and_non_tested_state(user):
    now = datetime.now(UTC)
    run = ScanRun(fingerprint=uuid.uuid4().hex, status="partial", name="crypto-posture-fixture",
                  config_snapshot={"enabled_controls": ["tls", "ssh", "ipsec"]}, queued_at=now,
                  started_at=now, finished_at=now)
    with DbSession(engine) as db:
        db.add(run)
        db.flush()
        run_id = run.id
        db.add(RunEndpoint(run_id=run.id, endpoint_id="host.example:443/tcp", hostname="host.example",
                           ip_address="192.0.2.10", port="443", grade="A", compliance_status="compliant",
                           contextual_risk={"crypto_grade": "A"}))
        db.add(RunSshObservation(run_id=run.id, target="host.example", port=22,
                                 status="timeout", verdict="indeterminate"))
        db.add(RunIpsecObservation(run_id=run.id, target="host.example", port=500,
                                   status="indeterminate", verdict="indeterminate"))
        db.commit()
    try:
        response = user.get("/api/crypto-posture", params={"q": "host.example", "limit": 10})
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["total"] == 1 and body["items"][0]["run_id"] == str(run_id)
        protocols = body["items"][0]["protocols"]
        assert protocols["tls"]["observations"][0]["crypto_grade"] == "A"
        assert protocols["ssh"]["observations"][0]["status"] == "timeout"
        assert protocols["ipsec"]["enabled"] is True
        assert protocols["ipsec"]["observations"][0]["verdict"] == "indeterminate"
        assert user.get("/api/crypto-posture", params={"protocol": "ipsec"}).json()["items"][0]["protocols"]["ipsec"]["state"] == "observed"
        assert httpx.get(f"{API}/api/crypto-posture").status_code == 401
    finally:
        with DbSession(engine) as db:
            db.query(ScanRun).filter(ScanRun.id == run_id).delete(synchronize_session=False)
            db.commit()
