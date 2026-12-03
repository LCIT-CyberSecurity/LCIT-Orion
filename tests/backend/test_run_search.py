"""Bounded SQL search covers runs and endpoints actually persisted for those runs."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete

from conftest import API
from orion_app.config import get_settings
from orion_app.database import make_engine, make_session_factory
from orion_app.models import RunEndpoint, ScanRun


def test_run_search_pages_more_than_500_and_combines_filters(user, user2, auditor, operator, catalog):
    token = uuid.uuid4().hex[:12]
    si = operator.post("/api/information-systems", json={"name": f"history-{token}"}).json()
    target = user.post("/api/targets", json={"value": f"history-{token}.example.org", "tags": [f"history-{token}"], "si_ids": [si["id"]]}).json()
    definition = user.post("/api/scan-definitions", json={
        "name": f"history-definition-{token}", "target_ids": [target["id"]], "policy_ids": [catalog["policy"]],
        "profile_id": catalog["profile"], "tags": [f"history-{token}"], "si_ids": [si["id"]],
    }).json()
    settings = get_settings()
    factory = make_session_factory(make_engine(settings.database_url, settings.database_password_file))
    run_ids: list[uuid.UUID] = []
    base = datetime.now(UTC) - timedelta(days=1)
    observed_name = f"observed-{token}.example.org"
    absent_name = f"configured-only-{token}.example.org"
    with factory() as db:
        rows = [ScanRun(
            name=f"history-{token}-{index:04d}", definition_id=uuid.UUID(definition["id"]), initiated_by=uuid.UUID(auditor.user["id"]),
            status="completed", fingerprint=uuid.uuid4().hex, config_snapshot={"configured_targets": [absent_name]},
            policy_versions=[], queued_at=base + timedelta(seconds=index),
            report_files=[{"format": "html", "size": 1, "sha256": "0" * 64, "path": "unused"}] if index in (0, 1, 2) else [],
        ) for index in range(505)]
        db.add_all(rows)
        db.flush()
        run_ids = [row.id for row in rows]
        db.add(RunEndpoint(run_id=rows[-1].id, endpoint_id="198.51.100.8:443/tcp", hostname=observed_name,
                           ip_address="198.51.100.8", port="443"))
        db.commit()
    try:
        filters = [
            ("name", {"q": f"history-{token}"}),
            ("status", {"status": "completed"}),
            ("date", {"date_from": base.date().isoformat(), "date_to": base.date().isoformat()}),
            ("definition", {"definition_id": definition["id"]}),
            ("tag", {"tag": f"history-{token}"}),
            ("SI", {"si": si["id"]}),
            ("mine", {"mine": "true"}),
        ]
        for filter_name, params in filters:
            # Keep each assertion scoped to this test's runs; the shared API search may also
            # contain completed fixtures created by earlier tests in the same suite.
            params = {**params, "q": f"history-{token}"}
            response = auditor.get("/api/scan-runs/search", params=params)
            assert response.status_code == 200 and response.json()["total"] == 505, (filter_name, response.text)
        found: list[dict] = []
        for offset in range(0, 505, 100):
            response = auditor.get("/api/scan-runs/search", params={"q": f"history-{token}", "status": "completed",
                "date_from": base.date().isoformat(), "date_to": base.date().isoformat(), "definition_id": definition["id"],
                "tag": f"history-{token}", "si": si["id"], "mine": "true", "limit": 100, "offset": offset})
            assert response.status_code == 200, response.text
            page = response.json()
            assert page["total"] == 505 and page["limit"] == 100 and page["offset"] == offset
            found.extend(page["items"])
        assert len(found) == len({row["id"] for row in found}) == 505
        assert [row["name"] for row in found] == sorted((row["name"] for row in found), reverse=True)

        observed = auditor.get("/api/scan-runs/search", params={"q": observed_name}).json()
        assert observed["total"] == 1 and observed["items"][0]["id"] == str(run_ids[-1])
        unobserved = auditor.get("/api/scan-runs/search", params={"q": absent_name}).json()
        assert unobserved["total"] == 0  # merely configured targets are not evidence of an observed endpoint
        reports = auditor.get("/api/scan-runs/search", params={"q": f"history-{token}", "with_reports": "true", "limit": 2}).json()
        assert reports["total"] == 3 and len(reports["items"]) == 2
        assert user2.get("/api/scan-runs/search", params={"q": f"history-{token}", "mine": "true"}).json()["total"] == 0
        assert auditor.get("/api/scan-runs", params={"limit": 1}).status_code == 200  # legacy list still returns an array
        assert auditor.get("/api/scan-runs/search", params={"date_to": "9999-12-31", "limit": 1}).status_code == 200

        for params in ({"limit": 0}, {"limit": 201}, {"offset": -1}, {"status": "unknown"},
                       {"date_from": "not-a-date"}, {"date_from": "2026-12-03", "date_to": "2026-12-02"}):
            assert auditor.get("/api/scan-runs/search", params=params).status_code == 422, params
        import httpx
        assert httpx.get(f"{API}/api/scan-runs/search").status_code == 401
    finally:
        with factory() as db:
            db.execute(delete(RunEndpoint).where(RunEndpoint.run_id.in_(run_ids)))
            db.execute(delete(ScanRun).where(ScanRun.id.in_(run_ids)))
            db.commit()
