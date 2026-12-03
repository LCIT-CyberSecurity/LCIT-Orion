from __future__ import annotations

import uuid

from sqlalchemy import select

from orion_app.config import get_settings
from orion_app.database import make_engine, make_session_factory
from orion_app.models import DnsDiscovery, DnsLookalikeMonitor, Notification
from orion_app.services.dns_discovery.lookalike import generate_candidates
from orion_app.services.dns_discovery.model import Answer, LookupFailure
from orion_app.services.dns_discovery.runner import process_next
from orion_app.services.notifications import DEFAULT_EVENTS


class FixedLookup:
    """Resolve exactly one generated candidate; all other synthetic names are absent."""

    def __init__(self, candidate: str) -> None:
        self.candidate = candidate
        self.queries = 0

    async def query(self, name: str, rdtype: str) -> Answer:
        self.queries += 1
        if name == self.candidate and rdtype == "A":
            return Answer(["192.0.2.10"])
        raise LookupFailure("nxdomain")


def _queue_monitor_run(db, monitor: DnsLookalikeMonitor, requester_id: str) -> DnsDiscovery:
    row = DnsDiscovery(
        domain=monitor.domain,
        requested_by=requester_id,
        status="queued",
        options={"lookalike_monitor_id": str(monitor.id)},
    )
    db.add(row)
    db.flush()
    return row


def test_lookalike_notifications_are_opt_in_and_deduplicated(admin) -> None:
    monitor_id = None
    admin.patch("/api/auth/preferences", json={"notify_events": ["dns_lookalike"]})
    domain = f"lst26-{uuid.uuid4().hex[:8]}.example.com"
    try:
        response = admin.post(
            "/api/dns-lookalike-monitors",
            json={
                "domain": domain,
                "authorized": True,
                "enabled": True,
                "notifications_enabled": True,
                "max_candidates": 1,
                "ct_enabled": False,
                "rdap_enabled": False,
            },
        )
        assert response.status_code == 201, response.text
        monitor_id = response.json()["id"]
        candidate = generate_candidates(domain, max_candidates=1)[0]["domain"]
        lookup = FixedLookup(candidate)

        settings = get_settings()
        factory = make_session_factory(make_engine(settings.database_url, settings.database_password_file))
        with factory() as db:
            monitor = db.get(DnsLookalikeMonitor, uuid.UUID(monitor_id))
            assert monitor is not None
            first = _queue_monitor_run(db, monitor, admin.user["id"])
            # The row is uncommitted until this call, so the background worker cannot claim it;
            # process_next exercises the real comparison, opt-in and outbox path with a fake resolver.
            assert process_next(db, lookup=lookup) is True
            db.refresh(first)
            assert first.status == "done"
            assert first.result["observations"][0]["change"] == "new"
            notices = db.execute(select(Notification).where(
                Notification.user_id == admin.user["id"], Notification.event == "dns_lookalike",
            )).scalars().all()
            assert len(notices) == 1
            assert "not proof of malicious intent" in notices[0].body

            second = _queue_monitor_run(db, monitor, admin.user["id"])
            assert process_next(db, lookup=lookup) is True
            db.refresh(second)
            assert second.status == "done"
            assert second.result["observations"][0]["change"] == "known"
            notices = db.execute(select(Notification).where(
                Notification.user_id == admin.user["id"], Notification.event == "dns_lookalike",
            )).scalars().all()
            assert len(notices) == 1  # unchanged evidence does not enqueue a duplicate
    finally:
        if monitor_id is not None:
            admin.delete(f"/api/dns-lookalike-monitors/{monitor_id}")
        admin.patch("/api/auth/preferences", json={"notify_events": sorted(DEFAULT_EVENTS)})
