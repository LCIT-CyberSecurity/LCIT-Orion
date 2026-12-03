"""Coverage summaries remain run-scoped and distinguish silence from evidence."""
from __future__ import annotations

from datetime import UTC, datetime

from orion_app.services.run_coverage import MAX_COVERAGE_ITEMS, summarize_run_coverage


def test_coverage_counts_persisted_protocol_and_optional_control_evidence_only():
    now = datetime.now(UTC)
    summary = summarize_run_coverage(
        snapshot={
            "enabled_controls": ["tls", "ipsec", "ssh"],
            "passes": [{"targets": ["api.example.org", "192.0.2.9"]}],
            "ipsec": {"targets": ["api.example.org"]},
            "ssh": {"targets": ["192.0.2.9"]},
            "mail_security": {"enabled": True, "domains": ["api.example.org"]},
            "host_discovery": {"enabled": True},
            "service_identification": {"enabled": False},
        },
        run_status="partial", queued_at=now, started_at=now, finished_at=None,
        skipped_hosts=["192.0.2.9"],
        observations={
            "tls": [{"hostname": "api.example.org", "ip_address": "192.0.2.10", "supported_tls_versions": ["TLSv1.3"], "certificate": {}}],
            "ipsec": [{"target": "api.example.org", "status": "timeout"}],
            "ssh": [],
            "dns_mail": [{"domain": "api.example.org", "checks": [{"status": "error"}]}],
            "host_discovery": [{"target": "api.example.org", "status": "no_response"}],
        },
    )

    by_pair = {(item["target"], item["control"]): item for item in summary["items"]}
    assert by_pair[("api.example.org", "tls")]["state"] == "observed"
    assert by_pair[("api.example.org", "ipsec")]["state"] == "indeterminate"
    assert by_pair[("192.0.2.9", "ssh")]["state"] == "not_observed"
    assert "skipped" in by_pair[("192.0.2.9", "ssh")]["reason"]
    assert by_pair[("api.example.org", "dns_mail")]["state"] == "indeterminate"
    assert by_pair[("api.example.org", "host_discovery")]["state"] == "indeterminate"
    assert "service_identification" in summary["disabled_controls"]
    assert summary["as_of"] == now.isoformat()
    assert summary["totals"] == {"planned": 7, "observed": 1, "indeterminate": 3, "not_observed": 3, "pending": 0}
    assert "absence" in summary["limitation"]


def test_completed_silence_is_not_absence_and_active_run_stays_planned():
    plan = {"control_type": "tls", "passes": [{"targets": ["silent.example.org"]}]}
    completed = summarize_run_coverage(snapshot=plan, run_status="completed", queued_at=None, started_at=None,
                                       finished_at=None, skipped_hosts=[], observations={})
    active = summarize_run_coverage(snapshot=plan, run_status="running", queued_at=None, started_at=None,
                                    finished_at=None, skipped_hosts=[], observations={})
    assert completed["items"][0]["state"] == "not_observed"
    assert "absence is not inferred" in completed["items"][0]["reason"]
    assert active["items"][0]["state"] == "planned"


def test_persisted_skipped_observation_is_not_counted_as_observed():
    summary = summarize_run_coverage(
        snapshot={"control_type": "tls", "service_identification": {"enabled": True},
                  "passes": [{"targets": ["skip.example.org"]}]},
        run_status="completed", queued_at=None, started_at=None, finished_at=None,
        skipped_hosts=[], observations={"service_identification": [{"target": "skip.example.org", "status": "skipped"}]},
    )
    item = next(item for item in summary["items"] if item["control"] == "service_identification")
    assert item["state"] == "indeterminate"


def test_summary_does_not_infer_a_plan_when_snapshot_is_missing_and_caps_details():
    missing = summarize_run_coverage(snapshot=None, run_status="completed", queued_at=None, started_at=None,
                                     finished_at=None, skipped_hosts=[], observations={"tls": [{"hostname": "observed.example.org"}]})
    assert not missing["available"] and missing["items"] == [] and missing["totals"]["planned"] == 0

    many = summarize_run_coverage(snapshot={"control_type": "tls", "passes": [{"targets": [f"host-{i}.example.org" for i in range(MAX_COVERAGE_ITEMS + 1)]}]},
                                  run_status="completed", queued_at=None, started_at=None, finished_at=None,
                                  skipped_hosts=[], observations={})
    assert many["totals"]["planned"] == MAX_COVERAGE_ITEMS + 1
    assert len(many["items"]) == MAX_COVERAGE_ITEMS
    assert many["items_truncated"]
