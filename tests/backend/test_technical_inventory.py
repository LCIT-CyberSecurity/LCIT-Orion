from datetime import UTC, datetime
from types import SimpleNamespace

from orion_app.services.technical_inventory import _observation


def test_observation_serializer_is_allowlisted_and_keeps_identity_evidence_separate():
    when = datetime(2026, 12, 1, tzinfo=UTC)
    target = SimpleNamespace(value="host.example")
    run = SimpleNamespace(id="00000000-0000-4000-8000-000000000001", finished_at=when, started_at=when, queued_at=when)
    row = {
        "target": "192.0.2.10", "scope_targets": ["host.example"], "transport": "tcp", "port": 445,
        "port_state": "open", "service": "microsoft-ds", "product": "Samba", "version": "4",
        "method": "Nmap inventory", "source": "Nmap TCP discovery", "status": "observed",
        "confidence": 0.8, "observed_at": when.isoformat(), "password": "never serialize this",
        "private_metadata": "never serialize this either",
    }

    result = _observation(row, run, target, {"host.example", "192.0.2.10"}, set(), "central")
    assert result is not None
    assert result["identity_link"] == "declared_scope_alias"
    assert result["value"] == {"port_state": "open", "service": "microsoft-ds", "product": "Samba", "version": "4"}
    assert result["scope"] == "host.example" and result["status"] == "observed"
    assert result["run_id"] == "00000000-0000-4000-8000-000000000001"
    assert "password" not in str(result) and "private_metadata" not in str(result)


def test_observation_serializer_does_not_link_by_address_alone_or_include_other_protocol_families():
    when = datetime(2026, 12, 1, tzinfo=UTC)
    target = SimpleNamespace(value="host.example")
    run = SimpleNamespace(finished_at=when, started_at=when, queued_at=when)
    row = {"target": "192.0.2.10", "transport": "tcp", "port": 8080, "status": "observed"}
    assert _observation(row, run, target, set(), set(), "central") is None
    row["protocol"] = "tls"
    row["scope_targets"] = ["host.example"]
    assert _observation(row, run, target, {"192.0.2.10"}, set(), "central") is None


def test_probe_origin_is_explicit_and_unknowns_are_preserved():
    when = datetime(2026, 12, 1, tzinfo=UTC)
    target = SimpleNamespace(value="host.example")
    run = SimpleNamespace(finished_at=when, started_at=when, queued_at=when)
    row = {"target": "host.example", "transport": "udp", "port": 9999, "status": "unknown",
           "method": "bounded inventory", "source": "probe observation", "confidence": None}
    result = _observation(row, run, target, {"host.example"}, {"probe-1"}, "probe")
    assert result and result["origin"] == "probe" and result["probe_ids"] == ["probe-1"]
    assert result["status"] == "unknown" and result["confidence"] is None


def test_shared_address_observations_keep_each_registered_identity():
    when = datetime(2026, 12, 1, tzinfo=UTC)
    run = SimpleNamespace(finished_at=when, started_at=when, queued_at=when)
    row = {"target": "192.0.2.10", "scope_targets": ["one.example", "two.example"],
           "transport": "udp", "port": 53, "status": "observed", "service": "domain"}
    one = _observation(row, run, SimpleNamespace(value="one.example"), {"192.0.2.10"}, set(), "central")
    two = _observation(row, run, SimpleNamespace(value="two.example"), {"192.0.2.10"}, set(), "central")
    assert one and two and one["scope"] != two["scope"]
    assert one["identity_link"] == two["identity_link"] == "declared_scope_alias"
    assert one["value"] == two["value"]  # contradictory or shared evidence is retained per identity, never merged.
