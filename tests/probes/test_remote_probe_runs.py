"""Bounds for run-to-probe task construction."""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from orion_app.database import Base
from orion_app.models import (
    DefinitionTarget,
    NetworkZone,
    NetworkZoneTarget,
    RemoteProbe,
    RemoteProbeEvent,
    RemoteProbeTask,
    ScanDefinition,
    ScanProfile,
    ScanRun,
    Target,
)
from orion_app.services.planner import PlanError, validate_remote_probe_selection
from orion_app.services.remote_probe_runs import (
    _client,
    _host_discovery_observations,
    _ports,
    _remote_exposure_report_rows,
    _task_payload,
    remote_exposure_rows_for_targets,
)
from orion_app.workers import worker
from sqlalchemy import create_engine
from sqlalchemy.orm import Session


def test_remote_probe_client_fails_closed_without_central_mtls_identity() -> None:
    probe = SimpleNamespace(encrypted_token="encrypted-credential")
    with pytest.raises(ValueError, match="mTLS identity"):
        _client(probe, SimpleNamespace())


def test_remote_tls_ports_are_explicit_and_bounded() -> None:
    assert _ports("443,8443", "tls") == [443, 8443]
    assert _ports("22-24", "ssh") == [22, 23, 24]
    assert _ports("fast", "ipsec") == [500, 4500]
    for spec in ("", "fast", "all", "80-200"):
        with pytest.raises(ValueError):
            _ports(spec, "tls")


def test_remote_task_is_normalized_and_carries_the_zone_scope() -> None:
    zone = NetworkZone(id=uuid.uuid4(), name="lab", cidr="192.0.2.0/24")
    task = _task_payload(uuid.uuid4(), "tls", ["target.example"], [443], zone)
    assert task["targets"] == ["target.example"]
    assert task["ports"] == [443]
    assert task["scope_networks"] == ["192.0.2.0/24"]


def test_remote_task_rejects_invalid_target_before_dispatch() -> None:
    zone = NetworkZone(id=uuid.uuid4(), name="lab", cidr="192.0.2.0/24")
    with pytest.raises(ValueError, match="target"):
        _task_payload(uuid.uuid4(), "tls", ["-oN /tmp/out"], [443], zone)


def test_remote_host_discovery_task_carries_the_validated_zone_policy() -> None:
    zone = NetworkZone(id=uuid.uuid4(), name="lab", cidr="192.0.2.0/24")
    settings = {"enabled": True, "icmp_v4": True, "max_targets": 4}

    task = _task_payload(
        uuid.uuid4(),
        "host_discovery",
        ["target.example"],
        [],
        zone,
        policy={"host_discovery": settings},
    )

    assert task["ports"] == []
    assert task["scope_networks"] == ["192.0.2.0/24"]
    assert task["policy"]["host_discovery"]["max_targets"] == 4


def test_remote_host_observations_are_bound_to_task_targets_and_zone_scope() -> None:
    probe_id, zone_id = uuid.uuid4(), uuid.uuid4()
    probe = SimpleNamespace(id=probe_id, name="lab-probe")
    zone = SimpleNamespace(id=zone_id, name="Lab")
    task = SimpleNamespace(
        status="completed",
        request_payload={
            "targets": ["target.example"],
            "scope_networks": ["192.0.2.0/24"],
            "policy": {"host_discovery": {"enabled": True, "icmp_v4": True}},
        },
    )
    event = SimpleNamespace(
        received_at=datetime.now(UTC),
        payload={"result": {"observations": [
            {"target": "target.example", "address": "192.0.2.10", "protocol": "icmpv4",
             "status": "response", "observed_at": "2026-12-02T00:00:00+00:00", "rtt_ms": 1.0},
            {"target": "target.example", "address": "198.51.100.10", "protocol": "icmpv4",
             "status": "response", "observed_at": "2026-12-02T00:00:00+00:00", "rtt_ms": 1.0},
            {"target": "other.example", "address": "192.0.2.11", "protocol": "icmpv4",
             "status": "response", "observed_at": "2026-12-02T00:00:00+00:00", "rtt_ms": 1.0},
        ]}},
    )

    rows = _host_discovery_observations(task, probe, zone, [event])

    assert len(rows) == 1
    assert rows[0]["address"] == "192.0.2.10"
    assert rows[0]["probe_id"] == str(probe_id)
    assert rows[0]["zone_name"] == "Lab"


def test_remote_report_rows_keep_zone_context_and_reject_out_of_scope_evidence() -> None:
    run_id, task_id, probe_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    task = SimpleNamespace(
        id=task_id,
        probe_id=probe_id,
        run_id=run_id,
        kind="tls",
        status="completed",
        error="",
        request_payload={"targets": ["inside.example"], "ports": [443]},
    )
    event = SimpleNamespace(
        received_at=None,
        cursor=1,
        payload={"result": {"observations": [
            {"target": "inside.example", "port": 443, "status": "observed"},
            {"target": "outside.example", "port": 443, "status": "observed"},
            {"target": "inside.example", "port": 22, "status": "observed"},
        ]}},
    )

    class Scalars:
        def __init__(self, rows):
            self.rows = rows

        def all(self):
            return self.rows

    class Result:
        def __init__(self, rows):
            self.rows = rows

        def scalars(self):
            return Scalars(self.rows)

    class Session:
        def execute(self, statement):
            entity = statement.column_descriptions[0]["entity"]
            return Result([task] if entity is RemoteProbeTask else [event])

        def get(self, model, _identifier):
            if model is RemoteProbe:
                return SimpleNamespace(name="Probe west", network_zone_id=uuid.uuid4())
            return SimpleNamespace(name="West")

    rows = _remote_exposure_report_rows(Session(), run_id)

    assert len(rows) == 1
    assert rows[0]["target"] == "inside.example"
    assert rows[0]["state"] == "observed"
    assert rows[0]["probe"] == "Probe west"
    assert rows[0]["zone"] == "West"


def test_remote_report_rows_reject_observation_without_requested_port() -> None:
    run_id, task_id, probe_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    task = SimpleNamespace(id=task_id, probe_id=probe_id, run_id=run_id, kind="tls", status="completed",
                           error="", request_payload={"targets": ["inside.example"], "ports": [443]})
    event = SimpleNamespace(received_at=None, cursor=1,
                            payload={"result": {"observations": [
                                {"target": "inside.example", "port": None, "status": "observed"}]}})

    class Scalars:
        def __init__(self, rows): self.rows = rows
        def all(self): return self.rows

    class Result:
        def __init__(self, rows): self.rows = rows
        def scalars(self): return Scalars(self.rows)

    class Session:
        def execute(self, statement):
            entity = statement.column_descriptions[0]["entity"]
            return Result([task] if entity is RemoteProbeTask else [event])
        def get(self, model, _identifier):
            return SimpleNamespace(name="Probe", network_zone_id=uuid.uuid4()) if model is RemoteProbe else SimpleNamespace(name="Zone")

    [row] = _remote_exposure_report_rows(Session(), run_id)
    assert row["port"] == 443
    assert row["state"] == "unknown"


def test_remote_report_rows_mark_silent_completed_tasks_unknown() -> None:
    run_id, task_id, probe_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    task = SimpleNamespace(id=task_id, probe_id=probe_id, kind="ssh", status="completed", error="",
                           request_payload={"targets": ["host.example"], "ports": [22]})

    class Scalars:
        def all(self):
            return [task] if self.entity is RemoteProbeTask else []

    class Result:
        def __init__(self, entity):
            self.entity = entity

        def scalars(self):
            result = Scalars()
            result.entity = self.entity
            return result

    class Session:
        def execute(self, statement):
            return Result(statement.column_descriptions[0]["entity"])

        def get(self, model, _identifier):
            return SimpleNamespace(name="Probe", network_zone_id=uuid.uuid4()) if model is RemoteProbe else SimpleNamespace(name="Zone")

    [row] = _remote_exposure_report_rows(Session(), run_id)

    assert row["state"] == "unknown"
    assert "absence is not inferred" in row["limitation"]


def test_network_map_remote_observations_keep_probe_zone_and_requested_target() -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        zone = NetworkZone(name="DMZ", cidr="192.0.2.0/24")
        db.add(zone)
        db.flush()
        probe = RemoteProbe(name="Probe west", address="192.0.2.40", network_zone_id=zone.id,
                            certificate_sha256="a" * 64, certificate_pem="fixture")
        run = ScanRun(name="map fixture", status="completed", fingerprint="map-fixture",
                      config_snapshot={})
        db.add_all([probe, run])
        db.flush()
        task = RemoteProbeTask(probe_id=probe.id, run_id=run.id, kind="tls", status="completed",
                               request_payload={"targets": ["inside.example"], "ports": [443]})
        db.add(task)
        db.flush()
        db.add(RemoteProbeEvent(probe_id=probe.id, event_id=str(uuid.uuid4()), cursor=1, task_id=task.id,
                                payload={"result": {"observations": [
                                    {"target": "inside.example", "port": 443, "status": "observed"},
                                    {"target": "outside.example", "port": 443, "status": "observed"},
                                ]}}))
        db.commit()

        rows = remote_exposure_rows_for_targets(db, {"inside.example"})

    assert len(rows) == 1
    assert rows[0]["target"] == "inside.example"
    assert rows[0]["probe"] == "Probe west"
    assert rows[0]["zone"] == "DMZ"
    assert rows[0]["state"] == "observed"


def test_worker_routes_remote_runs_away_from_the_local_scanner(monkeypatch) -> None:
    run = SimpleNamespace(config_snapshot={"remote_probe_ids": [str(uuid.uuid4())]})

    @contextmanager
    def session():
        yield SimpleNamespace(get=lambda _model, _run_id: run)

    called = []
    monkeypatch.setattr("orion_app.services.remote_probe_runs.run_remote_probe", lambda *_args: called.append(True))
    monkeypatch.setattr(worker.tempfile, "TemporaryDirectory", lambda **_kwargs: pytest.fail("local scan subprocess must not start"))
    worker.run_subprocess(SimpleNamespace(), session, run_id=uuid.uuid4())
    assert called == [True]


def test_probe_selection_requires_capability_and_complete_zone_coverage() -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        profile = ScanProfile(name="remote-test")
        db.add(profile)
        db.flush()
        definition = ScanDefinition(name="remote-test", profile_id=profile.id)
        target = Target(value="target.example", kind="fqdn", ports="443")
        zone = NetworkZone(name="remote-test-zone", cidr="192.0.2.0/24")
        db.add_all([definition, target, zone])
        db.flush()
        db.add_all([
            DefinitionTarget(definition_id=definition.id, target_id=target.id),
            NetworkZoneTarget(zone_id=zone.id, target_id=target.id),
        ])
        probe = RemoteProbe(name="remote-test-probe", address="198.51.100.2", network_zone_id=zone.id,
                            certificate_sha256="0" * 64, certificate_pem="fixture", status="active", capabilities=["tls"])
        db.add(probe)
        db.flush()
        snapshot = {"enabled_controls": ["tls"], "passes": [{"targets": [target.value], "ports": "443"}]}
        validate_remote_probe_selection(db, definition, snapshot, [str(probe.id)])
        probe.capabilities = ["ssh"]
        with pytest.raises(PlanError, match="support"):
            validate_remote_probe_selection(db, definition, snapshot, [str(probe.id)])
        probe.capabilities = ["tls"]
        with pytest.raises(PlanError, match="fast/all"):
            validate_remote_probe_selection(db, definition, {**snapshot, "passes": [{"targets": [target.value], "ports": "fast"}]}, [str(probe.id)])
