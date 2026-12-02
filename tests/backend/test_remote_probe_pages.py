"""Cursor validation prevents incomplete probe results from being acknowledged."""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from orion_app.api.probes import (
    _probe_task_for_probe,
    _validate_probe_task_workload,
    _validate_result_page,
)
from orion_app.services.remote_probe_runs import (
    _probe_task_for_probe as _worker_probe_task_for_probe,
)


@pytest.mark.parametrize(
    ("kind", "targets", "ports", "expected_limit"),
    [("tls", 16, 2, 32), ("ssh", 32, 1, 32), ("ipsec", 64, 2, 128)],
)
def test_probe_task_workload_accepts_engine_budget(
    kind: str, targets: int, ports: int, expected_limit: int
) -> None:
    assert targets * ports == expected_limit
    _validate_probe_task_workload(kind, targets, ports)


@pytest.mark.parametrize(
    ("kind", "targets", "ports"),
    [("tls", 17, 2), ("ssh", 33, 1), ("ipsec", 65, 2)],
)
def test_probe_task_workload_rejects_over_budget(
    kind: str, targets: int, ports: int
) -> None:
    with pytest.raises(HTTPException) as error:
        _validate_probe_task_workload(kind, targets, ports)

    assert error.value.status_code == 422
    assert error.value.detail == "Task exceeds the probe engine work limit"


def test_host_discovery_probe_task_uses_its_target_budget_without_ports() -> None:
    _validate_probe_task_workload(
        "host_discovery",
        64,
        0,
        {"host_discovery": {"enabled": True, "icmp_v4": True, "max_targets": 64}},
    )
    with pytest.raises(HTTPException) as error:
        _validate_probe_task_workload(
            "host_discovery",
            65,
            0,
            {"host_discovery": {"enabled": True, "icmp_v4": True, "max_targets": 64}},
        )
    assert error.value.status_code == 422
    assert error.value.detail == "Host discovery exceeds its target limit"


def test_result_page_requires_contiguous_cursors() -> None:
    events = [
        {"cursor": 8, "event_id": "event-8", "payload": {}},
        {"cursor": 9, "event_id": "event-9", "payload": {}},
    ]

    assert _validate_result_page({"events": events, "next_cursor": 9}, 7) == (
        events,
        9,
    )

    with pytest.raises(HTTPException) as error:
        _validate_result_page({"events": [events[1]], "next_cursor": 9}, 7)
    assert error.value.status_code == 502
    assert "cursor gap" in error.value.detail


def test_empty_result_page_cannot_advance_the_cursor() -> None:
    with pytest.raises(HTTPException) as error:
        _validate_result_page({"events": [], "next_cursor": 12}, 7)

    assert error.value.status_code == 502


def test_probe_result_cannot_reference_another_probes_task() -> None:
    probe_id, other_probe_id, task_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    task = SimpleNamespace(probe_id=other_probe_id)

    class FakeSession:
        def get(self, _model, requested_id):
            assert requested_id == task_id
            return task

    assert _probe_task_for_probe(FakeSession(), task_id, probe_id) is None

    task.probe_id = probe_id
    assert _probe_task_for_probe(FakeSession(), task_id, probe_id) is task
    assert _probe_task_for_probe(FakeSession(), None, probe_id) is None


def test_worker_result_cannot_reference_another_probes_task() -> None:
    probe_id, other_probe_id, task_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    task = SimpleNamespace(probe_id=other_probe_id)

    class FakeSession:
        def get(self, _model, requested_id):
            assert requested_id == task_id
            return task

    db = FakeSession()
    assert _worker_probe_task_for_probe(db, task_id, probe_id) is None

    task.probe_id = probe_id
    assert _worker_probe_task_for_probe(db, task_id, probe_id) is task
    assert _worker_probe_task_for_probe(db, None, probe_id) is None
