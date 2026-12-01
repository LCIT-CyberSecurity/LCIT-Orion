from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from orion_app.api import probes as probe_api

from remote_probe.client import ProbeConnectionError


class _Db:
    def __init__(self) -> None:
        self.commits = 0

    def commit(self) -> None:
        self.commits += 1


class _Client:
    def __init__(self, *, available: bool) -> None:
        self.available = available
        self.closed = False

    def revoke(self) -> None:
        if not self.available:
            raise ProbeConnectionError("probe unavailable")

    def close(self) -> None:
        self.closed = True


def test_offline_probe_is_revoked_centrally_and_local_revocation_can_be_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = SimpleNamespace(
        id=uuid.uuid4(),
        name="test probe",
        address="192.0.2.10",
        api_port=9443,
        network_zone_id=uuid.uuid4(),
        certificate_sha256="a" * 64,
        status="active",
        capabilities=[],
        last_seen_at=None,
        created_at=datetime.now(UTC),
        encrypted_token="encrypted-credential",
    )
    db = _Db()
    user = SimpleNamespace(id=uuid.uuid4())
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(settings=object()))
    )
    clients = iter((_Client(available=False), _Client(available=True)))
    monkeypatch.setattr(probe_api, "get_or_404", lambda *_args: probe)
    monkeypatch.setattr(probe_api.audit, "record", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(probe_api, "_client", lambda *_args, **_kwargs: next(clients))

    with pytest.raises(HTTPException) as error:
        probe_api.revoke_probe(probe.id, request, db, user)

    assert error.value.status_code == 502
    assert probe.status == "revoked"
    assert probe.encrypted_token == "encrypted-credential"
    assert db.commits == 1

    response = probe_api.revoke_probe(probe.id, request, db, user)

    assert response["status"] == "revoked"
    assert probe.encrypted_token == ""
    assert db.commits == 3
