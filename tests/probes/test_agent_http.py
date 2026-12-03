from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from remote_probe.agent import ProbeAgent
from remote_probe.client import ProbeClient, ProbeConnectionError
from remote_probe.http_api import create_https_server


def _certificate(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "probe-test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _client_identity(tmp_path, *, name="orion-central-test"):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Orion test CA")])
    now = datetime.now(UTC)
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    client_key = ec.generate_private_key(ec.SECP256R1())
    client_certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "client-ca.pem"
    client_cert_path = tmp_path / "client-cert.pem"
    client_key_path = tmp_path / "client-key.pem"
    ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    client_cert_path.write_bytes(client_certificate.public_bytes(serialization.Encoding.PEM))
    client_key_path.write_bytes(
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    client_key_path.chmod(0o600)
    return ca_path, client_cert_path, client_key_path


def _mtls_context(server_certificate, client_certificate, client_key):
    context = ssl.create_default_context(cafile=str(server_certificate))
    context.load_cert_chain(str(client_certificate), str(client_key))
    return context


def test_https_api_authenticates_tasks_and_acknowledges_results(tmp_path):
    token = "probe-test-token-with-sufficient-entropy"
    agent = ProbeAgent(
        tmp_path / "state",
        ProbeAgent.token_digest(token),
        ["127.0.0.0/8"],
        lambda task, _cancel: {"target": task["targets"][0], "status": "observed"},
    )
    certificate, key = _certificate(tmp_path)
    ca, client_certificate, client_key = _client_identity(tmp_path)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    server = create_https_server(
        "127.0.0.1", port, str(certificate), str(key), str(ca), agent
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"https://127.0.0.1:{server.server_port}"
        with httpx.Client(
            verify=_mtls_context(certificate, client_certificate, client_key), timeout=2
        ) as client:
            assert client.get(f"{base_url}/v1/health").status_code == 401
            headers = {"Authorization": f"Bearer {token}"}
            task = {
                "task_id": str(uuid.uuid4()),
                "kind": "tls",
                "targets": ["127.0.0.1"],
                "ports": [443],
            }
            response = client.post(f"{base_url}/v1/tasks", headers=headers, json=task)
            assert response.status_code == 202
            deadline = time.monotonic() + 2
            while (
                agent.get(task["task_id"])["status"] in {"queued", "running"}
                and time.monotonic() < deadline
            ):
                time.sleep(0.01)
            assert agent.get(task["task_id"])["status"] == "completed"
            events = client.get(
                f"{base_url}/v1/results?after=0", headers=headers
            ).json()["events"]
            assert len(events) == 1 and events[0]["payload"]["status"] == "completed"
            ack = client.post(
                f"{base_url}/v1/results/ack",
                headers=headers,
                json={"cursor": events[0]["cursor"]},
            )
            assert ack.status_code == 200
            assert (
                client.get(f"{base_url}/v1/results?after=0", headers=headers).json()[
                    "events"
                ]
                == []
            )
    finally:
        server.shutdown()
        server.server_close()
        agent.close()


def test_https_api_rejects_clients_without_a_trusted_certificate(tmp_path):
    agent = ProbeAgent(
        tmp_path / "state",
        ProbeAgent.token_digest("probe-test-token-with-sufficient-entropy"),
        ["127.0.0.0/8"],
        lambda _task, _cancel: {},
    )
    certificate, key = _certificate(tmp_path)
    ca, _client_certificate, _client_key = _client_identity(tmp_path)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    server = create_https_server(
        "127.0.0.1", port, str(certificate), str(key), str(ca), agent
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        no_client_certificate = ssl.create_default_context(cafile=str(certificate))
        with httpx.Client(verify=no_client_certificate, timeout=2) as client, pytest.raises(
            httpx.HTTPError
        ):
            client.get(f"https://127.0.0.1:{port}/v1/health")

        untrusted_dir = tmp_path / "untrusted"
        untrusted_dir.mkdir()
        _untrusted_ca, untrusted_certificate, untrusted_key = _client_identity(
            untrusted_dir, name="untrusted-client"
        )
        untrusted_context = ssl.create_default_context(cafile=str(certificate))
        untrusted_context.load_cert_chain(
            str(untrusted_certificate), str(untrusted_key)
        )
        with httpx.Client(verify=untrusted_context, timeout=2) as client, pytest.raises(
            httpx.HTTPError
        ):
            client.get(f"https://127.0.0.1:{port}/v1/health")
    finally:
        server.shutdown()
        server.server_close()
        agent.close()


def test_task_submission_is_idempotent_and_rejects_reused_id(tmp_path):
    token = "probe-test-token-with-sufficient-entropy"
    agent = ProbeAgent(
        tmp_path / "state",
        ProbeAgent.token_digest(token),
        ["127.0.0.0/8"],
        lambda _task, _cancel: {},
    )
    task_id = str(uuid.uuid4())
    task = {"task_id": task_id, "kind": "tls", "targets": ["127.0.0.1"], "ports": [443]}
    try:
        first = agent.submit(task)
        duplicate = agent.submit(task)
        assert first["task_id"] == duplicate["task_id"]
        try:
            agent.submit({**task, "ports": [8443]})
        except ValueError as error:
            assert "different task" in str(error)
        else:
            raise AssertionError("reused task ID was accepted with a different payload")
    finally:
        agent.close()


def test_pairing_code_is_single_use_and_credential_survives_restart(tmp_path):
    pairing_code = "high-entropy-pairing-code-for-test"
    agent = ProbeAgent(
        tmp_path / "state",
        "",
        ["127.0.0.0/8"],
        lambda _task, _cancel: {},
        pairing_code_hash=ProbeAgent.token_digest(pairing_code),
        pairing_expires_at=int(time.time()) + 120,
    )
    certificate, key = _certificate(tmp_path)
    ca, client_certificate, client_key = _client_identity(tmp_path)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    server = create_https_server(
        "127.0.0.1", port, str(certificate), str(key), str(ca), agent
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(
            verify=_mtls_context(certificate, client_certificate, client_key), timeout=2
        ) as client:
            response = client.post(
                f"https://127.0.0.1:{port}/v1/pair", json={"pairing_code": pairing_code}
            )
            assert response.status_code == 200
            token = response.json()["token"]
            assert agent.authenticate(token)
            duplicate = client.post(
                f"https://127.0.0.1:{port}/v1/pair", json={"pairing_code": pairing_code}
            )
            assert duplicate.status_code == 401
    finally:
        server.shutdown()
        server.server_close()
        agent.close()
    restored = ProbeAgent(
        tmp_path / "state", "", ["127.0.0.0/8"], lambda _task, _cancel: {}
    )
    try:
        assert restored.authenticate(token)
        assert not restored.authenticate(pairing_code)
    finally:
        restored.close()


def test_remote_revocation_is_durable_and_only_allows_revocation_retry(tmp_path):
    token = "probe-test-token-with-sufficient-entropy"
    pairing_code = "high-entropy-pairing-code-for-test"
    state_dir = tmp_path / "state"
    agent = ProbeAgent(
        state_dir,
        ProbeAgent.token_digest(token),
        ["127.0.0.0/8"],
        lambda _task, _cancel: {},
        pairing_code_hash=ProbeAgent.token_digest(pairing_code),
        pairing_expires_at=int(time.time()) + 120,
    )
    certificate, key = _certificate(tmp_path)
    ca, client_certificate, client_key = _client_identity(tmp_path)
    certificate_pem = certificate.read_text(encoding="ascii")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate_pem)).hexdigest()

    def start_server(current_agent):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        current_server = create_https_server(
            "127.0.0.1", port, str(certificate), str(key), str(ca), current_agent
        )
        thread = threading.Thread(target=current_server.serve_forever, daemon=True)
        thread.start()
        return current_server

    server = start_server(agent)
    client = ProbeClient(
        "127.0.0.1",
        server.server_port,
        certificate_pem,
        fingerprint,
        token,
        client_certificate_file=str(client_certificate),
        client_private_key_file=str(client_key),
    )
    try:
        assert client.health()["status"] == "ok"
        client.revoke()
        with pytest.raises(ProbeConnectionError):
            client.health()
        assert not agent.authenticate(token)
        assert agent.authenticate(token, allow_revoked=True)
        assert agent.pair(pairing_code) is None
        with httpx.Client(
            verify=_mtls_context(certificate, client_certificate, client_key), timeout=2
        ) as raw_client:
            pairing = raw_client.post(
                f"https://127.0.0.1:{server.server_port}/v1/pair",
                json={"pairing_code": pairing_code},
            )
            dispatch = raw_client.post(
                f"https://127.0.0.1:{server.server_port}/v1/tasks",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "task_id": str(uuid.uuid4()),
                    "kind": "tls",
                    "targets": ["127.0.0.1"],
                    "ports": [443],
                },
            )
        assert pairing.status_code == 401
        assert dispatch.status_code == 401
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        agent.close()

    restored = ProbeAgent(state_dir, "", ["127.0.0.0/8"], lambda _task, _cancel: {})
    server = start_server(restored)
    client = ProbeClient(
        "127.0.0.1",
        server.server_port,
        certificate_pem,
        fingerprint,
        token,
        client_certificate_file=str(client_certificate),
        client_private_key_file=str(client_key),
    )
    try:
        client.revoke()
        with pytest.raises(ProbeConnectionError):
            client.health()
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        restored.close()


def test_revocation_cancels_running_and_queued_tasks(tmp_path):
    started = threading.Event()

    def executor(_task, cancel):
        started.set()
        cancel.wait(timeout=2)
        return {"cancelled": cancel.is_set()}

    agent = ProbeAgent(
        tmp_path / "state",
        ProbeAgent.token_digest("probe-test-token-with-sufficient-entropy"),
        ["127.0.0.0/8"],
        executor,
        workers=1,
    )
    task = {
        "task_id": str(uuid.uuid4()),
        "kind": "tls",
        "targets": ["127.0.0.1"],
        "ports": [443],
    }
    try:
        running = agent.submit(task)
        assert started.wait(timeout=2)
        queued = agent.submit({**task, "task_id": str(uuid.uuid4())})
        agent.revoke()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if (
                agent.get(running["task_id"])["status"] == "cancelled"
                and agent.get(queued["task_id"])["status"] == "cancelled"
            ):
                break
            time.sleep(0.01)
        assert agent.get(running["task_id"])["status"] == "cancelled"
        assert agent.get(queued["task_id"])["status"] == "cancelled"
        assert not agent.authenticate("probe-test-token-with-sufficient-entropy")
    finally:
        agent.close()


def test_central_client_pins_certificate_and_initiates_requests(tmp_path):
    token = "probe-test-token-with-sufficient-entropy"
    agent = ProbeAgent(
        tmp_path / "state",
        ProbeAgent.token_digest(token),
        ["127.0.0.0/8"],
        lambda _task, _cancel: {},
    )
    certificate, key = _certificate(tmp_path)
    ca, client_certificate, client_key = _client_identity(tmp_path)
    certificate_pem = certificate.read_text(encoding="ascii")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate_pem)).hexdigest()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    server = create_https_server(
        "127.0.0.1", port, str(certificate), str(key), str(ca), agent
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = ProbeClient(
        "127.0.0.1", port, certificate_pem, fingerprint, token,
        client_certificate_file=str(client_certificate),
        client_private_key_file=str(client_key),
    )
    try:
        assert client.health()["status"] == "ok"
        with pytest.raises(ValueError, match="fingerprint"):
            ProbeClient(
                "127.0.0.1",
                port,
                certificate_pem,
                "0" * 64,
                token,
                client_certificate_file=str(client_certificate),
                client_private_key_file=str(client_key),
            )
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        agent.close()
