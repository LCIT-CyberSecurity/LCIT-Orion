from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from types import SimpleNamespace

from orion_app.services.ssh_audit import (
    evaluate_ssh_policy,
    audit_target,
    parse_ssh_audit_json,
    select_ssh_targets,
    validate_ssh_policy,
    validate_ssh_profile,
)


POLICY = {
    "allowed_protocols": ["SSH-2.0"],
    "allowed_kex": ["curve25519-sha256"],
    "allowed_encryption": ["chacha20-poly1305@openssh.com"],
    "allowed_macs": ["hmac-sha2-256-etm@openssh.com"],
    "allowed_host_keys": ["ssh-ed25519"],
    "minimum_rsa_bits": 2048,
}


def test_ssh_audit_observations_are_normalized_and_compared_without_inference():
    parsed = parse_ssh_audit_json({
        "banner": {"protocol": "SSH-2.0", "software": "OpenSSH_9.8", "raw": "SSH-2.0-OpenSSH_9.8"},
        "kex": {"client_to_server": ["curve25519-sha256"]},
        "enc": {"client_to_server": ["chacha20-poly1305@openssh.com"]},
        "mac": {"client_to_server": ["hmac-sha2-256-etm@openssh.com"]},
        "key": {"server_host_key_algorithms": ["ssh-ed25519"]},
    })
    assert parsed["status"] == "observed"
    assert parsed["banner"] == "SSH-2.0-OpenSSH_9.8"
    assert evaluate_ssh_policy(parsed, POLICY) == "compliant"
    parsed["algorithms"]["encryption"].append("3des-cbc")
    assert evaluate_ssh_policy(parsed, POLICY) == "non_compliant"
    assert evaluate_ssh_policy({"status": "timeout"}, POLICY) == "indeterminate"


def test_ssh_policy_checks_rsa_size_only_when_rsa_is_offered():
    observation = {"status": "observed", "algorithms": {
        "protocol_versions": ["SSH-2.0"], "key_exchange": ["curve25519-sha256"],
        "encryption": ["chacha20-poly1305@openssh.com"], "mac": ["hmac-sha2-256-etm@openssh.com"],
        "host_key": ["rsa-sha2-512"],
    }, "rsa_key_sizes": []}
    rsa_policy = {**POLICY, "allowed_host_keys": ["rsa-sha2-512"]}
    assert evaluate_ssh_policy(observation, rsa_policy) == "indeterminate"
    observation["rsa_key_sizes"] = [1024]
    assert evaluate_ssh_policy(observation, rsa_policy) == "non_compliant"


def test_ssh_profile_and_policy_limits_reject_unbounded_values():
    validate_ssh_profile({"ssh": {"ports": [22], "timeout_seconds": 2, "retries": 1, "preset": "quick", "max_targets": 256}})
    with pytest.raises(ValueError):
        validate_ssh_profile({"ssh": {"ports": [22], "timeout_seconds": 30}})
    with pytest.raises(ValueError):
        validate_ssh_profile({"ssh": {"ports": [22], "retries": 2}})
    validate_ssh_policy(POLICY)
    with pytest.raises(ValueError):
        validate_ssh_policy({**POLICY, "minimum_rsa_bits": 0})


def test_ssh_target_selection_prioritizes_observed_open_tcp_22_within_cap():
    targets = [f"192.0.2.{index}" for index in range(1, 301)]
    selected = select_ssh_targets(targets, [
        {"target": targets[279], "port": 22, "transport": "tcp", "port_state": "open"},
        {"target": targets[298], "port": 22, "transport": "tcp", "port_state": "open"},
        {"target": targets[0], "port": 443, "transport": "tcp", "port_state": "open"},
        {"target": "198.51.100.1", "port": 22, "transport": "tcp", "port_state": "open"},
        {"target": targets[1], "port": 22, "transport": "udp", "port_state": "open"},
    ], 3)
    assert selected == [targets[279], targets[298], targets[0]]
    assert select_ssh_targets(targets[:2], None, 2) == targets[:2]


def test_docker_image_contains_ssh_audit_cli():
    binary = shutil.which("ssh-audit")
    assert binary
    result = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=5, check=False)
    assert result.returncode == 0
    assert "--json" in result.stdout


def test_audit_invocation_is_bounded_and_never_runs_rate_tests(monkeypatch):
    import orion_app.services.ssh_audit as ssh_audit

    monkeypatch.setattr(ssh_audit.shutil, "which", lambda _: "/usr/bin/ssh-audit")
    calls = []
    monkeypatch.setattr(ssh_audit.subprocess, "run", lambda args, **kwargs: (
        calls.append((args, kwargs)) or SimpleNamespace(returncode=0, stdout='{"banner":"SSH-2.0","kex":["curve25519-sha256"],"enc":["chacha20-poly1305@openssh.com"],"mac":["hmac-sha2-256-etm@openssh.com"],"key":["ssh-ed25519"]}', stderr="")))
    observation = audit_target("example.test", 2222, 3)
    args, kwargs = calls[0]
    assert args == ["/usr/bin/ssh-audit", "--json", "--port", "2222", "--timeout", "3", "--skip-rate-test", "example.test"]
    assert kwargs["timeout"] == 5
    assert observation["status"] == "observed"


def _fake_ssh_audit(monkeypatch, stdout: str, returncode: int = 1):
    import orion_app.services.ssh_audit as ssh_audit

    monkeypatch.setattr(ssh_audit.shutil, "which", lambda _: "/usr/bin/ssh-audit")
    monkeypatch.setattr(ssh_audit.subprocess, "run",
                        lambda args, **kwargs: SimpleNamespace(returncode=returncode, stdout=stdout, stderr=""))


@pytest.mark.parametrize("message", [
    "\x1b[0;31m[exception] cannot connect to 192.0.2.1 port 22: [Errno 111] Connection refused\x1b[0m\n",
    "[exception] did not receive banner.\n",
])
def test_port_without_ssh_server_is_reported_as_no_service(monkeypatch, message):
    _fake_ssh_audit(monkeypatch, message)
    observation = audit_target("192.0.2.1", 22, 2)
    assert observation["status"] == "no_service"
    assert "\x1b" not in observation["evidence"]["error"]


def test_ssh_timeout_is_indeterminate_not_no_service(monkeypatch):
    _fake_ssh_audit(
        monkeypatch,
        "\x1b[0;31m[exception] cannot connect to 192.0.2.1 port 22: timed out\x1b[0m\n",
    )
    observation = audit_target("192.0.2.1", 22, 2)
    assert observation["status"] == "timeout"
    assert "\x1b" not in observation["evidence"]["error"]


def test_dns_failure_stays_a_visible_error(monkeypatch):
    _fake_ssh_audit(monkeypatch, "[exception] host missing.example.test has no DNS records\n")
    observation = audit_target("missing.example.test", 22, 2)
    assert observation["status"] == "error"
    assert observation["evidence"]["error"] == "[exception] host missing.example.test has no DNS records"


def test_ssh_scan_keeps_no_service_and_observed_results(monkeypatch):
    from orion_app.workers import child

    answers = {
        "192.0.2.1": {"status": "no_service", "evidence": {"error": "[exception] cannot connect"}},
        "192.0.2.2": parse_ssh_audit_json({"banner": {"protocol": "2.0", "software": "OpenSSH_9.8", "raw": "SSH-2.0-OpenSSH_9.8"}, "kex": ["curve25519-sha256"],
                                           "enc": ["chacha20-poly1305@openssh.com"],
                                           "mac": ["hmac-sha2-256-etm@openssh.com"], "key": ["ssh-ed25519"]}),
    }
    calls = []
    monkeypatch.setattr(child, "audit_target", lambda target, port, timeout: calls.append(target) or dict(answers[target]))
    events = []
    cancel = SimpleNamespace(is_set=lambda: False)
    config = {"settings": {"ports": [22], "retries": 1}, "targets": ["192.0.2.1", "192.0.2.2"],
              "policies": [{"name": "p", "content": POLICY}]}
    observations, targets = child.scan_ssh(config, cancel, lambda name, data: events.append((name, data)))
    assert [o["target"] for o in observations] == ["192.0.2.1", "192.0.2.2"]
    assert observations[0]["status"] == "no_service"
    assert observations[0]["verdict"] == "indeterminate"
    assert observations[1]["verdict"] == "compliant"
    assert observations[1]["evidence"]["security_grade"] == "A"
    assert targets == ["192.0.2.1", "192.0.2.2"]
    assert calls == ["192.0.2.1", "192.0.2.1", "192.0.2.2"]  # one retry for the silent port, as configured
    assert [d["hosts_done"] for name, d in events if name == "host_done"] == [1, 2]


def test_ssh_scan_audits_open_tcp_22_hosts_beyond_target_cap(monkeypatch):
    from orion_app.workers import child

    targets = [f"192.0.2.{index}" for index in range(1, 301)]
    calls = []
    monkeypatch.setattr(child, "audit_target", lambda target, port, timeout:
                        calls.append(target) or {"status": "timeout", "evidence": {}})
    config = {"settings": {"ports": [22], "max_targets": 3}, "targets": targets, "policies": []}
    cancel = SimpleNamespace(is_set=lambda: False)
    observations, selected = child.scan_ssh(config, cancel, lambda *_: None, [
        {"target": targets[279], "port": 22, "transport": "tcp", "port_state": "open"},
    ])
    assert selected == [targets[279], *targets[:2]]
    assert calls == selected
    assert len(observations) == 3


def test_ssh_reports_show_the_security_grade_in_all_formats(tmp_path):
    from orion_app.workers.child import write_ssh_reports

    observation = {"target": "192.0.2.1", "port": 22, "status": "observed", "verdict": "non_compliant",
                   "banner": "SSH-2.0-test", "algorithms": {"key_exchange": ["curve25519-sha256"], "encryption": ["aes128-cbc"], "mac": [], "host_key": []},
                   "fingerprints": {}, "evidence": {"security_grade": "D"}}
    files = write_ssh_reports([observation], tmp_path, "run-1", ["csv", "md", "html"])
    assert len(files) == 3
    reports = {Path(path).suffix: Path(path).read_text(encoding="utf-8") for path in files}
    assert "security_grade" in reports[".csv"] and ",D," in reports[".csv"]
    assert "| Grade |" in reports[".md"] and "| D |" in reports[".md"]
    assert "curve25519-sha256" in reports[".md"]
    assert "aes128-cbc" in reports[".md"]
    assert "Security Grade" in reports[".html"] and "D" in reports[".html"]


def test_ssh_reports_exclude_no_service_and_timeout_attempts(tmp_path):
    from orion_app.workers.child import write_ssh_reports

    observed = {"target": "192.0.2.10", "port": 22, "status": "observed", "verdict": "non_compliant",
                "banner": "SSH-2.0-test", "algorithms": {"key_exchange": ["curve25519-sha256"], "encryption": [], "mac": [], "host_key": []},
                "fingerprints": {}, "evidence": {"security_grade": "D"}}
    no_service = {"target": "192.0.2.11", "port": 22, "status": "no_service", "evidence": {"error": "connection refused"}}
    timeout = {"target": "192.0.2.12", "port": 22, "status": "timeout", "evidence": {"error": "timed out"}}

    files = write_ssh_reports([observed, no_service, timeout], tmp_path, "run-2", ["csv", "md", "html"])
    reports = {Path(path).suffix: Path(path).read_text(encoding="utf-8") for path in files}
    for report in reports.values():
        assert "192.0.2.10" in report
        assert "curve25519-sha256" in report
        assert "192.0.2.11" not in report
        assert "192.0.2.12" not in report
        assert "connection refused" not in report
        assert "timed out" not in report


def test_ssh_reports_with_only_silent_attempts_have_no_endpoint_rows(tmp_path):
    from orion_app.workers.child import write_ssh_reports

    attempts = [
        {"target": "192.0.2.11", "port": 22, "status": "no_service", "evidence": {"error": "connection refused"}},
        {"target": "192.0.2.12", "port": 22, "status": "timeout", "evidence": {"error": "timed out"}},
    ]
    files = write_ssh_reports(attempts, tmp_path, "run-3", ["csv", "md", "html"])
    reports = {Path(path).suffix: Path(path).read_text(encoding="utf-8") for path in files}
    assert len(reports[".csv"].splitlines()) == 1
    assert "192.0.2.11" not in reports[".csv"] and "192.0.2.12" not in reports[".csv"]
    assert "No SSH handshake response was observed" in reports[".md"]
    assert "No SSH handshake response was observed" in reports[".html"]
    assert "192.0.2.11" not in reports[".md"] and "192.0.2.12" not in reports[".html"]
