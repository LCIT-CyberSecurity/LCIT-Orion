from __future__ import annotations

import subprocess

import pytest
from orion_app.services import host_discovery
from orion_app.services.planner import PlanError, validate_host_discovery_profile


def test_disabled_host_discovery_does_not_probe(monkeypatch):
    monkeypatch.setattr(host_discovery, "_icmp", lambda *_args: (_ for _ in ()).throw(AssertionError("probe ran")))
    assert host_discovery.discover([{"targets": ["192.0.2.1"]}], {"enabled": False}) == ([], {"enabled": False})


def test_icmp_response_records_measured_rtt(monkeypatch):
    monkeypatch.setattr(host_discovery.shutil, "which", lambda _name: "/usr/bin/ping")
    monkeypatch.setattr(host_discovery, "_run", lambda *_args: subprocess.CompletedProcess([], 0, "64 bytes time=2.4 ms", ""))
    result = host_discovery._icmp("192.0.2.8", "192.0.2.8", 2)
    assert result["status"] == "response"
    assert result["rtt_ms"] == 2.4
    assert result["packet_loss_percent"] == 0


def test_icmp_silence_is_not_host_absence(monkeypatch):
    monkeypatch.setattr(host_discovery.shutil, "which", lambda _name: "/usr/bin/ping")
    monkeypatch.setattr(host_discovery, "_run", lambda *_args: subprocess.CompletedProcess([], 1, "1 packets transmitted, 0 received", ""))
    result = host_discovery._icmp("192.0.2.9", "192.0.2.9", 2)
    assert result["status"] == "no_response"
    assert result["packet_loss_percent"] == 100
    assert "does not establish host absence" in result["limitation"]


def test_link_probe_refuses_routed_targets(monkeypatch):
    monkeypatch.setattr(host_discovery.shutil, "which", lambda name: "/usr/bin/ip" if name == "ip" else "/usr/bin/arping")
    monkeypatch.setattr(host_discovery, "_run", lambda *_args: subprocess.CompletedProcess([], 0, "192.0.2.8 via 192.0.2.1 dev eth0 src 192.0.2.2", ""))
    result = host_discovery._link_observation("192.0.2.8", "192.0.2.8", "arp", 2)
    assert result["status"] == "not_tested"
    assert "routed" in result["limitation"]


def test_profile_bounds_are_closed_and_opt_in():
    validate_host_discovery_profile({"enabled": False})
    with pytest.raises(PlanError):
        validate_host_discovery_profile({"enabled": True})
    with pytest.raises(PlanError):
        validate_host_discovery_profile({"enabled": True, "icmp_v4": True, "command": "ping -c 100"})


def test_remote_probe_mode_reports_not_tested_instead_of_local_scan(monkeypatch):
    monkeypatch.setattr(host_discovery, "_icmp", lambda *_args: (_ for _ in ()).throw(AssertionError("local probe ran")))
    rows, metadata = host_discovery.discover(
        [{"targets": ["192.0.2.1"]}], {"enabled": True, "icmp_v4": True}, remote_probe_ids=["probe-1"]
    )
    assert rows[0]["status"] == "not_tested"
    assert rows[0]["source"] == "remote probe"
    assert metadata["targets_tested"] == 0


def test_pinned_remote_discovery_uses_the_probe_address_and_never_resolves_again(monkeypatch):
    calls = []

    def icmp(target, address, timeout, *, source):
        calls.append((target, address, timeout, source))
        return {"target": target, "address": address, "protocol": "icmpv4", "method": "ICMP echo",
                "source": source, "observed_at": "2026-12-02T00:00:00+00:00", "status": "response",
                "rtt_ms": 1.25, "packet_loss_percent": 0.0, "icmp_type": None, "icmp_code": None,
                "mac_address": None}

    monkeypatch.setattr(host_discovery, "_icmp", icmp)
    rows, metadata = host_discovery.discover_pinned(
        [("service.example", ("192.0.2.10",))],
        {"enabled": True, "icmp_v4": True, "max_targets": 1},
    )

    assert calls == [("service.example", "192.0.2.10", 2, "remote probe")]
    assert rows[0]["rtt_ms"] == 1.25
    assert rows[0]["status"] == "response"
    assert metadata["l2_enabled"] is False


def test_pinned_remote_discovery_keeps_l2_disabled_by_default(monkeypatch):
    monkeypatch.setattr(host_discovery, "_link_observation", lambda *_args, **_kwargs: pytest.fail("raw link probe ran"))
    rows, _metadata = host_discovery.discover_pinned(
        [("192.0.2.10", ("192.0.2.10",))],
        {"enabled": True, "arp": True, "max_targets": 1},
    )

    assert rows[0]["status"] == "not_tested"
    assert "disabled" in rows[0]["limitation"]
