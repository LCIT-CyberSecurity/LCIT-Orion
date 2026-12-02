import errno
import threading

import pytest

from orion_app.services.udp_discovery import probe_udp, validate_settings


BASE = {"enabled": True, "ports": [9999], "timeout_seconds": 1, "max_targets": 1,
        "max_parallelism": 1, "max_duration_seconds": 1}


@pytest.mark.parametrize("bad", [
    {**BASE, "ports": [53]}, {**BASE, "ports": [9999, 9999]}, {**BASE, "ports": [9999] * 17},
    {**BASE, "ports": [9999], "timeout_seconds": 4}, {**BASE, "ports": [9999], "max_targets": 129},
    {**BASE, "ports": [9999], "max_parallelism": 9}, {**BASE, "ports": [9999], "max_duration_seconds": 61},
])
def test_rejects_duplicate_reserved_or_unbounded_settings(bad):
    with pytest.raises(ValueError):
        validate_settings(bad)


def test_disabled_default_is_valid_and_does_not_probe():
    assert validate_settings({"enabled": False, "ports": []})["enabled"] is False
    assert probe_udp([{"targets": ["192.0.2.1"]}], {"enabled": False, "ports": []}) == []


def test_silence_is_open_filtered_and_indeterminate(monkeypatch):
    class SilentSocket:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def settimeout(self, _): pass
        def connect(self, _): pass
        def getpeername(self): return ("192.0.2.1", 9999)
        def send(self, payload): assert payload == b""; return 0
        def recv(self, _): raise TimeoutError
    monkeypatch.setattr("orion_app.services.udp_discovery.socket.socket", lambda *_: SilentSocket())
    row = probe_udp([{"targets": ["192.0.2.1"]}], BASE)[0]
    assert row["state"] == "open|filtered"
    assert row["status"] == "indeterminate"
    assert row["response_kind"] == "no_response"
    assert "inconclusive" in row["limitation"]


def test_icmp_port_unreachable_is_closed_observation(monkeypatch):
    class RefusedSocket:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def settimeout(self, _): pass
        def connect(self, _): pass
        def getpeername(self): return ("192.0.2.1", 9999)
        def send(self, _): raise OSError(errno.ECONNREFUSED, "port unreachable")
    monkeypatch.setattr("orion_app.services.udp_discovery.socket.socket", lambda *_: RefusedSocket())
    row = probe_udp([{"targets": ["192.0.2.1"]}], BASE)[0]
    assert row["state"] == "closed"
    assert row["response_kind"] == "icmp_port_unreachable"


def test_csv_escapes_formula_values(tmp_path):
    from orion_app.services.udp_discovery import write_report
    files = write_report([{"target": "=SUM(1,1)", "port": 9999, "transport": "udp", "state": "open|filtered"}], tmp_path, "run", ["csv"])
    assert len(files) == 1
    assert "'=SUM(1,1)" in open(files[0], encoding="utf-8").read()


def test_cancelled_probes_are_explicitly_not_tested():
    cancel = threading.Event()
    cancel.set()
    rows = probe_udp([{"targets": ["192.0.2.1"]}], BASE, cancel)
    assert rows[0]["status"] == "not_tested"
    assert rows[0]["response_kind"] == "cancelled"


def test_target_scope_is_capped_and_unselected_targets_are_not_probed(monkeypatch):
    calls = []
    class SilentSocket:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def settimeout(self, _): pass
        def connect(self, address): calls.append(address[0])
        def getpeername(self): return ("192.0.2.1", 9999)
        def send(self, _): pass
        def recv(self, _): raise TimeoutError
    monkeypatch.setattr("orion_app.services.udp_discovery.socket.socket", lambda *_: SilentSocket())
    result = probe_udp([{"targets": ["192.0.2.1", "192.0.2.2"]}], BASE)
    assert calls == ["192.0.2.1"]
    assert [row["target"] for row in result] == ["", "192.0.2.1"]
    assert result[0]["response_kind"] == "target_limit"
