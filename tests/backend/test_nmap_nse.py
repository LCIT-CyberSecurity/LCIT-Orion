import csv
import io
import shutil
import socket
import sys
import threading
import xml.etree.ElementTree as ET

import pytest

from orion_app.services import nmap_nse


XML = b"""<nmaprun><host><ports>
<port protocol='tcp' portid='445'><state state='open'/>
<script id='smb2-time' output='date: 2026-01-01'><table><elem key='date'>2026-01-01</elem></table></script>
<script id='smb2-capabilities' output='SMB2 capabilities'><table key='3.1.1'><elem>Encryption</elem></table></script>
<script id='smb-unapproved-script' output='hostile, ignored'/></port>
<port protocol='tcp' portid='139'><state state='filtered'/><script id='smb2-time' output='not collected'/></port>
<port protocol='tcp' portid='80'><state state='open'/><script id='http-title' output='not collected'/></port>
</ports></host></nmaprun>"""


def test_allowlisted_parser_captures_structured_smb_only():
    rows = nmap_nse.parse_nmap_xml(XML, "192.0.2.5", {445, 139, 80})
    assert [row["script_id"] for row in rows] == ["smb2-time", "smb2-capabilities"]
    assert rows[0]["data"] == {"table": {"date": "2026-01-01"}}
    assert rows[0]["port_state"] == "open" and rows[0]["status"] == "observed"
    assert all("unapproved" not in str(row) and "http-title" not in str(row) for row in rows)


def test_allowlisted_parser_accepts_only_nmaps_standard_doctype():
    payload = b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n' + XML

    rows = nmap_nse.parse_nmap_xml(payload, "192.0.2.5", {445})

    assert [row["script_id"] for row in rows] == ["smb2-time", "smb2-capabilities"]


def test_allowlisted_parser_accepts_hostscript_only_with_one_compatible_open_port():
    payload = b"""<nmaprun><host><ports>
<port protocol='tcp' portid='445'><state state='open'/></port>
<port protocol='tcp' portid='139'><state state='open'/></port>
</ports><hostscript><script id='smb2-capabilities' output='capabilities'><elem key='capability'>SMB2</elem></script>
</hostscript></host></nmaprun>"""

    rows = nmap_nse.parse_nmap_xml(payload, "192.0.2.5", {445})
    ambiguous = nmap_nse.parse_nmap_xml(payload, "192.0.2.5", {139, 445})

    assert len(rows) == 1
    assert rows[0]["port"] == 445 and rows[0]["status"] == "observed"
    assert "host-scoped" in rows[0]["limitation"]
    assert ambiguous == []


def test_xml_and_profile_limits_reject_arbitrary_scripts_and_entities():
    assert nmap_nse.validate_profile({})["enabled"] is False
    for profile in ({"enabled": True, "scripts": ["smb-unapproved-script"]},
                    {"enabled": True, "scripts": ["smb2-time"], "max_parallelism": 5},
                    {"enabled": True, "scripts": []}):
        with pytest.raises(ValueError):
            nmap_nse.validate_profile(profile)
    with pytest.raises(ValueError):
        nmap_nse.parse_nmap_xml(b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><nmaprun>&e;</nmaprun>", "192.0.2.5")
    with pytest.raises(ValueError):
        nmap_nse.parse_nmap_xml(b" " * (nmap_nse.MAX_OUTPUT_BYTES + 1), "192.0.2.5")
    with pytest.raises(ET.ParseError):
        nmap_nse.parse_nmap_xml(b"<nmaprun><host><ports>", "192.0.2.5")


def test_only_verified_smb_ports_and_literal_targets_are_selected(monkeypatch):
    calls = []
    def fake_scan(target, ports, scripts, settings, deadline, cancel):
        calls.append((target, ports, scripts))
        return []
    monkeypatch.setattr(nmap_nse, "_scan_target", fake_scan)
    results, metadata = nmap_nse.run({"192.0.2.5": [22, 139, 445, 3389], "-oX": [445], "bad host": [445]},
                                     {"enabled": True, "scripts": ["smb2-time"]})
    assert calls == [("192.0.2.5", [445], ["smb2-time"])]
    assert metadata["targets_tested"] == 1
    assert results[-1]["status"] == "unknown"  # no script output is not interpreted as absence


def test_nse_command_is_fixed_to_allowlisted_scripts_and_verified_port(monkeypatch):
    commands = []
    monkeypatch.setattr(nmap_nse, "_run_bounded", lambda command, *_args: (commands.append(command) or (XML, None)))
    rows = nmap_nse._scan_target("192.0.2.5", [445], ["smb2-time"],
                                 nmap_nse.validate_profile({"enabled": True, "scripts": ["smb2-time"]}),
                                 nmap_nse.time.monotonic() + 10)
    assert rows and rows[0]["script_id"] == "smb2-time"
    command = commands[0]
    assert command[command.index("--script") + 1] == "smb2-time"
    assert command[command.index("-p") + 1] == "445"
    assert "-Pn" in command and "-sT" in command and "-sC" not in command


def test_nse_csv_escapes_formula_values_and_records_provenance(tmp_path):
    rows = [{"target": "192.0.2.5", "port": 445, "transport": "tcp", "script_id": "smb2-time",
             "output": "=IMPORTDATA(\"x\")", "status": "observed", "source": nmap_nse.SOURCE}]
    from orion_app.services.service_identification import write_report
    files = write_report(rows, tmp_path, "run", ["csv"])
    with open(files[0], newline="", encoding="utf-8") as report:
        cells = next(csv.DictReader(report))
    assert cells["output"].startswith("'=")
    assert cells["script_id"] == "smb2-time"


def test_nse_process_output_timeout_and_cancellation_are_bounded():
    payload, reason = nmap_nse._run_bounded(
        [sys.executable, "-c", "print('x' * 5000)"], 3, 1024)
    assert reason == "output_limit" and len(payload) <= 1025
    payload, reason = nmap_nse._run_bounded(
        [sys.executable, "-c", "import time; time.sleep(3)"], 1, 8192)
    assert reason == "timeout" and payload == b""


def test_real_nmap_nse_runs_only_against_a_loopback_listener():
    if not shutil.which("nmap"):
        pytest.skip("Nmap is available in the isolated integration test image")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 445))
        listener.listen(4)
        listener.settimeout(0.2)
    except OSError as error:
        listener.close()
        pytest.skip(f"loopback SMB test port is unavailable: {error}")

    stopping = threading.Event()

    def reject_connections():
        while not stopping.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(0.2)
                try:
                    connection.recv(512)
                except OSError:
                    pass

    worker = threading.Thread(target=reject_connections, daemon=True)
    worker.start()
    try:
        rows, metadata = nmap_nse.run(
            {"127.0.0.1": [445]},
            {"enabled": True, "scripts": ["smb2-time"], "timeout_seconds": 3,
             "max_parallelism": 1, "max_duration_seconds": 10},
        )
    finally:
        stopping.set()
        listener.close()
        worker.join(timeout=2)

    assert metadata["targets_tested"] == 1
    observations = [row for row in rows if row.get("target") == "127.0.0.1"]
    assert observations and all(row["script_id"] == "smb2-time" for row in observations)
    assert all(row["status"] in {"observed", "unknown"} for row in observations)
    assert all(row["source"] == nmap_nse.SOURCE for row in observations)
