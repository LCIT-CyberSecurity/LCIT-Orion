"""Allowlisted, bounded, read-only Nmap NSE inventory observations."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import selectors
import signal
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any

SOURCE = "Nmap NSE read-only SMB inventory"
SCRIPT_SET_VERSION = "orion-nse-inventory-v1"
ALLOWLIST = frozenset({"smb2-time", "smb2-capabilities"})
ALLOWED_PORTS = frozenset({139, 445})
SCRIPT_PORTS = {"smb2-time": frozenset({445}), "smb2-capabilities": frozenset({139, 445})}
MAX_OUTPUT_BYTES = 8192
MAX_NODES = 64
MAX_TEXT = 2048
NMAP_DOCTYPE = b"<!DOCTYPE nmaprun>"


def validate_profile(settings: Any) -> dict[str, Any]:
    keys = {"enabled", "scripts", "max_targets", "timeout_seconds", "max_parallelism", "max_output_bytes", "max_duration_seconds"}
    if not isinstance(settings, dict) or set(settings) - keys:
        raise ValueError("Nmap NSE profile contains unsupported settings")
    enabled = settings.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("Nmap NSE enabled must be a boolean")
    scripts = settings.get("scripts", [])
    if not isinstance(scripts, list) or not all(isinstance(item, str) for item in scripts):
        raise ValueError("Nmap NSE scripts must be an allowlisted list")
    if len(set(scripts)) != len(scripts) or set(scripts) - ALLOWLIST:
        raise ValueError("Nmap NSE scripts must be unique members of the fixed allowlist")
    if enabled and not scripts:
        raise ValueError("At least one allowlisted Nmap NSE script is required when enabled")
    result: dict[str, Any] = {"enabled": enabled, "scripts": sorted(scripts)}
    for key, low, high, default in (("max_targets", 1, 64, 32), ("timeout_seconds", 3, 30, 12),
                                    ("max_parallelism", 1, 4, 2), ("max_output_bytes", 1024, MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES),
                                    ("max_duration_seconds", 1, 120, 60)):
        value = settings.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"Nmap NSE {key} must be between {low} and {high}")
        result[key] = value
    return result


def _safe_text(value: str, limit: int = MAX_TEXT) -> str:
    text = "".join(char if char in "\t\n" or ord(char) >= 32 and ord(char) != 127 else " " for char in value)
    return " ".join(text.split())[:limit]


def _structured(node: ET.Element, budget: list[int], depth: int = 0) -> Any:
    if depth > 6 or budget[0] <= 0:
        return "[truncated]"
    budget[0] -= 1
    children = list(node)
    if not children:
        return _safe_text(node.text or "", 512)
    values: dict[str, Any] = {}
    for child in children:
        key = _safe_text(child.get("key") or child.tag, 64)
        value = _structured(child, budget, depth + 1)
        if key in values:
            current = values[key]
            values[key] = [*current, value] if isinstance(current, list) else [current, value]
        else:
            values[key] = value
    return values


def parse_nmap_xml(payload: bytes | str, target: str, allowed_ports: set[int] | None = None,
                   allowed_scripts: set[str] | None = None) -> list[dict[str, Any]]:
    raw = payload.encode() if isinstance(payload, str) else payload
    upper = raw.upper()
    if len(raw) > MAX_OUTPUT_BYTES or b"<!ENTITY" in upper:
        raise ValueError("Nmap NSE XML exceeded the safe parser limits")
    if b"<!DOCTYPE" in upper:
        if raw.count(NMAP_DOCTYPE) != 1:
            raise ValueError("Nmap NSE XML contained an unsupported document type")
        raw = raw.replace(NMAP_DOCTYPE, b"", 1)
        if b"<!DOCTYPE" in raw.upper():
            raise ValueError("Nmap NSE XML contained an unsupported document type")
    root = ET.fromstring(raw)
    expected = ALLOWED_PORTS if allowed_ports is None else set(allowed_ports) & ALLOWED_PORTS
    scripts_allowed = ALLOWLIST if allowed_scripts is None else set(allowed_scripts) & ALLOWLIST
    results = []
    nodes = 0
    now = datetime.now(UTC).isoformat()
    for port_node in root.findall(".//host/ports/port"):
        if port_node.get("protocol") != "tcp":
            continue
        try:
            port = int(port_node.get("portid", ""))
        except ValueError:
            continue
        if port not in expected:
            continue
        state = port_node.find("state")
        if state is None or state.get("state") != "open":
            continue
        for script in port_node.findall("script"):
            script_id = script.get("id", "")
            if script_id not in scripts_allowed:
                continue
            data = _structured(script, [MAX_NODES]) if list(script) else {}
            output = _safe_text(script.get("output", ""))
            results.append({"observation_type": "nse", "target": target, "port": port, "transport": "tcp",
                            "port_state": "open", "script_id": script_id, "data": data, "output": output,
                            "status": "observed", "source": SOURCE, "method": "Nmap NSE on a previously verified open TCP port",
                            "script_set_version": SCRIPT_SET_VERSION, "observed_at": now, "confidence": 0.5,
                            "limitation": "Unauthenticated SMB negotiation observation; remote claims may be incomplete or misleading."})
            nodes += 1
            if nodes >= MAX_NODES:
                return results
    # Nmap hostrule scripts (including the allowlisted SMB scripts) appear
    # under hostscript, with no port attribute. Attribute them only when this
    # invocation verified exactly one compatible open TCP port; otherwise the
    # script's service/port cannot be established from the XML.
    verified_ports: set[int] = set()
    for port_node in root.findall(".//host/ports/port"):
        if port_node.get("protocol") != "tcp":
            continue
        try:
            port = int(port_node.get("portid", ""))
        except ValueError:
            continue
        state = port_node.find("state")
        if port in expected and state is not None and state.get("state") == "open":
            verified_ports.add(port)
    for hostscript in root.findall(".//host/hostscript"):
        for script in hostscript.findall("script"):
            script_id = script.get("id", "")
            if script_id not in scripts_allowed:
                continue
            compatible = verified_ports & SCRIPT_PORTS[script_id]
            if len(compatible) != 1:
                continue
            port = next(iter(compatible))
            data = _structured(script, [MAX_NODES]) if list(script) else {}
            results.append({"observation_type": "nse", "target": target, "port": port, "transport": "tcp",
                            "port_state": "open", "script_id": script_id, "data": data,
                            "output": _safe_text(script.get("output", "")), "status": "observed",
                            "source": SOURCE, "method": "Nmap NSE host script with one verified compatible open TCP port",
                            "script_set_version": SCRIPT_SET_VERSION, "observed_at": now, "confidence": 0.5,
                            "limitation": "Unauthenticated SMB negotiation observation; host-scoped NSE output has no explicit port and is attributed only when one compatible open port was verified."})
            nodes += 1
            if nodes >= MAX_NODES:
                return results
    return results


def _terminate(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _run_bounded(command: list[str], timeout: int, max_bytes: int, cancel=None,
                 deadline: float | None = None) -> tuple[bytes, str | None]:
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    assert process.stdout is not None
    output = bytearray()
    reason: str | None = None
    deadline = min(time.monotonic() + timeout, deadline) if deadline is not None else time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    os.set_blocking(process.stdout.fileno(), False)
    try:
        while True:
            if cancel is not None and cancel.is_set():
                reason = "cancelled"
                _terminate(process)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reason = "timeout"
                _terminate(process)
                break
            events = selector.select(min(0.1, remaining))
            if events:
                chunk = os.read(process.stdout.fileno(), min(1024, max_bytes + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > max_bytes:
                    reason = "output_limit"
                    _terminate(process)
                    break
            elif process.poll() is not None:
                break
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            _terminate(process)
            process.wait(timeout=1)
    finally:
        selector.close()
        process.stdout.close()
    return bytes(output), reason


def _scan_target(target: str, ports: list[int], scripts: list[str], settings: dict[str, Any],
                 deadline: float, cancel=None) -> list[dict[str, Any]]:
    command = ["nmap", "-n", "-Pn", "-sT", "--max-retries", "0", "--max-parallelism", str(settings["max_parallelism"]),
               "--host-timeout", f"{settings['timeout_seconds']}s", "--script-timeout", f"{settings['timeout_seconds']}s",
               "-p", ",".join(map(str, ports)), "--script", ",".join(scripts), "-oX", "-", target]
    try:
        if cancel is not None and cancel.is_set():
            return [{"observation_type": "nse", "target": target, "port": port, "transport": "tcp", "port_state": "open",
                     "script_id": script, "data": {}, "output": "", "status": "not_tested", "error": "cancelled",
                     "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                     "limitation": "The scan was cancelled before this script ran."} for port in ports for script in scripts]
        if time.monotonic() >= deadline:
            return [{"observation_type": "nse", "target": target, "port": port, "transport": "tcp", "port_state": "open",
                     "script_id": script, "data": {}, "output": "", "status": "unknown", "error": "duration_budget",
                     "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                     "limitation": "The total NSE duration budget expired before this script ran."} for port in ports for script in scripts]
        payload, reason = _run_bounded(command, settings["timeout_seconds"], settings["max_output_bytes"], cancel, deadline)
        if reason:
            return [{"observation_type": "nse", "target": target, "port": port, "transport": "tcp", "port_state": "open",
                     "script_id": script, "data": {}, "output": "", "status": "not_tested" if reason == "cancelled" else "unknown",
                     "error": reason, "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                     "limitation": "NSE output, duration or cancellation limit prevented this observation."}
                    for port in ports for script in scripts]
        return parse_nmap_xml(payload, target, set(ports), set(scripts))
    except (OSError, ET.ParseError, ValueError):
        return [{"observation_type": "nse", "target": target, "port": port, "transport": "tcp", "port_state": "open",
                 "script_id": script, "data": {}, "output": "", "status": "unknown", "error": "nmap_error",
                 "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                 "limitation": "Nmap NSE output could not be parsed within the configured limits."}
                for port in ports for script in scripts]


def run(open_ports: dict[str, list[int]], settings: Any, cancel=None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    config = validate_profile(settings)
    if not config["enabled"]:
        return [], {"enabled": False, "script_set_version": SCRIPT_SET_VERSION}
    started = time.monotonic()
    scoped = [(target, sorted(set(ports) & ALLOWED_PORTS)) for target, ports in sorted(open_ports.items())
              if _allowed_target(target)]
    targets_with_smb = [(target, ports) for target, ports in scoped if ports]
    allowed_targets = {target for target, _ in targets_with_smb[:config["max_targets"]]}
    skipped = [(target, ports) for target, ports in targets_with_smb if target not in allowed_targets]
    selected = []
    for target, ports in targets_with_smb:
        if target not in allowed_targets:
            continue
        for port in ports:
            scripts = [script for script in config["scripts"] if port in SCRIPT_PORTS[script]]
            if scripts:
                selected.append((target, [port], scripts))
    no_smb_ports = [target for target, ports in scoped if not ports]
    no_compatible_scripts = [target for target, ports in targets_with_smb
                             if target in allowed_targets and not any(port in SCRIPT_PORTS[script]
                                                                      for port in ports for script in config["scripts"])]
    deadline = time.monotonic() + config["max_duration_seconds"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=config["max_parallelism"]) as executor:
        futures = [executor.submit(_scan_target, target, ports, scripts, config, deadline, cancel)
                   for target, ports, scripts in selected]
        results = []
        for future, (target, ports, scripts) in zip(futures, selected):
            try:
                results.extend(future.result())
            except Exception:  # noqa: BLE001 - isolate an individual target and do not expose process errors
                results.extend({"observation_type": "nse", "target": target, "port": port, "transport": "tcp",
                                "port_state": "open", "script_id": script, "data": {}, "output": "",
                                "status": "unknown", "error": "nmap_error", "source": SOURCE,
                                "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                                "limitation": "This target's NSE observation failed; no negative conclusion is inferred."}
                               for port in ports for script in scripts)
    seen = {(row.get("target"), row.get("port"), row.get("script_id")) for row in results}
    for target, ports, scripts in selected:
        for port in ports:
            for script in scripts:
                if (target, port, script) not in seen:
                    results.append({"observation_type": "nse", "target": target, "port": port, "transport": "tcp",
                                    "port_state": "open", "script_id": script, "data": {}, "output": "",
                                    "status": "unknown", "error": "no_script_output", "source": SOURCE,
                                    "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                                    "limitation": "No structured output was emitted; no service or configuration conclusion is inferred."})
    if not scoped:
        results.append({"observation_type": "nse", "target": "", "port": None, "transport": "tcp",
                        "port_state": "not_tested", "script_id": "", "data": {}, "output": "", "status": "not_tested",
                        "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                        "limitation": "No previously verified open SMB TCP port (139/445) was available; no NSE request was sent."})
    if skipped:
        results.append({"observation_type": "nse", "target": "", "port": None, "transport": "tcp",
                        "port_state": "not_tested", "script_id": "", "data": {}, "output": "", "status": "not_tested",
                        "error": "target_limit", "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(),
                        "confidence": 0.0, "limitation": f"{len(skipped)} SMB target(s) exceeded the configured NSE target limit."})
    if no_smb_ports:
        results.append({"observation_type": "nse", "target": "", "port": None, "transport": "tcp",
                        "port_state": "not_tested", "script_id": "", "data": {}, "output": "", "status": "not_tested",
                        "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                        "limitation": f"No previously verified open SMB TCP port was available on {len(no_smb_ports)} target(s); no NSE request was sent."})
    for target in no_compatible_scripts:
        results.append({"observation_type": "nse", "target": target, "port": None, "transport": "tcp",
                        "port_state": "not_tested", "script_id": "", "data": {}, "output": "", "status": "not_tested",
                        "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                        "limitation": "No selected allowlisted script is compatible with the verified SMB port."})
    if time.monotonic() - started > config["max_duration_seconds"]:
        results.append({"observation_type": "nse", "target": "", "port": None, "transport": "tcp",
                        "port_state": "not_tested", "script_id": "", "data": {}, "output": "", "status": "not_tested",
                        "error": "duration_budget", "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(),
                        "confidence": 0.0, "limitation": "The total NSE duration budget was reached."})
    for row in results:
        row.setdefault("script_set_version", SCRIPT_SET_VERSION)
    return results, {"enabled": True, "script_set_version": SCRIPT_SET_VERSION,
                     "scripts": config["scripts"], "targets_tested": len(allowed_targets),
                     "skipped_targets": len(skipped), "duration_seconds": round(time.monotonic() - started, 3), "source": SOURCE}


def _allowed_target(target: str) -> bool:
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False
