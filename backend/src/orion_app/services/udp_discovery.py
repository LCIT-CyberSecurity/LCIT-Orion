"""Bounded UDP reachability observations using empty datagrams only."""
from __future__ import annotations

import concurrent.futures
import csv
import errno
import io
import ipaddress
import socket
import time
from datetime import UTC, datetime
from typing import Any
from pathlib import Path

SOURCE = "Orion bounded UDP empty-datagram probe"
# Protocols already handled by dedicated controls must not be probed a second time here.
EXCLUDED_PORTS = frozenset({53, 67, 68, 123, 137, 138, 161, 162, 443, 500, 4500, 5353, 5683})


def _zones_for(target: str, zones_by_target: dict[str, list[str]] | None) -> list[str]:
    zones = zones_by_target or {}
    found = set(zones.get(target, []))
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return sorted(found)
    for scope, names in zones.items():
        try:
            if address in ipaddress.ip_network(scope, strict=False):
                found.update(names)
        except ValueError:
            continue
    return sorted(found)


def _expand_targets(passes: list[dict], maximum: int) -> tuple[list[str], int]:
    values: set[str] = set()
    for item in passes:
        for raw in item.get("targets", []):
            try:
                network = ipaddress.ip_network(raw, strict=False)
                hosts = [str(network.network_address)] if network.prefixlen == network.max_prefixlen else (
                    str(address) for address in network.hosts())
                for address in hosts:
                    values.add(address)
                    if len(values) > maximum:
                        break
            except ValueError:
                values.add(str(raw))
            if len(values) > maximum:
                break
        if len(values) > maximum:
            break
    ordered = sorted(values)
    return ordered[:maximum], max(0, len(values) - maximum)


def validate_settings(settings: Any) -> dict[str, Any]:
    if not isinstance(settings, dict) or set(settings) - {
        "enabled", "ports", "timeout_seconds", "max_targets", "max_parallelism", "max_duration_seconds"
    }:
        raise ValueError("udp_discovery contains unsupported settings")
    enabled = settings.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("udp_discovery.enabled must be a boolean")
    ports = settings.get("ports", [])
    if not isinstance(ports, list) or (enabled and not ports) or len(ports) > 16:
        raise ValueError("udp_discovery.ports must contain 1 to 16 selected UDP ports")
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports):
        raise ValueError("udp_discovery.ports must contain valid UDP port numbers")
    if len(set(ports)) != len(ports) or set(ports) & EXCLUDED_PORTS:
        raise ValueError("udp_discovery.ports contains duplicates or a port owned by another discovery control")
    ranges = (("timeout_seconds", 1, 3, 2), ("max_targets", 1, 128, 32),
              ("max_parallelism", 1, 8, 4), ("max_duration_seconds", 1, 60, 20))
    normalized = {"enabled": enabled, "ports": sorted(ports)}
    for key, low, high, default in ranges:
        value = settings.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"udp_discovery.{key} must be between {low} and {high}")
        normalized[key] = value
    return normalized


def probe_udp(passes: list[dict], settings: dict[str, Any], cancel=None,
              zones_by_target: dict[str, list[str]] | None = None) -> list[dict[str, Any]]:
    """Probe selected target/port pairs without payloads; silence never means closed or open."""
    config = validate_settings(settings)
    if not config["enabled"]:
        return []
    targets, skipped = _expand_targets(passes, config["max_targets"])
    pairs = [(target, port) for target in targets for port in config["ports"]]
    deadline = time.monotonic() + config["max_duration_seconds"]

    def one(target: str, port: int) -> dict[str, Any]:
        started = datetime.now(UTC).isoformat()
        row = {"target": target, "address": target if _is_ip(target) else None, "port": port, "transport": "udp", "service": None,
               "state": "open|filtered", "response_kind": "no_response", "method": "empty_datagram",
               "confidence": 0.0, "status": "indeterminate", "source": SOURCE,
               "observed_at": started, "probe_location": "Orion worker", "scope": "selected scan targets",
               "zones": _zones_for(target, zones_by_target), "limitation":
               "No UDP response is inconclusive; open|filtered does not establish service presence or absence."}
        if cancel is not None and cancel.is_set():
            row.update(status="not_tested", response_kind="cancelled", observed_at=datetime.now(UTC).isoformat())
            return row
        timeout = min(config["timeout_seconds"], max(0.05, deadline - time.monotonic()))
        if timeout <= 0.05 and time.monotonic() >= deadline:
            row.update(status="not_tested", response_kind="budget_exhausted", observed_at=datetime.now(UTC).isoformat())
            return row
        family = socket.AF_INET6 if ":" in target else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.connect((target, port))
                row["address"] = str(sock.getpeername()[0])
                sock.send(b"")
                response = sock.recv(1)
                row.update(state="open", response_kind="udp_response", status="observed", confidence=0.8,
                           response_length=len(response), limitation="Only a UDP response was observed; application semantics were not inspected.")
        except socket.timeout:
            pass
        except OSError as error:
            if error.errno == errno.ECONNREFUSED:
                row.update(state="closed", response_kind="icmp_port_unreachable", status="observed", confidence=0.8,
                           limitation="The local network stack reported ICMP port-unreachable; this is a point-in-time observation.")
            elif error.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, errno.ENETDOWN}:
                row.update(state="unknown", response_kind="icmp_or_network_error", status="indeterminate", confidence=0.0,
                           limitation="An ICMP/network error was observed; filtering and reachability cannot be distinguished.")
            else:
                row.update(state="unknown", response_kind="probe_error", status="error", confidence=0.0,
                           limitation="The UDP probe could not be completed.")
        row["observed_at"] = datetime.now(UTC).isoformat()
        return row

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=config["max_parallelism"]) as executor:
        pending = {executor.submit(one, target, port): (target, port) for target, port in pairs}
        try:
            for future in concurrent.futures.as_completed(pending, timeout=config["max_duration_seconds"] + 1):
                results.append(future.result())
        except concurrent.futures.TimeoutError:
            pass
        for future, (target, port) in pending.items():
            if not future.done():
                future.cancel()
                results.append({"target": target, "address": target, "port": port, "transport": "udp", "service": None,
                                "state": "open|filtered", "response_kind": "budget_exhausted", "method": "empty_datagram",
                                "confidence": 0.0, "status": "not_tested", "source": SOURCE,
                                "observed_at": datetime.now(UTC).isoformat(), "probe_location": "Orion worker",
                                "scope": "selected scan targets", "zones": _zones_for(target, zones_by_target),
                                "limitation": "The configured duration budget expired before this probe ran."})
    if skipped:
        results.append({"target": "", "address": None, "port": None, "transport": "udp", "service": None,
                        "state": "unknown", "response_kind": "target_limit", "method": "empty_datagram",
                        "confidence": 0.0, "status": "not_tested", "source": SOURCE,
                        "observed_at": datetime.now(UTC).isoformat(), "probe_location": "Orion worker",
                        "scope": "selected scan targets", "zones": [],
                        "limitation": f"{skipped} target(s) exceeded the configured target limit."})
    return sorted(results, key=lambda row: (row["target"], row["port"] or 0))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def write_report(observations: list[dict[str, Any]], export_dir: Path, run_id: str, formats: list[str]) -> list[str]:
    if "csv" not in formats:
        return []
    fields = ("target", "address", "port", "transport", "service", "state", "response_kind", "method",
              "confidence", "status", "source", "observed_at", "probe_location", "scope", "zones", "limitation")
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    def safe(row: dict[str, Any]) -> dict[str, Any]:
        output = {}
        for key in fields:
            value = row.get(key)
            if key == "zones" and isinstance(value, list):
                value = ";".join(value)
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                value = "'" + value
            output[key] = value
        return output
    writer.writerows(safe(row) for row in observations)
    path = export_dir / run_id / "udp-discovery.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(stream.getvalue(), encoding="utf-8")
    return [str(path)]
