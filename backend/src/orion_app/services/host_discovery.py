"""Bounded, opt-in host reachability observations for explicitly selected scan targets."""
from __future__ import annotations

import concurrent.futures
import csv
import io
import ipaddress
import itertools
import re
import shutil
import socket
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SOURCE = "Orion host discovery"
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
RTT_RE = re.compile(r"time[=<]([0-9.]+)\s*ms", re.IGNORECASE)


def _addresses(target: str, limit: int = 16) -> list[str]:
    try:
        return [str(ipaddress.ip_address(target))]
    except ValueError:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            values = sorted({item[4][0] for item in socket.getaddrinfo(target, None, type=socket.SOCK_DGRAM)})
        else:
            values = [str(address) for address in itertools.islice(network.hosts(), limit)]
        return [str(ipaddress.ip_address(value)) for value in values[:limit]]


def _run(args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False,
                          start_new_session=True)


def _icmp(
    target_name: str, address: str, timeout: int, *, source: str = SOURCE
) -> dict[str, Any]:
    version = ipaddress.ip_address(address).version
    cmd = shutil.which("ping")
    base = {"target": target_name, "address": address, "protocol": f"icmpv{version}", "method": "ICMP echo",
            "source": source, "observed_at": datetime.now(UTC).isoformat(), "rtt_ms": None,
            "packet_loss_percent": None, "icmp_type": None, "icmp_code": None, "mac_address": None}
    if not cmd:
        return {**base, "status": "not_tested", "limitation": "ping utility is unavailable"}
    try:
        result = _run([cmd, "-n", "-c", "1", "-W", str(timeout), "-4" if version == 4 else "-6", address], timeout + 1)
    except subprocess.TimeoutExpired:
        return {**base, "status": "no_response", "packet_loss_percent": 100.0,
                "limitation": "one echo request received no reply before the bounded timeout"}
    except OSError:
        return {**base, "status": "error", "limitation": "ICMP probe could not be started"}
    output = (result.stdout + "\n" + result.stderr)[:4096]
    rtt = RTT_RE.search(output)
    if result.returncode == 0 and rtt:
        return {**base, "status": "response", "rtt_ms": float(rtt.group(1)), "packet_loss_percent": 0.0,
                "limitation": "one echo request; loss percentage is per this single request"}
    if "Destination Host Unreachable" in output or "Destination Port Unreachable" in output or "Time to live exceeded" in output:
        return {**base, "status": "icmp_error", "packet_loss_percent": 100.0,
                "limitation": "an ICMP error was received; the target is not classified absent"}
    if result.returncode == 1:
        return {**base, "status": "no_response", "packet_loss_percent": 100.0,
                "limitation": "one echo request received no reply; this does not establish host absence"}
    return {**base, "status": "error", "limitation": "ICMP probe failed technically"}


def _local_link(address: str, timeout: int) -> tuple[str | None, str | None]:
    route = shutil.which("ip")
    if not route:
        return None, "ip utility is unavailable"
    result = _run([route, "-o", "route", "get", address], timeout)
    if result.returncode != 0:
        return None, "local route could not be determined"
    line = result.stdout.splitlines()[0] if result.stdout else ""
    if " via " in f" {line} ":
        return None, "target is routed; ARP/NDP is limited to the local link"
    match = re.search(r"\bdev\s+([A-Za-z0-9_.:-]{1,32})\b", line)
    if not match:
        return None, "local egress interface could not be determined"
    return match.group(1), None


def _link_observation(
    target: str,
    address: str,
    kind: str,
    timeout: int,
    *,
    source: str = SOURCE,
) -> dict[str, Any]:
    protocol = "arp" if kind == "arp" else "ndp"
    base = {"target": target, "address": address, "protocol": protocol, "method": protocol.upper(),
            "source": source, "observed_at": datetime.now(UTC).isoformat(), "rtt_ms": None,
            "packet_loss_percent": None, "icmp_type": None, "icmp_code": None, "mac_address": None}
    try:
        interface, reason = _local_link(address, timeout)
    except (OSError, subprocess.SubprocessError):
        return {**base, "status": "error", "limitation": "local route lookup failed"}
    if reason:
        return {**base, "status": "not_tested", "limitation": reason}
    tool = shutil.which("arping" if kind == "arp" else "ndisc6")
    if not tool:
        return {**base, "status": "not_tested", "limitation": f"{kind} probe utility is unavailable"}
    args = ([tool, "-c", "1", "-w", str(timeout), "-I", interface, address] if kind == "arp"
            else [tool, address, interface])
    try:
        result = _run(args, timeout + 1)
    except subprocess.TimeoutExpired:
        return {**base, "status": "no_response", "limitation": f"no {kind.upper()} response before timeout"}
    except OSError:
        return {**base, "status": "error", "limitation": f"{kind.upper()} probe could not be started"}
    match = MAC_RE.search((result.stdout + "\n" + result.stderr)[:4096])
    if result.returncode == 0 and match:
        return {**base, "status": "response", "mac_address": match.group(0).lower(),
                "limitation": "link-layer identity is local to this observation point and may be shared or virtualized"}
    if result.returncode != 0 and result.stderr and ("Operation not permitted" in result.stderr or "permission" in result.stderr.lower()):
        return {**base, "status": "error", "limitation": f"{kind.upper()} probe requires a capability unavailable to this worker"}
    return {**base, "status": "no_response", "limitation": f"no {kind.upper()} response was observed; host absence is not inferred"}


def discover(passes: list[dict[str, Any]], settings: dict[str, Any], *, cancel=None,
             remote_probe_ids: list[str] | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Probe a bounded set of scan targets; disabled settings perform no network activity."""
    if not settings.get("enabled"):
        return [], {"enabled": False}
    maximum = max(1, min(256, int(settings.get("max_targets", 64))))
    timeout = max(1, min(5, int(settings.get("timeout_seconds", 2))))
    max_duration = max(5, min(120, int(settings.get("max_duration_seconds", 30))))
    parallelism = max(1, min(8, int(settings.get("max_parallelism", 4))))
    raw_targets = sorted({str(target) for scan_pass in passes for target in scan_pass.get("targets", [])})
    targets: list[tuple[str, str]] = []
    skipped = 0
    unresolved: list[str] = []
    for target in raw_targets:
        remaining = maximum - len(targets)
        if remaining <= 0:
            skipped += 1
            continue
        try:
            addresses = _addresses(target, remaining + 1)
        except (OSError, ValueError):
            unresolved.append(target)
            continue
        targets.extend((target, address) for address in addresses[:remaining])
        if len(addresses) > remaining:
            skipped += 1
    methods = [key for key in ("icmp_v4", "icmp_v6", "arp", "ndp") if settings.get(key)]
    if remote_probe_ids:
        return ([{"target": target, "address": address, "protocol": method, "method": method,
                 "source": "remote probe", "status": "not_tested", "observed_at": datetime.now(UTC).isoformat(),
                 "limitation": "host discovery is not supported by the selected remote probe task"}
                for target, address in targets for method in methods],
                {"enabled": True, "targets_tested": 0, "skipped_targets": skipped + len(unresolved),
                 "not_tested_reason": "remote probe task does not support host discovery"})

    deadline = time.monotonic() + max_duration

    def scan_target(target: str, address: str) -> list[dict[str, Any]]:
        if cancel is not None and cancel.is_set():
            return []
        version = ipaddress.ip_address(address).version
        observations = []
        for method in methods:
            if cancel is not None and cancel.is_set():
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                observations.append({"target": target, "address": address, "protocol": method, "method": method,
                                    "source": SOURCE, "status": "not_tested", "observed_at": datetime.now(UTC).isoformat(),
                                    "limitation": "overall host discovery duration budget reached"})
            elif method == "icmp_v4" and version == 4 or method == "icmp_v6" and version == 6:
                observations.append(_icmp(target, address, max(1, min(timeout, int(remaining)))))
            elif method == "arp" and version == 4 or method == "ndp" and version == 6:
                observations.append(_link_observation(target, address, method, max(1, min(timeout, int(remaining)))))
            else:
                observations.append({"target": target, "address": address, "protocol": method, "method": method,
                                     "source": SOURCE, "status": "not_tested", "observed_at": datetime.now(UTC).isoformat(),
                                     "limitation": "method does not apply to this address family"})
        return observations

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallelism) as pool:
        futures = [pool.submit(scan_target, target, address) for target, address in targets]
        done, pending = concurrent.futures.wait(futures, timeout=max_duration + 1)
        if cancel is not None and cancel.is_set():
            for item in pending:
                item.cancel()
        if pending and not (cancel is not None and cancel.is_set()):
            remaining_targets = [targets[index] for index, future in enumerate(futures) if future in pending]
            for target, address in remaining_targets:
                for method in methods:
                    results.append({"target": target, "address": address, "protocol": method, "method": method,
                                    "source": SOURCE, "status": "not_tested", "observed_at": datetime.now(UTC).isoformat(),
                                    "limitation": "overall host discovery duration budget reached"})
        for future in done:
            try:
                results.extend(future.result())
            except (OSError, subprocess.SubprocessError, concurrent.futures.TimeoutError):
                continue
    for target in unresolved:
        for method in methods:
            results.append({"target": target, "address": None, "protocol": method, "method": method,
                            "source": SOURCE, "status": "error", "observed_at": datetime.now(UTC).isoformat(),
                            "limitation": "target address resolution failed"})
    return results, {"enabled": True, "targets_tested": len(targets), "skipped_targets": skipped + len(unresolved),
                     "methods": methods, "max_duration_seconds": max_duration, "source": SOURCE}


def discover_pinned(
    targets: list[tuple[str, list[str] | tuple[str, ...]]],
    settings: dict[str, Any],
    *,
    cancel=None,
    allow_l2: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Probe already-resolved destinations without resolving a name a second time.

    Remote probes call this only after task validation has checked every resolved address
    against the probe's local CIDR allowlist. Link-layer methods are separately gated so
    a default probe never needs raw-socket privileges.
    """
    if not settings.get("enabled"):
        return [], {"enabled": False}
    maximum = settings.get("max_targets", 64)
    timeout = settings.get("timeout_seconds", 2)
    max_duration = settings.get("max_duration_seconds", 30)
    parallelism = settings.get("max_parallelism", 4)
    if (
        isinstance(maximum, bool)
        or not isinstance(maximum, int)
        or not 1 <= maximum <= 256
        or isinstance(timeout, bool)
        or not isinstance(timeout, int)
        or not 1 <= timeout <= 5
        or isinstance(max_duration, bool)
        or not isinstance(max_duration, int)
        or not 5 <= max_duration <= 120
        or isinstance(parallelism, bool)
        or not isinstance(parallelism, int)
        or not 1 <= parallelism <= 8
    ):
        raise ValueError("host discovery settings are outside their bounds")
    methods = [
        key
        for key in ("icmp_v4", "icmp_v6", "arp", "ndp")
        if settings.get(key) is True
    ]
    if not methods or len(targets) > maximum:
        raise ValueError("host discovery task exceeds its validated target scope")

    pinned: list[tuple[str, str]] = []
    for target, addresses in targets:
        if not isinstance(target, str) or not isinstance(addresses, (list, tuple)) or not addresses:
            raise ValueError("host discovery task has invalid pinned targets")
        for address in addresses:
            try:
                normalized = str(ipaddress.ip_address(address))
            except (TypeError, ValueError):
                raise ValueError("host discovery task has an invalid pinned address") from None
            pinned.append((target, normalized))
    if len(pinned) * len(methods) > 1024:
        raise ValueError("host discovery task exceeds the probe work limit")

    deadline = time.monotonic() + max_duration

    def scan_target(target: str, address: str) -> list[dict[str, Any]]:
        version = ipaddress.ip_address(address).version
        observations = []
        for method in methods:
            if cancel is not None and cancel.is_set():
                break
            base = {
                "target": target,
                "address": address,
                "protocol": method,
                "method": method,
                "source": "remote probe",
                "observed_at": datetime.now(UTC).isoformat(),
                "rtt_ms": None,
                "packet_loss_percent": None,
                "icmp_type": None,
                "icmp_code": None,
                "mac_address": None,
            }
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                observations.append({
                    **base,
                    "status": "not_tested",
                    "limitation": "overall host discovery duration budget reached",
                })
            elif method == "icmp_v4" and version == 4 or method == "icmp_v6" and version == 6:
                observations.append(
                    _icmp(target, address, max(1, min(timeout, int(remaining))), source="remote probe")
                )
            elif method in {"arp", "ndp"} and (
                (method == "arp" and version == 4) or (method == "ndp" and version == 6)
            ):
                if not allow_l2:
                    observations.append({
                        **base,
                        "status": "not_tested",
                        "limitation": "link-layer discovery is disabled for this probe",
                    })
                else:
                    observations.append(
                        _link_observation(
                            target,
                            address,
                            method,
                            max(1, min(timeout, int(remaining))),
                            source="remote probe",
                        )
                    )
            else:
                observations.append({
                    **base,
                    "status": "not_tested",
                    "limitation": "method does not apply to this address family",
                })
        return observations

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallelism) as pool:
        futures = [pool.submit(scan_target, target, address) for target, address in pinned]
        done, pending = concurrent.futures.wait(futures, timeout=max_duration + 1)
        if cancel is not None and cancel.is_set():
            for item in pending:
                item.cancel()
        for future in done:
            try:
                results.extend(future.result())
            except (OSError, subprocess.SubprocessError, concurrent.futures.TimeoutError):
                continue
        if pending and not (cancel is not None and cancel.is_set()):
            for target, address in (pinned[index] for index, future in enumerate(futures) if future in pending):
                for method in methods:
                    results.append({
                        "target": target,
                        "address": address,
                        "protocol": method,
                        "method": method,
                        "source": "remote probe",
                        "status": "not_tested",
                        "observed_at": datetime.now(UTC).isoformat(),
                        "rtt_ms": None,
                        "packet_loss_percent": None,
                        "icmp_type": None,
                        "icmp_code": None,
                        "mac_address": None,
                        "limitation": "overall host discovery duration budget reached",
                    })
    return results, {
        "enabled": True,
        "targets_tested": len(pinned),
        "methods": methods,
        "max_duration_seconds": max_duration,
        "source": "remote probe",
        "l2_enabled": allow_l2,
    }


def write_report(observations: list[dict[str, Any]], export_dir: Path, run_id: str, formats: list[str]) -> list[str]:
    """Write a structured CSV export without storing command output or response bodies."""
    if "csv" not in formats:
        return []
    path = Path(export_dir) / run_id / "host-discovery.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ("target", "address", "protocol", "method", "status", "rtt_ms", "packet_loss_percent",
              "icmp_type", "icmp_code", "mac_address", "source", "observed_at", "limitation")
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in observations:
        safe = {key: value for key, value in row.items() if key in fields}
        for key in ("target", "address", "limitation"):
            value = safe.get(key)
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                safe[key] = "'" + value
        writer.writerow(safe)
    path.write_text(stream.getvalue(), encoding="utf-8")
    return [str(path)]
