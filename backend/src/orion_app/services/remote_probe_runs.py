"""Run bounded probe observations for a scan run without falling back to central scanning."""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import ssl
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import InvalidToken
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from orion_app.models import (
    NetworkZone,
    NetworkZoneTarget,
    RemoteProbe,
    RemoteProbeEvent,
    RemoteProbeTask,
    ScanRun,
)
from orion_app.services import audit, greenbone
from orion_app.services.logs import scrub_text
from orion_app.services.multiprotocol_report import finalize_multiprotocol_reports
from orion_app.services.notifications import notify_run_finished
from remote_probe.client import ProbeClient, ProbeConnectionError
from remote_probe.protocol import TaskValidationError, validate_task

TERMINAL = {"completed", "failed", "cancelled", "interrupted"}
HOST_METHOD_PROTOCOL = {
    "icmp_v4": "icmpv4",
    "icmp_v6": "icmpv6",
    "arp": "arp",
    "ndp": "ndp",
}
HOST_PROTOCOL_METHOD = {protocol: method for method, protocol in HOST_METHOD_PROTOCOL.items()}
HOST_STATUSES = {"response", "icmp_error", "no_response", "not_tested", "error"}
MAC_ADDRESS = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


def _remote_exposure_report_rows(
    db, run_id: uuid.UUID, *, task_ids: set[uuid.UUID] | None = None
) -> list[dict]:
    """Build report rows from stored task evidence, constrained to each task's request."""
    task_query = select(RemoteProbeTask).where(RemoteProbeTask.run_id == run_id)
    if task_ids is not None:
        if not task_ids:
            return []
        task_query = task_query.where(RemoteProbeTask.id.in_(task_ids))
    tasks = db.execute(task_query
                       .order_by(RemoteProbeTask.created_at, RemoteProbeTask.id)).scalars().all()
    rows = []
    for task in tasks:
        request = task.request_payload if isinstance(task.request_payload, dict) else {}
        targets = request.get("targets") if isinstance(request.get("targets"), list) else []
        ports = request.get("ports") if isinstance(request.get("ports"), list) else []
        probe = db.get(RemoteProbe, task.probe_id)
        zone = db.get(NetworkZone, probe.network_zone_id) if probe else None
        probe_name = scrub_text(probe.name if probe else "Unknown probe")[:120]
        zone_name = scrub_text(zone.name if zone else "Unknown zone")[:120]
        events = db.execute(select(RemoteProbeEvent).where(RemoteProbeEvent.task_id == task.id)
                            .order_by(RemoteProbeEvent.cursor)).scalars().all()
        seen = set()
        for event in events:
            payload = event.payload if isinstance(event.payload, dict) else {}
            result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
            observations = result.get("observations") if isinstance(result.get("observations"), list) else []
            for observation in observations:
                if not isinstance(observation, dict):
                    continue
                target, port = observation.get("target"), observation.get("port")
                if (not isinstance(target, str) or target not in targets
                        or (ports and (isinstance(port, bool) or not isinstance(port, int) or port not in ports))
                        or (not ports and port is not None
                            and (isinstance(port, bool) or not isinstance(port, int)))):
                    continue
                protocol = observation.get("protocol", task.kind)
                state = observation.get("status", "unknown")
                if not isinstance(protocol, str) or not re.fullmatch(r"[a-z0-9_-]{1,32}", protocol):
                    protocol = task.kind
                if not isinstance(state, str) or not re.fullmatch(r"[a-zA-Z0-9_.| -]{1,64}", state):
                    state = "unknown"
                key = (target, protocol, port)
                if key in seen:
                    continue
                seen.add(key)
                observed_at = observation.get("observed_at")
                if not isinstance(observed_at, str) or len(observed_at) > 64:
                    observed_at = event.received_at.isoformat() if event.received_at else ""
                limitation = observation.get("limitation", "")
                if not isinstance(limitation, str):
                    limitation = ""
                rows.append({"target": target, "engine": task.kind.upper(), "protocol": protocol,
                             "port": port, "probe": probe_name, "zone": zone_name,
                             "state": state, "observed_at": observed_at,
                             "limitation": scrub_text(limitation)[:300]})
        for target in targets:
            if not isinstance(target, str):
                continue
            expected_ports = ports or [None]
            for port in expected_ports:
                key = (target, task.kind, port)
                if key in seen:
                    continue
                seen.add(key)
                state = "error" if task.status in {"failed", "interrupted"} else (
                    "not_tested" if task.status in {"queued", "running", "cancelled"} else "unknown")
                limitation = scrub_text(task.error or "No per-target observation was recorded; service absence is not inferred.")[:300]
                rows.append({"target": target, "engine": task.kind.upper(), "protocol": task.kind,
                             "port": port, "probe": probe_name, "zone": zone_name,
                             "state": state, "observed_at": events[-1].received_at.isoformat() if events and events[-1].received_at else "",
                             "limitation": limitation})
    return rows


def remote_exposure_rows_for_targets(db, target_values: set[str], *, max_tasks: int = 250,
                                     max_observations: int = 100) -> list[dict]:
    """Return recent per-probe observations for existing inventory targets, without inferring topology."""
    if not target_values:
        return []
    tasks = db.execute(
        select(RemoteProbeTask)
        .where(RemoteProbeTask.run_id.is_not(None))
        .order_by(RemoteProbeTask.created_at.desc(), RemoteProbeTask.id.desc())
        .limit(max_tasks)
    ).scalars().all()
    matching_by_run: dict[uuid.UUID, set[uuid.UUID]] = {}
    for task in tasks:
        request = task.request_payload if isinstance(task.request_payload, dict) else {}
        targets = request.get("targets") if isinstance(request.get("targets"), list) else []
        if target_values.intersection(value for value in targets if isinstance(value, str)):
            matching_by_run.setdefault(task.run_id, set()).add(task.id)

    newest: dict[tuple, dict] = {}
    for run_id, task_ids in matching_by_run.items():
        rows = _remote_exposure_report_rows(db, run_id, task_ids=task_ids)
        for row in reversed(rows):
            if row["target"] not in target_values:
                continue
            key = (row["target"], row["engine"], row["protocol"], row["port"], row["probe"], row["zone"])
            newest.setdefault(key, row)
    return list(newest.values())[:max_observations]


def _probe_task_for_probe(
    db, task_id: uuid.UUID | None, probe_id: uuid.UUID
) -> RemoteProbeTask | None:
    """Return a task only when it belongs to the probe reporting its result."""
    if task_id is None:
        return None
    task = db.get(RemoteProbeTask, task_id)
    if task is None or task.probe_id != probe_id:
        return None
    return task


def _ports(spec: str, kind: str) -> list[int]:
    if kind == "ipsec":
        return [500, 4500]
    if spec in {"", "fast", "all"}:
        raise ValueError("Remote probes require explicit target ports; fast/all port discovery is not supported")
    values: set[int] = set()
    for part in spec.split(","):
        low_high = part.split("-", 1)
        low, high = int(low_high[0]), int(low_high[-1])
        if high - low > 63:
            raise ValueError("Remote probe port ranges are limited to 64 ports")
        values.update(range(low, high + 1))
    if not values or len(values) > 64:
        raise ValueError("Remote probe tasks require between one and 64 explicit ports")
    return sorted(values)


def _client(probe: RemoteProbe, settings) -> ProbeClient:
    if not probe.encrypted_token:
        raise ValueError("selected probe is not paired")
    client_certificate = getattr(settings, "probe_client_certificate_file", "")
    client_private_key = getattr(settings, "probe_client_private_key_file", "")
    if not client_certificate or not client_private_key:
        raise ValueError("central mTLS identity is unavailable")
    try:
        token = greenbone.credential_cipher(settings).decrypt(probe.encrypted_token.encode("ascii")).decode("utf-8")
        return ProbeClient(
            probe.address,
            probe.api_port,
            probe.certificate_pem,
            probe.certificate_sha256,
            token,
            client_certificate_file=client_certificate,
            client_private_key_file=client_private_key,
        )
    except (greenbone.GreenboneError, InvalidToken, ValueError, UnicodeError, ssl.SSLError):
        raise ValueError("probe credentials or TLS identity are unavailable") from None


def _persist_events(db, probe: RemoteProbe, client: ProbeClient) -> int:
    """Persist contiguous probe events before acknowledging their cursor."""
    if probe.pending_ack_cursor is not None:
        client.acknowledge(probe.pending_ack_cursor)
        probe.acknowledged_cursor = probe.pending_ack_cursor
        probe.pending_ack_cursor = None
        db.commit()
    imported_total = 0
    while True:
        page = client.results(after=probe.acknowledged_cursor, limit=20)
        events = page.get("events")
        next_cursor = page.get("next_cursor")
        if not isinstance(events, list) or len(events) > 20 or isinstance(next_cursor, bool) or not isinstance(next_cursor, int):
            raise ValueError("probe returned an invalid results page")
        expected = probe.acknowledged_cursor
        for event in events:
            if not isinstance(event, dict) or not isinstance(event.get("payload"), dict):
                raise TypeError("probe returned an invalid result event")
            cursor, event_id = event.get("cursor"), event.get("event_id")
            if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor != expected + 1:
                raise ValueError("probe returned a result cursor gap")
            try:
                uuid.UUID(str(event_id))
            except (ValueError, TypeError, AttributeError):
                raise ValueError("probe returned an invalid result event identifier") from None
            expected = cursor
            exists = db.scalar(select(RemoteProbeEvent.id).where(
                RemoteProbeEvent.probe_id == probe.id, RemoteProbeEvent.event_id == str(event_id)))
            if exists:
                continue
            payload = event["payload"]
            try:
                task_id = uuid.UUID(str(payload.get("task_id")))
            except (ValueError, TypeError, AttributeError):
                task_id = None
            task = _probe_task_for_probe(db, task_id, probe.id)
            if task is None:
                task_id = None
            with db.begin_nested():
                db.add(RemoteProbeEvent(probe_id=probe.id, event_id=str(event_id), cursor=cursor,
                                        task_id=task_id, payload=payload))
                try:
                    db.flush()
                    imported_total += 1
                except IntegrityError:
                    pass
            event_status = payload.get("status")
            if task_id and task and event_status in TERMINAL:
                task.status = event_status
                task.error = str(payload.get("error", ""))[:80]
                task.finished_at = datetime.now(UTC)
        if next_cursor != expected:
            raise ValueError("probe returned an invalid result cursor")
        if not events:
            return imported_total
        probe.pending_ack_cursor = next_cursor
        probe.last_seen_at = datetime.now(UTC)
        db.commit()
        client.acknowledge(next_cursor)
        probe.acknowledged_cursor = next_cursor
        probe.pending_ack_cursor = None
        db.commit()


def _task_payload(
    task_id: uuid.UUID,
    kind: str,
    targets: list[str],
    ports: list[int],
    zone: NetworkZone,
    *,
    policy: dict | None = None,
) -> dict:
    payload = {"task_id": str(task_id), "kind": kind, "targets": targets, "ports": ports,
               "timeout_seconds": 10, "workers": 4, "scope_networks": [zone.cidr],
               "policy": policy or {}}
    try:
        return validate_task(payload)
    except TaskValidationError as error:
        raise ValueError(str(error)) from error


def _not_tested_host_observations(
    targets: list[str], settings: dict, reason: str
) -> list[dict]:
    rows = []
    methods = [key for key, protocol in HOST_METHOD_PROTOCOL.items() if settings.get(key)]
    observed_at = datetime.now(UTC).isoformat()
    for target in targets:
        for method in methods:
            rows.append({
                "target": target,
                "address": None,
                "protocol": HOST_METHOD_PROTOCOL[method],
                "method": method,
                "status": "not_tested",
                "source": "remote probe",
                "observed_at": observed_at,
                "rtt_ms": None,
                "packet_loss_percent": None,
                "icmp_type": None,
                "icmp_code": None,
                "mac_address": None,
                "limitation": reason,
            })
    return rows


def _host_discovery_observations(
    task: RemoteProbeTask,
    probe: RemoteProbe,
    zone: NetworkZone | None,
    events: list[RemoteProbeEvent],
) -> list[dict]:
    """Validate remote host evidence against the exact task, method and zone scope."""
    settings = ((task.request_payload.get("policy") or {}).get("host_discovery") or {})
    targets = task.request_payload.get("targets", [])
    allowed = {
        HOST_METHOD_PROTOCOL[method]
        for method in HOST_METHOD_PROTOCOL
        if settings.get(method) is True
    }
    networks = []
    for value in task.request_payload.get("scope_networks", []):
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            continue
    result_rows = []
    seen = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        result = payload.get("result") if isinstance(payload.get("result"), dict) else {}
        observations = result.get("observations")
        if not isinstance(observations, list) or len(observations) > 1024:
            observations = []
        for observation in observations:
            if not isinstance(observation, dict):
                continue
            target = observation.get("target")
            protocol = observation.get("protocol")
            try:
                address = str(ipaddress.ip_address(observation.get("address")))
            except (TypeError, ValueError):
                continue
            if (
                target not in targets
                or protocol not in allowed
                or not any(ipaddress.ip_address(address) in network for network in networks)
            ):
                continue
            key = (target, address, protocol)
            if key in seen:
                continue
            seen.add(key)
            status = observation.get("status")
            if status not in HOST_STATUSES:
                status = "error"
            rtt = observation.get("rtt_ms")
            if isinstance(rtt, bool) or not isinstance(rtt, (int, float)) or not math.isfinite(rtt) or rtt < 0:
                rtt = None
            loss = observation.get("packet_loss_percent")
            if isinstance(loss, bool) or not isinstance(loss, (int, float)) or not math.isfinite(loss) or not 0 <= loss <= 100:
                loss = None
            mac = observation.get("mac_address")
            if not isinstance(mac, str) or not MAC_ADDRESS.fullmatch(mac.lower()):
                mac = None
            observed_at = observation.get("observed_at")
            if not isinstance(observed_at, str) or not observed_at:
                observed_at = event.received_at.isoformat()
                status = "error"
            result_rows.append({
                "target": target,
                "address": address,
                "protocol": protocol,
                "method": HOST_PROTOCOL_METHOD[protocol],
                "status": status,
                "source": "remote probe",
                "probe_id": str(probe.id),
                "probe_name": probe.name,
                "zone_id": str(zone.id) if zone else None,
                "zone_name": zone.name if zone else "Unknown zone",
                "observed_at": observed_at,
                "rtt_ms": rtt,
                "packet_loss_percent": loss,
                "icmp_type": observation.get("icmp_type") if isinstance(observation.get("icmp_type"), int) and not isinstance(observation.get("icmp_type"), bool) else None,
                "icmp_code": observation.get("icmp_code") if isinstance(observation.get("icmp_code"), int) and not isinstance(observation.get("icmp_code"), bool) else None,
                "mac_address": mac.lower() if mac else None,
                "limitation": str(observation.get("limitation", ""))[:240],
            })
    reason = "probe returned no valid observation for this method"
    fallback_status = "error"
    if task.status in {"cancelled", "interrupted"}:
        reason = "probe task was cancelled or interrupted before an observation was collected"
        fallback_status = "not_tested"
    elif task.status != "completed":
        reason = "probe task failed before an observation was collected"
    missing_rows = []
    observed_methods = {(target, protocol) for target, _address, protocol in seen}
    for row in _not_tested_host_observations(targets, settings, reason):
        if (row["target"], row["protocol"]) in observed_methods:
            continue
        row["status"] = fallback_status
        row["probe_id"] = str(probe.id)
        row["probe_name"] = probe.name
        row["zone_id"] = str(zone.id) if zone else None
        row["zone_name"] = zone.name if zone else "Unknown zone"
        missing_rows.append(row)
    return [*result_rows, *missing_rows]


def run_remote_probe(settings, session_factory, run_id: uuid.UUID) -> None:
    """Dispatch and supervise a probe-only run; this path never starts the local scan engine."""
    started = time.monotonic()
    clients: dict[uuid.UUID, ProbeClient] = {}
    failed = []
    cancelled = False
    host_task_rows = []
    host_observations = []
    try:
        with session_factory() as db:
            run = db.get(ScanRun, run_id)
            if not run:
                return
            snapshot = run.config_snapshot or {}
            probe_ids = [uuid.UUID(value) for value in snapshot.get("remote_probe_ids", [])]
            probes = db.execute(select(RemoteProbe).where(RemoteProbe.id.in_(probe_ids))).scalars().all()
            if len(probes) != len(probe_ids) or any(probe.status != "active" for probe in probes):
                raise ValueError("a selected probe is missing, revoked, or inactive")
            controls = snapshot.get("enabled_controls") or [snapshot.get("control_type", "tls")]
            host_settings = snapshot.get("host_discovery") or {}
            if host_settings.get("enabled"):
                from orion_app.services.planner import (
                    PlanError,
                    validate_host_discovery_profile,
                )

                try:
                    validate_host_discovery_profile(host_settings)
                except PlanError as error:
                    raise ValueError(str(error)) from error
            definition_id = uuid.UUID(snapshot["definition"]["id"])
            from orion_app.models import ScanDefinition
            from orion_app.services.planner import resolve_targets

            definition = db.get(ScanDefinition, definition_id)
            if not definition:
                raise ValueError("scan definition no longer exists")
            target_rows = resolve_targets(db, definition)
            by_value = {target.value: target for target in target_rows}
            memberships = set(db.execute(select(NetworkZoneTarget.zone_id, NetworkZoneTarget.target_id)
                                         .where(NetworkZoneTarget.target_id.in_([target.id for target in target_rows]))).all())
            task_rows = []
            remaining_host_targets = host_settings.get("max_targets", 64)
            for probe in probes:
                zone = db.get(NetworkZone, probe.network_zone_id)
                if not zone or not zone.cidr:
                    raise ValueError("a selected probe zone has no network CIDR")
                clients[probe.id] = _client(probe, settings)
                assigned = {target.value: target for target in target_rows
                            if (probe.network_zone_id, target.id) in memberships}
                for kind in controls:
                    if kind not in set(probe.capabilities or []):
                        raise ValueError("a selected probe no longer supports an enabled scan control")
                    for scan_pass in snapshot.get("passes", []):
                        targets = [value for value in scan_pass.get("targets", []) if value in assigned]
                        if not targets:
                            continue
                        if any(by_value[value].kind == "cidr" for value in targets):
                            raise ValueError("remote probe runs currently require explicitly assigned IP or FQDN targets")
                        ports = (((snapshot.get("ssh") or {}).get("settings") or {}).get("ports", [22])
                                 if kind == "ssh" else _ports(str(scan_pass.get("ports") or ""), kind))
                        max_work = 128 if kind == "ipsec" else 32
                        if len(targets) * len(ports) > max_work:
                            raise ValueError(f"remote {kind} work is limited to {max_work} target/port checks per task")
                        task_id = uuid.uuid4()
                        payload = _task_payload(task_id, kind, targets, ports, zone)
                        task = RemoteProbeTask(id=task_id, probe_id=probe.id, run_id=run.id, kind=kind,
                                               request_payload=payload, status="queued", created_by=run.initiated_by)
                        db.add(task)
                        task_rows.append((probe, task, payload))
                if host_settings.get("enabled"):
                    all_host_targets = sorted({
                        value
                        for scan_pass in snapshot.get("passes", [])
                        for value in scan_pass.get("targets", [])
                        if value in assigned
                    })
                    host_targets = all_host_targets[:remaining_host_targets]
                    skipped_for_budget = all_host_targets[remaining_host_targets:]
                    remaining_host_targets = max(
                        0, remaining_host_targets - len(host_targets)
                    )
                    host_observations.extend(_not_tested_host_observations(
                        skipped_for_budget,
                        host_settings,
                        "host discovery target budget reached",
                    ))
                    probe_host_targets = []
                    for target_value in host_targets:
                        if by_value[target_value].kind == "cidr":
                            host_observations.extend(_not_tested_host_observations(
                                [target_value], host_settings,
                                "remote host discovery requires explicitly assigned IP or FQDN targets",
                            ))
                        else:
                            probe_host_targets.append(target_value)
                    if not probe_host_targets:
                        continue
                    if "host_discovery" not in set(probe.capabilities or []):
                        host_observations.extend(_not_tested_host_observations(
                            probe_host_targets,
                            host_settings,
                            "selected probe does not advertise host discovery",
                        ))
                        continue
                    policy = {"host_discovery": host_settings}
                    task_id = uuid.uuid4()
                    payload = _task_payload(
                        task_id,
                        "host_discovery",
                        probe_host_targets,
                        [],
                        zone,
                        policy=policy,
                    )
                    task = RemoteProbeTask(
                        id=task_id,
                        probe_id=probe.id,
                        run_id=run.id,
                        kind="host_discovery",
                        request_payload=payload,
                        status="queued",
                        created_by=run.initiated_by,
                    )
                    db.add(task)
                    task_rows.append((probe, task, payload))
                    host_task_rows.append((probe, task))
            if not task_rows:
                raise ValueError("no selected probe owns a target assigned to its zone")
            db.commit()

        for probe, task, payload in task_rows:
            response = clients[probe.id].submit_task(payload)
            if response.get("task_id") != str(task.id):
                raise ValueError("probe returned an unexpected task identifier")
            with session_factory() as db:
                row = db.get(RemoteProbeTask, task.id)
                row.status = "running"
                db.commit()

        deadline = started + settings.max_scan_duration_seconds
        pending = {task.id: (probe, task) for probe, task, _ in task_rows}
        while pending:
            if time.monotonic() >= deadline:
                failed.append("remote probe task timed out")
                for probe, task in list(pending.values()):
                    try:
                        clients[probe.id].cancel_task(str(task.id))
                    except ProbeConnectionError:
                        pass
                    with session_factory() as db:
                        row = db.get(RemoteProbeTask, task.id)
                        row.status = "interrupted"
                        row.error = "worker_timeout"
                        row.finished_at = datetime.now(UTC)
                        db.commit()
                    pending.pop(task.id, None)
                break
            with session_factory() as db:
                run = db.get(ScanRun, run_id)
                if not run or run.cancel_requested:
                    cancelled = True
            if cancelled:
                for probe, task in pending.values():
                    clients[probe.id].cancel_task(str(task.id))
                break
            for task_id, (probe, task) in list(pending.items()):
                remote = clients[probe.id].get_task(str(task_id))
                status = remote.get("status")
                if status not in TERMINAL:
                    continue
                with session_factory() as db:
                    row = db.get(RemoteProbeTask, task_id)
                    row.status = status
                    row.error = str(remote.get("error", ""))[:80]
                    row.finished_at = datetime.now(UTC)
                    db.commit()
                if status != "completed":
                    failed.append(f"{probe.name}: {status}")
                pending.pop(task_id)
            with session_factory() as db:
                run = db.get(ScanRun, run_id)
                run.heartbeat_at = datetime.now(UTC)
                run.phase = "remote_probe"
                run.progress = {"hosts_total": len(task_rows), "hosts_done": len(task_rows) - len(pending),
                                "phase": "remote_probe", "events": []}
                db.commit()
            if pending:
                time.sleep(1)

        for probe in probes:
            if probe.id in clients:
                with session_factory() as db:
                    current_probe = db.get(RemoteProbe, probe.id)
                    _persist_events(db, current_probe, clients[probe.id])

        if host_task_rows:
            with session_factory() as db:
                for probe, task_ref in host_task_rows:
                    task = db.get(RemoteProbeTask, task_ref.id)
                    current_probe = db.get(RemoteProbe, probe.id)
                    zone = db.get(NetworkZone, current_probe.network_zone_id) if current_probe else None
                    events = db.execute(
                        select(RemoteProbeEvent)
                        .where(RemoteProbeEvent.task_id == task.id)
                        .order_by(RemoteProbeEvent.cursor)
                    ).scalars().all()
                    host_observations.extend(
                        _host_discovery_observations(task, current_probe, zone, events)
                    )

        with session_factory() as db:
            run = db.get(ScanRun, run_id)
            run.status = "cancelled" if cancelled else "partial"
            run.finished_at = datetime.now(UTC)
            run.duration_seconds = round(time.monotonic() - started, 2)
            run.error = "; ".join(failed)
            run.host_discovery_observations = host_observations or None
            run.progress = {"hosts_total": len(task_rows), "hosts_done": len(task_rows) - len(pending),
                            "phase": "remote_probe", "events": [{"event": "finished", "status": run.status,
                                                                      "at": run.finished_at.isoformat()}]}
            exposure_rows = _remote_exposure_report_rows(db, run.id)
            report_outcome = {"status": run.status, "written_files": [],
                              "remote_probe_observations": exposure_rows}
            storage_root = Path(settings.storage_root).resolve()
            generated = finalize_multiprotocol_reports(
                snapshot, report_outcome, storage_root / "reports", str(run.id)
            )
            report_files = []
            for name in generated:
                path = Path(name).resolve()
                if not path.is_relative_to(storage_root) or not path.is_file():
                    raise OSError("remote probe report path is outside storage root")
                suffix = path.suffix.lstrip(".")
                report_format = "remote_exposure_csv" if path.name == "remote-exposure-matrix.csv" else f"remote_exposure_{suffix}"
                report_files.append({"format": report_format,
                                     "path": str(path.relative_to(storage_root)),
                                     "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                     "size": path.stat().st_size})
            run.report_files = report_files
            audit.record(db, "scan.remote_probe_finished", actor_label="worker", resource_type="scan_run",
                         resource_id=run.id, outcome="failure" if failed or cancelled else "success",
                         detail={"task_count": len(task_rows), "failed_count": len(failed), "cancelled": cancelled})
            db.commit()
            notify_run_finished(db, run)
            db.commit()
    except (ProbeConnectionError, ValueError, TypeError, OSError) as error:
        with session_factory() as db:
            run = db.get(ScanRun, run_id)
            if run and run.status == "running":
                for task in db.execute(select(RemoteProbeTask).where(
                    RemoteProbeTask.run_id == run.id, RemoteProbeTask.status.in_(("queued", "running"))
                )).scalars():
                    task.status = "interrupted"
                    task.error = "dispatch_or_sync_error"
                    task.finished_at = datetime.now(UTC)
                run.status = "partial"
                run.finished_at = datetime.now(UTC)
                run.duration_seconds = round(time.monotonic() - started, 2)
                run.error = "Remote probe dispatch/synchronization failed: " + scrub_text(str(error))[:240]
                db.commit()
                notify_run_finished(db, run)
                db.commit()
    finally:
        for client in clients.values():
            client.close()
