"""Scan runs, schedules, reports, comparison, dashboard."""
from __future__ import annotations

import csv
import json
import re
import uuid
from datetime import UTC, date, datetime, time as datetime_time, timedelta
from io import StringIO
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.orm import Session as DbSession

from orion_app.api.common import can_modify, get_or_404, ids_matching_filter
from orion_app.deps import get_db, require_role
from orion_app.models import (
    DnsDiscovery,
    NetworkZone,
    RemoteProbe,
    RemoteProbeEvent,
    RemoteProbeTask,
    Role,
    RunEndpoint,
    RunFinding,
    RunIpsecObservation,
    RunSshObservation,
    ScanDefinition,
    ScanRun,
    ScanRunRequester,
    ScanSchedule,
    ScheduleTrigger,
    User,
)
from orion_app.models.scan import ACTIVE_STATUSES
from orion_app.models.user import role_at_least
from orion_app.services import audit, comparison, results, runs
from orion_app.services import dashboard as dashboard_service
from orion_app.services import evolution as evolution_service
from orion_app.services.planner import (
    PlanError,
    build_snapshot,
    validate_remote_probe_selection,
)
from orion_app.services.run_coverage import summarize_run_coverage
from orion_app.services.schedule_calc import ScheduleError, next_after, validate
from orion_app.services.trust_stores import public_snapshot

router = APIRouter(prefix="/api", tags=["runs"])
auditor = require_role(Role.AUDITOR)
user_only = require_role(Role.USER)
MEDIA = {"html": "text/html", "md": "text/markdown", "csv": "text/csv", "findings_csv": "text/csv", "contextual_risk_csv": "text/csv", "mail_security_csv": "text/csv", "service_csv": "text/csv", "http_fingerprinting_csv": "text/csv", "quic_csv": "text/csv", "ipsec_html": "text/html", "ipsec_md": "text/markdown", "ipsec_csv": "text/csv", "ssh_html": "text/html", "ssh_md": "text/markdown", "ssh_csv": "text/csv", "remote_exposure_html": "text/html", "remote_exposure_md": "text/markdown", "remote_exposure_csv": "text/csv", "cbom": "application/json", "metadata": "application/json"}


def run_plan(snapshot: dict | None) -> dict | None:
    """What the scan checks, in a few synthetic facts for the progress panel (derived from the immutable snapshot; no secret, no certificate)."""
    if not snapshot:
        return None
    scan, checks = snapshot.get("scan") or {}, snapshot.get("checks") or {}
    certificate = checks.get("certificate") or {}
    trust = certificate.get("trust") or {}
    revocation = certificate.get("revocation") or {}
    tls = checks.get("tls") or {}
    enabled_tls = [k for k, v in tls.items() if (v is True) or (isinstance(v, dict) and v.get("enabled"))] if isinstance(tls, dict) else []
    return {
        "targets": sum(len(p.get("targets", [])) for p in snapshot.get("passes", [])), "ports": sorted({str(p.get("ports")) for p in snapshot.get("passes", [])}),
        "crypto": scan.get("crypto", "standard"),
        "certificate": certificate.get("enabled", True) is not False,
        "trust": trust.get("enabled", True) is not False,
        "public_store": (trust.get("public_store") or {}).get("enabled", True) is not False,
        "private_stores": [s.get("name") for s in (snapshot.get("trust_stores") or [])],
        "revocation": bool(revocation.get("enabled")), "tls_checks": len(enabled_tls),
        "controls": snapshot.get("enabled_controls", [snapshot.get("control_type", "tls")]),
        "quic": ({"ports": (snapshot.get("quic") or {}).get("ports", [443])} if snapshot.get("quic") else None),
        "policies": [p.get("name") for p in [*snapshot.get("policies", []), *((snapshot.get("ipsec") or {}).get("policies", [])), *((snapshot.get("ssh") or {}).get("policies", []))]], "formats": snapshot.get("export_formats", []),
        "mail_security": {"domains": (snapshot.get("mail_security") or {}).get("domains", []),
                          "checks": [key for key, enabled in ((snapshot.get("mail_security") or {}).get("checks") or {}).items() if enabled]},
        "remote_probe_ids": snapshot.get("remote_probe_ids", []),
        "observation_mode": "limited_probe_observations" if snapshot.get("remote_probe_ids") else "orion_audit",
    }


def run_out(r: ScanRun, detail: bool = False) -> dict:
    mail_cfg = (r.config_snapshot or {}).get("mail_security") or {}
    data = {
        "id": str(r.id), "name": r.name, "definition_id": str(r.definition_id) if r.definition_id else None,
        "schedule_id": str(r.schedule_id) if r.schedule_id else None, "initiated_by": str(r.initiated_by) if r.initiated_by else None,
        "status": r.status, "phase": r.phase, "queued_at": r.queued_at, "started_at": r.started_at, "finished_at": r.finished_at,
        "duration_seconds": r.duration_seconds, "cancel_requested": r.cancel_requested, "error": r.error,
        "progress": r.progress, "summary": r.summary, "policy_versions": r.policy_versions,
        "trust_stores": (r.config_snapshot or {}).get("trust_stores") or [],
        "control_type": (r.config_snapshot or {}).get("control_type", "tls"),
        "remote_probe_ids": (r.config_snapshot or {}).get("remote_probe_ids", []),
        "observation_mode": "limited_probe_observations" if (r.config_snapshot or {}).get("remote_probe_ids") else "orion_audit",
        "plan": run_plan(r.config_snapshot) if r.status in ACTIVE_STATUSES else None,
        "mail_security": ({"domains": mail_cfg.get("domains", []),
                           "checks": [key for key, enabled in (mail_cfg.get("checks") or {}).items() if enabled]}
                          if mail_cfg.get("enabled") else None),
        "exclusions": (r.config_snapshot or {}).get("exclusions"),
        "mail_security_results": r.mail_security_results or [],
        "service_observations": r.service_observations or [],
        "quic_observations": r.quic_observations or [],
        "host_discovery_observations": r.host_discovery_observations or [],
        "reports": [{"format": f["format"], "size": f["size"], "sha256": f["sha256"]} for f in (r.report_files or [])],
    }
    if detail:
        data |= {"config_snapshot": public_snapshot(r.config_snapshot), "scanned_hosts": r.scanned_hosts, "skipped_hosts": r.skipped_hosts, "worker_id": r.worker_id}
    return data


def _bounded_crypto_detail(value: object, depth: int = 0) -> object:
    """Keep observed algorithm metadata display-safe, small, and free of secret-like fields."""
    if depth > 3:
        return None
    if isinstance(value, str):
        return value[:160]
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, list):
        return [_bounded_crypto_detail(item, depth + 1) for item in value[:30]]
    if isinstance(value, dict):
        output = {}
        for key, item in list(value.items())[:30]:
            safe_key = str(key)[:80]
            if any(part in safe_key.casefold() for part in ("private", "secret", "password", "token", "pem", "key_data")):
                continue
            output[safe_key] = _bounded_crypto_detail(item, depth + 1)
        return output
    return None


def compare_discovery_results(previous: dict, current: dict) -> dict:
    """Compare observed DNS names only; absence is reported only when both result sets are complete."""
    before = {o.get("fqdn"): set(o.get("ips", [])) for o in previous.get("observations", []) if o.get("fqdn")}
    after = {o.get("fqdn"): set(o.get("ips", [])) for o in current.get("observations", []) if o.get("fqdn")}
    complete = not (previous.get("partial") or current.get("partial"))
    return {"complete": complete, "new_names": sorted(after.keys() - before.keys()),
            "not_observed": sorted(before.keys() - after.keys()) if complete else [],
            "ip_changed": [{"fqdn": name, "previous": sorted(before[name]), "current": sorted(after[name])}
                           for name in sorted(before.keys() & after.keys()) if before[name] != after[name]]}


# ---------- runs ----------
@router.get("/scan-runs")
def list_runs(mine: bool = False, status: str | None = None, definition_id: uuid.UUID | None = None, tag: str | None = None,
              si: uuid.UUID | None = None, limit: int = 100, db: DbSession = Depends(get_db), user: User = Depends(auditor)) -> list[dict]:
    stmt = results.filter_runs(select(ScanRun).order_by(ScanRun.queued_at.desc()).limit(min(limit, 500)), db, mine_of=user if mine else None,
                               status=status, definition_id=definition_id, tag=tag, si=si)
    return [run_out(r) for r in db.execute(stmt).scalars()]


@router.get("/crypto-posture")
def crypto_posture(
    q: str = Query(default="", max_length=200),
    protocol: Literal["tls", "ssh", "ipsec"] | None = None,
    result: Literal["compliant", "non_compliant", "indeterminate"] | None = None,
    si: uuid.UUID | None = None, mine: bool = False,
    limit: int = Query(default=50, ge=1, le=100), offset: int = Query(default=0, ge=0, le=10_000),
    db: DbSession = Depends(get_db), user: User = Depends(auditor),
) -> dict:
    """List protocol-specific persisted results without deriving a common score or probing hosts."""
    stmt = results.filter_runs(select(ScanRun), db, mine_of=user if mine else None, si=si)
    if q:
        escaped_q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped_q}%"
        stmt = stmt.where(or_(
            ScanRun.name.ilike(pattern, escape="\\"),
            ScanRun.id.in_(select(RunEndpoint.run_id).where(or_(RunEndpoint.hostname.ilike(pattern, escape="\\"), RunEndpoint.ip_address.ilike(pattern, escape="\\")))),
            ScanRun.id.in_(select(RunSshObservation.run_id).where(RunSshObservation.target.ilike(pattern, escape="\\"))),
            ScanRun.id.in_(select(RunIpsecObservation.run_id).where(RunIpsecObservation.target.ilike(pattern, escape="\\"))),
        ))
    if result:
        matching = []
        if protocol in (None, "tls"):
            column = RunEndpoint.compliance_status
            condition = column == result if result != "indeterminate" else column.in_(("", "error", "not_tested"))
            matching.append(ScanRun.id.in_(select(RunEndpoint.run_id).where(condition)))
        if protocol in (None, "ssh"):
            matching.append(ScanRun.id.in_(select(RunSshObservation.run_id).where(RunSshObservation.verdict == result)))
        if protocol in (None, "ipsec"):
            matching.append(ScanRun.id.in_(select(RunIpsecObservation.run_id).where(RunIpsecObservation.verdict == result)))
        stmt = stmt.where(or_(*matching))
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    selected_runs = db.execute(stmt.order_by(ScanRun.queued_at.desc(), ScanRun.id.desc()).offset(offset).limit(limit)).scalars().all()
    run_ids = [run.id for run in selected_runs]
    items_by_run: dict[str, dict] = {str(run.id): {"run_id": str(run.id), "run_name": run.name,
        "run_status": run.status, "observed_at": run.finished_at or run.started_at or run.queued_at,
        "protocols": {}} for run in selected_runs}

    protocol_specs = {
        "tls": (RunEndpoint, lambda row: {"target": row.hostname or row.ip_address or row.endpoint_id,
            "port": row.port, "status": "observed" if row.grade or row.compliance_status else "indeterminate",
            "grade": row.grade or None, "crypto_grade": (row.contextual_risk or {}).get("crypto_grade"),
            "compliance_status": row.compliance_status or None,
            "configuration": _bounded_crypto_detail({
                "supported_tls_versions": row.supported_tls_versions or [], "cipher_suites": row.cipher_suites or [],
                "certificate_key": {key: (row.certificate or {}).get(key) for key in (
                    "public_key_algorithm", "key_algorithm", "key_size", "public_key_size", "signature_algorithm",
                    "self_signed", "trust_classification", "chain_validation_status") if (row.certificate or {}).get(key) is not None},
            }),
            "configuration_state": "observed" if row.supported_tls_versions or row.cipher_suites or row.certificate else "no_configuration_recorded"}),
        "ssh": (RunSshObservation, lambda row: {"target": row.target, "port": row.port,
            "status": row.status, "verdict": row.verdict,
            "configuration": _bounded_crypto_detail({"advertised_algorithms": row.algorithms or {},
                "host_key_algorithms": row.host_keys or [], "fingerprints": row.fingerprints or {}}),
            "configuration_state": "observed" if row.algorithms or row.host_keys or row.fingerprints else "no_configuration_recorded"}),
        "ipsec": (RunIpsecObservation, lambda row: {"target": row.target, "port": row.port,
            "status": row.status, "verdict": row.verdict, "ike_version": row.ike_version,
            "exchange": row.exchange,
            "configuration": _bounded_crypto_detail({"ike_version": row.ike_version, "exchange": row.exchange, "proposal": row.proposal or {}}),
            "configuration_state": "observed" if row.ike_version or row.exchange or row.proposal else "no_configuration_recorded"}),
    }
    def result_condition(name: str, model: type[RunEndpoint] | type[RunSshObservation] | type[RunIpsecObservation]) -> ColumnElement[bool] | None:
        if not result:
            return None
        column = model.compliance_status if name == "tls" else model.verdict
        if result == "indeterminate":
            return column.in_(("", "error", "not_tested", "indeterminate")) if name != "tls" else column.in_(("", "error", "not_tested"))
        return column == result

    observations_truncated = False
    for name in ((protocol,) if protocol else ("tls", "ssh", "ipsec")):
        model, serialize = protocol_specs[name]
        count_query = select(model.run_id, func.count()).where(model.run_id.in_(run_ids)) if run_ids else None
        row_query = select(model).where(model.run_id.in_(run_ids)) if run_ids else None
        condition = result_condition(name, model)
        if condition is not None and count_query is not None and row_query is not None:
            count_query = count_query.where(condition)
            row_query = row_query.where(condition)
        counts = {str(run_id): count for run_id, count in db.execute(count_query.group_by(model.run_id)).all()} if count_query is not None else {}
        rows = db.execute(row_query.order_by(model.run_id, model.id).limit(1000)).scalars().all() if row_query is not None else []
        grouped: dict[str, list[dict]] = {}
        for row in rows:
            observation = serialize(row)
            if result:
                observed_result = observation.get("compliance_status") if name == "tls" else observation.get("verdict")
                if result == "indeterminate":
                    matches = observed_result in (None, "", "error", "not_tested", "indeterminate")
                else:
                    matches = observed_result == result
                if not matches:
                    continue
            grouped.setdefault(str(row.run_id), []).append(observation)
        for run in selected_runs:
            run_key = str(run.id)
            enabled = name in ((run.config_snapshot or {}).get("enabled_controls") or
                               [(run.config_snapshot or {}).get("control_type", "tls")])
            values = grouped.get(run_key, [])
            if result and not values:
                continue
            count = counts.get(run_key, 0)
            is_truncated = count > len(values)
            observations_truncated |= is_truncated
            items_by_run[run_key]["protocols"][name] = {
                "enabled": enabled, "state": "observed" if values else "no_observation_recorded" if enabled else "not_tested",
                "count": count, "truncated": is_truncated, "observations": values,
            }
    return {"items": list(items_by_run.values()), "total": total, "limit": limit, "offset": offset,
            "observations_truncated": observations_truncated}


@router.get("/finding-worklist")
def finding_worklist(
    q: str = Query(default="", max_length=200),
    severity: Literal["critical", "high", "medium", "low", "informational"] | None = None,
    category: str | None = Query(default=None, max_length=80),
    status: str | None = Query(default=None, max_length=40),
    si: uuid.UUID | None = None, mine: bool = False,
    limit: int = Query(default=50, ge=1, le=100), offset: int = Query(default=0, ge=0, le=10_000),
    db: DbSession = Depends(get_db), user: User = Depends(auditor),
) -> dict:
    """Group immutable finding observations across a bounded set of accessible runs; absence is never a resolution."""
    run_stmt = results.filter_runs(select(ScanRun), db, mine_of=user if mine else None, si=si)
    run_stmt = run_stmt.where(ScanRun.status.in_(("completed", "partial")))
    run_total = db.scalar(select(func.count()).select_from(run_stmt.order_by(None).subquery())) or 0
    selected_runs = db.execute(run_stmt.order_by(ScanRun.queued_at.desc(), ScanRun.id.desc()).limit(500)).scalars().all()
    run_by_id = {run.id: run for run in selected_runs}
    if not run_by_id:
        return {"items": [], "total": 0, "limit": limit, "offset": offset, "source_truncated": run_total > 500}

    stmt = select(RunFinding, ScanRun).join(ScanRun, ScanRun.id == RunFinding.run_id).where(RunFinding.run_id.in_(run_by_id))
    if category:
        stmt = stmt.where(RunFinding.category == category)
    if status:
        stmt = stmt.where(RunFinding.status == status)
    rows = db.execute(stmt.order_by(ScanRun.queued_at.desc(), ScanRun.id.desc(), RunFinding.id).limit(10_001)).all()
    source_truncated = run_total > 500 or len(rows) > 10_000
    rows = rows[:10_000]
    groups: dict[tuple[str, str, str], dict] = {}
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    for finding, run in rows:
        endpoint_ids = [str(value)[:120] for value in (finding.affected_endpoint_ids or []) if value]
        scoped_endpoints = list(dict.fromkeys(endpoint_ids)) or [""]
        observed_at = run.finished_at or run.started_at or run.queued_at
        for endpoint_id in scoped_endpoints:
            key = (finding.finding_id, finding.category, endpoint_id)
            group = groups.setdefault(key, {
                "finding_id": finding.finding_id, "category": finding.category, "endpoint_id": endpoint_id or None,
                "title": finding.title, "severity": finding.severity, "latest_status": finding.status,
                "latest_seen_at": observed_at.isoformat() if observed_at else None, "occurrence_count": 0,
                "run_ids": set(), "sources": [],
            })
            group["occurrence_count"] += 1
            group["run_ids"].add(str(run.id))
            if severity_rank.get(finding.severity, 99) < severity_rank.get(group["severity"], 99):
                group["severity"] = finding.severity
            if len(group["sources"]) < 50:
                group["sources"].append({
                    "run_id": str(run.id), "run_name": run.name, "run_status": run.status,
                    "finding_status": finding.status, "observed_at": observed_at.isoformat() if observed_at else None,
                    "evidence": (finding.evidence or "")[:2_000], "remediation": (finding.remediation or "")[:1_000],
                })
            if observed_at and observed_at.isoformat() == group["latest_seen_at"]:
                group["title"] = finding.title
                group["latest_status"] = finding.status

    query = q.casefold().strip()
    items = []
    for group in groups.values():
        group["run_count"] = len(group.pop("run_ids"))
        group["sources_truncated"] = group["occurrence_count"] > len(group["sources"])
        # Severity filters apply to the cross-run aggregate; retain the lower-severity
        # source observations so occurrence and run counts remain truthful.
        if severity and group["severity"] != severity:
            continue
        if query and not any(query in str(group.get(key) or "").casefold() for key in ("finding_id", "category", "endpoint_id", "title")):
            continue
        items.append(group)
    items.sort(key=lambda item: (severity_rank.get(item["severity"], 99), item["latest_seen_at"] or "", item["finding_id"], item["endpoint_id"] or ""))
    total = len(items)
    return {"items": items[offset:offset + limit], "total": total, "limit": limit, "offset": offset,
            "source_truncated": source_truncated, "resolution_inferred": False}


def _safe_consolidated_csv_cell(value: str) -> str:
    """Prevent spreadsheet formula execution for exported untrusted scan observations."""
    if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        return "'" + value
    return value


@router.get("/consolidated-report")
def consolidated_report(
    run_ids: list[uuid.UUID] = Query(min_length=1, max_length=50),
    format: Literal["json", "csv"] = "json",
    limit: int = Query(default=500, ge=1, le=1_000), offset: int = Query(default=0, ge=0, le=9_000),
    db: DbSession = Depends(get_db), user: User = Depends(auditor),
) -> Response:
    """Export explicit, accessible scan-run observations with bounded rows and source provenance."""
    if len(set(run_ids)) != len(run_ids):
        raise HTTPException(422, "run_ids must not contain duplicates")
    accessible_stmt = results.filter_runs(select(ScanRun), db).where(ScanRun.id.in_(run_ids))
    selected_runs = db.execute(accessible_stmt).scalars().all()
    run_by_id = {run.id: run for run in selected_runs}
    if len(run_by_id) != len(run_ids):
        # A uniform response avoids disclosing whether an inaccessible run exists.
        raise HTTPException(404, "One or more selected runs are unavailable")
    run_position = {run_id: index for index, run_id in enumerate(run_ids)}
    run_keys = list(run_by_id)
    endpoint_total = db.scalar(select(func.count()).select_from(RunEndpoint).where(RunEndpoint.run_id.in_(run_keys))) or 0
    finding_total = db.scalar(select(func.count()).select_from(RunFinding).where(RunFinding.run_id.in_(run_keys))) or 0
    row_cap = 5_000
    endpoint_rows = db.execute(select(RunEndpoint).where(RunEndpoint.run_id.in_(run_keys))
                               .order_by(RunEndpoint.run_id, RunEndpoint.endpoint_id).limit(row_cap + 1)).scalars().all()
    finding_rows = db.execute(select(RunFinding).where(RunFinding.run_id.in_(run_keys))
                              .order_by(RunFinding.run_id, RunFinding.id).limit(row_cap + 1)).scalars().all()
    truncated = endpoint_total > row_cap or finding_total > row_cap
    records: list[dict] = []
    for endpoint in endpoint_rows[:row_cap]:
        run = run_by_id[endpoint.run_id]
        records.append({
            "record_type": "tls_endpoint", "run_id": str(run.id), "run_name": run.name,
            "run_status": run.status, "observed_at": (run.finished_at or run.started_at or run.queued_at).isoformat() if (run.finished_at or run.started_at or run.queued_at) else None,
            "endpoint_id": endpoint.endpoint_id, "hostname": endpoint.hostname or None, "ip_address": endpoint.ip_address or None,
            "port": endpoint.port, "finding_id": None, "category": None, "title": None, "severity": None,
            "observed_status": endpoint.compliance_status or "indeterminate", "grade": endpoint.grade or None,
            "tls_versions": [str(value)[:120] for value in (endpoint.supported_tls_versions or []) if isinstance(value, str)][:20],
            "cipher_suites": [str(value)[:120] for value in (endpoint.cipher_suites or []) if isinstance(value, str)][:20],
            "evidence": None, "recommendation": None,
        })
    for finding in finding_rows[:row_cap]:
        run = run_by_id[finding.run_id]
        records.append({
            "record_type": "finding", "run_id": str(run.id), "run_name": run.name,
            "run_status": run.status, "observed_at": (run.finished_at or run.started_at or run.queued_at).isoformat() if (run.finished_at or run.started_at or run.queued_at) else None,
            "endpoint_id": [str(value)[:120] for value in (finding.affected_endpoint_ids or []) if value][:20],
            "hostname": None, "ip_address": None, "port": None, "finding_id": finding.finding_id,
            "category": finding.category, "title": finding.title, "severity": finding.severity,
            "observed_status": finding.status, "grade": None, "tls_versions": [], "cipher_suites": [],
            "evidence": (finding.evidence or "")[:2_000], "recommendation": (finding.remediation or "")[:1_000],
        })
    records.sort(key=lambda item: (run_position[uuid.UUID(item["run_id"])], item["record_type"], str(item["endpoint_id"]), item["finding_id"] or ""))
    total = endpoint_total + finding_total
    page = records[offset:offset + limit]
    metadata = {"run_ids": [str(value) for value in run_ids], "total": total, "limit": limit, "offset": offset,
                "truncated": truncated, "state_semantics": "per-run observations; no cross-run current state or remediation is inferred"}
    headers = {"X-Orion-Export-Total": str(total), "X-Orion-Export-Truncated": "true" if truncated else "false"}
    if format == "json":
        return Response(content=json.dumps({**metadata, "items": page}, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                        media_type="application/json", headers={**headers, "Content-Disposition": 'attachment; filename="orion-consolidated-report.json"'})
    output = StringIO(newline="")
    writer = csv.writer(output, dialect="excel", lineterminator="\r\n")
    columns = ["record_type", "run_id", "run_name", "run_status", "observed_at", "endpoint_id", "hostname", "ip_address", "port",
               "finding_id", "category", "title", "severity", "observed_status", "grade", "tls_versions", "cipher_suites", "evidence", "recommendation"]
    writer.writerow(columns)
    for record in page:
        values = [json.dumps(record[column], ensure_ascii=False, separators=(",", ":")) if isinstance(record[column], list) else record[column] for column in columns]
        writer.writerow([_safe_consolidated_csv_cell(str(value)) if value is not None else "" for value in values])
    return Response(content=output.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={**headers, "Content-Disposition": 'attachment; filename="orion-consolidated-report.csv"'})


@router.get("/certificate-inventory")
def certificate_inventory(
    q: str = Query(default="", max_length=200),
    validity: Literal["expired", "7", "30", "90"] | None = None,
    si: uuid.UUID | None = None, mine: bool = False,
    limit: int = Query(default=50, ge=1, le=100), offset: int = Query(default=0, ge=0, le=10_000),
    db: DbSession = Depends(get_db), user: User = Depends(auditor),
) -> dict:
    """Aggregate leaf certificate metadata already stored on accessible scan runs; never returns PEM."""
    stmt = results.filter_runs(select(ScanRun), db, mine_of=user if mine else None, si=si)
    stmt = stmt.where(ScanRun.status.in_(("completed", "partial")))
    run_total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    selected_runs = db.execute(stmt.order_by(ScanRun.queued_at.desc(), ScanRun.id.desc()).limit(500)).scalars().all()
    run_by_id = {run.id: run for run in selected_runs}
    if not run_by_id:
        return {"items": [], "total": 0, "limit": limit, "offset": offset, "source_truncated": run_total > 500}

    rows = db.execute(
        select(RunEndpoint).where(RunEndpoint.run_id.in_(run_by_id))
        .order_by(RunEndpoint.run_id, RunEndpoint.endpoint_id).limit(10_001)
    ).scalars().all()
    source_truncated = run_total > 500 or len(rows) > 10_000
    rows = rows[:10_000]
    inventory: dict[str, dict] = {}
    now = datetime.now(UTC)
    for endpoint in rows:
        cert = endpoint.certificate or {}
        if not isinstance(cert, dict) or not cert:
            continue
        fingerprint = str(cert.get("fingerprint") or "").strip().lower()
        if not fingerprint:
            # Missing identity must not merge unrelated certificates.
            fingerprint = f"unknown:{endpoint.run_id}:{endpoint.endpoint_id}"
        run = run_by_id[endpoint.run_id]
        observed_at = run.finished_at or run.started_at or run.queued_at
        valid_until = cert.get("valid_until")
        remaining_days = cert.get("remaining_days")
        if isinstance(valid_until, str):
            try:
                expiry = datetime.fromisoformat(valid_until.replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=UTC)
                remaining_days = (expiry - now).days
            except ValueError:
                pass
        raw_store_results = cert.get("trust_store_results")
        store_results = [{key: result.get(key) for key in ("store_name", "status", "trust_anchor_subject") if result.get(key) is not None}
                         for result in raw_store_results if isinstance(result, dict)] if isinstance(raw_store_results, list) else []
        item = inventory.setdefault(fingerprint, {
            "fingerprint": cert.get("fingerprint"), "subject": cert.get("subject"), "issuer": cert.get("issuer"),
            "valid_until": valid_until, "remaining_days": remaining_days,
            "trust_classification": cert.get("trust_classification"), "status": cert.get("status"),
            "chain_validation_status": cert.get("chain_validation_status"), "trust_anchor": cert.get("trust_anchor"),
            "trusted_by": cert.get("trusted_by") or [],
            "trust_store_results": store_results,
            "observations": [], "latest_observed_at": observed_at.isoformat() if observed_at else None,
        })
        if observed_at and (not item["latest_observed_at"] or observed_at.isoformat() > item["latest_observed_at"]):
            item.update({"subject": cert.get("subject"), "issuer": cert.get("issuer"), "valid_until": valid_until,
                         "remaining_days": remaining_days, "trust_classification": cert.get("trust_classification"),
                         "status": cert.get("status"), "chain_validation_status": cert.get("chain_validation_status"),
                         "trust_anchor": cert.get("trust_anchor"), "trusted_by": cert.get("trusted_by") or [],
                         "trust_store_results": store_results,
                         "latest_observed_at": observed_at.isoformat()})
        item["observations"].append({
            "run_id": str(run.id), "run_name": run.name, "run_status": run.status,
            "observed_at": observed_at.isoformat() if observed_at else None,
            "endpoint_id": endpoint.endpoint_id, "hostname": endpoint.hostname or None,
            "ip_address": endpoint.ip_address or None, "port": endpoint.port,
        })

    query = q.casefold().strip()
    items = list(inventory.values())
    if query:
        items = [item for item in items if any(query in str(item.get(key) or "").casefold()
                                               for key in ("fingerprint", "subject", "issuer"))]
    if validity:
        def expiry_days(item: dict) -> int | None:
            value = item.get("remaining_days")
            return value if isinstance(value, int) else None
        if validity == "expired":
            items = [item for item in items if expiry_days(item) is not None and expiry_days(item) < 0]
        else:
            days = int(validity)
            items = [item for item in items if expiry_days(item) is not None and 0 <= expiry_days(item) <= days]
    items.sort(key=lambda item: (item.get("valid_until") or "9999", str(item.get("fingerprint") or "")))
    total = len(items)
    return {"items": items[offset:offset + limit], "total": total, "limit": limit, "offset": offset,
            "source_truncated": source_truncated}


@router.get("/scan-runs/search")
def search_runs(
    q: str = Query(default="", max_length=200),
    status: Literal["queued", "running", "completed", "partial", "failed", "cancelled", "expired"] | None = None,
    date_from: date | None = None, date_to: date | None = None,
    definition_id: uuid.UUID | None = None, tag: str | None = Query(default=None, max_length=60),
    si: uuid.UUID | None = None, mine: bool = False, run_id: uuid.UUID | None = None,
    with_reports: bool = False,
    limit: int = Query(default=100, ge=1, le=200), offset: int = Query(default=0, ge=0, le=1_000_000),
    db: DbSession = Depends(get_db), user: User = Depends(auditor),
) -> dict:
    """Search persisted runs and recorded endpoints in SQL; no configured-but-unobserved host is inferred."""
    if date_from and date_to and date_from > date_to:
        raise HTTPException(422, "date_from must be on or before date_to")
    stmt = results.filter_runs(select(ScanRun), db, mine_of=user if mine else None,
                               status=status, definition_id=definition_id, tag=tag, si=si)
    if run_id:
        stmt = stmt.where(ScanRun.id == run_id)
    if with_reports:
        stmt = stmt.where(ScanRun.report_files.is_not(None), ScanRun.report_files != [])
    if date_from:
        lower = datetime.combine(date_from, datetime_time.min, tzinfo=UTC)
        stmt = stmt.where(func.coalesce(ScanRun.finished_at, ScanRun.queued_at) >= lower)
    if date_to:
        run_timestamp = func.coalesce(ScanRun.finished_at, ScanRun.queued_at)
        if date_to == date.max:
            stmt = stmt.where(run_timestamp <= datetime.max.replace(tzinfo=UTC))
        else:
            upper = datetime.combine(date_to + timedelta(days=1), datetime_time.min, tzinfo=UTC)
            stmt = stmt.where(run_timestamp < upper)
    if q:
        escaped_q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped_q}%"
        observed_endpoint_runs = select(RunEndpoint.run_id).where(or_(
            RunEndpoint.hostname.ilike(pattern, escape="\\"),
            RunEndpoint.ip_address.ilike(pattern, escape="\\"),
            RunEndpoint.endpoint_id.ilike(pattern, escape="\\"),
        ))
        stmt = stmt.where(or_(ScanRun.name.ilike(pattern, escape="\\"), ScanRun.id.in_(observed_endpoint_runs)))
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    rows = db.execute(stmt.order_by(ScanRun.queued_at.desc(), ScanRun.id.desc()).offset(offset).limit(limit)).scalars().all()
    return {"items": [run_out(row) for row in rows], "total": total, "limit": limit, "offset": offset}


@router.get("/scan-runs/{run_id}")
def get_run(run_id: uuid.UUID, db: DbSession = Depends(get_db), user: User = Depends(auditor)) -> dict:
    r = get_or_404(db, ScanRun, run_id, "Scan run")
    out = run_out(r, detail=role_at_least(user.role, Role.OPERATOR))
    endpoints = db.execute(select(RunEndpoint).where(RunEndpoint.run_id == r.id).order_by(RunEndpoint.endpoint_id)).scalars().all()
    by_value = results.endpoint_tags(db, endpoints)
    out["endpoints"] = [results.endpoint_out(e, by_value) for e in endpoints]
    out["findings"] = [results.finding_out(f) for f in db.execute(select(RunFinding).where(RunFinding.run_id == r.id)).scalars()]
    out["ipsec_observations"] = [
        {"target": x.target, "port": x.port, "status": x.status, "ike_version": x.ike_version,
         "exchange": x.exchange, "proposal": x.proposal, "verdict": x.verdict, "evidence": x.evidence}
        for x in db.execute(select(RunIpsecObservation).where(RunIpsecObservation.run_id == r.id).order_by(RunIpsecObservation.target, RunIpsecObservation.port)).scalars()
    ]
    out["ssh_observations"] = [
        {"target": x.target, "port": x.port, "status": x.status, "verdict": x.verdict, "banner": x.banner,
         "algorithms": x.algorithms, "host_keys": x.host_keys, "fingerprints": x.fingerprints, "evidence": x.evidence}
        for x in db.execute(select(RunSshObservation).where(RunSshObservation.run_id == r.id).order_by(RunSshObservation.target, RunSshObservation.port)).scalars()
    ]
    out["service_observations"] = r.service_observations or []
    out["http_observations"] = r.http_observations or []
    out["udp_observations"] = r.udp_observations or []
    out["quic_observations"] = r.quic_observations or []
    out["host_discovery_observations"] = r.host_discovery_observations or []
    snapshot = r.config_snapshot or {}
    os_observations = []
    os_config = snapshot.get("os_identification") or {}
    if os_config.get("enabled"):
        from orion_app.services.os_identification import identify
        planned_targets = sorted({str(target) for scan_pass in snapshot.get("passes", [])
                                  for target in scan_pass.get("targets", []) if target})
        os_observations = identify(r.service_observations or [], planned_targets, os_config,
                                   enabled=True, existing_observations=[])
    out["coverage_summary"] = summarize_run_coverage(
        snapshot=snapshot, run_status=r.status, queued_at=r.queued_at, started_at=r.started_at,
        finished_at=r.finished_at, skipped_hosts=r.skipped_hosts,
        observations={
            "tls": endpoints,
            "ipsec": out["ipsec_observations"],
            "ssh": out["ssh_observations"],
            "dns_mail": r.mail_security_results or [],
            "service_identification": r.service_observations or [],
            "http_fingerprinting": r.http_observations or [],
            "udp_discovery": r.udp_observations or [],
            "os_identification": os_observations,
            "host_discovery": r.host_discovery_observations or [],
            "quic": r.quic_observations or [],
        },
    )
    remote_tasks = db.execute(select(RemoteProbeTask).where(RemoteProbeTask.run_id == r.id)
                              .order_by(RemoteProbeTask.created_at, RemoteProbeTask.id)).scalars().all()
    remote_observations = []
    for task in remote_tasks:
        probe = db.get(RemoteProbe, task.probe_id)
        zone = db.get(NetworkZone, probe.network_zone_id) if probe else None
        events = db.execute(select(RemoteProbeEvent).where(RemoteProbeEvent.task_id == task.id)
                            .order_by(RemoteProbeEvent.cursor)).scalars().all()
        remote_observations.append({
            "task_id": str(task.id), "probe_id": str(task.probe_id), "probe_name": probe.name if probe else "Unknown probe",
            "zone_id": str(zone.id) if zone else None, "zone_name": zone.name if zone else "Unknown zone",
            "kind": task.kind, "status": task.status, "error": task.error,
            "targets": task.request_payload.get("targets", []), "ports": task.request_payload.get("ports", []),
            "observations": [{"received_at": event.received_at, "payload": event.payload} for event in events],
        })
    out["remote_probe_observations"] = remote_observations
    return out


@router.post("/scan-runs/{run_id}/cancel")
def cancel_run(run_id: uuid.UUID, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> dict:
    r = get_or_404(db, ScanRun, run_id, "Scan run")
    if r.status not in ACTIVE_STATUSES:
        raise HTTPException(409, "The scan is not active")
    owners = {r.initiated_by}
    if not (role_at_least(user.role, Role.OPERATOR) or user.id in owners):
        raise HTTPException(403, "Only the initiator or an operator can cancel this scan")
    runs.request_cancel(db, r, user)
    return run_out(r)


@router.delete("/scan-runs/{run_id}", status_code=204)
def delete_run(run_id: uuid.UUID, request: Request, db: DbSession = Depends(get_db), user: User = Depends(require_role(Role.OPERATOR))) -> None:
    r = get_or_404(db, ScanRun, run_id, "Scan run")
    if r.status in ACTIVE_STATUSES:
        raise HTTPException(409, "Cancel the scan first")
    root = Path(request.app.state.settings.storage_root)
    for f in r.report_files or []:
        _remove_report_tree(root, f["path"])
    audit.record(db, "scan.delete", actor=user, resource_type="scan_run", resource_id=r.id)
    db.delete(r)
    db.commit()


def _remove_report_tree(root: Path, rel: str) -> None:
    import shutil

    path = (root / rel).resolve()
    parts = Path(rel).parts
    if len(parts) >= 2 and parts[0] == "reports" and path.is_relative_to(root.resolve()):
        shutil.rmtree((root / parts[0] / parts[1]).resolve(), ignore_errors=True)


_ASSET_TAGS = (
    (re.compile(r'<link rel="stylesheet" href="(assets/css/[\w.-]+\.css)"( media="print")?>'), "style"),
    (re.compile(r'<script src="(assets/js/[\w.-]+\.js)"></script>'), "script"),
)


def inline_report_assets(text: str, base: Path) -> str:
    """The engine writes the HTML next to assets/{css,js}; served alone those relative links 404 (and the CSP forbids
    them), so the page would render unstyled and empty. Embed them to make the served report self-contained."""
    def embed(kind: str):
        def replace(m: re.Match) -> str:
            asset = (base / m.group(1)).resolve()
            if not asset.is_relative_to(base.resolve()) or not asset.is_file():
                return m.group(0)
            body = asset.read_text(encoding="utf-8").replace("</" + kind, "<\\/" + kind)
            media = ' media="print"' if kind == "style" and m.lastindex and m.lastindex > 1 and m.group(2) else ""
            return f"<{kind}{media}>{body}</{kind}>"
        return replace
    for pattern, kind in _ASSET_TAGS:
        text = pattern.sub(embed(kind), text)
    return text


@router.get("/scan-runs/{run_id}/reports/{fmt}")
def download_report(run_id: uuid.UUID, fmt: str, request: Request, inline: bool = False, db: DbSession = Depends(get_db),
                    user: User = Depends(auditor)) -> Response:
    r = get_or_404(db, ScanRun, run_id, "Scan run")
    entry = next((f for f in (r.report_files or []) if f["format"] == fmt), None)
    if entry is None:
        raise HTTPException(404, "No such report for this run")
    root = Path(request.app.state.settings.storage_root).resolve()
    path = (root / entry["path"]).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise HTTPException(404, "Report file is missing")
    import hashlib

    if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
        audit.record(db, "report.integrity_failure", actor=user, resource_type="scan_run", resource_id=r.id, outcome="failure", detail={"format": fmt})
        db.commit()
        raise HTTPException(500, "Report integrity check failed")
    audit.record(db, "report.download", actor=user, resource_type="scan_run", resource_id=r.id, detail={"format": fmt})
    db.commit()
    headers = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'unsafe-inline'"}
    if fmt in {"html", "ssh_html", "ipsec_html", "remote_exposure_html"}:
        # The report's own script renders it. Sandboxed to an opaque origin (no allow-same-origin): it cannot touch the app's cookies or API.
        headers = headers | {"Content-Security-Policy": "sandbox allow-scripts allow-modals allow-downloads; default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"}
        body = inline_report_assets(path.read_text(encoding="utf-8"), path.parent)
        disposition = "inline" if inline else f'attachment; filename="{path.name}"'
        return Response(body, media_type=MEDIA.get(fmt, "text/html"), headers=headers | {"Content-Disposition": disposition})
    return FileResponse(path, media_type=MEDIA.get(fmt, "application/octet-stream"), filename=None if inline and fmt == "html" else path.name, headers=headers)


@router.get("/scan-runs/{run_id}/compare")
def compare(run_id: uuid.UUID, with_run: uuid.UUID | None = None, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> dict:
    new = get_or_404(db, ScanRun, run_id, "Scan run")
    old = get_or_404(db, ScanRun, with_run, "Scan run") if with_run else comparison.previous_comparable(db, new)
    if old is None:
        raise HTTPException(404, "No comparable earlier run")
    if old.finished_at and new.finished_at and old.finished_at > new.finished_at:
        old, new = new, old
    return comparison.compare_runs(db, old, new)


# ---------- schedules ----------
class ScheduleBody(BaseModel):
    task_type: str = "tls"
    definition_id: uuid.UUID | None = None
    kind: str
    params: dict
    timezone: str = "UTC"
    active: bool = True
    domain: str | None = None
    dns_options: dict | None = None
    authorized: bool = False
    remote_probe_ids: list[uuid.UUID] = Field(default_factory=list, max_length=8)


def schedule_out(db: DbSession, s: ScanSchedule, history: bool = False) -> dict:
    last = db.execute(select(ScanRun).where(ScanRun.schedule_id == s.id).order_by(ScanRun.queued_at.desc()).limit(1)).scalar_one_or_none()
    config = s.task_config or {}
    public_config = ({"domain": config.get("domain"), "options": config.get("options", {})}
                     if (s.task_type or "tls") == "dns_discovery" else
                     {"remote_probe_ids": config.get("remote_probe_ids", [])} if config.get("remote_probe_ids") else None)
    d = {"id": str(s.id), "task_type": s.task_type or "tls", "task_config": public_config,
         "definition_id": str(s.definition_id) if s.definition_id else None, "owner_id": str(s.owner_id) if s.owner_id else None, "kind": s.kind,
         "params": s.params, "timezone": s.timezone, "active": s.active, "next_run_at": s.next_run_at, "last_run_at": s.last_run_at,
         "last_run": {"id": str(last.id), "status": last.status, "duration_seconds": last.duration_seconds} if last else None}
    latest_discovery_id = db.scalar(select(ScheduleTrigger.discovery_id).where(
        ScheduleTrigger.schedule_id == s.id, ScheduleTrigger.discovery_id.is_not(None)).order_by(ScheduleTrigger.due_at.desc()).limit(1))
    latest_discovery = db.get(DnsDiscovery, latest_discovery_id) if latest_discovery_id else None
    d["last_discovery"] = {"id": str(latest_discovery.id), "status": latest_discovery.status} if latest_discovery else None
    if history:
        triggers = db.execute(select(ScheduleTrigger).where(ScheduleTrigger.schedule_id == s.id).order_by(ScheduleTrigger.due_at.desc()).limit(50)).scalars().all()
        history_rows = []
        for trigger in triggers:
            discovery = db.get(DnsDiscovery, trigger.discovery_id) if trigger.discovery_id else None
            changes = None
            if discovery and discovery.status == "done" and discovery.result:
                previous = None
                for older in triggers:
                    if older.due_at >= trigger.due_at or not older.discovery_id:
                        continue
                    candidate = db.get(DnsDiscovery, older.discovery_id)
                    if candidate and candidate.status == "done" and candidate.result:
                        previous = candidate
                        break
                if previous:
                    changes = {"compared_with": str(previous.id), **compare_discovery_results(previous.result, discovery.result)}
            trigger_data = {"due_at": trigger.due_at, "outcome": trigger.outcome, "reason": trigger.reason,
                            "run_id": str(trigger.run_id) if trigger.run_id else None,
                            "discovery_id": str(trigger.discovery_id) if trigger.discovery_id else None,
                            "discovery_status": discovery.status if discovery else None, "comparison": changes}
            history_rows.append(trigger_data)
        d["triggers"] = history_rows
    return d


def _check_schedule(body: ScheduleBody, db: DbSession, user: User) -> tuple[datetime | None, dict | None]:
    try:
        validate(body.kind, body.params, body.timezone)
        nxt = next_after(body.kind, body.params, body.timezone, datetime.now(UTC))
    except (ScheduleError, ValueError) as error:
        raise HTTPException(422, str(error)) from error
    if body.task_type == "tls":
        if not body.definition_id:
            raise HTTPException(422, "A TLS schedule needs a scan definition")
        definition = get_or_404(db, ScanDefinition, body.definition_id, "Scan definition")
        if body.remote_probe_ids:
            if len(set(body.remote_probe_ids)) != len(body.remote_probe_ids):
                raise HTTPException(422, "Duplicate probe identifiers are not allowed")
            if not role_at_least(user.role, Role.OPERATOR):
                raise HTTPException(403, "Remote probe schedules require the OPERATOR role")
            try:
                snapshot = build_snapshot(db, definition, 4096)
                validate_remote_probe_selection(db, definition, snapshot, [str(value) for value in body.remote_probe_ids])
            except PlanError as error:
                raise HTTPException(422, str(error)) from error
            return nxt, {"remote_probe_ids": sorted(str(value) for value in body.remote_probe_ids)}
        return nxt, None
    if body.task_type != "dns_discovery":
        raise HTTPException(422, "Unknown schedule task type")
    if not role_at_least(user.role, Role.OPERATOR):
        raise HTTPException(403, "DNS discovery schedules require the OPERATOR role")
    if not body.authorized:
        raise HTTPException(400, "Confirm that you are authorised to query this domain")
    if not body.domain:
        raise HTTPException(422, "A domain is required for DNS discovery")
    try:
        from orion_app.api.catalog import DiscoverBody, _discovery_options
        from orion_app.services.dns_discovery.policy import (
            load_settings,
            normalize_domain,
        )

        domain = normalize_domain(body.domain)
        options = _discovery_options(DiscoverBody(domain=domain, authorized=True, **(body.dns_options or {})), load_settings(db))
    except (ValueError, TypeError) as error:
        raise HTTPException(422, str(error)) from error
    return nxt, {"domain": domain, "options": options, "authorized": True}


@router.get("/schedules")
def list_schedules(mine: bool = False, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> list[dict]:
    stmt = select(ScanSchedule).order_by(ScanSchedule.next_run_at)
    if mine or not role_at_least(user.role, Role.OPERATOR):
        # USER consults their own schedules; OPERATOR/ADMIN see all.
        stmt = stmt.where(ScanSchedule.owner_id == user.id)
    return [schedule_out(db, s) for s in db.execute(stmt).scalars()]


@router.get("/schedules/{schedule_id}")
def get_schedule(schedule_id: uuid.UUID, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> dict:
    s = get_or_404(db, ScanSchedule, schedule_id, "Schedule")
    if not can_modify(user, s.owner_id):
        raise HTTPException(403, "Not your schedule")
    return schedule_out(db, s, history=True)


@router.post("/schedules", status_code=201)
def create_schedule(body: ScheduleBody, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> dict:
    nxt, task_config = _check_schedule(body, db, user)
    s = ScanSchedule(definition_id=body.definition_id if body.task_type == "tls" else None, task_type=body.task_type,
                     task_config=task_config, owner_id=user.id, kind=body.kind, params=body.params, timezone=body.timezone,
                     active=body.active and nxt is not None, next_run_at=nxt)
    db.add(s)
    db.flush()
    audit.record(db, "schedule.create", actor=user, resource_type="schedule", resource_id=s.id, detail={"kind": s.kind, "task_type": s.task_type})
    db.commit()
    return schedule_out(db, s)


@router.put("/schedules/{schedule_id}")
def update_schedule(schedule_id: uuid.UUID, body: ScheduleBody, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> dict:
    s = get_or_404(db, ScanSchedule, schedule_id, "Schedule")
    if not can_modify(user, s.owner_id):
        raise HTTPException(403, "Only the owner or an operator can modify this schedule")
    nxt, task_config = _check_schedule(body, db, user)
    s.task_type = body.task_type
    s.definition_id = body.definition_id if body.task_type == "tls" else None
    s.task_config = task_config
    s.kind, s.params, s.timezone, s.active, s.next_run_at = body.kind, body.params, body.timezone, body.active and nxt is not None, nxt
    audit.record(db, "schedule.update", actor=user, resource_type="schedule", resource_id=s.id)
    db.commit()
    return schedule_out(db, s)


@router.delete("/schedules/{schedule_id}", status_code=204)
def delete_schedule(schedule_id: uuid.UUID, db: DbSession = Depends(get_db), user: User = Depends(user_only)) -> None:
    s = get_or_404(db, ScanSchedule, schedule_id, "Schedule")
    if not can_modify(user, s.owner_id):
        raise HTTPException(403, "Only the owner or an operator can delete this schedule")
    audit.record(db, "schedule.delete", actor=user, resource_type="schedule", resource_id=s.id)
    db.delete(s)
    db.commit()


# ---------- dashboard ----------
@router.get("/dashboard")
def dashboard(tag: str | None = None, si: uuid.UUID | None = None, scope: str = "mine", trend_definition: uuid.UUID | None = None, evolution_from: date | None = None,
              evolution_to: date | None = None, db: DbSession = Depends(get_db), user: User = Depends(auditor)) -> dict:
    stmt = select(ScanRun)
    if scope == "mine" or not role_at_least(user.role, Role.OPERATOR):
        stmt = stmt.where(or_(ScanRun.initiated_by == user.id, ScanRun.id.in_(select(ScanRunRequester.run_id).where(ScanRunRequester.user_id == user.id))))
    allowed = ids_matching_filter(db, "definition", tag, si)
    if allowed is not None:
        stmt = stmt.where(ScanRun.definition_id.in_(allowed))
    recent = db.execute(stmt.order_by(ScanRun.queued_at.desc()).limit(10)).scalars().all()
    counts = dict(db.execute(select(ScanRun.status, func.count()).where(ScanRun.id.in_(stmt.with_only_columns(ScanRun.id).order_by(None))).group_by(ScanRun.status)).all())
    finished = db.execute(stmt.where(ScanRun.status.in_(("completed", "partial")), ScanRun.summary.is_not(None)).order_by(ScanRun.finished_at.desc()).limit(200)).scalars().all()
    trend = [{"run_id": str(r.id), "name": r.name, "finished_at": r.finished_at,
              "compliant": (r.summary or {}).get("compliant_endpoints", 0), "non_compliant": (r.summary or {}).get("non_compliant_endpoints", 0)}
             for r in reversed(finished[:20])]
    upcoming = db.execute(select(ScanSchedule).where(ScanSchedule.active.is_(True), ScanSchedule.owner_id == user.id).order_by(ScanSchedule.next_run_at).limit(5)).scalars().all()
    trend_data = dashboard_service.trend(db, finished, trend_definition)
    today = datetime.now(UTC).date()
    window_to = evolution_to or today
    window_from = evolution_from or (window_to - timedelta(days=30))
    definition = uuid.UUID(trend_data["definition_id"]) if trend_data["definition_id"] else None
    return {"counts": counts, "posture": dashboard_service.posture(db, finished), "trend": trend_data, "evolution": evolution_service.between(db, finished, definition, window_from, window_to), "recent": [run_out(r) for r in recent], "compliance_trend": trend,
            "upcoming": [schedule_out(db, s) for s in upcoming]}
