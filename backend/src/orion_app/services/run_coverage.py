"""Bounded, evidence-only coverage summaries for one persisted scan run."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

MAX_COVERAGE_ITEMS = 5_000
_CONTROL_FLAGS = {
    "service_identification": "service_identification",
    "http_fingerprinting": "http_fingerprinting",
    "udp_discovery": "udp_discovery",
    "os_identification": "os_identification",
    "host_discovery": "host_discovery",
}
_INDETERMINATE = {"error", "filtered", "inconclusive", "indeterminate", "not_tested", "no_response", "skipped", "unknown", "timeout"}
_OBSERVED = {"ambiguous", "declared", "discovered", "no_service", "observed", "probable"}


def _value(row: Any, key: str, default: Any = None) -> Any:
    return row.get(key, default) if isinstance(row, Mapping) else getattr(row, key, default)


def _normalize(value: Any) -> str:
    return str(value or "").strip().rstrip(".").casefold()


def _record_targets(control: str, rows: Sequence[Any]) -> dict[str, list[Any]]:
    indexed: dict[str, list[Any]] = defaultdict(list)
    for row in rows:
        values: list[Any] = []
        if control == "tls":
            values = [_value(row, "hostname"), _value(row, "ip_address")]
        elif control == "dns_mail":
            values = [_value(row, "domain")]
        else:
            values = [_value(row, "target")]
        for key in {_normalize(value) for value in values} - {""}:
            indexed[key].append(row)
    return indexed


def _record_state(control: str, rows: Sequence[Any]) -> str:
    statuses = [str(_value(row, "status", "") or "").casefold() for row in rows]
    if control == "tls":
        has_tls_evidence = any(
            _value(row, "supported_tls_versions") or _value(row, "tls_checks")
            or any((_value(row, "certificate") or {}).values())
            for row in rows
        )
        return "observed" if has_tls_evidence else "indeterminate"
    if control == "ssh":
        return "observed" if any(status in {"observed", "no_service"} for status in statuses) else "indeterminate"
    if control == "ipsec":
        return "observed" if any(status == "observed" for status in statuses) else "indeterminate"
    if control == "dns_mail":
        checks = [check for row in rows for check in (_value(row, "checks", []) or [])]
        smtp = [item for row in rows for item in (_value(row, "smtp_starttls", []) or [])]
        if not checks and not smtp:
            return "indeterminate"
        check_statuses = [str(_value(check, "status", "") or "").casefold() for check in [*checks, *smtp]]
        return "indeterminate" if all(status in _INDETERMINATE for status in check_statuses) else "observed"
    if any(status in _OBSERVED for status in statuses):
        return "observed"
    return "indeterminate"


def summarize_run_coverage(
    *,
    snapshot: Mapping[str, Any] | None,
    run_status: str,
    queued_at: datetime | None,
    started_at: datetime | None,
    finished_at: datetime | None,
    skipped_hosts: Sequence[Any] | None,
    observations: Mapping[str, Sequence[Any]],
) -> dict[str, Any]:
    """Project a safe target/control summary from this run's plan and persisted evidence only."""
    snapshot = snapshot if isinstance(snapshot, Mapping) else {}
    raw_passes = snapshot.get("passes") or []
    targets = sorted({str(target) for scan_pass in raw_passes if isinstance(scan_pass, Mapping)
                      for target in scan_pass.get("targets", []) if target})
    raw_selected = snapshot.get("enabled_controls")
    selected = raw_selected if isinstance(raw_selected, list) else [snapshot.get("control_type", "tls")]
    selected_controls = {str(value) for value in selected if value in {"tls", "ipsec", "ssh"}}
    plans: dict[str, list[str]] = {}
    for control in ("tls", "ipsec", "ssh"):
        if control not in selected_controls:
            continue
        protocol_config = snapshot.get(control) or {}
        planned_targets = protocol_config.get("targets") if isinstance(protocol_config, Mapping) else None
        plans[control] = sorted({str(target) for target in (planned_targets or targets) if target})

    for flag, control in _CONTROL_FLAGS.items():
        config = snapshot.get(flag)
        if isinstance(config, Mapping) and config.get("enabled"):
            plans[control] = targets
    mail = snapshot.get("mail_security") or {}
    if isinstance(mail, Mapping) and mail.get("enabled"):
        plans["dns_mail"] = sorted({str(domain) for domain in mail.get("domains", []) if domain})
    if snapshot.get("quic"):
        plans["quic"] = targets
    plan_available = bool(targets and plans)

    disabled = sorted(({"tls", "ipsec", "ssh"} - selected_controls) |
                      {control for flag, control in _CONTROL_FLAGS.items()
                       if not (isinstance(snapshot.get(flag), Mapping) and snapshot[flag].get("enabled"))} |
                      ({"dns_mail"} if not (isinstance(mail, Mapping) and mail.get("enabled")) else set()) |
                      ({"quic"} if not snapshot.get("quic") else set())) if plan_available else []
    skipped = {_normalize(_value(item, "target", item if isinstance(item, str) else "")) for item in (skipped_hosts or [])}
    rows_by_control = {control: _record_targets(control, observations.get(control) or []) for control in plans}
    items: list[dict[str, Any]] = []
    counts = {"planned": 0, "observed": 0, "indeterminate": 0, "not_observed": 0, "pending": 0}
    for control in sorted(plans):
        index = rows_by_control[control]
        for target in plans[control]:
            counts["planned"] += 1
            evidence = index.get(_normalize(target), [])
            reason = ""
            if evidence:
                state = _record_state(control, evidence)
            elif run_status in {"queued", "running"}:
                state, reason = "planned", "The run has not persisted an observation for this target/control yet."
            elif _normalize(target) in skipped:
                state, reason = "not_observed", "The run recorded this target as skipped; no observation is inferred."
            elif run_status in {"partial", "failed", "cancelled", "expired"}:
                state, reason = "indeterminate", f"The run ended as {run_status} before evidence was persisted; absence is not inferred."
            else:
                state, reason = "not_observed", "No observation was persisted for this target/control in the completed run; absence is not inferred."
            if state == "planned":
                counts["pending"] += 1
            elif state in {"observed", "indeterminate", "not_observed"}:
                counts[state] += 1
            if len(items) < MAX_COVERAGE_ITEMS:
                items.append({"target": target, "control": control, "state": state,
                              "observation_count": len(evidence), "reason": reason})

    as_of = finished_at or started_at or queued_at
    return {
        "available": plan_available,
        "as_of": as_of.isoformat() if as_of else None,
        "run_status": run_status,
        "totals": counts,
        "disabled_controls": disabled,
        "planned_controls": sorted(plans),
        "items": items,
        "items_truncated": counts["planned"] > MAX_COVERAGE_ITEMS,
        "limitation": "This summary uses only this run's immutable plan and persisted observations. No observation is not proof of target or service absence, and coverage state is not a compliance verdict.",
    }
