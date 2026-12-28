"""Turn a scan definition into an exact, immutable snapshot, and a snapshot into an engine `ScanJob`.

The snapshot (stored in scan_runs.config_snapshot) is the single contract between the API, the
scheduler and the worker: the worker needs nothing else to run a scan.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import unicodedata
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from orion_app.models import (
    DefinitionGroup,
    DefinitionPolicy,
    DefinitionTarget,
    EndpointExposure,
    NetworkZone,
    NetworkDevice,
    NetworkZoneTarget,
    PolicyVersion,
    RemoteProbe,
    ReportTemplate,
    ScanDefinition,
    ScanProfile,
    ScanProfileVersion,
    SystemSetting,
    Target,
    TargetGroupMember,
)
from orion_app.models.policy import PUBLISHED
from orion_app.services.targets import address_count
from orion_app.services.trust_stores import TrustStoreError, resolve_for_snapshot
from orion_app.services.nmap_nse import validate_profile as validate_nmap_nse_profile
from orion_app.services.http_fingerprinting import validate_profile as validate_http_fingerprinting
from orion_app.services.udp_discovery import validate_settings as validate_udp_discovery
from tls_scanner.config import build_job_from_sections
from tls_scanner.constants import ALLOWED_EXPORT_FORMATS
from tls_scanner.exclusions import Exclusions
from tls_scanner.exclusions import parse_entries as parse_exclusions
from tls_scanner.models import ConfigError, EncryptionPolicy

DEFAULT_FORMATS = ["html", "md", "csv", "cbom"]
POLICY_KEYS = ("allowed_versions", "allowed_cipher_algorithms", "allowed_signature_hashes", "minimum_rsa_bits")


class PlanError(ValueError):
    pass


def validate_profile_content(content: dict[str, Any]) -> None:
    """Validate with the engine's own parser, so the WebUI accepts exactly what YAML accepts."""
    allowed = {"scan", "checks", "service_identification", "http_fingerprinting", "udp_discovery", "os_identification", "host_discovery"}
    if set(content) - allowed:
        raise PlanError(f"unsupported profile sections: {sorted(set(content) - allowed)}")
    checks = content.get("checks", {})
    trust = (checks.get("certificate") or {}).get("trust") or {}
    if trust.get("custom_stores"):
        raise PlanError("file-based trust stores are not available in the WebUI: use Administration > Trust authorities")
    if trust.get("inline_stores"):
        raise PlanError("inline certificates are not accepted in a profile: import them in Administration > Trust authorities")
    try:
        # `private_stores` (administered store ids) is resolved at launch time; the engine only sees the stores inlined by the planner
        engine_checks = copy.deepcopy(checks)
        ((engine_checks.get("certificate") or {}).get("trust") or {}).pop("private_stores", None)
        engine_scan = copy.deepcopy(content.get("scan", {}))
        quic = engine_scan.pop("quic", None)
        if quic is not None:
            from orion_app.services.quic_scan import validate_profile
            validate_profile(quic)
        build_job_from_sections(engine_scan, {}, {}, ["192.0.2.1"], None, engine_checks)
    except ConfigError as error:
        raise PlanError(str(error)) from error
    if "service_identification" in content:
        validate_service_identification_profile(content["service_identification"])
    if "http_fingerprinting" in content:
        try:
            validate_http_fingerprinting(content["http_fingerprinting"])
        except ValueError as error:
            raise PlanError(str(error)) from error
    if "udp_discovery" in content:
        try:
            validate_udp_discovery(content["udp_discovery"])
        except ValueError as error:
            raise PlanError(str(error)) from error
    if "os_identification" in content:
        validate_os_identification_profile(content["os_identification"])
    if "host_discovery" in content:
        validate_host_discovery_profile(content["host_discovery"])


def validate_host_discovery_profile(content: Any) -> None:
    """Validate opt-in, bounded host reachability checks; never accepts arbitrary commands."""
    keys = {"enabled", "icmp_v4", "icmp_v6", "arp", "ndp", "max_targets", "timeout_seconds", "max_parallelism", "max_duration_seconds"}
    if not isinstance(content, dict) or set(content) - keys:
        raise PlanError("host_discovery contains unsupported fields")
    for key in ("enabled", "icmp_v4", "icmp_v6", "arp", "ndp"):
        value = content.get(key, False)
        if not isinstance(value, bool):
            raise PlanError(f"host_discovery.{key} must be a boolean")
    if content.get("enabled") and not any(content.get(key, False) for key in ("icmp_v4", "icmp_v6", "arp", "ndp")):
        raise PlanError("enable at least one host discovery method")
    for key, low, high, default in (("max_targets", 1, 256, 64), ("timeout_seconds", 1, 5, 2),
                                    ("max_parallelism", 1, 8, 4), ("max_duration_seconds", 5, 120, 30)):
        value = content.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise PlanError(f"host_discovery.{key} must be between {low} and {high}")


def validate_service_identification_profile(content: Any) -> None:
    """Validate fixed Nmap service-probe budgets; no command or NSE options are user-configurable."""
    if not isinstance(content, dict) or set(content) - {"strategy", "max_targets", "max_services", "timeout_seconds", "max_parallelism", "nse"}:
        raise PlanError("service_identification contains unsupported fields")
    strategy = content.get("strategy", "fast")
    limits = {
        "max_targets": (1, 128, 64),
        "max_services": (1, 500, 200),
        "timeout_seconds": (5, 90, 45),
        "max_parallelism": (1, 10, 5),
    }
    if strategy not in {"fast", "detailed"}:
        raise PlanError("service_identification.strategy must be fast or detailed")
    for key, (minimum, maximum, _default) in limits.items():
        value = content.get(key, _default)
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise PlanError(f"service_identification.{key} must be between {minimum} and {maximum}")
    if "nse" in content:
        try:
            validate_nmap_nse_profile(content["nse"])
        except ValueError as error:
            raise PlanError(str(error)) from error


def validate_os_identification_profile(content: Any) -> None:
    """Enable only evidence reuse from bounded Nmap service observations, not raw-socket fingerprinting."""
    if not isinstance(content, dict) or set(content) - {"enabled", "max_targets"}:
        raise PlanError("os_identification contains unsupported fields")
    if not isinstance(content.get("enabled", False), bool):
        raise PlanError("os_identification.enabled must be a boolean")
    maximum = content.get("max_targets", 128)
    if isinstance(maximum, bool) or not isinstance(maximum, int) or not 1 <= maximum <= 256:
        raise PlanError("os_identification.max_targets must be between 1 and 256")


def validate_generic_profile_content(content: dict[str, Any]) -> None:
    """Validate independent, versioned sections for the currently available engines."""
    if (not isinstance(content, dict) or not content or set(content) - {"tls", "ipsec", "ssh", "service_identification", "http_fingerprinting", "udp_discovery", "os_identification", "host_discovery"}
            or not set(content).intersection({"tls", "ipsec", "ssh"})):
        raise PlanError("generic profiles may contain tls, ipsec, ssh and service_identification sections")
    if "tls" in content:
        validate_profile_content(content["tls"])
    if "ipsec" in content:
        from orion_app.services.ipsec import validate_ipsec_profile
        validate_ipsec_profile(content["ipsec"])
    if "ssh" in content:
        from orion_app.services.ssh_audit import validate_ssh_profile
        validate_ssh_profile({"ssh": content["ssh"]})
    if "service_identification" in content:
        validate_service_identification_profile(content["service_identification"])
    if "http_fingerprinting" in content:
        try:
            validate_http_fingerprinting(content["http_fingerprinting"])
        except ValueError as error:
            raise PlanError(str(error)) from error
    if "udp_discovery" in content:
        try:
            validate_udp_discovery(content["udp_discovery"])
        except ValueError as error:
            raise PlanError(str(error)) from error
    if "os_identification" in content:
        validate_os_identification_profile(content["os_identification"])
    if "host_discovery" in content:
        validate_host_discovery_profile(content["host_discovery"])


def validate_policy_content(content: dict[str, Any]) -> None:
    for key in ("allowed_versions", "allowed_cipher_algorithms", "allowed_signature_hashes"):
        values = content.get(key)
        if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
            raise PlanError(f"{key} must be a non-empty list of strings")
    bits = content.get("minimum_rsa_bits")
    if not isinstance(bits, int) or isinstance(bits, bool) or bits < 1:
        raise PlanError("minimum_rsa_bits must be a positive integer")
    if set(content) - set(POLICY_KEYS):
        raise PlanError(f"unsupported policy fields: {sorted(set(content) - set(POLICY_KEYS))}")


def latest_published(db: DbSession, model, fk_column, parent_id):
    return db.execute(
        select(model).where(fk_column == parent_id, model.status == PUBLISHED).order_by(model.version.desc()).limit(1)
    ).scalar_one_or_none()


def _service_identification_snapshot(definition: ScanDefinition, profile_content: dict[str, Any]) -> dict[str, Any] | None:
    if not definition.service_identification_enabled:
        return None
    settings = profile_content.get("service_identification") or {}
    try:
        nse = validate_nmap_nse_profile(copy.deepcopy(settings.get("nse") or {"enabled": False}))
    except ValueError as error:
        raise PlanError(str(error)) from error
    return {
        "enabled": True,
        "strategy": settings.get("strategy", "fast"),
        "max_targets": settings.get("max_targets", 64),
        "max_services": settings.get("max_services", 200),
        "timeout_seconds": settings.get("timeout_seconds", 45),
        "max_parallelism": settings.get("max_parallelism", 5),
        "source": "nmap -sV; selected target scope only",
        "nse": nse,
    }


def _existing_os_observations(db: DbSession, targets: list[Target], limit: int) -> list[dict[str, Any]]:
    """Snapshot only bounded SNMP inventory fields already associated with selected targets."""
    ids = [target.id for target in targets]
    if not ids:
        return []
    names = {target.id: target.value for target in targets}
    devices = db.execute(select(NetworkDevice).where(NetworkDevice.target_id.in_(ids))
                         .order_by(NetworkDevice.target_id, NetworkDevice.id)).scalars().all()
    rows = []
    for device in devices:
        metadata = device.metadata_json or {}
        descr = metadata.get("sys_descr")
        object_id = metadata.get("sys_object_id")
        declared_type = device.device_type if device.provenance == "DECLARED" else None
        if not (descr or object_id or declared_type):
            continue
        rows.append({"target": names[device.target_id], "address": device.ip_address, "name": str(device.name or "")[:160],
                     "sys_descr": str(descr or "")[:256], "sys_object_id": str(object_id or "")[:128],
                     "device_type": str(declared_type or "")[:40], "provenance": device.provenance})
        if len(rows) >= limit:
            break
    return rows


def resolve_targets(db: DbSession, definition: ScanDefinition) -> list[Target]:
    direct = db.execute(
        select(Target).join(DefinitionTarget, DefinitionTarget.target_id == Target.id).where(
            DefinitionTarget.definition_id == definition.id
        )
    ).scalars().all()
    grouped = db.execute(
        select(Target)
        .join(TargetGroupMember, TargetGroupMember.target_id == Target.id)
        .join(DefinitionGroup, DefinitionGroup.group_id == TargetGroupMember.group_id)
        .where(DefinitionGroup.definition_id == definition.id)
    ).scalars().all()
    unique = {t.id: t for t in [*direct, *grouped]}  # same target via several paths: counted once
    return sorted(unique.values(), key=lambda t: (t.value, t.ports))


def exposure_snapshot(db: DbSession, targets: list[Target]) -> list[dict[str, Any]]:
    """Capture endpoint context at queue time; no address inference or live lookups are performed."""
    ids = [target.id for target in targets]
    if not ids:
        return []
    values = {target.id: target.value for target in targets}
    return [{"target_value": values[row.target_id], "protocol": row.protocol, "port": row.port, "sni": row.sni,
             "state": row.state if row.validated else "unknown",
             "proposed_state": row.state if not row.validated and row.state != "unknown" else None,
             "zone_context": row.zone_context, "evidence_method": row.evidence_method,
             "source": row.source, "justification": row.justification, "confidence": row.confidence,
             "validated": row.validated, "observed_at": row.observed_at.isoformat() if row.observed_at else None,
             "validated_at": row.validated_at.isoformat() if row.validated_at else None}
            for row in db.execute(select(EndpointExposure).where(EndpointExposure.target_id.in_(ids))
                                  .order_by(EndpointExposure.target_id, EndpointExposure.protocol, EndpointExposure.port, EndpointExposure.sni)).scalars()]


def _ssh_target_addresses(target: Target) -> list[str]:
    """Expand a selected SSH target without probing IPv4 network/broadcast addresses."""
    if target.kind != "cidr":
        return [target.value]
    return [str(address) for address in ipaddress.ip_network(target.value, strict=False).hosts()]


def build_snapshot(db: DbSession, definition: ScanDefinition, max_addresses: int) -> dict[str, Any]:
    profile_version = latest_published(db, ScanProfileVersion, ScanProfileVersion.profile_id, definition.profile_id)
    if profile_version is None:
        raise PlanError("the scan profile has no published version")
    profile_content = profile_version.content
    is_generic = db.get(ScanProfile, definition.profile_id).technology == "generic"
    selected = list(definition.enabled_controls or [])
    if not selected:
        selected = [definition.control_type]
    if set(selected) - {"tls", "ipsec", "ssh"} or not selected:
        raise PlanError("this profile contains controls that are not yet available")
    if is_generic:
        if set(selected) - set(profile_content):
            raise PlanError("the selected profile does not configure every enabled technology")
        tls_profile = profile_content.get("tls", {})
        ipsec_profile = profile_content.get("ipsec", {})
        ssh_profile = profile_content.get("ssh", {})
    else:
        if definition.enabled_controls:
            raise PlanError("multiple controls require a generic scan profile")
        tls_profile = profile_content if definition.control_type == "tls" else {}
        ipsec_profile = profile_content if definition.control_type == "ipsec" else {}
        ssh_profile = {}
    scan_cfg = copy.deepcopy(tls_profile.get("scan", {}))
    quic_profile = scan_cfg.pop("quic", {})
    from orion_app.services.quic_scan import effective_config
    quic_config = effective_config(quic_profile, definition.quic_enabled) if "tls" in selected else None
    default_ports = scan_cfg.get("ports", "fast")
    service_identification = _service_identification_snapshot(definition, profile_content)
    if ((service_identification or {}).get("nse", {}).get("enabled") and "tls" not in selected):
        raise PlanError("Nmap NSE currently requires a TLS-enabled scan to reuse its verified TCP port observations")
    try:
        http_fingerprinting = validate_http_fingerprinting(
            copy.deepcopy(profile_content.get("http_fingerprinting") or {"enabled": False}))
    except ValueError as error:
        raise PlanError(str(error)) from error
    if http_fingerprinting["enabled"] and "tls" not in selected:
        raise PlanError("HTTP fingerprinting requires a TLS-enabled scan to reuse its verified TCP open-port observations")
    if http_fingerprinting["enabled"] and service_identification is None:
        service_settings = profile_content.get("service_identification") or {}
        validate_service_identification_profile(service_settings)
        service_identification = {
            "enabled": True, "strategy": service_settings.get("strategy", "fast"),
            "max_targets": service_settings.get("max_targets", 64), "max_services": service_settings.get("max_services", 200),
            "timeout_seconds": service_settings.get("timeout_seconds", 45), "max_parallelism": service_settings.get("max_parallelism", 5),
            "source": "nmap -sV; selected target scope only",
        }
    elif http_fingerprinting["enabled"]:
        service_identification["max_targets"] = max(service_identification["max_targets"], http_fingerprinting["max_targets"])
        service_identification["max_services"] = max(service_identification["max_services"], http_fingerprinting["max_endpoints"])
    try:
        udp_discovery = validate_udp_discovery(copy.deepcopy(profile_content.get("udp_discovery") or {"enabled": False, "ports": []}))
    except ValueError as error:
        raise PlanError(str(error)) from error
    os_identification = copy.deepcopy(profile_content.get("os_identification") or {"enabled": False})
    validate_os_identification_profile(os_identification)
    os_identification.setdefault("max_targets", 128)
    host_discovery = copy.deepcopy(profile_content.get("host_discovery") or {"enabled": False})
    validate_host_discovery_profile(host_discovery)
    if host_discovery.get("enabled"):
        host_discovery.setdefault("max_targets", 64)
        host_discovery.setdefault("timeout_seconds", 2)
        host_discovery.setdefault("max_parallelism", 4)
        host_discovery.setdefault("max_duration_seconds", 30)

    targets = resolve_targets(db, definition)
    if not targets:
        raise PlanError("the scan definition has no target")
    # exclusions: the administrator's global list, the definition's own list and the profile's `scan.exclude`
    sources: dict[str, str] = {}
    try:
        glob = db.get(SystemSetting, "scan_exclusions")
        for scope, raw in (("global", (glob.value if glob else {}).get("entries", [])), ("definition", definition.exclusions or []), ("profile", scan_cfg.get("exclude") or [])):
            for entry in parse_exclusions(raw):
                sources.setdefault(entry, scope)
    except ConfigError as error:
        raise PlanError(f"invalid exclusion: {error}") from error
    exclusions = Exclusions(tuple(sources))
    removed: list[str] = []
    partial: list[str] = []
    if exclusions:
        by_value = {t.value: t for t in targets}
        kept, removed, partial = exclusions.filter_targets(list(by_value))
        targets = [t for t in targets if t.value in set(kept)]
        if not targets:
            raise PlanError("every target is excluded: nothing to scan")
        scan_cfg["exclude"] = list(sources)
    total = sum(address_count(t.value, t.kind) for t in targets)
    if total > max_addresses:
        raise PlanError(f"too many addresses ({total} > {max_addresses})")
    if os_identification.get("enabled") and total > os_identification["max_targets"]:
        raise PlanError(f"OS identification is limited to {os_identification['max_targets']} addresses per run")
    os_identification["existing_observations"] = (
        _existing_os_observations(db, targets, os_identification["max_targets"])
        if os_identification.get("enabled") else [])
    if host_discovery.get("enabled") and total > host_discovery["max_targets"]:
        raise PlanError(f"host discovery is limited to {host_discovery['max_targets']} addresses per run")
    by_ports: dict[str, list[str]] = {}
    for target in targets:
        by_ports.setdefault(target.ports or str(default_ports), []).append(target.value)
    passes = [{"ports": ports, "targets": sorted(set(values))} for ports, values in sorted(by_ports.items())]
    zone_rows = db.execute(select(NetworkZoneTarget.target_id, NetworkZone.name)
                           .join(NetworkZone, NetworkZone.id == NetworkZoneTarget.zone_id)
                           .where(NetworkZoneTarget.target_id.in_([target.id for target in targets]))).all()
    zones_by_target: dict[str, list[str]] = {}
    for target in targets:
        zones_by_target[target.value] = sorted({name for target_id, name in zone_rows if target_id == target.id})
    exposures_snapshot = exposure_snapshot(db, targets)

    policy_ids = db.execute(
        select(DefinitionPolicy.policy_id).where(DefinitionPolicy.definition_id == definition.id)
    ).scalars().all()
    policies = []
    for policy_id in policy_ids:
        version = latest_published(db, PolicyVersion, PolicyVersion.policy_id, policy_id)
        if version is None:
            raise PlanError("a selected policy has no published version")
        from orion_app.models import Policy

        name = db.get(Policy, policy_id).name
        policies.append({"policy_id": str(policy_id), "version_id": str(version.id), "name": name,
                         "version": version.version, "content": version.content})
    if not policies:
        raise PlanError("at least one policy is required")
    from orion_app.models import Policy
    technologies = {db.get(Policy, p["policy_id"]).technology for p in policies}
    missing = set(selected) - technologies
    if missing:
        raise PlanError(f"a published encryption policy is required for each enabled technology: {sorted(missing)}")
    policy_bundles = {technology: [p for p in policies if db.get(Policy, p["policy_id"]).technology == technology]
                      for technology in ("tls", "ipsec", "ssh")}
    policies.sort(key=lambda p: p["name"])
    template = db.get(ReportTemplate, definition.report_template_id) if definition.report_template_id else None
    formats = [f for f in (template.export_formats if template else DEFAULT_FORMATS) if f in ALLOWED_EXPORT_FORMATS]

    if selected == ["ipsec"]:
        ike = copy.deepcopy(ipsec_profile["ike"])
        probe_targets = []
        for target in targets:
            if target.kind == "cidr":
                probe_targets.extend(str(address) for address in ipaddress.ip_network(target.value, strict=False))
            else:
                probe_targets.append(target.value)
        if exclusions:
            probe_targets, _, _ = exclusions.filter_targets(probe_targets)
        if not probe_targets:
            raise PlanError("every target address is excluded: nothing to probe")
        # Legacy IPsec-only snapshots keep the historical shape below.
        return {
            "control_type": "ipsec", "definition": {"id": str(definition.id), "name": definition.name},
            "profile": {"id": str(definition.profile_id), "version_id": str(profile_version.id), "version": profile_version.version},
            "ike": ike, "scan": scan_cfg, "service_identification": service_identification,
            "http_fingerprinting": http_fingerprinting, "udp_discovery": udp_discovery,
            "target_zones": zones_by_target,
            "os_identification": os_identification,
            "host_discovery": host_discovery,
            "exposure_snapshot": exposures_snapshot,
            "quic": None,
            "passes": [{"targets": sorted(set(probe_targets)), "ports": str(default_ports)}], "policies": policy_bundles["ipsec"],
            "policy_mode": definition.policy_mode, "export_formats": [f for f in formats if f in {"html", "md", "csv"}], "branding": (template.branding if template else None) or {},
            "limitations": ["Unauthenticated IKE exchange only", "ESP/Child SA, authentication, PFS and tunnel operation are not evaluated"],
        }

    mail_security = copy.deepcopy(definition.mail_security or {"enabled": False, "checks": {}, "dkim_selectors": []})
    mail_security["enabled"] = bool(mail_security.get("enabled"))
    if mail_security["enabled"]:
        mail_security["checks"] = {key: bool((mail_security.get("checks") or {}).get(key))
                                    for key in ("spf", "dmarc", "dkim", "mta_sts", "tls_rpt", "dane")}
        if not any(mail_security["checks"].values()):
            raise PlanError("enable at least one mail security check")
        mail_domains = sorted({target.value.rstrip(".").lower() for target in targets if target.kind == "fqdn"})
        if exclusions:
            mail_domains, _, _ = exclusions.filter_targets(mail_domains)
        if not mail_domains:
            raise PlanError("mail security checks require at least one explicitly selected FQDN target; IP/CIDR targets are not inferred as mail domains")
        if len(mail_domains) > 25:
            raise PlanError("mail security checks are limited to 25 explicitly selected FQDNs per scan")
        mail_security["domains"] = mail_domains
        mail_security["dkim_selectors"] = list(dict.fromkeys(mail_security.get("dkim_selectors") or []))[:20]
    else:
        mail_security = {"enabled": False, "checks": {}, "dkim_selectors": []}

    try:
        checks, trust_stores = resolve_for_snapshot(db, tls_profile.get("checks", {})) if "tls" in selected else ({}, [])
    except TrustStoreError as error:
        raise PlanError(str(error)) from error
    return {
        "control_type": "multi" if len(selected) > 1 else selected[0],
        "definition": {"id": str(definition.id), "name": definition.name},
        "profile": {"id": str(definition.profile_id), "version_id": str(profile_version.id), "version": profile_version.version},
        "scan": scan_cfg,
        "exclusions": {"entries": [{"value": v, "scope": s} for v, s in sources.items()], "removed_targets": sorted(set(removed)), "partial_targets": sorted(set(partial))},
        "checks": checks,
        "mail_security": mail_security,
        "service_identification": service_identification,
        "http_fingerprinting": http_fingerprinting,
        "udp_discovery": udp_discovery,
        "target_zones": zones_by_target,
        "os_identification": os_identification,
        "host_discovery": host_discovery,
        "quic": quic_config,
        "enabled_controls": selected,
        "ipsec": ({"ike": copy.deepcopy(ipsec_profile["ike"]), "policies": policy_bundles["ipsec"],
                    "targets": sorted({str(address) for target in targets
                                        for address in (ipaddress.ip_network(target.value, strict=False)
                                                        if target.kind == "cidr" else [target.value])
                                        if exclusions.classify_target(str(address)) != "excluded"})}
                   if "ipsec" in selected else None),
        "ssh": ({"settings": copy.deepcopy(ssh_profile), "policies": policy_bundles["ssh"],
                 "targets": sorted({str(address) for target in targets
                                     for address in _ssh_target_addresses(target)
                                     if exclusions.classify_target(str(address)) != "excluded"})}
                if "ssh" in selected else None),
        "trust_stores": trust_stores,
        "exposure_snapshot": exposures_snapshot,
        "passes": passes,
        "policy_mode": definition.policy_mode,
        "policies": policy_bundles["tls"],
        "tls_policies": policy_bundles["tls"],
        "export_formats": formats,
        "branding": (template.branding if template else None) or {},
    }


def validate_remote_probe_selection(db: DbSession, definition: ScanDefinition, snapshot: dict[str, Any],
                                    probe_ids: list[str]) -> None:
    """Fail closed unless every selected active probe can observe assigned targets and controls."""
    try:
        ids = [uuid.UUID(value) for value in probe_ids]
    except (ValueError, TypeError, AttributeError):
        raise PlanError("remote probe identifiers are invalid") from None
    if not ids or len(ids) > 8 or len(set(ids)) != len(ids):
        raise PlanError("select between one and eight distinct remote probes")
    probes = db.execute(select(RemoteProbe).where(RemoteProbe.id.in_(ids))).scalars().all()
    if len(probes) != len(ids) or any(probe.status != "active" for probe in probes):
        raise PlanError("every selected probe must be active")
    controls = snapshot.get("enabled_controls") or [snapshot.get("control_type", "tls")]
    targets = resolve_targets(db, definition)
    target_ids = {target.id for target in targets}
    assignments = set(db.execute(select(NetworkZoneTarget.zone_id, NetworkZoneTarget.target_id)
                                 .where(NetworkZoneTarget.target_id.in_(target_ids))).all())
    probe_zones = set()
    for probe in probes:
        if not set(controls).issubset(set(probe.capabilities or [])):
            raise PlanError("a selected probe does not support every enabled scan control")
        if not any((probe.network_zone_id, target_id) in assignments for target_id in target_ids):
            raise PlanError("a selected probe zone has no explicitly assigned scan targets")
        probe_zones.add(probe.network_zone_id)
    used_values = {value for scan_pass in snapshot.get("passes", []) for value in scan_pass.get("targets", [])}
    by_value = {target.value: target for target in targets}
    if any(value not in by_value or by_value[value].kind == "cidr" for value in used_values):
        raise PlanError("remote probe runs currently require explicitly assigned IP or FQDN targets")
    used_target_ids = {by_value[value].id for value in used_values}
    assigned_values = {target_id for zone_id, target_id in assignments if zone_id in probe_zones}
    if not used_target_ids.issubset(assigned_values):
        raise PlanError("selected probe zones must collectively cover every included scan target")
    if "tls" in controls:
        for scan_pass in snapshot.get("passes", []):
            spec = str(scan_pass.get("ports") or "")
            if spec in {"", "fast", "all"}:
                raise PlanError("remote probes require explicit target ports; fast/all discovery is unsupported")
            count = 0
            for part in spec.split(","):
                low_high = part.split("-", 1)
                if any(not number.isdecimal() for number in low_high):
                    raise PlanError("remote target port range is invalid")
                low, high = int(low_high[0]), int(low_high[-1])
                if not 1 <= low <= high <= 65535:
                    raise PlanError("remote target port range is invalid")
                count += high - low + 1
            if count > 64 or count * len(scan_pass.get("targets", [])) > 32:
                raise PlanError("remote probe tasks are limited to 32 target/port checks")
    if "ssh" in controls:
        ssh_ports = ((snapshot.get("ssh") or {}).get("settings") or {}).get("ports", [22])
        if not isinstance(ssh_ports, list) or not ssh_ports or len(ssh_ports) > 32:
            raise PlanError("remote SSH requires a valid explicit port list")
        if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ssh_ports):
            raise PlanError("remote SSH requires a valid explicit port list")
        if any(len(scan_pass.get("targets", [])) * len(ssh_ports) > 32 for scan_pass in snapshot.get("passes", [])):
            raise PlanError("remote probe tasks are limited to 32 target/port checks")
    if "ipsec" in controls and any(len(scan_pass.get("targets", [])) * 2 > 128 for scan_pass in snapshot.get("passes", [])):
        raise PlanError("remote IPsec tasks are limited to 128 target/port checks")


def fingerprint(snapshot: dict[str, Any]) -> str:
    """Hash of everything that influences observations (not the output formats nor worker count)."""
    scan = {k: v for k, v in snapshot.get("scan", {}).items() if k != "workers"}
    material = {
        "control_type": snapshot.get("control_type", "tls"),
        "enabled_controls": snapshot.get("enabled_controls", [snapshot.get("control_type", "tls")]),
        "passes": snapshot["passes"],
        "scan": scan,
        "checks": snapshot.get("checks", {}),
        "policies": [(p["name"], p["version_id"]) for p in
                     [*snapshot.get("policies", []), *((snapshot.get("ipsec") or {}).get("policies", [])), *((snapshot.get("ssh") or {}).get("policies", []))]],
        "mode": snapshot["policy_mode"],
        "ike": snapshot.get("ike", (snapshot.get("ipsec") or {}).get("ike")),
        "ipsec": snapshot.get("ipsec"),
        "ssh": snapshot.get("ssh"),
        "exposure_snapshot": snapshot.get("exposure_snapshot", []),
        "remote_probe_ids": sorted(snapshot.get("remote_probe_ids", [])),
    }
    mail_security = snapshot.get("mail_security") or {}
    if mail_security.get("enabled"):
        material["mail_security"] = mail_security
    if (snapshot.get("service_identification") or {}).get("enabled"):
        material["service_identification"] = snapshot["service_identification"]
    if (snapshot.get("http_fingerprinting") or {}).get("enabled"):
        material["http_fingerprinting"] = snapshot["http_fingerprinting"]
    if (snapshot.get("udp_discovery") or {}).get("enabled"):
        material["udp_discovery"] = snapshot["udp_discovery"]
        material["target_zones"] = snapshot.get("target_zones", {})
    if (snapshot.get("os_identification") or {}).get("enabled"):
        material["os_identification"] = snapshot["os_identification"]
    if (snapshot.get("host_discovery") or {}).get("enabled"):
        material["host_discovery"] = snapshot["host_discovery"]
    if snapshot.get("quic"):
        material["quic"] = snapshot["quic"]
    return hashlib.sha256(json.dumps(material, sort_keys=True, default=str).encode()).hexdigest()


def job_from_snapshot(snapshot: dict[str, Any], run_id: str, export_dir: str, log_file: str | None, max_workers: int):
    """Build the engine ScanJob. Returns (job, passes) where passes = [(targets, ports)]."""
    passes = [(",".join(p["targets"]), str(p["ports"])) for p in snapshot["passes"]]
    all_targets = [t for p in snapshot["passes"] for t in p["targets"]]
    scan_cfg = dict(snapshot["scan"])
    scan_cfg["workers"] = min(int(scan_cfg.get("workers", 4)), max_workers)
    try:
        job = build_job_from_sections(
            scan_cfg,
            {"directory": export_dir, "formats": snapshot["export_formats"], "filename_template": "{timestamp}_{report_name}"},
            {"level": "info", "file": log_file},
            all_targets,
            {"name": _safe_name(snapshot["definition"]["name"]), "frequency": "webui"},
            snapshot["checks"],
        )
    except ConfigError as error:
        raise PlanError(str(error)) from error
    job.policies = tuple(
        EncryptionPolicy(
            name=p["name"], version=str(p["version"]), description="", path="",
            allowed_versions=tuple(p["content"]["allowed_versions"]),
            allowed_cipher_algorithms=tuple(p["content"]["allowed_cipher_algorithms"]),
            allowed_signature_hashes=tuple(p["content"]["allowed_signature_hashes"]),
            minimum_rsa_bits=int(p["content"]["minimum_rsa_bits"]),
        )
        for p in snapshot.get("tls_policies", snapshot["policies"])
    )
    job.policy_mode = snapshot["policy_mode"]
    job.scan_run_id = run_id
    return job, passes


def _safe_name(name: str) -> str:
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")  # the engine only accepts [A-Za-z0-9_-]
    cleaned = "".join(c if c.isalnum() or c in "-_" else "_" for c in ascii_name)[:60].strip("_-")
    return cleaned or "scan"
