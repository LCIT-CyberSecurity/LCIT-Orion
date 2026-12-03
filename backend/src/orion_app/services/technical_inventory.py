"""Read-only, bounded adapter over Orion's existing asset and scan records."""
from __future__ import annotations

import uuid
from datetime import datetime
from types import SimpleNamespace
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as DbSession

from orion_app.api.common import classification_of
from orion_app.models import (
    InformationSystem, NetworkDevice, NetworkZone, NetworkZoneSystem, NetworkZoneTarget,
    ResourceSI, ResourceTag, ScanRun, Tag, Target, TargetDnsObservation, TargetGroup,
    TargetGroupMember,
)

MAX_SOURCE_RUNS = 25
MAX_SOURCE_OBSERVATIONS = 10_000
MAX_OBSERVATIONS_PER_ASSET = 50
MAX_OBSERVATIONS_PER_RESPONSE = 1000
MAX_CATALOG_ASSETS = 10_000
SAFE_PROTOCOLS = frozenset({"tcp", "udp", "icmp", "arp", "nd", "dns"})
OBSERVATION_VALUES = (
    "port_state", "service", "product", "version", "os", "os_guess", "technology",
    "server", "vendor", "model", "device_type", "script_id",
)
CONFLICT_PROPERTIES = ("service", "product", "version", "os", "technology", "vendor", "model")
MAX_CONFLICT_VALUES = 10


def _safe(value: Any, limit: int = 160) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join("".join(ch if ch >= " " and ch != "\x7f" else " " for ch in value).split())[:limit]


def _aliases(db: DbSession, targets: list[Target]) -> dict[uuid.UUID, list[str]]:
    result = {target.id: {target.value} for target in targets}
    if not result:
        return {}
    dns_rows = db.execute(select(TargetDnsObservation).where(TargetDnsObservation.target_id.in_(result))).scalars()
    for row in dns_rows:
        for item in row.ips or []:
            if isinstance(item, dict) and isinstance(item.get("ip"), str):
                result[row.target_id].add(_safe(item["ip"], 64))
        for item in row.cnames or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                result[row.target_id].add(_safe(item["name"], 255).lower().rstrip("."))
    return {key: sorted(value for value in aliases if value) for key, aliases in result.items()}


def _relations(db: DbSession, target_ids: list[uuid.UUID]) -> tuple[dict, dict, dict]:
    zones: dict[uuid.UUID, list[dict[str, str]]] = {item: [] for item in target_ids}
    groups: dict[uuid.UUID, list[dict[str, str]]] = {item: [] for item in target_ids}
    zone_systems: dict[str, set[str]] = {}
    if target_ids:
        for target_id, zone_id, name in db.execute(
            select(NetworkZoneTarget.target_id, NetworkZone.id, NetworkZone.name)
            .join(NetworkZone, NetworkZone.id == NetworkZoneTarget.zone_id)
            .where(NetworkZoneTarget.target_id.in_(target_ids)).order_by(NetworkZone.name, NetworkZone.id)
        ):
            zones[target_id].append({"id": str(zone_id), "name": name})
        for target_id, group_id, name in db.execute(
            select(TargetGroupMember.target_id, TargetGroup.id, TargetGroup.name)
            .join(TargetGroup, TargetGroup.id == TargetGroupMember.group_id)
            .where(TargetGroupMember.target_id.in_(target_ids)).order_by(TargetGroup.name, TargetGroup.id)
        ):
            groups[target_id].append({"id": str(group_id), "name": name})
        zone_ids = {uuid.UUID(zone["id"]) for rows in zones.values() for zone in rows}
        if zone_ids:
            for zone_id, si_id in db.execute(select(NetworkZoneSystem.zone_id, NetworkZoneSystem.si_id)
                                               .where(NetworkZoneSystem.zone_id.in_(zone_ids))):
                zone_systems.setdefault(str(zone_id), set()).add(str(si_id))
    return zones, groups, zone_systems


def _query(kind: str, q: str, tag: str | None, si: uuid.UUID | None,
           group_id: uuid.UUID | None, zone_id: uuid.UUID | None,
           target_id: uuid.UUID | None = None):
    if kind == "target":
        stmt = select(Target)
        if target_id:
            stmt = stmt.where(Target.id == target_id)
        if q:
            needle = f"%{q.replace('%', '').replace('_', '')}%"
            stmt = stmt.where(or_(Target.name.ilike(needle), Target.value.ilike(needle)))
        if tag:
            stmt = stmt.where(Target.id.in_(select(ResourceTag.resource_id).join(Tag, Tag.id == ResourceTag.tag_id)
                                            .where(ResourceTag.resource_type == "target", Tag.name == tag)))
        if si:
            si_ids = select(InformationSystem.id).where(or_(InformationSystem.id == si, InformationSystem.parent_id == si))
            target_si = select(ResourceSI.resource_id).where(ResourceSI.resource_type == "target", ResourceSI.si_id.in_(si_ids))
            zone_ids = select(NetworkZoneSystem.zone_id).where(NetworkZoneSystem.si_id.in_(si_ids))
            target_zone_si = select(NetworkZoneTarget.target_id).where(NetworkZoneTarget.zone_id.in_(zone_ids))
            stmt = stmt.where(or_(Target.id.in_(target_si), Target.id.in_(target_zone_si)))
        if group_id:
            stmt = stmt.where(Target.id.in_(select(TargetGroupMember.target_id).where(TargetGroupMember.group_id == group_id)))
        if zone_id:
            stmt = stmt.where(Target.id.in_(select(NetworkZoneTarget.target_id).where(NetworkZoneTarget.zone_id == zone_id)))
        return stmt.order_by(func.lower(func.coalesce(func.nullif(Target.name, ""), Target.value)), Target.id)

    stmt = select(NetworkDevice)
    if target_id:
        stmt = stmt.where(NetworkDevice.target_id == target_id)
    if q:
        needle = f"%{q.replace('%', '').replace('_', '')}%"
        stmt = stmt.where(or_(NetworkDevice.name.ilike(needle), NetworkDevice.ip_address.ilike(needle)))
    if zone_id:
        zone_targets = select(NetworkZoneTarget.target_id).where(NetworkZoneTarget.zone_id == zone_id)
        stmt = stmt.where(or_(NetworkDevice.zone_id == zone_id, NetworkDevice.target_id.in_(zone_targets)))
    if tag or si or group_id:
        linked = select(Target.id)
        if tag:
            linked = linked.join(ResourceTag, (ResourceTag.resource_id == Target.id) & (ResourceTag.resource_type == "target"))
            linked = linked.join(Tag, Tag.id == ResourceTag.tag_id).where(Tag.name == tag)
        if si:
            si_ids = select(InformationSystem.id).where(or_(InformationSystem.id == si, InformationSystem.parent_id == si))
            target_si = select(ResourceSI.resource_id).where(ResourceSI.resource_type == "target", ResourceSI.si_id.in_(si_ids))
            zone_ids = select(NetworkZoneSystem.zone_id).where(NetworkZoneSystem.si_id.in_(si_ids))
            target_zone_si = select(NetworkZoneTarget.target_id).where(NetworkZoneTarget.zone_id.in_(zone_ids))
            linked = linked.where(or_(Target.id.in_(target_si), Target.id.in_(target_zone_si)))
            stmt = stmt.where(or_(NetworkDevice.zone_id.in_(zone_ids), NetworkDevice.target_id.in_(linked)))
        if group_id:
            linked = linked.join(TargetGroupMember, TargetGroupMember.target_id == Target.id)
            linked = linked.where(TargetGroupMember.group_id == group_id)
        if not si:
            stmt = stmt.where(NetworkDevice.target_id.in_(linked))
    return stmt.order_by(func.lower(NetworkDevice.name), NetworkDevice.id)


def _observation(row: Any, run: Any, target: Target, aliases: set[str], probe_ids: set[str], origin: str) -> dict[str, Any] | None:
    if not isinstance(row, dict):
        return None
    protocol_family = str(row.get("protocol_family") or row.get("protocol") or "").lower()
    protocol = str(row.get("transport") or row.get("protocol") or "").lower()
    if protocol_family in {"tls", "ssh", "ipsec", "ike", "quic"} or protocol not in SAFE_PROTOCOLS or row.get("control"):
        return None
    target_name = target.value.lower().rstrip(".")
    explicit = _safe(row.get("target"), 255).lower().rstrip(".")
    scope = row.get("scope_targets") if isinstance(row.get("scope_targets"), list) else []
    names = {_safe(item, 255).lower().rstrip(".") for item in scope if isinstance(item, str)}
    if explicit != target_name and target_name not in names and explicit not in aliases:
        return None
    values = {key: _safe(row.get(key)) for key in OBSERVATION_VALUES if _safe(row.get(key))}
    observed_at = row.get("observed_at") or run.finished_at or run.started_at or run.queued_at
    if isinstance(observed_at, str):
        try:
            observed_at = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        except ValueError:
            observed_at = None
    try:
        port = int(row["port"]) if row.get("port") is not None else None
        if port is not None and not 1 <= port <= 65535:
            port = None
    except (ValueError, TypeError):
        port = None
    try:
        confidence = float(row["confidence"]) if row.get("confidence") is not None else None
        if confidence is not None and not 0 <= confidence <= 1:
            confidence = None
    except (ValueError, TypeError):
        confidence = None
    if explicit == target_name:
        identity_link = "declared_value"
    elif target_name in names:
        identity_link = "declared_scope_alias"
    else:
        identity_link = "recorded_dns_alias"
    return {
        "run_id": str(run.id) if getattr(run, "id", None) is not None else None,
        "protocol": protocol, "port": port, "value": values,
        "method": _safe(row.get("method"), 120) or "Orion recorded observation",
        "evidence": [f"{key}={value}" for key, value in list(values.items())[:5]],
        "source": _safe(row.get("source"), 120) or "Orion scan",
        "origin": origin, "probe_ids": sorted(probe_ids),
        "observed_at": observed_at, "confidence": confidence,
        "scope": target.value, "identity_link": identity_link,
        "status": _safe(row.get("status"), 32) or "unknown",
        "coverage": _safe(row.get("coverage") or row.get("limitation"), 240),
    }


def list_assets(db: DbSession, *, kind: str, q: str, tag: str | None, si: uuid.UUID | None,
                group_id: uuid.UUID | None, zone_id: uuid.UUID | None, probe_id: uuid.UUID | None,
                limit: int, offset: int, target_id: uuid.UUID | None = None) -> dict[str, Any]:
    kinds = ("target", "device") if kind == "all" else (kind,)
    cap = offset + limit
    queries = {item: _query(item, q, tag, si, group_id, zone_id, target_id) for item in kinds}
    totals = {item: db.scalar(select(func.count()).select_from(query.order_by(None).subquery())) or 0
              for item, query in queries.items()}
    targets = db.execute(queries["target"].limit(cap)).scalars().all() if "target" in queries else []
    devices = db.execute(queries["device"].limit(cap)).scalars().all() if "device" in queries else []
    target_ids = [item.id for item in targets]
    classes = classification_of(db, "target", target_ids)
    target_zones, target_groups, zone_systems = _relations(db, target_ids)
    aliases = _aliases(db, targets)
    assets: list[dict[str, Any]] = []
    target_by_id = {str(item.id): item for item in targets}
    for target in targets:
        zone_list = target_zones[target.id]
        si_ids = set(classes[target.id]["si"])
        si_ids.update(si_id for zone in zone_list for si_id in zone_systems.get(zone["id"], set()))
        asset = {"id": str(target.id), "kind": "target", "name": target.name or target.value,
                 "aliases": aliases[target.id], "properties": {"target_kind": target.kind, "ports": target.ports},
                 "tags": classes[target.id]["tags"], "si_ids": sorted(si_ids),
                 "groups": target_groups[target.id], "zones": zone_list, "observations": []}
        assets.append(asset)

    linked_ids = {item.target_id for item in devices if item.target_id}
    linked_rows = db.execute(select(Target).where(Target.id.in_(linked_ids))).scalars().all() if linked_ids else []
    linked = {str(item.id): item for item in linked_rows}
    linked_classes = classification_of(db, "target", [item.id for item in linked.values()])
    linked_zones, linked_groups, linked_zone_systems = _relations(db, [item.id for item in linked.values()])
    target_by_id.update(linked)
    for target_id, values in _aliases(db, list(linked.values())).items():
        aliases.setdefault(target_id, values)
    zone_ids = {item.zone_id for item in devices if item.zone_id}
    zone_rows = db.execute(select(NetworkZone).where(NetworkZone.id.in_(zone_ids))).scalars() if zone_ids else []
    zones_by_id = {str(item.id): item for item in zone_rows}
    for device in devices:
        target = linked.get(str(device.target_id)) if device.target_id else None
        zone = zones_by_id.get(str(device.zone_id)) if device.zone_id else None
        properties = device.metadata_json if isinstance(device.metadata_json, dict) else {}
        property_keys = ("manufacturer", "model", "operating_system", "technology")
        safe_properties = {key: _safe(properties.get(key)) for key in property_keys if _safe(properties.get(key))}
        system_ids = set(linked_classes[target.id]["si"] if target else [])
        zone_rows = ([{"id": str(zone.id), "name": zone.name}] if zone else (linked_zones[target.id] if target else []))
        if zone:
            system_ids.update(linked_zone_systems.get(str(zone.id), set()))
        else:
            system_ids.update(si_id for zone_row in zone_rows for si_id in linked_zone_systems.get(zone_row["id"], set()))
        device_groups = linked_groups[target.id] if target else []
        asset = {"id": str(device.id), "kind": "device", "name": device.name,
                 "aliases": [device.ip_address] if device.ip_address else [],
                 "properties": {"device_type": device.device_type, **safe_properties},
                 "tags": linked_classes[target.id]["tags"] if target else [], "si_ids": sorted(system_ids),
                 "groups": device_groups, "zones": zone_rows, "observations": []}
        if not probe_id:
            asset["observations"].append({
                "protocol": "asset", "port": None,
                "value": {"device_type": _safe(device.device_type, 80), **safe_properties},
                "method": "Existing NetworkDevice record", "evidence": [f"provenance={device.provenance}"],
                "source": "Existing NetworkDevice inventory", "origin": "central", "probe_ids": [],
                "zone_ids": [zone_row["id"] for zone_row in zone_rows], "observed_at": device.observed_at,
                "confidence": device.confidence, "scope": device.ip_address or str(device.id),
                "identity_link": "explicit_target_relation" if target else "network_device_record",
                "identity_ambiguous": False,
                "status": (
                    "observed" if device.provenance == "OBSERVED"
                    else "inconclusive" if device.provenance == "INFERRED"
                    else "declared"
                ),
                "coverage": "Device metadata is user-declared or existing inventory evidence; no network probe was added.",
            })
        assets.append(asset)
    assets.sort(key=lambda item: (item["name"].casefold(), item["kind"], item["id"]))
    selected = assets[offset:offset + limit]

    # Evidence is attached only by the explicit target value, an existing DNS alias/scope name,
    # or the explicit NetworkDevice.target_id relation. IP equality alone never merges identities.
    selected_target_assets: dict[str, list[dict[str, Any]]] = {}
    for asset in selected:
        if asset["kind"] == "target":
            selected_target_assets.setdefault(asset["id"], []).append(asset)
        else:
            device = next((item for item in devices if str(item.id) == asset["id"]), None)
            if device and device.target_id and str(device.target_id) in linked:
                selected_target_assets.setdefault(str(device.target_id), []).append(asset)
    alias_to_targets: dict[str, set[str]] = {}
    for target in [*targets, *linked.values()]:
        for alias in aliases[target.id]:
            alias_to_targets.setdefault(alias.lower().rstrip("."), set()).add(str(target.id))
    observations_added = 0
    observations_scanned = 0
    truncated_observations = False
    if selected_target_assets:
        source_runs = db.execute(select(ScanRun.id, ScanRun.config_snapshot, ScanRun.service_observations,
                                       ScanRun.finished_at, ScanRun.started_at, ScanRun.queued_at)
                                 .where(ScanRun.service_observations.is_not(None))
                                 .order_by(ScanRun.finished_at.desc().nullslast(), ScanRun.queued_at.desc(), ScanRun.id)
                                 .limit(MAX_SOURCE_RUNS)).all()
        seen: dict[str, set[tuple[Any, ...]]] = {asset["id"]: set() for asset in selected}
        for run_id, config_snapshot, service_observations, finished_at, started_at, queued_at in source_runs:
            run = SimpleNamespace(id=run_id, finished_at=finished_at, started_at=started_at, queued_at=queued_at)
            configured_probe_ids = {str(value) for value in ((config_snapshot or {}).get("remote_probe_ids") or [])}
            for row in service_observations if isinstance(service_observations, list) else []:
                observations_scanned += 1
                if observations_scanned > MAX_SOURCE_OBSERVATIONS:
                    truncated_observations = True
                    break
                if not isinstance(row, dict):
                    continue
                row_probe_id = str(row.get("probe_id") or "")
                probe_ids = {row_probe_id} if row_probe_id and row_probe_id in configured_probe_ids else set()
                if probe_id and str(probe_id) not in probe_ids:
                    continue
                explicit = _safe(row.get("target"), 255).lower().rstrip(".")
                scope = (
                    {_safe(value, 255).lower().rstrip(".") for value in row.get("scope_targets", []) if isinstance(value, str)}
                    if isinstance(row.get("scope_targets"), list) else set()
                )
                possible = {target_id for name in scope | {explicit} for target_id in alias_to_targets.get(name, set())}
                for target_id in possible:
                    target = target_by_id.get(target_id) or linked.get(target_id)
                    if not target:
                        continue
                    for asset in selected_target_assets.get(target_id, []):
                        origin = "probe" if probe_ids else "unknown" if configured_probe_ids or row_probe_id else "central"
                        target_aliases = {value.lower().rstrip(".") for value in aliases.get(target.id, [])}
                        item = _observation(row, run, target, target_aliases, probe_ids, origin)
                        if item is None:
                            continue
                        signature = (str(run.id), explicit, item["protocol"], item["port"], item["status"],
                                     item["method"], tuple(sorted(item["value"].items())))
                        if signature in seen[asset["id"]]:
                            continue
                        if len(asset["observations"]) >= MAX_OBSERVATIONS_PER_ASSET or observations_added >= MAX_OBSERVATIONS_PER_RESPONSE:
                            truncated_observations = True
                            continue
                        item["identity_ambiguous"] = (
                            item["identity_link"] != "declared_value"
                            or len(alias_to_targets.get(explicit, set())) > 1
                        )
                        item["zone_ids"] = sorted({zone["id"] for zone in asset["zones"]})
                        asset["observations"].append(item)
                        seen[asset["id"]].add(signature)
                        observations_added += 1
            if observations_scanned > MAX_SOURCE_OBSERVATIONS:
                break
    return {"items": selected, "pagination": {"total": sum(totals.values()), "limit": limit, "offset": offset,
            "observations_truncated": truncated_observations}}


def list_services(db: DbSession, *, q: str, protocol: str | None, port: int | None,
                  target_id: uuid.UUID | None, os_query: str, technology_query: str,
                  status: str | None, si_id: uuid.UUID | None, zone_id: uuid.UUID | None,
                  limit: int, offset: int) -> dict[str, Any]:
    """List only service observations already attached by the normalized inventory adapter."""
    assets = list_assets(db, kind="all", q="", tag=None, si=si_id, group_id=None, zone_id=zone_id,
                         probe_id=None, limit=MAX_CATALOG_ASSETS, offset=0)
    needle = q.strip().casefold()
    os_needle = os_query.strip().casefold()
    technology_needle = technology_query.strip().casefold()
    rows: list[dict[str, Any]] = []
    all_service_rows: list[dict[str, Any]] = []
    for asset in assets["items"]:
        if target_id and asset["id"] != str(target_id):
            continue
        if si_id and str(si_id) not in asset.get("si_ids", []):
            continue
        if zone_id and str(zone_id) not in {str(zone.get("id")) for zone in asset.get("zones", [])}:
            continue
        for observation in asset["observations"]:
            transport = str(observation.get("protocol") or "").casefold()
            if transport not in {"tcp", "udp"}:
                continue
            value = observation.get("value") or {}
            properties = asset.get("properties") or {}
            observed_os = " ".join(str(value.get(key) or "") for key in ("os", "os_guess"))
            asset_os = str(properties.get("operating_system") or properties.get("os") or "")
            if os_needle and os_needle not in f"{observed_os} {asset_os}".casefold():
                continue
            technologies = " ".join(
                [str(value.get(key) or "") for key in ("technology", "service", "product", "version")]
                + [str(properties.get(key) or "") for key in ("technology", "device_type", "model")]
            )
            if technology_needle and technology_needle not in technologies.casefold():
                continue
            searchable = " ".join([asset["name"], *asset["aliases"], transport,
                                   str(observation.get("port") or ""),
                                   *(str(value.get(key) or "") for key in ("service", "product", "version", "technology"))])
            item = {"asset_id": asset["id"], "asset_kind": asset["kind"], "asset_name": asset["name"],
                    "run_id": observation.get("run_id"),
                    "aliases": asset["aliases"], "protocol": transport, "port": observation.get("port"),
                    "value": value, "status": observation["status"], "source": observation["source"],
                    "origin": observation["origin"], "probe_ids": observation["probe_ids"],
                    "observed_at": observation["observed_at"], "confidence": observation["confidence"],
                    "method": observation["method"], "identity_ambiguous": observation["identity_ambiguous"],
                    "coverage": observation["coverage"], "searchable": searchable}
            all_service_rows.append(item)
            if protocol and transport != protocol:
                continue
            if port is not None and observation.get("port") != port:
                continue
            if status and str(observation.get("status", "unknown")).casefold() != status:
                continue
            if needle and needle not in searchable.casefold():
                continue
            rows.append(item)

    # Conflicts compare only rows tied to the same explicit inventory identity. Ambiguous
    # aliases remain visible but are never combined into a synthetic asset-level conclusion.
    observed_values: dict[str, dict[str, dict[str, list[dict[str, Any]]]]] = {}
    truncated_conflicts: set[str] = set()
    for row in all_service_rows:
        if row["identity_ambiguous"]:
            continue
        for key in CONFLICT_PROPERTIES:
            value = row["value"].get(key)
            if not value:
                continue
            evidence = {
                "value": value, "source": row["source"], "method": row["method"], "run_id": row["run_id"],
                "observed_at": row["observed_at"], "confidence": row["confidence"],
            }
            entries = observed_values.setdefault(row["asset_id"], {}).setdefault(key, {}).setdefault(value, [])
            if evidence not in entries:
                if len(entries) < MAX_CONFLICT_VALUES:
                    entries.append(evidence)
                else:
                    truncated_conflicts.add(row["asset_id"])
    conflicts_by_asset: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for asset_id, properties in observed_values.items():
        for key, values in properties.items():
            if len(values) < 2:
                continue
            entries = [{"value": value, "observations": values[value]} for value in sorted(values)]
            if len(entries) > MAX_CONFLICT_VALUES:
                truncated_conflicts.add(asset_id)
                entries = entries[:MAX_CONFLICT_VALUES]
            conflicts_by_asset.setdefault(asset_id, {})[key] = entries
    for row in rows:
        row["conflicts"] = conflicts_by_asset.get(row["asset_id"], {}) if not row["identity_ambiguous"] else {}
        row["conflicts_truncated"] = row["asset_id"] in truncated_conflicts and not row["identity_ambiguous"]
        row.pop("searchable", None)
    rows.sort(key=lambda row: (row["asset_name"].casefold(), row["protocol"], row["port"] or 0,
                               str(row["value"].get("service") or "").casefold(),
                               str(row["observed_at"] or ""), row["asset_id"]))
    total = len(rows)
    page = rows[offset:offset + limit]
    return {"items": page, "pagination": {"total": total, "limit": limit, "offset": offset,
            "catalog_truncated": (assets["pagination"]["total"] > len(assets["items"])
                                  or assets["pagination"]["observations_truncated"])}}
