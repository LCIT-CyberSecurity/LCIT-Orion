"""Conservative OS and equipment hints derived only from existing Nmap service observations."""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

SOURCE = "Existing Nmap -sV observation"
MAX_EVIDENCE = 240
PROXY_HINT = re.compile(r"\b(proxy|reverse proxy|load balancer|cdn|content delivery network)\b", re.IGNORECASE)
PATTERNS = (
    ("Windows", "Microsoft IIS", re.compile(r"\b(?:microsoft\s+)?iis\b|\bmicrosoft httpapi\b|\bwindows server\b", re.IGNORECASE)),
    ("Linux", "Ubuntu", re.compile(r"\bubuntu(?: linux)?\b", re.IGNORECASE)),
    ("Linux", "Debian", re.compile(r"\bdebian\b", re.IGNORECASE)),
    ("Linux", "Red Hat", re.compile(r"\b(?:red hat enterprise linux|rhel)\b", re.IGNORECASE)),
    ("Linux", "CentOS", re.compile(r"\bcentos\b", re.IGNORECASE)),
    ("Linux", "Rocky Linux", re.compile(r"\brocky linux\b", re.IGNORECASE)),
    ("Linux", "AlmaLinux", re.compile(r"\balmalinux\b", re.IGNORECASE)),
    ("Linux", "SUSE", re.compile(r"\b(?:suse linux|opensuse)\b", re.IGNORECASE)),
    ("Linux", "Fedora", re.compile(r"\bfedora linux\b", re.IGNORECASE)),
    ("BSD", "FreeBSD", re.compile(r"\bfreebsd\b", re.IGNORECASE)),
    ("BSD", "OpenBSD", re.compile(r"\bopenbsd\b", re.IGNORECASE)),
    ("BSD", "NetBSD", re.compile(r"\bnetbsd\b", re.IGNORECASE)),
    ("network equipment", "Cisco IOS", re.compile(r"\bcisco ios\b", re.IGNORECASE)),
    ("network equipment", "Juniper JunOS", re.compile(r"\bjuniper junos\b", re.IGNORECASE)),
    ("network equipment", "FortiOS", re.compile(r"\bfortios\b", re.IGNORECASE)),
)
VERSION_RE = re.compile(r"\b(?:ubuntu|debian|rhel|centos|rocky linux|almalinux|suse linux|opensuse|fedora linux|freebsd|openbsd|netbsd|windows server|iis|fortios)\s*(?:version\s*)?([0-9]+(?:\.[0-9A-Za-z_-]+){0,3})\b", re.IGNORECASE)


def _bounded(value: Any) -> str:
    text = " ".join(str(value or "").split())
    return "".join(char for char in text if char >= " " and char != "\x7f")[:MAX_EVIDENCE]


def _candidate(row: dict[str, Any], *, source: str = SOURCE, technique: str = "Nmap service product string",
               confidence: float = 0.55) -> dict[str, Any] | None:
    # SSH service banners are outside this ticket's scope.
    service = str(row.get("service") or "").lower()
    product = _bounded(row.get("product"))
    version = _bounded(row.get("version"))
    extra = _bounded(row.get("extra_info"))
    if service in {"ssh", "https-ssh"} or "openssh" in product.lower():
        return None
    evidence = " ".join(part for part in (product, version, extra) if part)
    if not evidence:
        return None
    match = next(((family, name, pattern.search(evidence)) for family, name, pattern in PATTERNS if pattern.search(evidence)), None)
    if match is None:
        return None
    family, name, found = match
    version_match = VERSION_RE.search(evidence)
    # Nmap reports the version in its own field; preserve that explicit evidence
    # even when the product text contains qualifiers such as "Ubuntu Linux".
    identified_version = version or (version_match.group(1) if version_match else None)
    confidence = min(confidence, 0.8 if row.get("status") == "observed" else 0.55)
    proxy = bool(PROXY_HINT.search(evidence))
    if proxy:
        confidence = min(confidence, 0.3)
    return {"target": _bounded(row.get("target")), "address": _bounded(row.get("address")) or None,
            "family": family, "product": name, "version": identified_version,
            "technique": technique, "evidence": evidence[:MAX_EVIDENCE],
            "confidence": confidence, "status": "ambiguous" if proxy else "probable",
            "source": source, "observed_at": datetime.now(UTC).isoformat(),
            "limitation": "Service banners may be customized or describe a proxy; this is a probable hint, not a host fingerprint."}


def identify(service_observations: list[dict[str, Any]], targets: list[str], settings: dict[str, Any], *, enabled: bool,
             existing_observations: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Produce evidence-backed hints without launching Nmap -O or changing host identity."""
    if not enabled:
        return []
    maximum = max(1, min(256, int(settings.get("max_targets", 128))))
    allowed_targets = set(sorted({str(target) for target in targets})[:maximum])
    by_target: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in service_observations:
        target = str(row.get("target") or "")
        if target in allowed_targets:
            item = _candidate(row)
            if item is not None:
                by_target[target].append(item)
    for row in existing_observations or []:
        target = str(row.get("target") or "")
        if target not in allowed_targets:
            continue
        if row.get("device_type") and row.get("provenance") == "DECLARED":
            by_target[target].append({"target": target, "address": row.get("address"), "family": "equipment",
                                      "product": _bounded(row["device_type"]), "version": None,
                                      "technique": "declared inventory device type", "evidence": _bounded(row.get("name") or row["device_type"]),
                                      "confidence": 1.0, "status": "declared", "source": "Orion network inventory",
                                      "observed_at": datetime.now(UTC).isoformat(),
                                      "limitation": "User-declared device type; not an OS fingerprint."})
            continue
        evidence = _bounded(row.get("sys_descr"))
        sys_object_id = _bounded(row.get("sys_object_id"))
        item = _candidate({"target": target, "address": row.get("address"), "product": evidence,
                           "extra_info": sys_object_id, "status": "observed"},
                          source="Existing SNMPv3 inventory", technique="SNMPv3 sysDescr/sysObjectID", confidence=0.8)
        if item is not None:
            by_target[target].append(item)
    results: list[dict[str, Any]] = []
    for target in sorted(allowed_targets):
        candidates = by_target.get(target, [])
        inferred_families = {row["family"] for row in candidates if row["status"] != "declared"}
        for row in candidates:
            if row["status"] != "declared" and len(inferred_families) > 1:
                row["status"] = "ambiguous"
                row["confidence"] = min(row["confidence"], 0.3)
                row["limitation"] = "Conflicting service observations remain separate; no host identity is selected."
            results.append(row)
        if not candidates:
            results.append({"target": target, "address": None, "family": None, "product": None, "version": None,
                            "technique": None, "evidence": "", "confidence": 0.0, "status": "not_tested",
                            "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(),
                            "limitation": "No suitable existing service observation was available; no additional probe was run."})
    return results
