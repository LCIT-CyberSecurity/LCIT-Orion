"""Add protocol sections to the primary scan report without mixing observation types."""
from __future__ import annotations

import csv
import html
import io
from pathlib import Path
from typing import Any


def _esc(value: Any) -> str:
    return html.escape(str(value if value not in (None, "") else "—"), quote=True)


def _table(headers: tuple[str, ...], rows: list[tuple[Any, ...]]) -> str:
    head = "".join(f"<th scope=\"col\">{_esc(label)}</th>" for label in headers)
    body = "".join("<tr>" + "".join(f"<td>{_esc(value)}</td>" for value in row) + "</tr>" for row in rows)
    if not rows:
        body = f"<tr><td colspan=\"{len(headers)}\">No responding observation was recorded. Silence or timeout does not prove that a service is absent.</td></tr>"
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _section(section_id: str, title: str, summary: str, content: str) -> str:
    return (f'<section class="panel report-chapter" id="{_esc(section_id)}"><div class="section-heading">'
            f'<div><p class="eyebrow">Control results</p><h2>{_esc(title)}</h2>'
            f'<p class="section-subtitle">{_esc(summary)}</p></div></div>{content}</section>')


def _csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _result_state(observations: list[dict], status: str, *, response_status: str | None = "observed") -> str:
    if status in {"partial", "cancelled", "canceled"}:
        return "Partial; scan stopped before configured coverage was complete."
    if observations and (response_status is None or any(item.get("status") == response_status for item in observations)):
        return "Results observed."
    if observations:
        return "Probes completed; no response was observed. Results are inconclusive."
    return "No result was recorded for this control."


def _ipsec_section(snapshot: dict, observations: list[dict], status: str) -> str:
    config = snapshot.get("ipsec") or {}
    ike = config.get("ike") or {}
    targets = config.get("targets") or []
    ports = ike.get("ports") or []
    versions = ike.get("versions") or []
    observed = [item for item in observations if item.get("status") == "observed"]
    if not observed:
        return ""
    coverage = (f"{_result_state(observed, status)} {len(observed)} IKE response(s) across {len(targets)} configured target(s); "
                f"UDP {', '.join(map(str, ports)) or 'not recorded'}; IKE {', '.join(map(str, versions)) or 'not recorded'}.")
    rows = []
    for item in observed:
        proposal = item.get("proposal") or {}
        policies = (item.get("evidence") or {}).get("policy_verdicts") or {}
        rows.append((item.get("target"), item.get("port"), item.get("ike_version"), item.get("exchange"),
                     item.get("verdict"), proposal.get("encryption"), proposal.get("key_length_bits"),
                     proposal.get("integrity"), proposal.get("prf"), proposal.get("dh_group"),
                     ", ".join(f"{name}: {value}" for name, value in sorted(policies.items())) or "—"))
    content = ('<p>Unauthenticated IKE discovery only. ESP/Child SA, authentication, PFS, and tunnel operation are not evaluated. '
               'An observed proposal is not an exhaustive proposal list.</p>' +
               _table(("Target", "UDP", "IKE", "Exchange", "Policy", "Encryption", "Key bits", "Integrity", "PRF", "DH group", "Policy checks"), rows))
    return _section("control-ipsec", "IPsec / IKE", coverage, content)


def _ssh_section(snapshot: dict, observations: list[dict], status: str) -> str:
    config = snapshot.get("ssh") or {}
    settings = config.get("settings") or {}
    targets = config.get("targets") or []
    max_targets = int(settings.get("max_targets", 256))
    selected_targets = targets[:max_targets]
    ports = settings.get("ports") or [22]
    if settings.get("preset", "quick") == "quick":
        ports = ports[:1]
    attempts = observations or []
    observed = [item for item in attempts if item.get("status") == "observed"]
    counts = {name: sum(item.get("status") == name for item in attempts)
              for name in ("observed", "timeout", "no_service", "error")}
    cap_note = f"Target cap: {max_targets}. " if len(targets) > max_targets else ""
    coverage = (f"{_result_state(attempts, status)} {len(selected_targets)} target(s) selected; TCP {', '.join(map(str, ports))}; "
                f"{len(attempts)} probe attempt(s): {counts['observed']} observed, {counts['timeout']} timeout, "
                f"{counts['no_service']} no_service, {counts['error']} error. {cap_note}"
                "The audit is unauthenticated and does not test credentials. Timeout and no_service are inconclusive and are not SSH endpoints.")
    rows = []
    for item in observed:
        algorithms = item.get("algorithms") or {}
        evidence = item.get("evidence") or {}
        rows.append((item.get("target"), item.get("port"), item.get("status"), evidence.get("security_grade"),
                     item.get("banner"), "; ".join(f"{key}: {', '.join(values)}" for key, values in sorted(algorithms.items()) if values)))
    content = (_table(("Target", "TCP", "Probe", "Grade", "Banner", "Observed algorithms"), rows)
               if rows else '<p role="status">No SSH handshake response was observed. Silence and timeouts are inconclusive; no SSH endpoints are listed.</p>')
    return _section("control-ssh", "SSH audit", coverage, content)


def _mail_section(config: dict, results: list[dict], status: str) -> str:
    domains = config.get("domains") or []
    checks = []
    smtp = []
    for domain in results:
        for item in domain.get("checks") or []:
            checks.append((domain.get("domain"), item.get("check"), item.get("status"), item.get("message"), "; ".join(item.get("records") or [])))
        for item in domain.get("smtp_starttls") or []:
            smtp.append((domain.get("domain"), item.get("host"), item.get("port"), item.get("status"), item.get("message"), ", ".join(item.get("tls_versions") or [])))
    summary = (f"{_result_state(results, status, response_status=None)} {len(domains)} configured domain(s); "
               f"{len(checks) + len(smtp)} observation(s); DNS and mail checks are limited to the configured domains and checks.")
    content = _table(("Domain", "Check", "Status", "Observation", "Evidence"), checks)
    if smtp:
        content += '<h3>SMTP STARTTLS observations</h3>' + _table(("Domain", "Host", "Port", "Probe", "Observation", "TLS versions"), smtp)
    if not checks and not smtp:
        content = '<p role="status" class="empty-state">No mail security result was recorded for the configured domains.</p>' + content
    return _section("control-mail", "DNS and mail security", summary, content)


def _has_service_observation(item: dict) -> bool:
    return (item.get("status") in {"observed", "probable"}
            or bool(item.get("port_state") and item.get("port_state") != "not_tested")
            or bool(item.get("script_id") or item.get("output") or item.get("data")))


def _service_section(observations: list[dict], enabled: bool, status: str) -> str | None:
    observations = [item for item in observations if _has_service_observation(item)]
    if not enabled or not observations:
        return None
    rows = [(item.get("target"), item.get("port"), item.get("port_state") or item.get("discovery_port_state"),
             item.get("service"), item.get("product"), item.get("version"), item.get("observed_at"),
             item.get("confidence"), item.get("limitation") or item.get("coverage"))
            for item in observations]
    content = '<p>Omitted ports are unknown.</p>' + _table(("Target", "TCP", "Port state", "Service", "Product", "Version", "Observed at", "Confidence", "Coverage / limits"), rows)
    return _section("control-services", "Nmap port and service observations",
                    f"{_result_state(observations, status, response_status=None)} {len(observations)} observation(s) stored.", content)


def _quic_section(observations: list[dict], config: dict | None, status: str) -> str | None:
    if not config:
        return None
    rows = [(item.get("target"), item.get("port"), item.get("status"), item.get("quic_version"), item.get("tls_version"), item.get("alpn"), item.get("cipher_suite"))
            for item in observations]
    content = _table(("Target", "UDP", "Probe", "QUIC", "TLS", "ALPN", "Cipher"), rows)
    if not observations:
        content = '<p role="status" class="empty-state">No QUIC handshake observation was recorded. UDP silence is inconclusive.</p>' + content
    return _section("control-quic", "QUIC / HTTP/3",
                    f"{_result_state(observations, status)} UDP {', '.join(map(str, config.get('ports') or []))}.", content)


def _navigation(links: list[tuple[str, str]]) -> str:
    return "".join(f'<a href="#{_esc(anchor)}">{_esc(label)}</a>' for anchor, label in links)


def _report_filter() -> str:
    return ('<label class="report-filter" style="display:block;max-width:1180px;margin:12px auto;padding:0 24px">Filter report '
            '<input id="report-filter" type="search" placeholder="Search all report sections" '
            'aria-label="Filter all report sections" style="display:block;width:100%;margin-top:6px;padding:10px"></label>')


def _report_filter_script() -> str:
    return ("<script>(function(){function init(){var input=document.getElementById('report-filter');if(!input)return;"
            "input.addEventListener('input',function(){var q=input.value.trim().toLocaleLowerCase();"
            "document.querySelectorAll('tbody tr').forEach(function(row){var match=!q||row.textContent.toLocaleLowerCase().includes(q);"
            "row.hidden=!match;});"
            "});}if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();})();</script>")


def _md_table(headers: tuple[str, ...], rows: list[tuple[Any, ...]]) -> str:
    def cell(value: Any) -> str:
        return html.escape(str(value if value not in (None, "") else "—"), quote=False).replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines.extend("| " + " | ".join(cell(value) for value in row) + " |" for row in rows)
    return "\n".join(lines)


def _markdown_sections(snapshot: dict, outcome: dict, status: str) -> str:
    controls = set(snapshot.get("enabled_controls") or [snapshot.get("control_type", "tls")])
    parts: list[str] = []
    if "ipsec" in controls:
        config = snapshot.get("ipsec") or {}
        ike = config.get("ike") or {}
        observations = outcome.get("ipsec_observations") or []
        observed = [item for item in observations if item.get("status") == "observed"]
        if not observed:
            observations = []
        if observed:
            parts += ["## IPsec / IKE", "", f"{_result_state(observed, status)} {len(observed)} IKE response(s) across {len(config.get('targets') or [])} configured targets; UDP ports {ike.get('ports') or 'not recorded'}.", "",
                  "Unauthenticated IKE discovery only. Silence and timeouts do not establish that no VPN is present. ESP/Child SA, authentication, PFS, and tunnel operation are not evaluated.", ""]
            rows = [(item.get("target"), item.get("port"), item.get("status"), item.get("ike_version"), item.get("exchange"), item.get("verdict"), (item.get("proposal") or {}).get("encryption"), (item.get("proposal") or {}).get("integrity"), (item.get("proposal") or {}).get("dh_group")) for item in observed]
            parts += [_md_table(("Target", "UDP", "Probe", "IKE", "Exchange", "Policy", "Encryption", "Integrity", "DH group"), rows), ""]
    if "ssh" in controls:
        config = snapshot.get("ssh") or {}
        settings = config.get("settings") or {}
        attempts = outcome.get("ssh_observations") or []
        observations = [item for item in attempts if item.get("status") == "observed"]
        counts = {name: sum(item.get("status") == name for item in attempts)
                  for name in ("observed", "timeout", "no_service", "error")}
        targets = config.get("targets") or []
        cap = int(settings.get("max_targets", 256))
        ports = settings.get("ports") or [22]
        if settings.get("preset", "quick") == "quick":
            ports = ports[:1]
        coverage = (f"{_result_state(attempts, status)} Selected targets: {min(len(targets), cap)} / {len(targets)}; TCP ports {ports}; "
                    f"{len(attempts)} probe attempt(s): {counts['observed']} observed, {counts['timeout']} timeout, "
                    f"{counts['no_service']} no_service, {counts['error']} error.")
        if len(targets) > cap:
            coverage += f" The configured target cap is {cap}; coverage is partial."
        parts += ["## SSH", "", coverage,
                  "SSH probing is unauthenticated and bounded by the configured target cap and timeout. Timeout and no_service are inconclusive and are not SSH endpoints.", ""]
        if observations:
            parts += [_md_table(("Target", "TCP", "Probe", "Grade", "Banner"), [(item.get("target"), item.get("port"), item.get("status"), (item.get("evidence") or {}).get("security_grade"), item.get("banner")) for item in observations]), ""]
        else:
            parts += ["No SSH handshake response was observed; no SSH endpoints are listed.", ""]
    mail = snapshot.get("mail_security") or {}
    if mail.get("enabled"):
        results = outcome.get("mail_security_results") or []
        rows = [(domain.get("domain"), item.get("check"), item.get("status"), item.get("message"), "; ".join(item.get("records") or [])) for domain in results for item in domain.get("checks") or []]
        parts += ["## DNS and mail security", "", f"{_result_state(results, status, response_status=None)} Configured domains: {', '.join(mail.get('domains') or []) or 'none'}; scan state: {status}.", "",
                  _md_table(("Domain", "Check", "Status", "Observation", "Evidence"), rows), ""]
    services = snapshot.get("service_identification") or {}
    service_observations = outcome.get("service_observations") or []
    if services.get("enabled") or service_observations:
        observations = [item for item in service_observations if _has_service_observation(item)]
        if observations:
            parts += ["## Service and port observations", "", "Omitted ports are unknown.", "",
                      _md_table(("Target", "TCP", "Port state", "Service", "Product", "Version", "Observed at", "Confidence", "Coverage / limits"),
                                [(item.get("target"), item.get("port"), item.get("port_state") or item.get("discovery_port_state"), item.get("service"), item.get("product"), item.get("version"), item.get("observed_at"), item.get("confidence"), item.get("limitation") or item.get("coverage")) for item in observations]), ""]
    http_config = snapshot.get("http_fingerprinting") or {}
    if http_config.get("enabled"):
        observations = outcome.get("http_observations") or []
        parts += ["## HTTP application observations", "", "Untrusted response headers only. No HTML body, cookies or authentication data is collected. Security headers are recorded as presence observations without scoring.", "",
                  _md_table(("Target", "Port", "Scheme", "Status", "HTTP", "Technical headers", "Security headers", "Hints", "State", "Confidence", "Limitations"),
                            [(item.get("target"), item.get("port"), item.get("scheme"), item.get("status_code"), item.get("http_version"), item.get("headers") or {}, item.get("security_headers") or {}, item.get("technology_hints") or [], item.get("status"), item.get("confidence"), item.get("limitation")) for item in observations]), ""]
    os_config = snapshot.get("os_identification") or {}
    if os_config.get("enabled"):
        from orion_app.services.os_identification import identify
        targets = sorted({target for item in snapshot.get("passes", []) for target in item.get("targets", [])})
        observations = identify(outcome.get("service_observations") or [], targets, os_config, enabled=True,
                                existing_observations=os_config.get("existing_observations") or [])
        parts += ["## OS and equipment hints", "", "Evidence-backed hints only; no OS fingerprinting or additional probe.", "",
                  _md_table(("Target", "Family", "Product", "Version", "State", "Confidence", "Technique", "Evidence", "Limitation"),
                            [(item.get("target"), item.get("family"), item.get("product"), item.get("version"), item.get("status"),
                              f"{item.get('confidence', 0):.0%}", item.get("technique"), item.get("evidence"), item.get("limitation")) for item in observations]), ""]
    quic_config = snapshot.get("quic")
    if quic_config:
        observations = outcome.get("quic_observations") or []
        parts += ["## QUIC / HTTP/3", "", f"{_result_state(observations, status)} UDP ports: {quic_config.get('ports') or 'not recorded'}; scan state: {status}.", "",
                  _md_table(("Target", "UDP", "Probe", "QUIC", "TLS", "ALPN", "Cipher"), [(item.get("target"), item.get("port"), item.get("status"), item.get("quic_version"), item.get("tls_version"), item.get("alpn"), item.get("cipher_suite")) for item in observations]), ""]
    udp_config = snapshot.get("udp_discovery") or {}
    if udp_config.get("enabled"):
        observations = outcome.get("udp_observations") or []
        parts += ["## UDP discovery", "", "Empty datagrams only; no application response data is retained. Silent probes remain open|filtered and indeterminate.", "",
                  _md_table(("Target", "UDP", "State", "Response", "Method", "Source", "Probe", "Zone", "Observed at", "Confidence", "Limitation"),
                            [(item.get("target"), item.get("port"), item.get("state"), item.get("response_kind"), item.get("method"), item.get("source"), item.get("probe_location"), ", ".join(item.get("zones") or []), item.get("observed_at"), item.get("confidence"), item.get("limitation")) for item in observations]), ""]
    remote = outcome.get("remote_probe_observations") or []
    if remote:
        parts += [
            "## Remote exposure by observation zone",
            "",
            "Each row is a stored measurement from one probe and zone. Unknown, incomplete, or silent results do not prove that a service is absent or closed.",
            "",
            _md_table(
                ("Target", "Engine", "Protocol", "Port", "Probe", "Zone", "State", "Observed at", "Limitation"),
                [
                    (item.get("target"), item.get("engine"), item.get("protocol"), item.get("port"),
                     item.get("probe"), item.get("zone"), item.get("state"), item.get("observed_at"), item.get("limitation"))
                    for item in remote
                ],
            ),
            "",
        ]
    return "\n".join(parts).rstrip()


def _inject_html(path: Path, links: list[tuple[str, str]], sections: str) -> None:
    text = path.read_text(encoding="utf-8")
    if "</nav>" in text:
        text = text.replace("</nav>", _navigation(links) + "</nav>", 1)
    if "</main>" not in text:
        raise ValueError(f"Cannot append multiprotocol sections to {path.name}: report main element is missing")
    if 'id="report-filter"' not in text:
        text = text.replace("<main", _report_filter() + "<main", 1)
    if "report-filter'" not in text:
        text = text.replace("</body>", _report_filter_script() + "</body>", 1)
    path.write_text(text.replace("</main>", sections + "</main>", 1), encoding="utf-8")


def _generic_html(title: str, links: list[tuple[str, str]], sections: str) -> str:
    nav = _navigation(links)
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="referrer" content="no-referrer"><title>{_esc(title)}</title><style>'
            ':root{font-family:system-ui,sans-serif;color:#17212f;background:#f3f6fa}*{box-sizing:border-box}body{margin:0}header,main{max-width:1180px;margin:auto;padding:24px}header{background:#fff;border-bottom:1px solid #dce3ed}nav{display:flex;gap:10px;flex-wrap:wrap}nav a{padding:8px 12px;border:1px solid #dce3ed;border-radius:8px;color:#334; text-decoration:none}.panel{margin:18px 0;padding:22px;background:#fff;border:1px solid #dce3ed;border-radius:12px}.section-heading{margin-bottom:16px}.section-subtitle{color:#53657a;line-height:1.5}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:9px;border-bottom:1px solid #e6ebf1}th{background:#f7f9fc}.empty-state{padding:14px;background:#f8fafc;border:1px dashed #bac8d8;border-radius:8px}'
            '</style></head><body><header><p>Orion · LCIT Cybersecurity</p><h1>Multiprotocol security report</h1><nav aria-label="Control navigation">'
            f'{nav}</nav></header>{_report_filter()}<main>{sections}</main>{_report_filter_script()}</body></html>')


def build_sections(snapshot: dict, outcome: dict) -> tuple[list[tuple[str, str]], str, str]:
    controls = set(snapshot.get("enabled_controls") or [snapshot.get("control_type", "tls")])
    status = outcome.get("status", "unknown")
    sections: list[str] = []
    links: list[tuple[str, str]] = []
    if "tls" in controls:
        links.append(("endpoints", "TLS / PKI"))
    if "ipsec" in controls:
        ipsec_section = _ipsec_section(snapshot, outcome.get("ipsec_observations") or [], status)
        if ipsec_section:
            links.append(("control-ipsec", "IPsec / IKE"))
            sections.append(ipsec_section)
    if "ssh" in controls:
        ssh_section = _ssh_section(snapshot, outcome.get("ssh_observations") or [], status)
        if ssh_section:
            links.append(("control-ssh", "SSH"))
            sections.append(ssh_section)
    mail_config = snapshot.get("mail_security") or {}
    if mail_config.get("enabled"):
        links.append(("control-mail", "DNS / Mail"))
        sections.append(_mail_section(mail_config, outcome.get("mail_security_results") or [], status))
    service_config = snapshot.get("service_identification") or {}
    service_observations = outcome.get("service_observations") or []
    service = _service_section(service_observations, bool(service_config.get("enabled") or service_observations), status)
    if service:
        links.append(("control-services", "Services"))
        sections.append(service)
    http_config = snapshot.get("http_fingerprinting") or {}
    if http_config.get("enabled"):
        observations = outcome.get("http_observations") or []
        rows = [(item.get("target"), item.get("port"), item.get("scheme"), item.get("status_code"), item.get("http_version"),
                 item.get("headers") or {}, item.get("security_headers") or {}, item.get("technology_hints") or [],
                 item.get("status"), item.get("confidence"), item.get("limitation")) for item in observations]
        sections.append(_section("control-http-fingerprinting", "HTTP application observations",
                                 "Untrusted response headers only. No HTML body, cookies or authentication data is collected.",
                                 _table(("Target", "Port", "Scheme", "Status", "HTTP", "Technical headers", "Security headers (observed)", "Hints", "State", "Confidence", "Limitations"), rows)))
        links.append(("control-http-fingerprinting", "HTTP observations"))
    os_config = snapshot.get("os_identification") or {}
    if os_config.get("enabled"):
        from orion_app.services.os_identification import identify
        targets = sorted({target for item in snapshot.get("passes", []) for target in item.get("targets", [])})
        observations = identify(outcome.get("service_observations") or [], targets, os_config, enabled=True,
                                existing_observations=os_config.get("existing_observations") or [])
        rows = [(item.get("target"), item.get("family"), item.get("product"), item.get("version"), item.get("status"),
                 f"{item.get('confidence', 0):.0%}", item.get("technique"), item.get("evidence"), item.get("limitation")) for item in observations]
        section = _section("control-os-identification", "OS and equipment hints",
                           "Evidence-backed hints only; no OS fingerprinting or additional probe.",
                           _table(("Target", "Family", "Product", "Version", "State", "Confidence", "Technique", "Evidence", "Limitation"), rows))
        links.append(("control-os-identification", "OS / equipment hints"))
        sections.append(section)
    quic = _quic_section(outcome.get("quic_observations") or [], snapshot.get("quic"), status)
    if quic:
        links.append(("control-quic", "QUIC"))
        sections.append(quic)
    udp_config = snapshot.get("udp_discovery") or {}
    if udp_config.get("enabled"):
        observations = outcome.get("udp_observations") or []
        rows = [(item.get("target"), item.get("port"), item.get("state"), item.get("response_kind"), item.get("method"), item.get("source"), item.get("probe_location"), ", ".join(item.get("zones") or []), item.get("observed_at"), item.get("confidence"), item.get("limitation")) for item in observations]
        sections.append(_section("control-udp-discovery", "UDP discovery", "Empty datagrams only. Silent UDP probes are open|filtered and indeterminate.",
                                 _table(("Target", "UDP", "State", "Response", "Method", "Source", "Probe", "Zone", "Observed at", "Confidence", "Limitation"), rows)))
        links.append(("control-udp-discovery", "UDP discovery"))
    remote = outcome.get("remote_probe_observations") or []
    if remote:
        rows = [
            (item.get("target"), item.get("engine"), item.get("protocol"), item.get("port"),
             item.get("probe"), item.get("zone"), item.get("state"), item.get("observed_at"), item.get("limitation"))
            for item in remote
        ]
        sections.append(
            _section(
                "remote-exposure-matrix",
                "Remote exposure by observation zone",
                "Each row is a stored measurement from one probe and zone. Unknown, incomplete, or silent results do not prove that a service is absent or closed.",
                _table(("Target", "Engine", "Protocol", "Port", "Probe", "Zone", "State", "Observed at", "Limitation"), rows),
            )
        )
        links.append(("remote-exposure-matrix", "Remote exposure"))
    markdown = _markdown_sections(snapshot, outcome, status)
    return links, "".join(sections), markdown


def finalize_multiprotocol_reports(snapshot: dict, outcome: dict, export_dir: Path, run_id: str) -> list[str]:
    controls = set(snapshot.get("enabled_controls") or [snapshot.get("control_type", "tls")])
    mail_enabled = bool((snapshot.get("mail_security") or {}).get("enabled"))
    os_enabled = bool((snapshot.get("os_identification") or {}).get("enabled"))
    service_enabled = bool((snapshot.get("service_identification") or {}).get("enabled"))
    http_enabled = bool((snapshot.get("http_fingerprinting") or {}).get("enabled"))
    quic_enabled = bool(snapshot.get("quic"))
    udp_enabled = bool((snapshot.get("udp_discovery") or {}).get("enabled"))
    nse_enabled = bool(((snapshot.get("service_identification") or {}).get("nse") or {}).get("enabled"))
    remote_rows = outcome.get("remote_probe_observations") or []
    if len(controls) < 2 and not mail_enabled and not service_enabled and not quic_enabled and not http_enabled and not udp_enabled and not os_enabled and not nse_enabled and not remote_rows:
        return []
    links, sections, markdown_sections = build_sections(snapshot, outcome)
    formats = set(snapshot.get("export_formats") or [])
    files = list(outcome.get("written_files") or [])
    html_path = next((Path(item) for item in files if Path(item).suffix == ".html" and not Path(item).name.startswith(("ipsec-results.", "ssh-results."))), None)
    md_path = next((Path(item) for item in files if Path(item).suffix == ".md" and not Path(item).name.startswith(("ipsec-results.", "ssh-results."))), None)
    if "html" in formats:
        if html_path:
            _inject_html(html_path, links, sections)
        else:
            html_path = export_dir / run_id / "multiprotocol-report.html"
            html_path.parent.mkdir(parents=True, exist_ok=True)
            html_path.write_text(_generic_html((snapshot.get("definition") or {}).get("name", "Scan"), links, sections), encoding="utf-8")
            files.append(str(html_path))
    if "md" in formats:
        if md_path:
            md_path.write_text(md_path.read_text(encoding="utf-8").rstrip() + "\n\n" + markdown_sections + "\n", encoding="utf-8")
        else:
            md_path = export_dir / run_id / "multiprotocol-report.md"
            md_path.parent.mkdir(parents=True, exist_ok=True)
            md_path.write_text("# Multiprotocol security report\n\n" + markdown_sections + "\n", encoding="utf-8")
            files.append(str(md_path))
    if "csv" in formats and remote_rows:
        csv_path = export_dir / run_id / "remote-exposure-matrix.csv"
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        stream = io.StringIO(newline="")
        fields = ("target", "engine", "protocol", "port", "probe", "zone", "state", "observed_at", "limitation")
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for item in remote_rows:
            row = {key: _csv_safe(item.get(key)) for key in fields}
            writer.writerow(row)
        csv_path.write_text(stream.getvalue(), encoding="utf-8")
        files.append(str(csv_path))
    return files[len(outcome.get("written_files") or []):]
