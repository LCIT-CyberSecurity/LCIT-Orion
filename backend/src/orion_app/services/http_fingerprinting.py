"""Conservative HTTP technology observations on already verified HTTP service endpoints."""
from __future__ import annotations

import concurrent.futures
import csv
import http.client
import io
import ipaddress
import socket
import ssl
import time
from datetime import UTC, datetime
from typing import Any
from pathlib import Path
from urllib.parse import urljoin, urlsplit

SOURCE = "Orion HTTP response headers"
TECHNICAL_HEADERS = frozenset({"server", "x-powered-by", "via", "x-generator", "x-drupal-cache", "x-runtime", "x-aspnet-version"})
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy")
HTTP_SERVICES = frozenset({"http", "https", "http-alt", "https-alt", "ssl/http"})
MAX_HEADER_BYTES = 16 * 1024
MAX_HEADER_LINE = 4096
MAX_HEADERS = 16


def validate_profile(settings: Any) -> dict[str, Any]:
    keys = {"enabled", "max_targets", "max_endpoints", "timeout_seconds", "max_parallelism", "max_duration_seconds", "max_redirects"}
    if not isinstance(settings, dict) or set(settings) - keys:
        raise ValueError("http_fingerprinting contains unsupported settings")
    enabled = settings.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("http_fingerprinting.enabled must be a boolean")
    bounds = (("max_targets", 1, 128, 32), ("max_endpoints", 1, 256, 64),
              ("timeout_seconds", 1, 5, 3), ("max_parallelism", 1, 8, 4),
              ("max_duration_seconds", 1, 120, 45), ("max_redirects", 0, 3, 2))
    out: dict[str, Any] = {"enabled": enabled}
    for key, low, high, default in bounds:
        value = settings.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"http_fingerprinting.{key} must be between {low} and {high}")
        out[key] = value
    return out


class _HeaderReader:
    def __init__(self, stream):
        self.stream = stream
        self.total_bytes = 0
        self.lines = 0

    def readline(self, limit: int = -1) -> bytes:
        read_limit = MAX_HEADER_LINE + 1 if limit < 0 else min(limit, MAX_HEADER_LINE + 1)
        line = self.stream.readline(read_limit)
        self.total_bytes += len(line)
        self.lines += 1
        if len(line) > MAX_HEADER_LINE:
            raise http.client.LineTooLong("HTTP response header line")
        if self.total_bytes > MAX_HEADER_BYTES:
            raise http.client.HTTPException("HTTP response headers exceeded 16 KiB")
        if self.lines > MAX_HEADERS + 2:  # status line plus optional interim response and final header block
            raise http.client.HTTPException("HTTP response contained too many headers")
        return line

    def read(self, *args):
        return self.stream.read(*args)

    def flush(self):
        # The underlying socket stream is unbuffered; there is nothing to flush.
        pass

    def close(self):
        self.stream.close()


class _BoundedResponse(http.client.HTTPResponse):
    def __init__(self, sock, debuglevel=0, method=None, url=None):
        super().__init__(sock, debuglevel=debuglevel, method=method, url=url)
        # The default buffered reader can prefetch response body bytes while parsing
        # headers. An unbuffered stream keeps this observation strictly header-only.
        self.fp.close()
        self.fp = _HeaderReader(sock.makefile("rb", buffering=0))


class _PinnedHTTPConnection(http.client.HTTPConnection):
    response_class = _BoundedResponse

    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self.address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    response_class = _BoundedResponse

    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_hostname(host: str) -> bool:
    try:
        value = host.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return False
    if not value or len(value) > 253:
        return False
    labels = value.split(".")
    return all(1 <= len(label) <= 63 and label[0].isalnum() and label[-1].isalnum()
               and all(char.isalnum() or char == "-" for char in label) for label in labels)


def _clean(value: str, limit: int = 256) -> str:
    return " ".join("".join(c for c in value if c >= " " and c not in "\x7f\r\n").split())[:limit]


def _hints(headers: dict[str, str]) -> list[dict[str, Any]]:
    text = " ".join(headers.get(key, "") for key in TECHNICAL_HEADERS).lower()
    signatures = (("nginx", "nginx"), ("Apache HTTP Server", "apache"), ("Microsoft IIS", "microsoft-iis"),
                  ("Cloudflare proxy", "cloudflare"), ("Envoy proxy", "envoy"), ("Varnish proxy", "varnish"),
                  ("Express middleware", "express"), ("PHP runtime", "php"), ("ASP.NET runtime", "asp.net"),
                  ("WordPress generator", "wordpress"), ("Drupal generator", "drupal"))
    hints = []
    for name, signature in signatures:
        if signature not in text:
            continue
        evidence = sorted(key for key, value in headers.items() if signature in value.lower())
        hints.append({"name": name, "evidence": f"{', '.join(evidence)} response header", "confidence": 0.3, "status": "probable"})
    return hints


def _request_one(observation: dict[str, Any], settings: dict[str, Any], deadline: float, cancel=None) -> dict[str, Any]:
    target = str(observation.get("target") or "")
    address = str(observation.get("address") or "")
    port = observation.get("port")
    service = str(observation.get("service") or "").lower()
    secure = service in {"https", "https-alt", "ssl/http"}
    scheme = "https" if secure else "http"
    hostname = target
    aliases = observation.get("scope_targets") or []
    if _is_ip(address) and any(isinstance(alias, str) and _is_hostname(alias) for alias in aliases):
        hostname = sorted(alias.encode("idna").decode("ascii") for alias in aliases
                          if isinstance(alias, str) and _is_hostname(alias))[0]
    elif not _is_ip(hostname) and _is_hostname(hostname):
        hostname = hostname.encode("idna").decode("ascii")
    result: dict[str, Any] = {"target": target, "address": address, "port": port, "scheme": scheme,
        "status_code": None, "http_version": None, "headers": {}, "security_headers": {}, "technology_hints": [],
        "redirects": [], "status": "unknown", "source": SOURCE, "method": "GET /", "probe_location": "Orion worker",
        "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0, "limitation":
        "Header names and values are untrusted observations, may be forged, and do not prove exact software or version."}
    try:
        ipaddress.ip_address(address)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("endpoint port is invalid")
        if service not in HTTP_SERVICES:
            raise ValueError("service is not a verified HTTP service")
        origin_host = f"[{hostname}]" if ":" in hostname else hostname
        origin = f"{scheme}://{origin_host}:{port}/"
        current = origin
        for redirect_count in range(settings["max_redirects"] + 1):
            if cancel is not None and cancel.is_set():
                result.update(status="not_tested", error="cancelled", limitation="The scan was cancelled before this endpoint was requested.")
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result.update(status="unknown", error="duration_budget", limitation="The configured HTTP observation budget expired.")
                break
            parts = urlsplit(current)
            if (parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)) != (
                scheme, hostname.lower(), port
            ):
                result.update(status="not_tested", error="out_of_scope_redirect", limitation="Redirect to another origin was blocked; only the verified endpoint origin is allowed.")
                break
            conn_cls = _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
            conn = conn_cls(hostname, port, address, min(settings["timeout_seconds"], remaining))
            try:
                path = parts.path or "/"  # Never replay query strings, which may contain secrets or personal identifiers.
                if len(path.encode("utf-8")) > 512:
                    result.update(status="not_tested", error="redirect_path_too_long",
                                  limitation="Redirect path exceeded the 512-byte request limit; no request was sent.")
                    break
                host_header = f"[{hostname}]" if ":" in hostname else hostname
                if port != (443 if scheme == "https" else 80):
                    host_header += f":{port}"
                conn.request("GET", path, headers={"Host": host_header, "User-Agent": "Orion inventory (no authentication)", "Accept": "text/html"})
                response = conn.getresponse()
                raw_headers = response.getheaders()
                if sum(len(name) + len(value) for name, value in raw_headers) > MAX_HEADER_BYTES:
                    result.update(status="unknown", error="headers_too_large", limitation="HTTP headers exceeded the configured 16 KiB observation limit.")
                    break
                headers: dict[str, str] = {}
                for name, value in raw_headers:
                    key = name.lower()
                    if key in TECHNICAL_HEADERS and key not in headers:
                        headers[key] = _clean(value)
                result.update(status_code=response.status, http_version={10: "HTTP/1.0", 11: "HTTP/1.1"}.get(response.version, "unknown"),
                              headers=headers, security_headers={key: key in {n.lower() for n, _ in raw_headers} for key in SECURITY_HEADERS},
                              technology_hints=_hints(headers), status="observed", confidence=0.3,
                              observed_at=datetime.now(UTC).isoformat())
                if response.status not in {301, 302, 303, 307, 308}:
                    break
                location = response.getheader("Location")
                if not location:
                    break
                next_url = urljoin(current, location)
                next_parts = urlsplit(next_url)
                next_port = next_parts.port or (443 if next_parts.scheme == "https" else 80)
                if (next_parts.scheme, (next_parts.hostname or "").lower(), next_port) != (scheme, hostname.lower(), port):
                    result["redirects"].append({"status_code": response.status, "destination": "cross-origin blocked"})
                    result.update(status="not_tested", limitation="Cross-origin redirect was blocked; no request was sent to its destination.")
                    break
                # Redirect locations can contain opaque credentials or personal data;
                # retain only the response code, never the path or query.
                result["redirects"].append({"status_code": response.status})
                if redirect_count >= settings["max_redirects"]:
                    result.update(limitation="Redirect limit reached; remaining destination was not requested.")
                    break
                current = next_url
            finally:
                conn.close()
        return result
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as error:
        result.update(status="unknown", error=type(error).__name__, observed_at=datetime.now(UTC).isoformat())
        return result


def fingerprint(service_observations: list[dict[str, Any]], settings: dict[str, Any], *, cancel=None) -> list[dict[str, Any]]:
    """Use only positive, scoped Nmap HTTP service rows and pin each request to its observed address."""
    config = validate_profile(settings)
    if not config["enabled"]:
        return []
    endpoints: dict[tuple[str, str, int], dict[str, Any]] = {}
    for row in service_observations:
        service = str(row.get("service") or "").lower()
        if service not in HTTP_SERVICES:
            continue
        address = str(row.get("address") or "")
        port = row.get("port")
        if not _is_ip(address) or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            continue
        scoped_names = row.get("scope_targets") or []
        names = sorted({name for name in scoped_names if isinstance(name, str) and (_is_hostname(name) or _is_ip(name))}) if _is_ip(str(row.get("target") or "")) else [str(row.get("target") or "")]
        if not names:
            names = [str(row.get("target") or address)]
        for name in names:
            key = (name, address, port)
            endpoints.setdefault(key, {**row, "target": name})
    target_names = sorted({key[0] for key in endpoints})[:config["max_targets"]]
    eligible = [endpoints[key] for key in sorted(endpoints) if key[0] in target_names]
    selected = eligible[:config["max_endpoints"]]
    skipped_targets = sorted({key[0] for key in endpoints} - set(target_names))
    skipped_endpoints = max(0, len(eligible) - len(selected))
    results: list[dict[str, Any]] = []
    if skipped_targets:
        results.extend({"target": target, "address": None, "port": None, "scheme": None, "status": "not_tested",
                        "error": "target_limit", "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(),
                        "confidence": 0.0, "limitation": "The target exceeded the configured HTTP observation limit."}
                       for target in skipped_targets)
    if skipped_endpoints:
        results.append({"target": "", "address": None, "port": None, "scheme": None, "status": "not_tested",
                        "error": "endpoint_limit", "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(),
                        "confidence": 0.0, "limitation": f"{skipped_endpoints} HTTP endpoint(s) exceeded the configured endpoint limit."})
    if not endpoints:
        results.append({"target": "", "address": None, "port": None, "scheme": None,
                        "status": "not_tested" if cancel is not None and cancel.is_set() else "unknown",
                        "error": "no_verified_http_endpoint", "source": SOURCE, "observed_at": datetime.now(UTC).isoformat(),
                        "confidence": 0.0, "limitation": "No positive, in-scope HTTP/HTTPS service observation was available; no other endpoint was probed."})
    deadline = time.monotonic() + config["max_duration_seconds"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=config["max_parallelism"]) as executor:
        futures = {executor.submit(_request_one, row, config, deadline, cancel): row for row in selected}
        try:
            for future in concurrent.futures.as_completed(futures, timeout=config["max_duration_seconds"] + 1):
                try:
                    results.append(future.result())
                except Exception as error:  # noqa: BLE001 - individual observations must not fail the whole scan
                    row = futures[future]
                    results.append({"target": row.get("target"), "address": row.get("address"), "port": row.get("port"),
                                    "scheme": None, "status": "unknown", "source": SOURCE, "error": type(error).__name__,
                                    "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                                    "limitation": "This endpoint could not be observed within the configured limits."})
        except concurrent.futures.TimeoutError:
            pass
        for future, row in futures.items():
            if not future.done():
                future.cancel()
                results.append({"target": row.get("target"), "address": row.get("address"), "port": row.get("port"),
                                "scheme": None, "status": "unknown", "source": SOURCE, "error": "duration_budget",
                                "observed_at": datetime.now(UTC).isoformat(), "confidence": 0.0,
                                "limitation": "The configured duration budget expired before this endpoint was observed."})
    return sorted(results, key=lambda row: (str(row.get("target")), row.get("port") or 0))


def write_report(observations: list[dict[str, Any]], export_dir: Path, run_id: str, formats: list[str]) -> list[str]:
    if "csv" not in formats:
        return []
    fields = ("target", "address", "port", "scheme", "status_code", "http_version", "headers", "security_headers",
              "technology_hints", "redirects", "status", "source", "probe_location", "observed_at", "confidence", "limitation", "error")
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    rows = []
    for observation in observations:
        row = {key: observation.get(key) for key in fields}
        for key in ("headers", "security_headers", "technology_hints", "redirects"):
            row[key] = str(observation.get(key) or {})
        for key, value in row.items():
            if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                row[key] = "'" + value
        rows.append(row)
    writer.writerows(rows)
    path = export_dir / run_id / "http-fingerprinting.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(stream.getvalue(), encoding="utf-8")
    return [str(path)]
