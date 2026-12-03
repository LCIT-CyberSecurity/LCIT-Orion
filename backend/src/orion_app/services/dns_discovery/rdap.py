"""Bounded RDAP lookups using the authoritative IANA DNS bootstrap registry.

The caller must opt in per authorized public-domain monitor. This module never accepts a
user-supplied server URL, follows redirects, uses environment proxies, or logs queried names.
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time
from contextlib import AbstractContextManager
from urllib.parse import quote, urlsplit, urlunsplit

import dns.exception
import dns.resolver
import httpx

from .lookalike import _ascii_domain
from .policy import is_public_domain

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_TTL_SECONDS = 6 * 60 * 60
MAX_BOOTSTRAP_BYTES = 2 * 1024 * 1024
MAX_BOOTSTRAP_SECONDS = 8.0
_REQUEST_TIMEOUT = httpx.Timeout(connect=3.0, read=3.0, write=2.0, pool=2.0)
_CACHE_LOCK = threading.Lock()
_BOOTSTRAP_CACHE: tuple[float, dict[str, tuple[str, ...]]] | None = None


class RdapLookupError(RuntimeError):
    """The authoritative RDAP result could not be established safely."""


_DNS_LOOKUP_SECONDS = 4.0


def _lookup_host_addresses(host: str) -> tuple[str, ...]:
    """Resolve A and AAAA through the configured DNS servers within one shared deadline."""
    resolver = dns.resolver.Resolver(configure=True)
    deadline = time.monotonic() + _DNS_LOOKUP_SECONDS
    addresses: list[str] = []
    absolute_host = host.rstrip(".") + "."
    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RdapLookupError("RDAP service DNS lookup timed out")
        try:
            answer = resolver.resolve(absolute_host, record_type, search=False, lifetime=remaining)
        except dns.resolver.NoAnswer:
            continue
        except dns.exception.DNSException as error:
            raise RdapLookupError("RDAP service could not be resolved safely") from error
        addresses.extend(record.address for record in answer)
    return tuple(dict.fromkeys(addresses))


def _resolve_public_addresses(host: str) -> tuple[str, ...]:
    """Resolve once and reject the whole answer set unless every address is globally routable."""
    addresses: list[str] = []
    for value in _lookup_host_addresses(host):
        try:
            address = ipaddress.ip_address(value.split("%", 1)[0])
        except ValueError:
            raise RdapLookupError("RDAP service resolved to an invalid address") from None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if not address.is_global:
            raise RdapLookupError("RDAP service resolved to a non-public address")
        addresses.append(address.compressed)
    if not addresses:
        raise RdapLookupError("RDAP service resolved to no addresses")
    return tuple(dict.fromkeys(addresses))


def _pinned_stream(
    client: httpx.Client, method: str, url: str, *, headers: dict[str, str]
) -> AbstractContextManager[httpx.Response]:
    """Connect to a validated IP while retaining the original HTTP Host and TLS SNI identity."""
    parts = urlsplit(url)
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        host = None
        port = None
    if parts.scheme != "https" or not host or parts.username or parts.password or port not in (None, 443):
        raise RdapLookupError("RDAP service URL is invalid")

    address = _resolve_public_addresses(host)[0]
    pinned_host = f"[{address}]" if ":" in address else address
    pinned_url = urlunsplit(("https", pinned_host, parts.path, parts.query, ""))
    request_headers = {**headers, "Host": host}
    return client.stream(method, pinned_url, headers=request_headers, extensions={"sni_hostname": host})


def _safe_service_url(value: str) -> str | None:
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if (parts.scheme != "https" or not host or parts.username or parts.password or parts.query or parts.fragment
            or port not in (None, 443) or "." not in host or host.endswith((".localhost", ".local", ".internal"))):
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    return urlunsplit(("https", parts.netloc, parts.path.rstrip("/") + "/", "", ""))


def _read_limited(response: httpx.Response, *, limit: int, deadline: float) -> bytes:
    try:
        length = int(response.headers.get("content-length", "0"))
    except ValueError:
        raise RdapLookupError("Invalid RDAP response length") from None
    if length < 0 or length > limit:
        raise RdapLookupError("RDAP response exceeds the configured size limit")
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > limit or time.monotonic() > deadline:
            raise RdapLookupError("RDAP bootstrap exceeded the configured limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _bootstrap_services(client: httpx.Client) -> dict[str, tuple[str, ...]]:
    global _BOOTSTRAP_CACHE
    now = time.monotonic()
    with _CACHE_LOCK:
        if _BOOTSTRAP_CACHE and _BOOTSTRAP_CACHE[0] > now:
            return _BOOTSTRAP_CACHE[1]
        deadline = now + MAX_BOOTSTRAP_SECONDS
        try:
            with _pinned_stream(client, "GET", BOOTSTRAP_URL, headers={"Accept": "application/json"}) as response:
                if 300 <= response.status_code < 400:
                    raise RdapLookupError("IANA RDAP bootstrap redirects are not followed")
                if response.status_code != 200:
                    raise RdapLookupError("IANA RDAP bootstrap is unavailable")
                raw = _read_limited(response, limit=MAX_BOOTSTRAP_BYTES, deadline=deadline)
            document = json.loads(raw)
        except (httpx.HTTPError, json.JSONDecodeError, UnicodeDecodeError) as error:
            raise RdapLookupError("IANA RDAP bootstrap could not be read") from error
        services: dict[str, list[str]] = {}
        entries = document.get("services") if isinstance(document, dict) else None
        if not isinstance(entries, list):
            raise RdapLookupError("IANA RDAP bootstrap has an invalid format")
        for item in entries:
            if not isinstance(item, list) or len(item) != 2 or not isinstance(item[0], list) or not isinstance(item[1], list):
                continue
            urls = [safe for raw_url in item[1] if isinstance(raw_url, str) and (safe := _safe_service_url(raw_url))]
            for raw_tld in item[0]:
                if isinstance(raw_tld, str) and raw_tld.isascii() and raw_tld:
                    services.setdefault(raw_tld.lower(), []).extend(urls)
        frozen = {tld: tuple(dict.fromkeys(urls)) for tld, urls in services.items() if urls}
        _BOOTSTRAP_CACHE = (time.monotonic() + BOOTSTRAP_TTL_SECONDS, frozen)
        return frozen


def _domain_url(domain: str, services: dict[str, tuple[str, ...]]) -> str:
    tld = domain.rsplit(".", 1)[-1]
    urls = services.get(tld, ())
    if not urls:
        raise RdapLookupError("No authoritative HTTPS RDAP service is listed for this TLD")
    # The service host comes only from IANA's fixed HTTPS bootstrap; user input is only the validated path segment.
    return urls[0] + "domain/" + quote(domain, safe=".-")


def lookup_domain(domain: str, *, transport: httpx.BaseTransport | None = None) -> bool:
    """Return registered (200) or not observed (404); fail closed on ambiguity and redirects."""
    canonical = _ascii_domain(domain)
    if not is_public_domain(canonical):
        raise RdapLookupError("RDAP is limited to authorized public-domain candidates")
    try:
        with httpx.Client(timeout=_REQUEST_TIMEOUT, follow_redirects=False, trust_env=False, transport=transport,
                          headers={"Accept": "application/rdap+json, application/json", "User-Agent": "Orion-RDAP-lookup/1.0"}) as client:
            services = _bootstrap_services(client)
            url = _domain_url(canonical, services)
            with _pinned_stream(client, "GET", url, headers={}) as response:
                if 300 <= response.status_code < 400:
                    raise RdapLookupError("RDAP redirects are not followed")
                if response.status_code == 200:
                    return True
                if response.status_code == 404:
                    return False
                raise RdapLookupError("RDAP returned an inconclusive status")
    except httpx.TimeoutException as error:
        raise RdapLookupError("RDAP request timed out") from error
    except httpx.HTTPError as error:
        raise RdapLookupError("RDAP request failed") from error
