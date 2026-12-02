from orion_app.services import http_fingerprinting as http
import time
import io
from http import client as http_client
import pytest
import socket


def endpoint(**updates):
    row = {"target": "web.example.test", "address": "192.0.2.10", "port": 80,
           "service": "http", "tunnel": "", "scope_targets": ["web.example.test"]}
    row.update(updates)
    return row


class Response:
    version = 11

    def __init__(self, status=200, headers=None):
        self.status = status
        self.headers = headers if headers is not None else [
            ("Server", "nginx/1.2"), ("Set-Cookie", "secret=value"),
            ("Content-Security-Policy", "default-src 'self'"),
        ]

    def getheaders(self):
        return self.headers

    def getheader(self, name):
        return next((value for key, value in self.headers if key.lower() == name.lower()), None)

    def read(self, *_):
        raise AssertionError("HTTP body must never be read")


class Connection:
    instances = []
    responses = []

    def __init__(self, host, port, address, timeout):
        self.host, self.port, self.address, self.timeout = host, port, address, timeout
        self.requests = []
        self.closed = False
        self.instances.append(self)

    def request(self, method, path, headers):
        assert method == "GET"
        assert "Cookie" not in headers and "Authorization" not in headers
        self.requests.append((path, headers))

    def getresponse(self):
        return type(self).responses.pop(0)

    def close(self):
        self.closed = True


def test_observes_allowlisted_headers_only_and_never_reads_body(monkeypatch):
    Connection.instances = []
    Connection.responses = [Response()]
    monkeypatch.setattr(http, "_PinnedHTTPConnection", Connection)
    result = http._request_one(endpoint(), http.validate_profile({"enabled": True}), time.monotonic() + 10)
    assert result["status"] == "observed" and result["status_code"] == 200
    assert result["headers"] == {"server": "nginx/1.2"}
    assert "set-cookie" not in str(result)
    assert result["technology_hints"][0]["confidence"] <= 0.3
    assert result["security_headers"]["content-security-policy"] is True


def test_same_origin_redirect_replays_no_query_and_cross_origin_is_blocked(monkeypatch):
    Connection.instances = []
    Connection.responses = [Response(302, [("Location", "/next?token=secret")]), Response()]
    monkeypatch.setattr(http, "_PinnedHTTPConnection", Connection)
    result = http._request_one(endpoint(), http.validate_profile({"enabled": True, "max_redirects": 2}), time.monotonic() + 10)
    assert result["status"] == "observed"
    assert [item[0] for conn in Connection.instances for item in conn.requests] == ["/", "/next"]
    assert "token" not in str(result)

    Connection.instances = []
    Connection.responses = [Response(302, [("Location", "http://169.254.169.254/latest/meta-data/")])]
    result = http._request_one(endpoint(), http.validate_profile({"enabled": True}), time.monotonic() + 10)
    assert result["status"] == "not_tested"
    assert "169.254.169.254" not in str(result)
    assert len(Connection.instances) == 1


def test_only_verified_http_rows_with_literal_addresses_are_selected(monkeypatch):
    Connection.instances = []
    Connection.responses = [Response()]
    monkeypatch.setattr(http, "_PinnedHTTPConnection", Connection)
    rows = http.fingerprint([
        endpoint(), endpoint(service="ssh", port=22), endpoint(address="", port=443),
    ], {"enabled": True})
    assert len(rows) == 1 and rows[0]["address"] == "192.0.2.10"


def test_absent_and_forged_headers_are_observations_not_exact_versions(monkeypatch):
    Connection.instances = []
    Connection.responses = [Response(headers=[("X-Powered-By", "nginx/99.0")])]
    monkeypatch.setattr(http, "_PinnedHTTPConnection", Connection)
    result = http._request_one(endpoint(), http.validate_profile({"enabled": True}), time.monotonic() + 10)
    assert result["headers"] == {"x-powered-by": "nginx/99.0"}
    assert result["technology_hints"] == [{"name": "nginx", "evidence": "x-powered-by response header",
                                          "confidence": 0.3, "status": "probable"}]
    assert "99.0" not in str(result["technology_hints"])

    Connection.responses = [Response(headers=[])]
    absent = http._request_one(endpoint(), http.validate_profile({"enabled": True}), time.monotonic() + 10)
    assert absent["headers"] == {} and absent["technology_hints"] == []


def test_connection_uses_pinned_address_without_dns_resolution(monkeypatch):
    class FakeSocket:
        def close(self): pass
    calls = []
    monkeypatch.setattr(http.socket, "getaddrinfo", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("DNS lookup")))
    monkeypatch.setattr(http.socket, "create_connection", lambda address, timeout: (calls.append((address, timeout)) or FakeSocket()))
    connection = http._PinnedHTTPConnection("web.example.test", 80, "192.0.2.10", 2)
    connection.connect()
    assert calls and calls[0][0] == ("192.0.2.10", 80)
    connection.close()


def test_timeout_stays_unknown_and_does_not_log_error_details(monkeypatch):
    class TimeoutConnection(Connection):
        def getresponse(self): raise socket.timeout("private response details")
    monkeypatch.setattr(http, "_PinnedHTTPConnection", TimeoutConnection)
    result = http._request_one(endpoint(), http.validate_profile({"enabled": True}), time.monotonic() + 10)
    assert result["status"] == "unknown"
    assert result["error"] == "TimeoutError"
    assert "private response details" not in str(result)


def test_profile_quotas_are_strict_and_default_is_off():
    assert http.validate_profile({})["enabled"] is False
    for bad in ({"enabled": True, "max_redirects": 4}, {"enabled": True, "timeout_seconds": 6},
                {"enabled": True, "max_parallelism": 9}, {"enabled": True, "unknown": True}):
        try:
            http.validate_profile(bad)
        except ValueError:
            continue
        raise AssertionError(f"unsafe profile accepted: {bad}")


def test_header_reader_enforces_line_and_total_byte_caps():
    reader = http._HeaderReader(io.BytesIO(b"x" * (http.MAX_HEADER_LINE + 1)))
    with pytest.raises(http_client.LineTooLong):
        reader.readline()
    reader = http._HeaderReader(io.BytesIO((b"x" * (http.MAX_HEADER_LINE - 1) + b"\n") * 5))
    for _ in range(4):
        reader.readline()
    with pytest.raises(http_client.HTTPException):
        reader.readline()


def test_header_reader_flush_is_safe_for_unbuffered_streams():
    reader = http._HeaderReader(io.BytesIO())
    assert reader.flush() is None
