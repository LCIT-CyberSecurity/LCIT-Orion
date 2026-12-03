"""Filtered target exports preserve the legacy format and safely serialize structured data."""
from __future__ import annotations

import csv
import io
import uuid


def test_target_export_default_text_is_backward_compatible_and_filterable(user):
    token = uuid.uuid4().hex[:10]
    target = user.post("/api/targets", json={"name": "Text Export", "value": f"export-{token}.example.org",
                                             "ports": "443", "description": "first line\nsecond line"}).json()
    response = user.get("/api/targets-export", params={"q": token})
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/plain")
    assert response.headers["content-disposition"] == 'attachment; filename="targets.txt"'
    assert response.text == f"{target['value']};443;first line second line\n"


def test_target_export_json_is_filtered_deterministic_and_distinguishes_missing_provenance(user, user2):
    token = uuid.uuid4().hex[:10]
    target = user.post("/api/targets", json={"name": f"Export {token}", "value": f"export-{token}.example.org",
                                             "description": "Résumé; value, with newline\nand quotes \"here\"",
                                             "tags": ["Équipe, sécurité"]}).json()
    user2.post("/api/targets", json={"name": f"Other {token}", "value": f"other-{token}.example.org"})
    params = {"format": "json", "q": token, "mine": "true"}
    first = user.get("/api/targets-export", params=params)
    second = user.get("/api/targets-export", params=params)
    assert first.status_code == 200 and first.headers["content-type"].startswith("application/json")
    assert first.headers["content-disposition"] == 'attachment; filename="targets.json"'
    assert first.content == second.content
    payload = first.json()
    assert payload["total"] == 1 and len(payload["items"]) == 1
    catalog = user.get("/api/targets/page", params={"q": token, "mine": "true", "limit": 200}).json()
    assert [item["id"] for item in payload["items"]] == [item["id"] for item in catalog["items"]]
    row = payload["items"][0]
    assert row == {"id": target["id"], "name": f"Export {token}", "value": f"export-{token}.example.org",
                   "kind": "fqdn", "ports": "", "description": "Résumé; value, with newline\nand quotes \"here\"",
                   "tags": ["Équipe, sécurité"], "si_ids": [], "dns": None}


def test_target_export_csv_round_trips_rfc4180_data_and_guards_formulas(user, auditor):
    token = uuid.uuid4().hex[:10]
    description = "\t=HYPERLINK(\"https://example.invalid\")\nRésumé, ligne 2"
    created = user.post("/api/targets", json={"name": f"=SUM(1,1) {token}", "value": f"csv-{token}.example.org",
                                               "description": description, "tags": ["sécurité, prod"]}).json()
    response = auditor.get("/api/targets-export", params={"format": "csv", "q": token})
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"] == 'attachment; filename="targets.csv"'
    records = list(csv.reader(io.StringIO(response.text, newline="")))
    assert records[0] == ["id", "name", "value", "kind", "ports", "description", "tags", "si_ids", "dns_provenance_json"]
    assert len(records) == 2
    row = records[1]
    assert row[0] == created["id"] and row[1] == "'=SUM(1,1) " + token
    assert row[5] == "'" + description
    assert row[6] == '["sécurité, prod"]' and row[7] == "[]" and row[8] == "null"


def test_target_export_validates_format_and_keeps_reader_authorization(user):
    import httpx
    from conftest import API

    assert user.get("/api/targets-export", params={"format": "xml"}).status_code == 422
    assert httpx.get(f"{API}/api/targets-export?format=json").status_code == 401
