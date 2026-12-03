"""Paginated target catalog behavior and backwards-compatible list contract."""
from __future__ import annotations

import uuid


def test_target_catalog_pages_more_than_2000_rows_without_gaps(user):
    token = uuid.uuid4().hex[:12]
    values = "\n".join(f"catalog-{token}-{number:04d}.example.org" for number in range(2001))
    imported = user.post("/api/targets/import", json={"text": values})
    assert imported.status_code == 200 and imported.json()["created"] == 2001

    ids: list[str] = []
    page_values: list[str] = []
    for offset in range(0, 2001, 200):
        response = user.get("/api/targets/page", params={"q": f"catalog-{token}", "limit": 200, "offset": offset})
        assert response.status_code == 200, response.text
        page = response.json()
        assert page["total"] == 2001 and page["limit"] == 200 and page["offset"] == offset
        ids.extend(item["id"] for item in page["items"])
        page_values.extend(item["value"] for item in page["items"])
    expected_values = {f"catalog-{token}-{number:04d}.example.org" for number in range(2001)}
    assert len(ids) == len(set(ids)) == len(page_values) == 2001
    assert set(page_values) == expected_values
    assert page_values == sorted(page_values)  # fixed, stable ordering across page boundaries

    legacy = user.get("/api/targets", params={"q": f"catalog-{token}"})
    assert legacy.status_code == 200 and isinstance(legacy.json(), list)
    assert len(legacy.json()) == 2000  # legacy cap and response shape remain unchanged


def test_target_catalog_filters_escape_like_metacharacters_and_keep_reader_access(user, auditor, operator):
    token = uuid.uuid4().hex[:10]
    literal = operator.post("/api/targets", json={"name": f"literal_{token}%_needle", "value": f"literal-{token}.example.org"}).json()
    broader = operator.post("/api/targets", json={"name": f"literalX{token}ZZneedle", "value": f"other-{token}.example.org"}).json()

    response = auditor.get("/api/targets/page", params={"q": f"literal_{token}%_needle", "limit": 20})
    assert response.status_code == 200
    assert [item["id"] for item in response.json()["items"]] == [literal["id"]]
    assert broader["id"] not in {item["id"] for item in response.json()["items"]}
    assert user.get("/api/targets/page", params={"q": f"literal_{token}%_needle"}).json()["total"] == 1


def test_target_catalog_validates_pagination_and_filters_combined(user, operator):
    si = operator.post("/api/information-systems", json={"name": f"page-si-{uuid.uuid4().hex[:6]}"}).json()
    target = user.post("/api/targets", json={"name": "combined catalog target", "value": f"combined-{uuid.uuid4().hex[:8]}.example.org",
                                              "tags": ["catalog-page"], "si_ids": [si["id"]]}).json()
    page = user.get("/api/targets/page", params={"q": "combined catalog", "tag": "catalog-page", "si": si["id"], "mine": "true"})
    assert page.status_code == 200 and page.json()["total"] == 1
    assert page.json()["items"][0]["id"] == target["id"]
    for params in ({"limit": 0}, {"limit": 201}, {"offset": -1}, {"offset": 1_000_001}):
        assert user.get("/api/targets/page", params=params).status_code == 422, params


def test_target_catalog_requires_reader_authentication(user):
    import httpx
    from conftest import API

    anonymous = httpx.get(f"{API}/api/targets/page")
    assert anonymous.status_code == 401
    assert user.get("/api/targets/page").status_code == 200
