"""Offline tests: HTTP is a fake HttpService and no real key or address is used."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
from hermes_sdk.services import HttpError, HttpResponse
from hermes_sdk.testing import FakeServices, TestHost
from hermes_sdk.tools import ArgumentError

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("darkeye_plugin", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
darkeye = importlib.util.module_from_spec(_spec)
sys.modules["darkeye_plugin"] = darkeye
_spec.loader.exec_module(darkeye)

HIBR_KEY, BH_KEY = "hibr-test-key", "bh-test-key"
BOTH = {"HAVEIBEENRANSOM_API_KEY": HIBR_KEY, "BREACH_HOUSE_API_KEY": BH_KEY}
EMPTY_BH = {"ransomware": [], "breaches": [], "leads": [], "stealers": []}


class FakeHttp:
    def __init__(self, **answers):
        self.answers, self.calls = answers, []

    def request(self, method, url, *, headers=None, json=None, content=None, auth=None, timeout=30.0):
        self.calls.append((method, url, dict(headers or {})))
        answer = self.answers["hibr" if url.startswith("https://haveibeenransom.com/") else "bh"]
        if callable(answer):
            answer = answer(url)
        if isinstance(answer, Exception):
            raise answer
        status, body = answer if isinstance(answer, tuple) else (200, answer)
        return HttpResponse(status, {}, body if isinstance(body, bytes) else __import__("json").dumps(body).encode())


def run(http, arguments, secrets=BOTH):
    with TestHost(darkeye.plugin, services=FakeServices(secrets=secrets, http=http)) as host:
        return host.call_tool("darkeye_search", arguments)


def failure(value):
    text = value if isinstance(value, str) else json.dumps(getattr(value, "message", value))
    assert HIBR_KEY not in text and BH_KEY not in text
    return text


def source(number, **extra):
    return {"id_source": f"s{number}", "post_title": f"Source {number}", "leak_type": "ransomware_leak", **extra}


def test_domain_search_merges_both_products_and_keeps_listing_fields_only():
    http = FakeHttp(
        hibr={"sources": [source(1, group_name="grp", discovered="2026-01-02T03:04:05", password="hunter2")], "has_next": False},
        bh={**EMPTY_BH, "stealers": {"total": 1, "results": [{"id": 7, "name": "log", "website": "https://mail.example.com"}]}},
    )
    result = run(http, {"search_type": "domain", "query": " Example.COM. "})
    assert result["query"] == "example.com"
    assert result["products"] == ["HaveIBeenRansom", "Breach House"]
    assert [(r["product"], r["category"], r["id"]) for r in result["records"]] == [
        ("HaveIBeenRansom", "ransomware", "s1"),
        ("Breach House", "stealer", "7"),
    ]
    assert result["records"][0]["discovered"] == "2026-01-02"
    assert "hunter2" not in json.dumps(result)
    assert not result["truncated"] and not result["errors"]


def test_each_key_only_goes_to_its_own_host_and_never_in_the_url():
    http = FakeHttp(hibr={"sources": [], "has_next": False}, bh=EMPTY_BH)
    run(http, {"search_type": "email", "query": "bob@example.com"})
    assert [(url, headers["Authorization"]) for _, url, headers in http.calls] == [
        ("https://haveibeenransom.com/api/metadata/email/bob%40example.com", f"Bearer {HIBR_KEY}"),
        ("https://breach.house/api/v1/search?q=bob%40example.com&limit=25", f"Bearer {BH_KEY}"),
    ]


@pytest.mark.parametrize(("name", "product"), [("HAVEIBEENRANSOM_API_KEY", "HaveIBeenRansom"), ("BREACH_HOUSE_API_KEY", "Breach House")])
def test_a_product_without_a_key_is_not_queried(name, product):
    http = FakeHttp(hibr={"sources": [], "has_next": False}, bh=EMPTY_BH)
    result = run(http, {"search_type": "domain", "query": "example.com"}, {name: "k"})
    assert result["products"] == [product]
    assert len(http.calls) == 1


def test_no_key_or_an_unusable_key_makes_no_request():
    http = FakeHttp()
    for secrets in ({}, {"HAVEIBEENRANSOM_API_KEY": "bad\nkey"}):
        assert not darkeye._has_key(FakeServices(secrets=secrets))
        assert "No DarkEye API key" in failure(run(http, {"search_type": "domain", "query": "example.com"}, secrets))
    assert http.calls == []


def test_hibr_pages_are_followed_deduplicated_and_capped():
    pages = lambda url: {"sources": [source(url.rsplit("/", 1)[1]), source("dup")], "pagination": {"has_next": True}}
    http = FakeHttp(hibr=pages)
    result = run(http, {"search_type": "domain", "query": "example.com"}, {"HAVEIBEENRANSOM_API_KEY": "k"})
    assert len(http.calls) == 5
    assert len(result["records"]) == 6
    assert result["truncated"]


def test_breach_house_keeps_exact_matches_only():
    rows = [{"id": i, "name": n, "website": w} for i, (n, w) in enumerate([
        ("a", "example.com"), ("b", "notexample.com"), ("c", "example.com.au"), ("leak of example.com", ""), ("my-example.com", ""),
    ])]
    http = FakeHttp(bh={**EMPTY_BH, "breaches": rows})
    result = run(http, {"search_type": "domain", "query": "example.com"}, {"BREACH_HOUSE_API_KEY": "k"})
    assert [r["id"] for r in result["records"]] == ["0", "3"]
    rows = [{"id": i, "name": "x", "description": d} for i, d in enumerate(["to bob@example.com.", "xbob@example.com", "bob@example.com.au"])]
    http = FakeHttp(bh={**EMPTY_BH, "leads": rows})
    result = run(http, {"search_type": "email", "query": "bob@example.com"}, {"BREACH_HOUSE_API_KEY": "k"})
    assert [r["id"] for r in result["records"]] == ["0"]


def test_max_records_caps_the_total():
    http = FakeHttp(hibr={"sources": [source(i) for i in range(5)], "has_next": False}, bh=EMPTY_BH)
    result = run(http, {"search_type": "domain", "query": "example.com", "max_records": 3})
    assert len(result["records"]) == 3 and result["truncated"]


def test_one_failed_product_is_reported_beside_the_other():
    http = FakeHttp(hibr=(429, {}), bh=EMPTY_BH)
    result = run(http, {"search_type": "domain", "query": "example.com"})
    assert result["products"] == ["Breach House"]
    assert result["errors"] == {"HaveIBeenRansom": "HTTP 429 (rate or daily limit reached)"}


@pytest.mark.parametrize("answer", [
    (401, {}), (302, {}), (500, b"oops"), (200, b"<html>"), {"error": HIBR_KEY}, {"sources": "x", "has_next": False},
    {"sources": [{}], "has_next": False}, {"sources": []}, HttpError(f"refused {HIBR_KEY}", "refused"),
])
def test_total_failure_is_an_error_without_the_key(answer):
    http = FakeHttp(hibr=answer)
    message = failure(run(http, {"search_type": "domain", "query": "example.com"}, {"HAVEIBEENRANSOM_API_KEY": HIBR_KEY}))
    assert "HaveIBeenRansom" in message


@pytest.mark.parametrize(("kind", "query"), [("domain", "localhost"), ("domain", "10.0.0.1"), ("domain", "a b.com"), ("email", "example.com"), ("email", "a@b"), ("email", "")])
def test_invalid_input_makes_no_request(kind, query):
    http = FakeHttp()
    assert "Enter a" in failure(run(http, {"search_type": kind, "query": query}))
    assert http.calls == []


def test_unknown_search_type_is_rejected_by_the_schema():
    with pytest.raises(ArgumentError):
        run(FakeHttp(), {"search_type": "username", "query": "bob"})
