"""HTTP client for the two DarkEye products with a public API.

* HaveIBeenRansom is read through its metadata endpoints, which list the ransomware leaks, data
  breaches and leaks where an email address or a domain appears. Its stealer endpoint is never
  called because it returns saved credentials.
* Breach House is read through its search endpoint, which covers ransomware victims, breaches,
  leads and stealer logs. That search is free text, so a record is kept only when it is about the
  exact email address or domain.

Requests go through ``services.http``, which never follows redirects, so each key only reaches
its own host.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable
from urllib.parse import quote, urlencode, urlsplit

from hermes_sdk.services import HttpError, HttpService

HIBR = "HaveIBeenRansom"
BREACH_HOUSE = "Breach House"

HIBR_URL = "https://haveibeenransom.com/api/metadata"
BREACH_HOUSE_URL = "https://breach.house/api/v1/search"
USER_AGENT = "HermesAgent/DarkEye"
TIMEOUT_SECONDS = 30.0

MAX_RECORDS_LIMIT = 200
# HaveIBeenRansom pages read per lookup, and Breach House results requested per section.
HIBR_MAX_PAGES = 5
BREACH_HOUSE_LIMIT = 25

# HaveIBeenRansom labels each source with a leak_type; anything else is a leak.
HIBR_CATEGORIES = {"ransomware_leak": "ransomware", "traditional_breach": "breach"}
# Breach House returns one section per source.
BREACH_HOUSE_CATEGORIES = {
    "ransomware": "ransomware",
    "breaches": "breach",
    "leads": "leads",
    "stealers": "stealer",
}
STATUS_MESSAGES = {
    401: "HTTP 401 (check the API key and plan)",
    403: "HTTP 403 (check the API key and plan)",
    429: "HTTP 429 (rate or daily limit reached)",
}

_MAX_TEXT = 512
_MATCH_TEXT = 4000

Record = dict[str, str]
Found = tuple[list[Record], bool]


class LookupFailed(Exception):
    """A product lookup failed. The message never contains the API key."""


def usable_key(value: str | None) -> str:
    """Return the key, or "" when it is unset or holds anything but visible ASCII."""
    key = (value or "").strip()
    return key if all("!" <= ch <= "~" for ch in key) else ""


def clean_text(value: object, limit: int = _MAX_TEXT) -> str:
    """Return single-line printable text, or "" for anything that is not text or a number."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    text = "".join(" " if ch.isspace() else ch for ch in text if ch.isspace() or unicodedata.category(ch)[0] != "C")
    return " ".join(text.split())[:limit]


def normalize_domain(value: str) -> str:
    """Return the lower-case ASCII form of a domain, or raise ``ValueError``."""
    message = "Enter a domain, such as example.com."
    try:
        domain = value.strip().lower().rstrip(".").encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(message) from exc
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit():
        raise ValueError(message)
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError(message)
    return domain


def normalize_email(value: str) -> str:
    """Return the lower-case form of an email address, or raise ``ValueError``."""
    message = "Enter an email address, such as name@example.com."
    email = value.strip().lower()
    local, _, domain = email.rpartition("@")
    if not local or "@" in local or any(ch.isspace() for ch in email):
        raise ValueError(message)
    try:
        normalize_domain(domain)
    except ValueError as exc:
        raise ValueError(message) from exc
    return email


def mentions_email(texts: list[str], email: str) -> bool:
    # "bob@example.com" must not match "xbob@example.com", "a!bob@example.com" or "bob@example.com.au".
    pattern = r"(?<![\w.!#$%&'*+/=?^`{|}~@-])" + re.escape(email) + r"(?![\w@+-]|\.\w)"
    return any(re.search(pattern, text, re.IGNORECASE) for text in texts)


def matches_domain(record: Record, domain: str) -> bool:
    website = record["website"]
    if website:
        try:
            host = normalize_domain(urlsplit(website if "://" in website else "//" + website).hostname or "")
        except ValueError:
            return False
        return host == domain or host.endswith("." + domain)
    pattern = r"(?<![\w-])" + re.escape(domain) + r"(?![\w-]|\.\w)"
    return re.search(pattern, record["title"].lower()) is not None


def build_record(product: str, category: str, item: dict) -> Record:
    """Keep the listing metadata only; nothing else in the item is read."""
    return {
        "product": product,
        "category": category,
        "id": clean_text(item.get("id_source") or item.get("victim_id") or item.get("id")),
        "title": clean_text(item.get("post_title") or item.get("name")),
        "website": clean_text(item.get("website")),
        "group": clean_text(item.get("group_name")),
        "country": clean_text(item.get("country")),
        "discovered": clean_text(item.get("discovered"))[:10],
    }


def _get(http: HttpService, url: str, key: str) -> dict:
    headers = {"Authorization": f"Bearer {key}", "Accept": "application/json", "User-Agent": USER_AGENT}
    try:
        response = http.request("GET", url, headers=headers, timeout=TIMEOUT_SECONDS)
    except HttpError as exc:
        raise LookupFailed(f"the request failed ({exc.reason})") from exc
    if response.status != 200:
        raise LookupFailed(STATUS_MESSAGES.get(response.status, f"HTTP {response.status}"))
    try:
        data = response.json()
    except ValueError as exc:
        raise LookupFailed("the response is not JSON") from exc
    if not isinstance(data, dict) or data.get("success") is False or "error" in data:
        raise LookupFailed("unexpected response")
    return data


def _items(value: object) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise LookupFailed("unexpected response")
    return value


def _identity(record: Record) -> str:
    return record["id"] or json.dumps(record, sort_keys=True)


def _hibr(http: HttpService, kind: str, term: str, key: str, max_records: int) -> Found:
    base = f"{HIBR_URL}/{kind}/{quote(term, safe='')}"
    records: dict[str, Record] = {}
    for page in range(1, HIBR_MAX_PAGES + 1):
        data = _get(http, base if page == 1 else f"{base}/{page}", key)
        items = _items(data["sources"] if "sources" in data else data.get("results"))
        pagination = data.get("pagination")
        has_next = data.get("has_next")
        if has_next is None and isinstance(pagination, dict):
            has_next = pagination.get("has_next")
        if not isinstance(has_next, bool):
            raise LookupFailed("unexpected response")
        for item in items:
            record = build_record(HIBR, HIBR_CATEGORIES.get(clean_text(item.get("leak_type")), "leak"), item)
            if not (record["id"] or record["title"] or record["website"]):
                raise LookupFailed("unexpected response")
            records.setdefault(_identity(record), record)
        if len(records) > max_records:
            return list(records.values())[:max_records], True
        if not has_next:
            return list(records.values()), False
    return list(records.values()), True


def _breach_house(http: HttpService, kind: str, term: str, key: str, max_records: int) -> Found:
    data = _get(http, f"{BREACH_HOUSE_URL}?{urlencode({'q': term, 'limit': BREACH_HOUSE_LIMIT})}", key)
    records: dict[tuple[str, str], Record] = {}
    truncated = False
    for source, category in BREACH_HOUSE_CATEGORIES.items():
        section, total = data.get(source), None
        if isinstance(section, dict):
            section, total = section.get("results"), section.get("total")
        items = _items(section)
        if isinstance(total, int) and not isinstance(total, bool):
            truncated |= total > len(items)
        else:
            truncated |= len(items) >= BREACH_HOUSE_LIMIT
        for item in items:
            record = build_record(BREACH_HOUSE, category, item)
            if kind == "email":
                fields = ("post_title", "name", "website", "description", "meta_description")
                matched = mentions_email([clean_text(item.get(name), _MATCH_TEXT) for name in fields], term)
            else:
                matched = matches_domain(record, term)
            if matched:
                records.setdefault((category, _identity(record)), record)
    return list(records.values())[:max_records], truncated or len(records) > max_records


_LOOKUPS: dict[str, Callable[[HttpService, str, str, str, int], Found]] = {HIBR: _hibr, BREACH_HOUSE: _breach_house}


def search(http: HttpService, kind: str, value: str, keys: dict[str, str], max_records: int) -> dict[str, object]:
    """Look up one email address or domain in every product that has a key.

    Raises ``ValueError`` when the value is not a valid email address or domain.
    """
    term = normalize_email(value) if kind == "email" else normalize_domain(value)
    records: list[Record] = []
    products: list[str] = []
    errors: dict[str, str] = {}
    truncated = False
    for product, lookup in _LOOKUPS.items():
        if product not in keys:
            continue
        try:
            found, more = lookup(http, kind, term, keys[product], max_records)
        except LookupFailed as exc:
            errors[product] = str(exc)
            continue
        products.append(product)
        records.extend(found)
        truncated |= more
    return {
        "provider": "DarkEye",
        "search_type": kind,
        "query": term,
        "products": products,
        "records": records[:max_records],
        "truncated": truncated or len(records) > max_records,
        "errors": errors,
    }
