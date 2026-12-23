import asyncio
import json
from pathlib import Path
from unittest.mock import MagicMock

import aiohttp
import pytest
from multidict import CIMultiDict

from threatcortex.ingestion import MAX_BYTES, IngestionError
from threatcortex.ingestion.fetch import KEV_MAX_BYTES, KEV_URL, fetch_kev, read_body
from threatcortex.kev.catalog import parse_catalog
from threatcortex.kev.cve import extract_cves

DATA = Path(__file__).with_name("fixtures").joinpath("kev.json").read_bytes()


def test_fixed_request(monkeypatch):
    async def stream(size):
        yield DATA

    response = MagicMock(status=200, content_length=len(DATA), headers=CIMultiDict())
    response.content.iter_chunked.return_value = stream(65536)
    context = MagicMock()
    context.__aenter__.return_value = response
    request = MagicMock(return_value=context)
    monkeypatch.setattr(aiohttp.ClientSession, "get", request)
    catalog = parse_catalog(asyncio.run(fetch_kev()))
    assert catalog.count == 1 and catalog.dateReleased.tzinfo
    assert KEV_URL == "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    request.assert_called_once_with(KEV_URL, allow_redirects=False)


@pytest.mark.parametrize("data", [
    b"", b"{", b"[]", b"\xff", b'{"count":NaN}', DATA.replace(b'"count":', b'"count":1,"count":'),
    b"[" * 2000 + b"]" * 2000,
])
def test_malformed(data):
    with pytest.raises(IngestionError) as failure:
        parse_catalog(data)
    assert failure.value.code == "invalid_catalog"


@pytest.mark.parametrize("field,bad", [
    ("count", 2), ("count", True), ("catalogVersion", "bad"), ("catalogVersion", "2024.02.30"),
    ("dateReleased", "2025-01-02"), ("dateReleased", "2025-13-01T00:00:00Z"),
    ("vulnerabilities", []), ("cveID", "CVE-2020-123"), ("cveID", "CVE-2020-１２３４"),
    ("cveID", "CVE-2020-" + "1" * 20), ("vendorProject", " "), ("product", None),
    ("requiredAction", "x" * 8193), ("dateAdded", "2025-02-30"), ("dueDate", 0),
    ("knownRansomwareCampaignUse", "Yes"), ("shortDescription", "bad\0value"),
])
def test_bad_fields(field, bad):
    data = json.loads(DATA)
    target = data if field in data else data["vulnerabilities"][0]
    target[field] = bad
    with pytest.raises(IngestionError, match="Invalid KEV catalog"):
        parse_catalog(json.dumps(data).encode())


def test_duplicate_and_missing_fields():
    data = json.loads(DATA)
    data["vulnerabilities"] *= 2
    data["count"] = 2
    with pytest.raises(IngestionError):
        parse_catalog(json.dumps(data).encode())
    data = json.loads(DATA)
    del data["vulnerabilities"][0]["requiredAction"]
    with pytest.raises(IngestionError):
        parse_catalog(json.dumps(data).encode())


def test_limits():
    assert KEV_MAX_BYTES == 8 * 1024 * 1024 and MAX_BYTES == 2 * 1024 * 1024
    assert parse_catalog(DATA.ljust(KEV_MAX_BYTES)).count == 1
    with pytest.raises(IngestionError, match="too large"):
        parse_catalog(b"x" * (KEV_MAX_BYTES + 1))


@pytest.mark.parametrize("declared", [None, KEV_MAX_BYTES + 1])
def test_oversized_transport(declared):
    async def stream(size):
        for _ in range(KEV_MAX_BYTES // size):
            yield b"x" * size
        yield b"x"

    response = MagicMock(status=200, content_length=declared, headers=CIMultiDict())
    response.content.iter_chunked.side_effect = stream
    with pytest.raises(IngestionError) as failure:
        asyncio.run(read_body(response, limit=KEV_MAX_BYTES))
    assert failure.value.details["limit_bytes"] == KEV_MAX_BYTES


def test_mentions():
    ids = extract_cves("cVe-2024-12345 (CVE-1999-0001) XCVE-2024-1234",
                       "CVE-2024-12345 CVE-2024-1234x CVE-2024-111 CVE-2024-" + "1" * 20)
    assert ids == {"CVE-2024-12345", "CVE-1999-0001"}
