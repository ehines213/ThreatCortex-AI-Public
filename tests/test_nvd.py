import json
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest

from threatcortex.ingestion import IngestionError
from threatcortex.nvd import client, service
from threatcortex.nvd.parse import MAX_BYTES, parse_response

ID = "CVE-2025-1234"


def payload(metrics=None, ids=(ID,)):
    return json.dumps({
        "totalResults": len(ids), "startIndex": 0,
        "vulnerabilities": [{"cve": {
            "id": cve, "vulnStatus": "Analyzed", "published": "2025-01-01T00:00:00.000",
            "lastModified": "2025-02-01T00:00:00Z", "metrics": metrics or {},
            "descriptions": [{"lang": "en", "value": "Example"}],
            "references": [{"url": "https://example.invalid/never-follow"}],
        }} for cve in ids],
    }).encode()


def metric(version, score=8.1, kind="Primary", source="nvd@nist.gov"):
    data = {"version": version, "baseScore": score, "vectorString": "AV:N/AC:L"}
    entry = {"type": kind, "source": source, "cvssData": data}
    (entry if version == "2.0" else data)["baseSeverity"] = "HIGH"
    return entry


@pytest.mark.parametrize("version,key", [
    ("4.0", "cvssMetricV40"), ("3.1", "cvssMetricV31"),
    ("3.0", "cvssMetricV30"), ("2.0", "cvssMetricV2"),
])
def test_version(version, key):
    row = parse_response(payload({key: [metric(version)]}), [ID])[ID]
    assert row["cvss_version"] == version and str(row["base_score"]) == "8.1"
    assert row["severity"] == "HIGH" and row["metric_type"] == "Primary"
    assert row["published_at"].tzinfo and row["description"] == "Example"


def test_priority_and_missing():
    options = [metric("4.0", 9, "Secondary"), metric("4.0", 7, source="a"), metric("4.0", 8)]
    for order in (options, options[::-1]):
        data = payload({"cvssMetricV31": [metric("3.1", 10)], "cvssMetricV40": order})
        row = parse_response(data, [ID])[ID]
        assert row["base_score"] == 8 and row["metric_source"] == "nvd@nist.gov"
    assert parse_response(payload(), [ID])[ID]["base_score"] is None
    assert parse_response(payload({"cvssMetricV31": [metric("3.1", 0)]}), [ID])[ID]["base_score"] == 0
    assert parse_response(payload(ids=[]), [ID]) == {}


@pytest.mark.parametrize("score", [True, None, "9", -1, 10.1, 7.55, float("nan"), float("inf")])
def test_bad_score(score):
    with pytest.raises(IngestionError):
        parse_response(payload({"cvssMetricV31": [metric("3.1", score)]}), [ID])


@pytest.mark.parametrize("data", [
    b"{", b"{}", b"null", b"\xff", b'{"totalResults":0,"totalResults":1}',
    payload(ids=["CVE-2025-9999"]), payload(ids=[ID, ID]), payload().replace(b"2025-01", b"2025-99"),
    payload({"cvssMetricV31": [metric("4.0")]}),
])
def test_malformed(data):
    with pytest.raises(IngestionError, match="Invalid NVD response"):
        parse_response(data, [ID, "CVE-2025-0001"])


@pytest.mark.parametrize("ids", [[], [ID, ID], [ID + "&extra=1"], [f"CVE-2025-{i:04}" for i in range(21)]])
def test_reject_before_fetch(ids, monkeypatch):
    monkeypatch.setattr(client, "_fetch", MagicMock(side_effect=AssertionError))
    with pytest.raises(IngestionError):
        client.lookup(ids)


def test_fixed_endpoint_and_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "RATE_FILE", tmp_path / "rate")
    monkeypatch.setenv("NVD_API_KEY", "synthetic-key")
    request = AsyncMock(return_value=payload())
    monkeypatch.setattr(client, "_request", request)
    client.lookup([ID, "CVE-2025-0001"])
    request.assert_awaited_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-2025-1234,CVE-2025-0001",
        4 * 1024 * 1024, api_key="synthetic-key",
    )
    with pytest.raises(IngestionError, match="too large"):
        parse_response(b"x" * (MAX_BYTES + 1), [ID])


def test_header_and_rate_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "RATE_FILE", tmp_path / "rate")
    monkeypatch.setenv("NVD_API_KEY", "synthetic-key")

    def get(session, url, **kwargs):
        assert "synthetic-key" not in url
        assert session.headers["apiKey"] == "synthetic-key"
        assert not kwargs["allow_redirects"] and not session.trust_env
        context = MagicMock()
        context.__aenter__.return_value = MagicMock(status=429)
        return context

    monkeypatch.setattr(aiohttp.ClientSession, "get", get)
    with pytest.raises(IngestionError) as exc:
        client.lookup([ID])
    assert exc.value.code == "nvd_rate_limited" and exc.value.details == {"http_status": 429}
    assert "synthetic-key" not in str(exc.value)
    with pytest.raises(IngestionError, match="cooldown"):
        client.lookup([ID])


def test_spacing_and_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "RATE_FILE", tmp_path / "rate")
    monkeypatch.setenv("NVD_API_KEY", "")
    sleep = MagicMock()
    monkeypatch.setattr(client.time, "sleep", sleep)
    monkeypatch.setattr(client, "_request", AsyncMock(side_effect=[
        payload(), IngestionError("unexpected_http_status", "Unexpected HTTP status", http_status=404)
    ]))
    client.lookup([ID])
    assert client.lookup([ID]) == {}
    assert 6 < sleep.call_args.args[0] <= 7


def test_batch_failure_no_writes(monkeypatch):
    ids = [f"CVE-2025-{i:04}" for i in range(21)]
    monkeypatch.setattr(service, "_pending", lambda *a: ids)
    fetch = MagicMock(side_effect=[{}, IngestionError("nvd_rate_limited", "Rate limited")])
    monkeypatch.setattr(service, "lookup", fetch)
    monkeypatch.setattr(service, "_store", MagicMock(side_effect=AssertionError))
    with pytest.raises(IngestionError, match="Rate limited"):
        service.enrich(MagicMock(), 21)
    assert [call.args[0] for call in fetch.call_args_list] == [ids[:20], ids[20:]]


def test_cached_candidates_make_no_requests(monkeypatch):
    monkeypatch.setattr(service, "_pending", lambda *args: [])
    monkeypatch.setattr(service, "lookup", MagicMock(side_effect=AssertionError))
    result = service.enrich(MagicMock())
    assert result["requested"] == result["enriched"] == 0


def test_write_failure_exits_transaction_before_failure_history(monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    engine = MagicMock()
    transaction, failure_history = MagicMock(), MagicMock()
    engine.begin.side_effect = [transaction, failure_history]
    monkeypatch.setattr(service, "_pending", lambda *args: [ID])
    monkeypatch.setattr(service, "lookup", lambda ids: {ID: {"cve_id": ID}})
    monkeypatch.setattr(service, "_store", MagicMock(side_effect=SQLAlchemyError("private")))
    with pytest.raises(IngestionError, match="Database operation failed"):
        service.enrich(engine)
    assert transaction.__exit__.call_args.args[0] is SQLAlchemyError
    failure_history.__enter__.return_value.execute.assert_called_once()


def test_replayed_database_update_is_idempotent():
    from datetime import UTC, datetime
    from sqlalchemy.dialects import postgresql

    row = parse_response(payload(), [ID])[ID]
    row["retrieved_at"] = datetime.now(UTC)
    conn = MagicMock()
    conn.scalars.return_value.all.return_value = [ID]
    service._store(conn, [row])
    statement = conn.scalars.call_args.args[0].compile(dialect=postgresql.dialect())
    assert "ON CONFLICT (cve_id) DO UPDATE" in str(statement)
