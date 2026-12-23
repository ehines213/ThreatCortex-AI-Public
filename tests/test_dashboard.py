import json
import secrets
from pathlib import Path
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from threatcortex.api import models
from threatcortex.dashboard import client

APP = Path(client.__file__).with_name("app.py")
TIME = "2026-01-02T10:00:00Z"
HOSTILE = "![image](https://example.org/x) <script>alert(1)</script> **link**"
STATS = dict(intelligence=2, sources=1, vulnerabilities=1, kev_entries=0, enriched=0,
             by_priority={"High": 1}, unassessed=1, kev_last_sync=None)
ARTICLE = dict(source_names=[HOSTILE], id=5, title=HOSTILE, description=HOSTILE, priority="High", triage_score=55,
               max_cvss=None, relevance_score=60, categories=["Malware"], kev=None,
               first_seen=TIME, last_seen=TIME, assessed_at=TIME, published_at=None)
VULN = dict(cve_id="CVE-2026-1111", first_seen=TIME, last_seen=TIME, kev=False, nvd_status=None,
            base_score=None, severity=None, cvss_version=None, nvd_retrieved_at=None)
DRAFT = dict(summary="Researchers reported an issue.", ai_generated=True,
             requires_analyst_review=True, analyzed_at=TIME, prompt_version="summary-v6",
             key_findings=[dict(text="An issue was reported.", evidence_ids=["article"])],
             defensive_implications=["Review may help."], evidence_limitations=["Exposure is unknown."])
REPORT = dict(ARTICLE, provenance=[dict(source_id="sans", source_name=HOSTILE, published_at=None,
                                       retrieved_at=TIME)], vulnerabilities=[VULN],
              vulnerabilities_truncated=False, provenance_truncated=False, ai_summary=DRAFT)


class Reply:
    status = 200
    content_type = "application/json"
    headers = {}
    content_length = None

    def __init__(self, data, status=200):
        self.data = json.dumps(data).encode()
        self.content = self
        self.status = status

    async def iter_chunked(self, n):
        for i in range(0, len(self.data), n):
            yield self.data[i:i+n]

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass


@pytest.fixture
def transport(monkeypatch):
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("API_BEARER_TOKEN", token)
    mock = Mock(return_value=Reply(STATS))
    def session(**kwargs):
        assert kwargs["trust_env"] is False and not kwargs["auto_decompress"]
        assert kwargs["timeout"].total == 7
        result = Reply(None)
        result.get = mock
        return result

    monkeypatch.setattr(client.aiohttp, "ClientSession", session)
    return mock, token


def test_client(transport):
    mock, token = transport
    assert client.get("statistics").unassessed == 1
    url, = mock.call_args.args
    params = mock.call_args.kwargs
    assert url == "http://127.0.0.1:8000/api/v1/statistics"
    assert params["headers"]["Authorization"] == "Bearer " + token
    assert not params["allow_redirects"] and token not in url
    for resource, query in [("https://example.org", {}), ("report", {"id": "../"}),
                            ("intelligence", {"offset": 10001}), ("kev", {"q": "a"})]:
        with pytest.raises(client.Unavailable):
            client.get(resource, **query)
    mock.assert_called_once()
    mock.return_value = Reply(REPORT)
    assert client.get("report", id=5).ai_summary.ai_generated


def test_file_permissions(transport, tmp_path, monkeypatch):
    mock, token = transport
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("API_BEARER_TOKEN")
    file = tmp_path / ".env"
    file.write_text("API_BEARER_TOKEN=" + token)
    file.chmod(0o644)
    with pytest.raises(client.Configuration):
        client.get("statistics")
    mock.assert_not_called()
    file.chmod(0o600)
    assert client.get("statistics").sources == 1


@pytest.mark.parametrize("status", [301, 401, 403, 503])
def test_error_states(transport, status):
    mock, token = transport
    mock.return_value = Reply({"message": token}, status)
    app = AppTest.from_file(str(APP)).run()
    assert not app.exception and len(app.error) == 1
    assert ("authentication failed" in app.error[0].value) == (status in (401, 403))
    assert token not in str(app.main) and token not in str(app.sidebar)
    mock.assert_called_once()


def test_bad_data(transport):
    mock, token = transport
    for payload in [dict(STATS, secret=token), "x" * client.MAX_BYTES, {}, dict(STATS, sources="1")]:
        mock.return_value = Reply(payload)
        with pytest.raises(client.Unavailable):
            client.get("statistics")
    mock.side_effect = TimeoutError(token)
    app = AppTest.from_file(str(APP)).run()
    assert app.error and token not in app.error[0].value


def test_cve_search(transport):
    mock, _ = transport
    cve = "CVE-2026-999999"
    mock.return_value = Reply(dict(limit=10, offset=0, has_more=False, items=[dict(VULN, cve_id=cve)]))
    params = dict(cve=cve, sort="cvss", offset=0, limit=10)
    page = client.get("vulnerabilities", **params)
    assert page.items[0].cve_id == cve
    mock.assert_called_once()
    assert mock.call_args.args[0].endswith("/vulnerabilities")
    assert mock.call_args.kwargs["params"] == params


def click(app, name):
    next(button for button in app.button if button.label == name).click().run()
    assert not app.exception and not app.error, str(app.error)


@pytest.fixture
def dashboard(monkeypatch):
    calls = []
    def read(resource, **params):
        calls.append((resource, params))
        if resource == "statistics":
            return models.Statistics(**STATS)
        if resource == "report":
            return models.Report.model_validate_json(json.dumps(REPORT))
        source = dict(source_name=HOSTILE, source_id="sans", item_count=3, last_retrieved=TIME)
        kev = dict(cve_id=VULN["cve_id"], vendor=HOSTILE, product="Sample",
                   vulnerability_name="Example", date_added="2026-01-01", due_date="2026-02-01",
                   ransomware_use="Unknown", catalog_version="2026.01.01", retrieved_at=TIME)
        items = {"intelligence": [ARTICLE], "sources": [source], "vulnerabilities": [VULN], "kev": [kev]}
        offset = params.get("offset", 0)
        return models.Page[client.PAGES[resource]](items=items[resource], offset=offset,
                                                    limit=params["limit"], has_more=not offset)

    monkeypatch.setattr(client, "get", read)
    app = AppTest.from_file(str(APP), default_timeout=10).run()
    assert not app.exception and not app.error, str(app.error)
    return app, calls


def test_safe_report(dashboard):
    app, calls = dashboard
    assert len(app.metric) == 5
    click(app, "Refresh")
    assert len(calls) == 6
    click(app, "Report")
    assert any(HOSTILE in t.value for t in app.text)
    assert all(HOSTILE not in md.value and not md.proto.allow_html for md in app.markdown)
    assert not app.get("imgs") and not app.get("html")
    assert any(DRAFT["summary"] in t.value for t in app.text)
    assert "Analyst review required" in str([x.value for x in app.markdown])
    click(app, "Back to list")


def test_filters_and_pagination(dashboard):
    app, calls = dashboard
    click(app, "Threat Intelligence")
    app.text_input[0].set_value("needle")
    app.text_input[1].set_value("cve-2026-1111")
    app.selectbox[1].select("sans")
    app.selectbox[2].select("Malware")
    app.selectbox[3].select("High")
    app.selectbox[4].select("unknown")
    click(app, "Apply filters")
    assert calls[-1][1] == dict(q="needle", cve="CVE-2026-1111", category="Malware", source="sans",
                               priority="High", kev="unknown", sort="published_at", limit=10, offset=0)
    click(app, "Next")
    assert calls[-1][1]["offset"] == 10
    click(app, "Previous")
    assert calls[-1][1]["offset"] == 0


def test_other_pages(dashboard):
    app, calls = dashboard
    click(app, "Intelligence Sources")
    assert any(t.value == "sans" for t in app.text)
    click(app, "Vulnerability Intelligence")
    assert any("Severity unavailable" in t.value for t in app.text)
    app.text_input[0].set_value(VULN["cve_id"])
    click(app, "Search")
    assert calls[-1] == ("vulnerabilities", dict(cve=VULN["cve_id"], sort="last_seen", limit=10, offset=0))
    app.segmented_control[0].set_value("CISA KEV").run()
    assert not app.error and any("Due 2026" in t.value for t in app.text)


@pytest.mark.parametrize("draft", [None, dict(DRAFT, summary="My reasoning is private.")])
def test_rejection(dashboard, monkeypatch, draft):
    app, _ = dashboard
    monkeypatch.setitem(REPORT, "ai_summary", draft)
    click(app, "Report")
    assert app.info[0].value == "No validated AI summary available"
    assert all("private" not in t.value for t in app.text)


def test_filter_dates_and_clear(dashboard):
    from datetime import date

    app, calls = dashboard
    click(app, "Threat Intelligence")
    app.date_input[0].set_value(date(2026, 1, 3))
    app.date_input[1].set_value(date(2026, 1, 1))
    before = len(calls)
    click(app, "Apply filters")
    assert app.warning and len(calls) == before
    app.date_input[0].set_value(date(2026, 1, 1))
    click(app, "Apply filters")
    assert calls[-1][1]["published_from"] == "2026-01-01"
    click(app, "Clear")
    assert "published_from" not in calls[-1][1] and app.date_input[0].value is None


def test_echoed_token_and_invalid_draft(transport):
    mock, token = transport
    mock.return_value = Reply(dict(REPORT, title=token))
    with pytest.raises(client.Unavailable):
        client.get("report", id=5)
    for draft in (dict(DRAFT, reasoning="hidden"), dict(DRAFT, requires_analyst_review=False)):
        mock.return_value = Reply(dict(REPORT, ai_summary=draft))
        with pytest.raises(client.Unavailable):
            client.get("report", id=5)


def test_empty_page_and_safe_query(transport):
    mock, _ = transport
    mock.return_value = Reply(dict(items=[], offset=20, limit=10, has_more=False))
    query = dict(limit=10, offset=20, published_to="2026-01-01", q="&limit=50", kev="false")
    assert not client.get("intelligence", **query).items
    assert mock.call_args.kwargs["params"] == query
    assert mock.call_args.args[0].endswith("/intelligence")


def test_inventory_resets(dashboard):
    app, calls = dashboard
    click(app, "Vulnerability Intelligence")
    for label, key in [("Highest available CVSS", "cvss"), ("NVD-enriched first", "nvd"),
                       ("Most recent KEV additions", "kev_added")]:
        click(app, "Next")
        assert calls[-1][1]["offset"] == 10
        app.selectbox[0].select(label).run()
        assert not app.error and calls[-1][1] == dict(offset=0, sort=key, limit=10)
    click(app, "Next")
    app.text_input[0].set_value("cve-2026-1111")
    click(app, "Search")
    assert calls[-1][1] == dict(offset=0, limit=10, cve="CVE-2026-1111", sort="kev_added")
    click(app, "Clear")
    assert calls[-1][1] == dict(offset=0, limit=10, sort="last_seen")
    assert app.text_input[0].value == "" and app.selectbox[0].value == "Recently observed"


def test_article_resets_and_attribution(dashboard):
    app, calls = dashboard
    click(app, "Threat Intelligence")
    assert sum(t.value == HOSTILE for t in app.text) == 2
    assert all(HOSTILE not in md.value for md in app.markdown)
    click(app, "Next")
    app.selectbox[0].select("Triage score")
    app.selectbox[3].select("High")
    click(app, "Apply filters")
    assert calls[-1][1] == dict(offset=0, limit=10, sort="triage_score", priority="High")
    click(app, "Next")
    click(app, "Clear")
    assert calls[-1][1] == dict(offset=0, limit=10)
    assert app.selectbox[0].value == "Published" and app.selectbox[3].value is None


def test_coverage(dashboard, monkeypatch):
    app, _ = dashboard
    monkeypatch.setitem(STATS, "vulnerabilities", 8)
    monkeypatch.setitem(STATS, "enriched", 3)
    click(app, "Refresh")
    assert "3 of 8 CVEs (37.5%)" in app.get("progress")[0].proto.text
    monkeypatch.setitem(STATS, "vulnerabilities", 0)
    monkeypatch.setitem(STATS, "enriched", 0)
    click(app, "Refresh")
    assert "coverage unavailable" in app.info[0].value


def test_inventory_reentry(dashboard):
    app, calls = dashboard
    click(app, "Vulnerability Intelligence")
    click(app, "Next")
    click(app, "Overview")
    click(app, "Vulnerability Intelligence")
    assert calls[-1][1] == dict(offset=0, limit=10, sort="last_seen")


def test_dashboard_text_only_boundary():
    """Reassess Pillow reachability before introducing any image-processing path."""
    import ast

    for source in APP.parent.glob("*.py"):
        for node in ast.walk(ast.parse(source.read_text())):
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] != "PIL"
            elif isinstance(node, ast.Import):
                assert all(a.name.split(".")[0] != "PIL" for a in node.names)
            elif isinstance(node, ast.Attribute):
                assert node.attr not in {"image", "camera_input", "file_uploader", "ImageMath"}
