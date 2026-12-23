import secrets

import pytest
import httpx

from threatcortex.api import main


pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
async def client(monkeypatch):
    # Run synchronous handlers inline for offline ASGI tests without thread wakeup sockets.
    async def inline(operation, *args, **values):
        return operation(*args, **values)

    monkeypatch.setattr("fastapi.routing.run_in_threadpool", inline)
    monkeypatch.setattr(main, "budget", main.ReadBudget())
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("API_BEARER_TOKEN", token)
    monkeypatch.setattr(main, "reader_engine", lambda: pytest.fail("unexpected database access"))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),
                                 base_url="http://test") as session:
        session.headers["Authorization"] = "Bearer " + token
        yield session


async def test_contract(client, monkeypatch):
    paths = (await client.get("/openapi.json")).json()["paths"]
    assert len(paths) == 7
    for path, methods in paths.items():
        if path == "/health":
            continue
        assert list(methods) == ["get"]
        assert methods["get"]["security"]
        url = path.replace("{id}", "1")
        auth = client.headers.pop("Authorization")
        assert (await client.get(url)).status_code == 401
        client.headers["Authorization"] = auth
        assert (await client.get(url, headers={"Authorization": "Bearer wrong"})).status_code == 401
        assert (await client.get(url + "?unknown=1")).status_code == 422
        assert (await client.post(url)).status_code == 405
    monkeypatch.delenv("API_BEARER_TOKEN")
    monkeypatch.setenv("AI_API_KEY", client.headers["Authorization"].split()[1])
    assert (await client.get("/api/v1/statistics")).status_code == 503
    assert (await client.get("/health")).json() == {"status": "ok"}


@pytest.mark.parametrize("query", [
    "limit=2.0", "offset=+1", "limit=0", "limit=51", "offset=-1", "offset=10001", "limit=2&limit=3",
    "priority=high", "category=bad", "source=a%27", "kev=0", "cve=CVE-2025-1",
    "sort=id%3BDROP", "order=random", "q=%00", "q=+", "q=" + "a" * 121,
    "published_from=2025-02-29", "published_from=2025-01-02&published_to=2025-01-01",
])
async def test_validation(client, query):
    response = await client.get("/api/v1/intelligence?" + query)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


async def test_safe_failure(client, monkeypatch):

    def broken():
        raise RuntimeError("sensitive internal message")

    monkeypatch.setattr(main, "reader_engine", broken)
    response = await client.get("/api/v1/intelligence", headers={"Origin": "https://example.org"})
    assert response.status_code == 503
    assert "sensitive" not in response.text
    assert "access-control-allow-origin" not in response.headers
    assert (await client.get("/api/v1/intelligence/0")).status_code == 422
    assert (await client.get("/api/v1/intelligence?q=" + "x" * 2049)).status_code == 414


async def test_synthetic_page(client, monkeypatch):
    async def inline(operation, *args, **values):
        return operation(*args, **values)

    def fake_read(operation, filters):
        assert operation is main.queries.articles
        assert filters.q == "' OR 1=1 --"
        return dict(items=[], limit=filters.limit, offset=filters.offset, has_more=False)

    monkeypatch.setattr("fastapi.routing.run_in_threadpool", inline)
    monkeypatch.setattr(main, "read", fake_read)
    response = await client.get("/api/v1/intelligence", params={"q": "' OR 1=1 --", "limit": 3})
    assert response.json() == dict(items=[], limit=3, offset=0, has_more=False)
    assert response.headers["cache-control"] == "no-store"


def test_local_launcher(monkeypatch):
    from threatcortex.api import __main__ as launcher

    token = secrets.token_urlsafe(32)
    monkeypatch.delenv("API_BEARER_TOKEN", raising=False)
    monkeypatch.setattr(launcher, "dotenv_values", lambda *a, **kw: {
        "API_BEARER_TOKEN": token, "AI_API_KEY": token,
    })
    options = {}
    monkeypatch.setattr(launcher.uvicorn, "run", lambda app, **kwargs: options.update(kwargs))
    launcher.main()
    assert options["host"] == "127.0.0.1" and not options["access_log"]
    assert "API_BEARER_TOKEN" not in main.os.environ


@pytest.mark.parametrize("query", [
    "sort=cvss%3BDROP", "sort=nvd&sort=cvss", "cve=CVE-2026-0001%27", "cve=all", "offset=10001",
])
async def test_vulnerability_validation(client, query):
    response = await client.get("/api/v1/vulnerabilities?" + query)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


async def test_budget_and_recovery(client, monkeypatch):
    from types import SimpleNamespace

    clock = SimpleNamespace(monotonic=lambda: 100.0)
    monkeypatch.setattr(main, "time", clock)
    assert all(main.budget.admit() for _ in range(60))
    response = await client.get("/api/v1/statistics")
    assert response.status_code == 429 and response.headers["retry-after"] == "1"
    assert (await client.get("/health")).status_code == 200
    assert (await client.get("/api/v1/statistics", headers={"Authorization": "Bearer wrong"})).status_code == 401
    clock.monotonic = lambda: 101.0
    assert sum(main.budget.admit() for _ in range(6)) == 5


async def test_api_slots_and_body_limits(client, monkeypatch):
    slots = main.BoundedSemaphore(1)
    monkeypatch.setattr(main, "read_slots", slots)
    with slots:
        response = await client.get("/api/v1/statistics")
        assert response.status_code == 503 and response.headers["retry-after"] == "1"
    monkeypatch.setattr(main, "reader_engine", lambda: None)
    assert (await client.get("/api/v1/statistics")).status_code == 503
    assert slots.acquire(blocking=False)
    slots.release()
    for headers in ({}, {"Transfer-Encoding": "chunked"}):
        response = await client.request("GET", "/api/v1/statistics", content=b"synthetic", headers=headers)
        assert response.status_code == 413 and "synthetic" not in response.text


def test_sanitized_server_format(monkeypatch):
    import logging
    import sys
    from threatcortex.api import __main__ as launcher

    options = {}
    monkeypatch.setattr(launcher, "dotenv_values", lambda *args, **kwargs: {})
    monkeypatch.setattr(launcher.uvicorn, "run", lambda app, **kwargs: options.update(kwargs))
    launcher.main()
    assert not options["access_log"] and not options["proxy_headers"]
    assert options["limit_concurrency"] == 32 and options["workers"] == 1
    assert options["ws"] == "none" and options["timeout_keep_alive"] == 3
    formatter = options["log_config"]["formatters"]["fixed"]["()"]()
    try:
        raise ValueError("synthetic-exception")
    except ValueError:
        record = logging.LogRecord("uvicorn.error", logging.ERROR, "", 0, "request %s",
                                   ("synthetic-query",), sys.exc_info(), sinfo="synthetic-stack")
    assert formatter.format(record) == "api.error"
