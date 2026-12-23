"""Authenticated, bounded reads of the fixed local v1 API."""
import asyncio
import io
import json
import os
import re
import stat

from threatcortex import deployment

import aiohttp
from dotenv import dotenv_values

from threatcortex.api import models
from threatcortex.ingestion.strict_json import decode

BASE = "http://127.0.0.1:8000/api/v1"
MAX_BYTES = 1024 * 1024
PAGES = {"intelligence": models.Article, "vulnerabilities": models.Vulnerability,
         "kev": models.Kev, "sources": models.Source}


class Unavailable(Exception):
    pass


class Authentication(Unavailable):
    pass


class Configuration(Unavailable):
    pass


def _token():
    if deployment.service():
        return deployment.credential("bearer")
    value = os.getenv("API_BEARER_TOKEN")
    if value is None:
        try:
            fd = os.open(".env", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as file:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or info.st_mode & 0o077 or info.st_size > 65536):
                    raise Configuration
                # Parse only the matching single-line setting, without expansion.
                for line in file.read(65537).splitlines():
                    if re.match(rb"^\s*(?:export\s+)?API_BEARER_TOKEN\s*=", line):
                        if value is not None:
                            raise Configuration
                        values = dotenv_values(stream=io.StringIO(line.decode("ascii")), interpolate=False)
                        value = values.get("API_BEARER_TOKEN")
        except (OSError, ValueError):
            raise Configuration from None
    if not value or not re.fullmatch(r"[A-Za-z0-9._~-]{32,256}", value):
        raise Configuration
    return value


async def _read(session, path, params, token, schema):
    headers = {"Authorization": "Bearer " + token, "Accept-Encoding": "identity"}
    base = "http://api:8000/api/v1" if deployment.service() == "dashboard" else BASE
    async with session.get(base + path, params=params, headers=headers, allow_redirects=False) as r:
        if r.status in (401, 403):
            raise Authentication
        if (r.status != 200 or r.content_type != "application/json"
                or r.headers.get("Content-Encoding", "identity") != "identity"
                or (r.content_length or 0) > MAX_BYTES):
            raise Unavailable
        body = bytearray()
        async for chunk in r.content.iter_chunked(16384):
            if len(body) + len(chunk) > MAX_BYTES:
                raise Unavailable
            body.extend(chunk)
    data = decode(bytes(body))
    # Never forward an echoed credential, even if escaped in the JSON transport.
    if token in json.dumps(data):
        raise Unavailable
    return schema.model_validate_json(bytes(body), strict=True)


async def _page(session, token, resource, params):
    schema = {"intelligence": models.Filters, "vulnerabilities": models.VulnerabilityFilters}.get(
        resource, models.Pagination
    )
    query = schema.model_validate(params).model_dump(mode="json", exclude_none=True, exclude_unset=True)
    page = await _read(session, "/" + resource, query, token, models.Page[PAGES[resource]])
    if (page.offset != query.get("offset", 0) or page.limit != query.get("limit", 25)
            or len(page.items) > page.limit or (page.has_more and len(page.items) < page.limit)):
        raise Unavailable
    return page


async def _request(resource, params):
    token = _token()
    timeout = aiohttp.ClientTimeout(total=7, connect=2, sock_read=5)
    async with asyncio.timeout(12), aiohttp.ClientSession(
        timeout=timeout, trust_env=False, auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        if resource in PAGES:
            return await _page(session, token, resource, params)
        if resource == "statistics":
            return await _read(session, "/statistics", {}, token, models.Statistics)
        if resource == "report":
            item_id = params["id"]
            if type(item_id) is int and 0 < item_id < 2**63:
                report = await _read(session, f"/intelligence/{item_id}", {}, token, models.Report)
                if report.id == item_id:
                    return report
        raise Unavailable


def get(resource, **params):
    try:
        return asyncio.run(_request(resource, params))
    except Unavailable:
        raise
    except Exception:
        raise Unavailable from None
