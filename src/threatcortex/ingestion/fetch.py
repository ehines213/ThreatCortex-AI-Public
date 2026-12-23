import asyncio
import re
import socket
from ipaddress import IPv6Address, ip_address, ip_network
from urllib.parse import urlsplit

import aiohttp
from aiohttp.abc import ResolveResult

from . import MAX_BYTES, IngestionError
from .sources import lookup

DEADLINE = 20
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MAX_BYTES = 8 * 1024 * 1024


def public_address(value: str) -> bool:
    addr = ip_address(value)
    if not addr.is_global or addr.is_multicast or addr.is_reserved:
        return False
    if isinstance(addr, IPv6Address):
        # Exclude scoped, transition and translated addresses.
        return (
            addr.scope_id is None
            and addr in ip_network("2000::/3")
            and addr not in ip_network("2002::/16")
            and addr not in ip_network("2001::/23")
            and addr not in ip_network("3fff::/20")
        )
    return addr not in ip_network("192.0.0.0/24")


class PublicResolver(aiohttp.ThreadedResolver):
    def __init__(self, hostname: str):
        super().__init__()
        self.hostname = hostname

    async def resolve(self, host: str, port: int = 0,
                      family: socket.AddressFamily = socket.AF_UNSPEC) -> list[ResolveResult]:
        if host != self.hostname or port != 443:
            raise IngestionError("unexpected_destination", "Unexpected destination")
        answers = await super().resolve(host, port, family)
        if not answers or any(
            item["port"] != 443 or not public_address(item["host"]) for item in answers
        ):
            raise IngestionError("unsafe_dns", "No safe DNS answer")
        # TCPConnector connects to these numeric addresses, without a second lookup.
        return answers


async def read_body(response: aiohttp.ClientResponse, *, limit: int = MAX_BYTES) -> bytes:
    if response.status != 200:
        raise IngestionError(
            "unexpected_http_status", "Unexpected HTTP status", http_status=response.status
        )
    encodings = response.headers.getall("Content-Encoding", [])
    if any(value.strip().lower() != "identity" for value in encodings):
        raise IngestionError("unsupported_encoding", "Unsupported content encoding")
    declared = response.content_length
    if declared is not None and declared > limit:
        raise IngestionError(
            "response_too_large", "Response too large",
            limit_bytes=limit, declared_bytes=declared,
        )
    body = bytearray()
    async for chunk in response.content.iter_chunked(65536):
        observed = len(body) + len(chunk)
        if observed > limit:
            raise IngestionError(
                "response_too_large", "Response too large",
                limit_bytes=limit, declared_bytes=declared, observed_bytes=observed,
            )
        body.extend(chunk)
    return bytes(body)


DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def source_hostname(url: str) -> str:
    """Require an unambiguous DNS authority before aiohttp can skip resolution."""
    invalid = IngestionError("invalid_source_config", "Invalid source configuration")
    # urlsplit silently strips some control characters. Check the raw input first.
    if not isinstance(url, str) or not re.fullmatch(r"[!-~]+", url) or "\\" in url or "#" in url:
        raise invalid
    try:
        target = urlsplit(url)
        host = target.hostname
    except ValueError:
        raise invalid from None

    # Match the entire authority to exclude userinfo, brackets and malformed ports.
    if (target.scheme != "https" or not host or len(host) > 253
            or target.netloc.lower() not in (host, f"{host}:443")):
        raise invalid
    labels = host.split(".")
    # A letter-leading final label excludes decimal, octal and 0x IPv4 forms.
    if (len(labels) < 2 or not all(DNS_LABEL.fullmatch(label) for label in labels)
            or not labels[-1][0].isalpha()):
        raise invalid
    return host


async def fetch(source_id: str) -> bytes:
    return await _request(lookup(source_id).url, MAX_BYTES)


async def fetch_kev() -> bytes:
    return await _request(KEV_URL, KEV_MAX_BYTES)


async def _request(url: str, limit: int, *, api_key: str | None = None) -> bytes:
    hostname = source_hostname(url)
    headers = {"Accept-Encoding": "identity"}
    if api_key:
        if hostname != "services.nvd.nist.gov" or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", api_key):
            raise IngestionError("invalid_nvd_key", "Invalid NVD key configuration")
        headers["apiKey"] = api_key
    try:
        async with asyncio.timeout(DEADLINE):
            connector = aiohttp.TCPConnector(
                resolver=PublicResolver(hostname), use_dns_cache=False, ssl=True
            )
            timeout = aiohttp.ClientTimeout(total=DEADLINE, connect=5, sock_read=5)
            async with aiohttp.ClientSession(
                connector=connector, timeout=timeout, trust_env=False,
                auto_decompress=False, headers=headers,
                cookie_jar=aiohttp.DummyCookieJar(),
            ) as client:
                async with client.get(url, allow_redirects=False) as response:
                    return await read_body(response, limit=limit)
    except TimeoutError:
        raise IngestionError("request_timeout", "Request timed out") from None
    except (aiohttp.ClientError, OSError, ValueError):
        raise IngestionError("network_error", "Network request failed") from None
