import asyncio
import json
import ssl
import socket
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest
from multidict import CIMultiDict

from threatcortex.ingestion import MAX_BYTES, IngestionError
from threatcortex.ingestion.fetch import fetch, public_address, read_body


@pytest.mark.parametrize("destination", [
    "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1",
    "240.0.0.1", "0.0.0.0", "::", "::1", "fe80::1", "fc00::1", "ff02::1",
    "::ffff:127.0.0.1", "2002:7f00:1::", "64:ff9b::7f00:1",
])
def test_blocked(destination):
    assert not public_address(destination)


@pytest.mark.parametrize("value", [
    "unknown", "bleepingcomputer", "https://www.bleepingcomputer.com/feed/",
    "https://www.cisa.gov/cybersecurity-advisories/alerts.xml",
    "https://user@www.cisa.gov/", "https://isc.sans.edu:8080/rssfeed.xml",
])
def test_source_selection(value):
    with pytest.raises(IngestionError, match="Unapproved"):
        asyncio.run(fetch(value))


def test_connection_uses_validated_answer(monkeypatch):
    # A second lookup would return loopback. Stop before creating a socket.
    def answer(ip):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

    dns = AsyncMock(side_effect=[answer("8.8.8.8"), answer("127.0.0.1")])
    attempted = []

    async def connect(**kwargs):
        attempted.extend(info[-1] for info in kwargs["addr_infos"])
        raise OSError
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", dns)
    monkeypatch.setattr("aiohappyeyeballs.start_connection", connect)
    with pytest.raises(IngestionError, match="Network"):
        asyncio.run(fetch("cisa"))
    assert dns.await_count == 1
    assert attempted == [("8.8.8.8", 443)]


def test_mixed_answers(monkeypatch):
    dns = AsyncMock(return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
        for ip in ("8.8.8.8", "10.0.0.1")
    ])
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", dns)
    with pytest.raises(IngestionError, match="DNS"):
        asyncio.run(fetch("sans"))


def response(status=200, encoding="identity", length=None, chunks=()):
    async def stream(size):
        for chunk in chunks:
            yield chunk

    reply = MagicMock(status=status, content_length=length)
    reply.headers = CIMultiDict({"Content-Encoding": encoding})
    reply.content.iter_chunked = stream
    return reply


@pytest.mark.parametrize("options", [
    {"status": 302}, {"status": 307}, {"encoding": "gzip"},
    {"length": MAX_BYTES + 1}, {"chunks": [b"x" * MAX_BYTES, b"x"]},
])
def test_rejected_response(options):
    with pytest.raises(IngestionError):
        asyncio.run(read_body(response(**options)))


@pytest.mark.parametrize("error", [TimeoutError(), aiohttp.ClientError("sensitive")])
def test_request_errors(monkeypatch, error):
    monkeypatch.setattr(aiohttp.ClientSession, "get", MagicMock(side_effect=error))
    with pytest.raises(IngestionError) as caught:
        asyncio.run(fetch("cisa"))
    assert "sensitive" not in str(caught.value)


def test_transport_settings(monkeypatch):
    def request(client, url, **options):
        assert url == "https://isc.sans.edu/rssfeed.xml"
        assert options["allow_redirects"] is False
        assert not client.trust_env and not client.auto_decompress
        assert client.headers["Accept-Encoding"] == "identity"
        assert client.timeout.total == 20
        assert client.timeout.connect == client.timeout.sock_read == 5
        context = MagicMock()
        context.__aenter__.return_value = response(chunks=[b"ok"])
        return context

    monkeypatch.setattr(aiohttp.ClientSession, "get", request)
    assert asyncio.run(fetch("sans")) == b"ok"


@pytest.mark.parametrize("source, options, expected", [
    ("securityweek", {"status": 403}, {
        "error_code": "unexpected_http_status", "error": "Unexpected HTTP status",
        "http_status": 403,
    }),
    ("sans", {"status": 301}, {
        "error_code": "unexpected_http_status", "error": "Unexpected HTTP status",
        "http_status": 301,
    }),
    ("cisa", {"length": MAX_BYTES + 10}, {
        "error_code": "response_too_large", "error": "Response too large",
        "limit_bytes": MAX_BYTES, "declared_bytes": MAX_BYTES + 10,
    }),
    ("cisa", {"chunks": [b"x" * MAX_BYTES, b"secret", b"unread"]}, {
        "error_code": "response_too_large", "error": "Response too large",
        "limit_bytes": MAX_BYTES, "observed_bytes": MAX_BYTES + 6,
    }),
])
def test_cli_response_diagnostics(monkeypatch, capsys, source, options, expected):
    from threatcortex.ingestion import __main__ as cli

    reply = response(**options)
    reply.headers["Set-Cookie"] = "sensitive"
    reply.reason = "private reason"
    if "chunks" not in options:
        reply.content.iter_chunked = MagicMock(side_effect=AssertionError("body read"))
    context = MagicMock()
    context.__aenter__.return_value = reply
    monkeypatch.setattr(aiohttp.ClientSession, "get", MagicMock(return_value=context))
    monkeypatch.setattr("sys.argv", ["ingestion", source])

    assert cli.main() == 1
    output = capsys.readouterr()
    assert not output.out
    assert json.loads(output.err) == {"count": 0, "source_id": source, **expected}


def test_exact_size_limit():
    assert MAX_BYTES == 2 * 1024 * 1024
    data = b"x" * MAX_BYTES
    assert asyncio.run(read_body(response(length=MAX_BYTES, chunks=[data]))) == data


def test_tls_verifies_approved_hostname(monkeypatch):
    dns = AsyncMock(return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))
    ])
    handshake = AsyncMock(side_effect=OSError)
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", dns)
    monkeypatch.setattr("aiohappyeyeballs.start_connection", AsyncMock(return_value=MagicMock()))
    monkeypatch.setattr(asyncio.BaseEventLoop, "create_connection", handshake)
    with pytest.raises(IngestionError, match="Network"):
        asyncio.run(fetch("sans"))
    options = handshake.await_args.kwargs
    assert options["server_hostname"] == "isc.sans.edu"
    assert options["ssl"].check_hostname
    assert options["ssl"].verify_mode == ssl.CERT_REQUIRED


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/", "https://8.8.8.8:443/", "https://[::1]/",
    "https://[2001:4860:4860::8888]/", "https://[::ffff:127.0.0.1]/",
    "https://[::ffff:7f00:1]:443/", "https://[fe80::1%25eth0]/",
    "https://2130706433/", "https://127.1/", "https://127.0.1/",
    "https://0177.0.0.1/", "https://0x7f000001/", "https://0x7f.0x1/",
    "https://127.0.0.1./", "https://%31%32%37.0.0.1/", "https://１２７.０.０.１/",
    "https://localhost/", "https://bad_host.example/", "https://a..example/",
    "https://-bad.example/", "https://bad-.example/", "https://example.org./",
    "https://" + "a" * 64 + ".example/", "https://" + "abc." * 63 + "org/",
    "http://example.org/", "https://user:secret@example.org/", "https://[::1",
    "https://example.org:/", "https://example.org:abc/", "https://example.org:65536/",
    "https://example.org:8443/", "https://example.org:443:443/", "https://exa\nmple.org/",
    "https://example.org\\@other.example/", "https:///feed", "", None,
])
def test_invalid_registry_url_fails_before_network(monkeypatch, url):
    from threatcortex.ingestion.sources import Source

    source = Source("test", "Synthetic source", url)
    monkeypatch.setattr("threatcortex.ingestion.fetch.lookup", lambda _: source)
    dns = AsyncMock(side_effect=AssertionError("unexpected DNS lookup"))
    connector = MagicMock(side_effect=AssertionError("unexpected connector"))
    session = MagicMock(side_effect=AssertionError("unexpected HTTP session"))
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", dns)
    monkeypatch.setattr(aiohttp, "TCPConnector", connector)
    monkeypatch.setattr(aiohttp, "ClientSession", session)

    with pytest.raises(IngestionError) as caught:
        asyncio.run(fetch("test"))
    assert caught.value.code == "invalid_source_config"
    assert str(caught.value) == "Invalid source configuration"
    dns.assert_not_called()
    connector.assert_not_called()
    session.assert_not_called()


def test_dns_hostnames_allow_approved_feeds_and_explicit_https_port():
    from threatcortex.ingestion.fetch import source_hostname
    from threatcortex.ingestion.sources import SOURCES

    for source in SOURCES.values():
        assert source_hostname(source.url)
    assert source_hostname("https://Feed-1.example.org:443/rss") == "feed-1.example.org"
