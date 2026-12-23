from datetime import UTC, datetime
from hashlib import sha256

import pytest

from threatcortex.ingestion import MAX_BYTES, IngestionError
from threatcortex.ingestion.normalize import canonicalize
from threatcortex.ingestion.parse import parse_feed


@pytest.fixture
def rss():
    return b"""<rss version="2.0"><channel>
    <item><title>First</title><guid isPermaLink="false">123</guid>
    <link>https://EXAMPLE.org/story?id=5&amp;utm_campaign=x#top</link>
    <pubDate>Wed, 02 Oct 2024 10:00:00 -0500</pubDate>
    <description><![CDATA[<b>Text</b><script>hidden()</script><img src="x"/>]]></description>
    </item>
    <item><title>Duplicate</title><link>https://example.org/story?id=5</link></item>
    </channel></rss>"""


@pytest.fixture
def atom():
    return b"""<feed xmlns="http://www.w3.org/2005/Atom">
    <entry><title>Notice</title><id>urn:notice:1</id>
    <link href="https://example.org/news"/><updated>2024-01-01T00:00:00Z</updated>
    <summary>Summary</summary><content>Full article</content></entry>
    </feed>"""


def test_rss(rss):
    record, = parse_feed(rss, "cisa")
    assert (record.source_id, record.source_name) == ("cisa", "CISA Alerts")
    assert record.title == "First"
    assert record.description == "Text"
    assert record.source_entry_id == "123"
    assert record.original_url.endswith("utm_campaign=x#top")
    assert record.canonical_url == "https://example.org/story?id=5"
    assert record.fingerprint == sha256(record.canonical_url.encode()).hexdigest()
    assert record.published_at == datetime(2024, 10, 2, 15, tzinfo=UTC)
    assert record.retrieved_at.tzinfo == UTC


def test_atom(atom):
    record, = parse_feed(atom, "sans")
    assert record.source_entry_id == "urn:notice:1"
    assert record.description == "Summary"
    assert record.published_at is None
    assert record.original_url == "https://example.org/news"


def test_query_fidelity():
    url = "HTTPS://Example.org:443/a?%75tm_term=x&a=%2F&a=2&blank=&FBCLID=y#frag"
    assert canonicalize(url) == "https://example.org/a?a=%2F&a=2&blank="


@pytest.mark.parametrize("data", [
    b"", b"<rss>", b"<html/>", b"<!DOCTYPE rss><rss><channel/></rss>",
    b"x" * (MAX_BYTES + 1), b"https://example.org/feed",
])
def test_invalid(data):
    with pytest.raises(IngestionError):
        parse_feed(data, "sans")


@pytest.mark.parametrize("link", [
    "javascript:alert(1)", "data:text/html,x", "file:///x", "//example.org",
    "https://user@example.org/", "https://127.0.0.1/", "https://example.org:999/",
])
def test_unsafe_links(atom, link):
    assert not parse_feed(atom.replace(b"https://example.org/news", link.encode()), "sans")


def test_limits():
    items = "".join(
        f"<item><title>{i}</title><link>https://example.org/{i}</link>"
        f"<description>{'x' * 600}</description></item>" for i in range(101)
    )
    records = parse_feed(f"<rss><channel>{items}</channel></rss>".encode(), "cisa")
    assert len(records) == 100
    assert len(records[0].description) == 500


def test_nested_markup_and_no_inherited_base():
    data = b"""<rss xml:base="https://example.org/"><channel>
    <item><title>Relative</title><link>article</link></item>
    <item><title>Safe</title><link>https://example.org/valid</link>
    <description><p>Visible</p><script>hidden()</script></description></item>
    </channel></rss>"""
    record, = parse_feed(data, "cisa")
    assert record.description == "Visible"


def test_cli_sample(monkeypatch, capsys):
    import json
    from unittest.mock import AsyncMock

    from threatcortex.ingestion import __main__ as cli

    items = "".join(
        f"<item><title>{i}</title><link>https://example.org/{i}?token=secret</link></item>"
        for i in range(5)
    )
    data = f"<rss><channel>{items}</channel></rss>".encode()
    monkeypatch.setattr(cli, "fetch", AsyncMock(return_value=data))
    monkeypatch.setattr("sys.argv", ["ingestion", "cisa"])
    assert cli.main() == 0
    output = capsys.readouterr().out
    assert "secret" not in output
    result = json.loads(output)
    assert result["count"] == 5 and len(result["sample"]) == 3


def test_cli_rejects_url(monkeypatch, capsys):
    from threatcortex.ingestion import __main__ as cli

    monkeypatch.setattr("sys.argv", ["ingestion", "https://example.org/?secret"])
    assert cli.main() == 1
    error = capsys.readouterr().err
    assert "Unapproved source" in error and "secret" not in error


@pytest.mark.parametrize("fragment", [
    b"<x>" * 63 + b"</x>" * 63,
    b"<x/>" * 19999,
    b"<x " + b" ".join(f'a{i}="1"'.encode() for i in range(65)) + b"/>",
    b'<x a="1" b="1" c="1"/>' * 14000,
    b"<" + b"x" * 513 + b"/>",
])
def test_feed_complexity_precedes_feedparser(fragment, monkeypatch):
    monkeypatch.setattr("threatcortex.ingestion.parse.feedparser.parse",
                        lambda *_a, **_kw: pytest.fail("over-budget tree reached feedparser"))
    with pytest.raises(IngestionError) as error:
        parse_feed(b"<rss><channel>" + fragment + b"</channel></rss>", "sans")
    assert error.value.code == "xml_complexity"


def test_xml_projection_budget():
    # Escaping the projected text would exceed the feed byte budget.
    data = b"<rss><channel><item><title><![CDATA[" + b"&" * 500000 + b"]]></title></item></channel></rss>"
    with pytest.raises(IngestionError) as error:
        parse_feed(data, "sans")
    assert error.value.code == "invalid_feed_size"
