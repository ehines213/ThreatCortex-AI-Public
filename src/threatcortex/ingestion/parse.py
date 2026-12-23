from datetime import UTC, datetime
from io import BytesIO
from itertools import islice
from xml.etree import ElementTree as ET

import feedparser
from defusedxml.ElementTree import DefusedXMLParser

from . import MAX_BYTES, IngestionError
from .dedup import unique
from .normalize import IntelligenceRecord, normalize
from .sources import lookup

ATOM = "{http://www.w3.org/2005/Atom}"
MAX_ENTRIES = 100


class FeedTree(ET.TreeBuilder):
    """Stop excessive structure before allocating the complete input tree."""

    def __init__(self):
        super().__init__()
        self.depth = self.elements = self.attributes = 0

    def start(self, tag, attrs):
        self.depth += 1
        self.elements += 1
        self.attributes += len(attrs)
        if (self.depth > 64 or self.elements > 20000 or self.attributes > 40000
                or len(attrs) > 64 or len(tag) > 512 or any(len(k) > 512 for k in attrs)):
            raise IngestionError("xml_complexity", "Feed structure exceeds limits")
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)


def bounded_xml(data: bytes) -> bytes:
    parser = DefusedXMLParser(target=FeedTree(), forbid_dtd=True, forbid_entities=True,
                              forbid_external=True)
    for start in range(0, len(data), 16384):
        parser.feed(data[start:start + 16384])
    root = parser.close()
    if root.tag == "rss" and (parent := root.find("channel")) is not None:
        tag = "item"
        fields = {"title", "link", "description", "pubDate", "guid"}
    elif root.tag == ATOM + "feed":
        parent = root
        tag = ATOM + "entry"
        fields = {ATOM + name for name in ("title", "link", "summary", "published", "id")}
    else:
        raise IngestionError("unsupported_feed", "Unsupported feed format")

    # Project only entry metadata. Exclude full content and feed-level URL bases.
    clean = ET.Element(root.tag)
    target = clean if parent is root else ET.SubElement(clean, "channel")
    for entry in islice(parent.iterfind(tag), MAX_ENTRIES):
        item = ET.SubElement(target, tag)
        for field in entry:
            if field.tag not in fields:
                continue
            # Keep only feed metadata, never nested items, xml:base or content URLs.
            attrs = {k: v for k, v in field.attrib.items()
                     if k in {"href", "rel", "type", "isPermaLink"}}
            child = ET.SubElement(item, field.tag, attrs)
            if len(field):
                if field.tag in {"title", "description", ATOM + "title", ATOM + "summary"}:
                    for node in field.iter():
                        if node.tag.split("}")[-1].lower() in {"script", "style", "iframe", "template"}:
                            node.text = None
                            node[:] = []
                    child.text = " ".join(field.itertext())
                    child.set("type", "text")
            else:
                child.text = field.text
    return ET.tostring(clean, encoding="utf-8")


def parse_feed(data: bytes, source_id: str) -> list[IntelligenceRecord]:
    source = lookup(source_id)
    retrieved = datetime.now(UTC)
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_BYTES:
        raise IngestionError("invalid_feed_size", "Invalid feed size")
    try:
        xml = bounded_xml(data)
        if len(xml) > MAX_BYTES:
            raise IngestionError("invalid_feed_size", "Invalid feed size")
        feed = feedparser.parse(BytesIO(xml), resolve_relative_uris=False)
        if feed.bozo:
            raise IngestionError("malformed_feed", "Malformed feed")
    except IngestionError:
        raise
    except Exception:
        # Parser exceptions may contain attacker-controlled text.
        raise IngestionError("malformed_feed", "Malformed feed") from None

    records = []
    for entry in feed.entries[:MAX_ENTRIES]:
        try:
            records.append(normalize(entry, source, retrieved))
        except (ValueError, OverflowError, OSError):
            continue
    return unique(records)
