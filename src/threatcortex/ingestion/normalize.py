import re
import unicodedata
from calendar import timegm
from datetime import UTC, datetime
from hashlib import sha256
from html.parser import HTMLParser
from ipaddress import ip_address
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, computed_field, field_validator

from .fetch import public_address
from .sources import Source

TRACKERS = {"fbclid", "gclid", "msclkid", "mc_cid", "mc_eid"}


class PlainText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "template", "iframe"}:
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style", "template", "iframe"} and self.hidden:
            self.hidden -= 1

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def plain(value: str, limit: int) -> str:
    parser = PlainText()
    parser.feed(value)
    parser.close()
    text = " ".join(parser.parts)
    text = "".join(" " if unicodedata.category(c).startswith("C") else c for c in text)
    return " ".join(text.replace("<", "").replace(">", "").split())[:limit].strip()


def canonicalize(url: str) -> str:
    if any(c.isspace() or c in '\\<>"' or unicodedata.category(c).startswith("C") for c in url):
        raise ValueError("Invalid URL")
    parts = urlsplit(url)
    host = parts.hostname
    defaults = {"https": 443, "http": 80}
    if (not host or parts.scheme not in defaults or parts.username is not None
            or parts.port not in (None, defaults[parts.scheme]) or "%" in host):
        raise ValueError("Invalid article destination")
    try:
        address = ip_address(host)
    except ValueError:
        host = host.encode("idna").decode("ascii").lower()
        labels = host.split(".")
        if (len(labels) < 2 or not labels[-1][0:1].isalpha()
                or labels[-1] in {"localhost", "local", "internal"}
                or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                           for label in labels)):
            raise ValueError("Invalid hostname") from None
    else:
        if not public_address(host):
            raise ValueError("Nonpublic article address")
        host = f"[{address}]" if address.version == 6 else str(address)
    keep = []
    for pair in parts.query.split("&"):
        name = unquote_plus(pair.partition("=")[0]).lower()
        if not name.startswith("utm_") and name not in TRACKERS:
            keep.append(pair)
    return urlunsplit((parts.scheme, host, parts.path or "/", "&".join(keep), ""))


class IntelligenceRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source_id: str = Field(min_length=1)
    source_name: str = Field(min_length=1)
    title: str = Field(min_length=1, max_length=240)
    description: str = Field(max_length=500)
    original_url: str = Field(max_length=4096)
    published_at: AwareDatetime | None
    retrieved_at: AwareDatetime
    source_entry_id: str | None = Field(default=None, max_length=1024)

    @field_validator("published_at", "retrieved_at")
    @classmethod
    def utc(cls, value):
        return value.astimezone(UTC) if value else None

    @field_validator("original_url")
    @classmethod
    def check_url(cls, url):
        canonicalize(url)
        return url

    @computed_field
    @property
    def canonical_url(self) -> str:
        return canonicalize(self.original_url)

    @computed_field
    @property
    def fingerprint(self) -> str:
        return sha256(self.canonical_url.encode()).hexdigest()


def normalize(entry: dict, source: Source, retrieved: datetime) -> IntelligenceRecord:
    date = entry.get("published_parsed")
    return IntelligenceRecord(
        source_id=source.id, source_name=source.name,
        title=plain(entry.get("title", ""), 240),
        description=plain(entry.get("summary", ""), 500),
        original_url=entry.get("link", ""),
        published_at=datetime.fromtimestamp(timegm(date), UTC) if date else None,
        retrieved_at=retrieved, source_entry_id=entry.get("id") or None,
    )
