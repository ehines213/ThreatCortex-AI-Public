from dataclasses import dataclass
from types import MappingProxyType

from . import IngestionError


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    url: str


SOURCES = MappingProxyType({
    source.id: source for source in (
        Source("cisa", "CISA Alerts", "https://www.cisa.gov/cybersecurity-advisories/alerts.xml"),
        Source("sans", "SANS Internet Storm Center", "https://isc.sans.edu/rssfeed.xml"),
        Source("securityweek", "SecurityWeek", "https://www.securityweek.com/feed/"),
        Source("krebs", "KrebsOnSecurity", "https://krebsonsecurity.com/feed/"),
    )
})


def lookup(source_id: str) -> Source:
    if source_id not in SOURCES:
        raise IngestionError("unapproved_source", "Unapproved source")
    return SOURCES[source_id]
