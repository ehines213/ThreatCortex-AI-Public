from datetime import date, datetime
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from threatcortex.analysis.guards import Summary
from threatcortex.assessment.rules import CATEGORIES
from threatcortex.kev.cve import CVE_PATTERN

Priority = Literal["Low", "Medium", "High", "Urgent"]


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Pagination(Empty):
    limit: int = Field(default=25, ge=1, le=50)
    offset: int = Field(default=0, ge=0, le=10000)


class VulnerabilityFilters(Pagination):
    cve: str | None = Field(None, pattern=f"^{CVE_PATTERN}$", description="Exact uppercase CVE ID")
    sort: Literal["cve_id", "last_seen", "nvd", "cvss", "kev_added"] = "cve_id"


class Filters(Pagination):
    q: str | None = Field(None, min_length=1, max_length=120, pattern=r"^[^\p{C}]+$")
    source: str | None = Field(None, pattern=r"^[a-z0-9_-]{1,64}$")
    category: Literal[*CATEGORIES, "Other"] | None = None
    priority: Priority | None = None
    published_from: date | None = None
    published_to: date | None = None
    cve: str | None = Field(None, pattern=f"^{CVE_PATTERN}$")
    kev: Literal["true", "false", "unknown"] | None = None
    sort: Literal["published_at", "last_seen", "id", "triage_score"] = "published_at"
    order: Literal["asc", "desc"] = "desc"

    @field_validator("published_from", "published_to", mode="before")
    @classmethod
    def iso_date(cls, value):
        if isinstance(value, str) and len(value) == 10 and value[4] == value[7] == "-":
            return date.fromisoformat(value)
        raise ValueError

    @model_validator(mode="after")
    def valid_range(self):
        if self.q is not None and not self.q.strip():
            raise ValueError
        if self.published_from and self.published_to and self.published_from > self.published_to:
            raise ValueError
        return self


T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    items: list[T]
    limit: int
    offset: int
    has_more: bool


class Article(BaseModel):
    id: int
    title: str
    source_names: list[str] = Field(default_factory=list, max_length=4,
                                    description="Up to four observed publishers in source ID order")
    description: str
    published_at: datetime | None
    first_seen: datetime
    last_seen: datetime
    categories: list[str] | None
    priority: Priority | None
    relevance_score: int | None
    triage_score: int | None
    max_cvss: float | None
    assessed_at: datetime | None
    kev: bool | None = Field(description="Local KEV match, null without mentions or catalog evidence")


class Publisher(BaseModel):
    source_id: str
    source_name: str


class Observation(Publisher):
    published_at: datetime | None
    retrieved_at: datetime


class Source(Publisher):
    item_count: int
    last_retrieved: datetime


class Vulnerability(BaseModel):
    cve_id: str
    first_seen: datetime
    last_seen: datetime
    kev: bool | None
    kev_date_added: date | None = None
    nvd_status: str | None
    base_score: float | None
    severity: str | None
    cvss_version: str | None
    nvd_retrieved_at: datetime | None


class Kev(BaseModel):
    cve_id: str
    vendor: str
    product: str
    vulnerability_name: str
    date_added: date
    due_date: date
    ransomware_use: str
    catalog_version: str
    retrieved_at: datetime


class Draft(Summary):
    ai_generated: Literal[True]
    requires_analyst_review: Literal[True]
    analyzed_at: datetime
    prompt_version: str


class Report(Article):
    provenance: list[Observation]
    provenance_truncated: bool
    vulnerabilities: list[Vulnerability]
    vulnerabilities_truncated: bool
    ai_summary: Draft | None


class Statistics(BaseModel):
    intelligence: int
    sources: int
    vulnerabilities: int
    kev_entries: int
    kev_last_sync: datetime | None
    enriched: int
    by_priority: dict[Priority, int]
    unassessed: int
