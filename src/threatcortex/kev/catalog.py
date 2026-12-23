import asyncio
import re
from datetime import UTC, date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator

from threatcortex.ingestion import IngestionError, strict_json
from threatcortex.ingestion.fetch import KEV_MAX_BYTES, fetch_kev

from .cve import CVE_PATTERN

Name = Annotated[str, Field(min_length=1, max_length=512)]
Text = Annotated[str, Field(min_length=1, max_length=8192)]


class Entry(BaseModel):
    model_config = ConfigDict(frozen=True)
    cveID: str = Field(pattern=f"^{CVE_PATTERN}$")
    vendorProject: Name
    product: Name
    vulnerabilityName: Name
    shortDescription: Text
    requiredAction: Text
    dateAdded: date
    dueDate: date
    knownRansomwareCampaignUse: Literal["Known", "Unknown"]
    notes: str = Field(default="", max_length=16384)
    cwes: tuple[Annotated[str, Field(max_length=64)], ...] = Field(default=(), max_length=128)

    @field_validator("dateAdded", "dueDate", mode="before")
    @classmethod
    def calendar_date(cls, value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError
        return date.fromisoformat(value)

    @field_validator("vendorProject", "product", "vulnerabilityName", "shortDescription", "requiredAction")
    @classmethod
    def usable_text(cls, value):
        if not value.strip() or "\x00" in value:
            raise ValueError
        value.encode("utf-8")
        return value


class Catalog(BaseModel):
    model_config = ConfigDict(frozen=True)
    catalogVersion: str = Field(max_length=32)
    dateReleased: datetime
    count: StrictInt = Field(ge=1, le=20000)
    vulnerabilities: tuple[Entry, ...] = Field(min_length=1, max_length=20000)

    @field_validator("catalogVersion")
    @classmethod
    def version(cls, value):
        if not re.fullmatch(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:\.[0-9]+)?", value):
            raise ValueError
        date.fromisoformat(value[:10].replace(".", "-"))
        return value

    @field_validator("dateReleased", mode="before")
    @classmethod
    def released(cls, value):
        pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z"
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError
        return datetime.fromisoformat(value)

    @model_validator(mode="after")
    def complete(self):
        if len(self.vulnerabilities) != self.count:
            raise ValueError
        if len({entry.cveID for entry in self.vulnerabilities}) != self.count:
            raise ValueError
        return self


def parse_catalog(data: bytes) -> Catalog:
    if len(data) > KEV_MAX_BYTES:
        raise IngestionError("response_too_large", "Response too large",
                             limit_bytes=KEV_MAX_BYTES, observed_bytes=len(data))
    try:
        obj = strict_json.decode(data)
        return Catalog.model_validate(obj)
    except (ValueError, RecursionError, OverflowError):
        raise IngestionError("invalid_catalog", "Invalid KEV catalog") from None


def collect() -> tuple[Catalog, datetime]:
    data = asyncio.run(fetch_kev())
    retrieved = datetime.now(UTC)
    return parse_catalog(data), retrieved
