from datetime import date, datetime
from decimal import Decimal
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, String, Numeric, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True)}


class IntelligenceItem(Base):
    __tablename__ = "intelligence_items"
    __table_args__ = (
        CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="valid_fingerprint"),
        CheckConstraint("first_seen <= last_seen", name="ordered_seen"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    canonical_url: Mapped[str]
    title: Mapped[str] = mapped_column(String(240))
    description: Mapped[str] = mapped_column(String(500))
    published_at: Mapped[datetime | None] = mapped_column(index=True)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime] = mapped_column(index=True)


class SourceObservation(Base):
    __tablename__ = "source_observations"
    __table_args__ = (Index("observations_by_source", "source_id", "retrieved_at"),)

    item_id: Mapped[int] = mapped_column(ForeignKey("intelligence_items.id"), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_name: Mapped[str]
    original_url: Mapped[str]
    original_title: Mapped[str] = mapped_column(String(240))
    original_description: Mapped[str] = mapped_column(String(500))
    source_entry_id: Mapped[str | None] = mapped_column(String(1024))
    published_at: Mapped[datetime | None]
    retrieved_at: Mapped[datetime]


class CollectionRun(Base):
    __tablename__ = "collection_runs"
    __table_args__ = (
        Index("runs_by_source", "source_id", "started_at"),
        CheckConstraint("accepted >= 0 AND inserted >= 0 AND duplicates >= 0", name="counts"),
        CheckConstraint(
            "(status = 'success' AND error_code IS NULL AND accepted = inserted + duplicates)"
            " OR (status = 'failure' AND error_code IS NOT NULL AND inserted = 0 AND duplicates = 0)",
            name="run_outcome",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    source_id: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime]
    completed_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(String(8))
    accepted: Mapped[int]
    inserted: Mapped[int]
    duplicates: Mapped[int]
    error_code: Mapped[str | None] = mapped_column(String(64))


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'", name="valid_cve"),
        CheckConstraint("first_seen <= last_seen", name="ordered_cve_seen"),
    )

    cve_id: Mapped[str] = mapped_column(String(28), primary_key=True)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]


class ItemMention(Base):
    __tablename__ = "item_mentions"
    item_id: Mapped[int] = mapped_column(ForeignKey("intelligence_items.id"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), primary_key=True, index=True)


class KevEntry(Base):
    __tablename__ = "kev_entries"
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(512))
    product: Mapped[str] = mapped_column(String(512))
    vulnerability_name: Mapped[str] = mapped_column(String(512))
    short_description: Mapped[str] = mapped_column(String(8192))
    date_added: Mapped[date]
    due_date: Mapped[date] = mapped_column(index=True)
    required_action: Mapped[str] = mapped_column(String(8192))
    ransomware_use: Mapped[str] = mapped_column(String(7))
    catalog_version: Mapped[str] = mapped_column(String(32))
    released_at: Mapped[datetime]
    retrieved_at: Mapped[datetime]


class KevSyncRun(Base):
    __tablename__ = "kev_sync_runs"
    __table_args__ = (
        CheckConstraint(
            "(status='success' AND error_code IS NULL AND entry_count > 0 AND catalog_version IS NOT NULL"
            " AND released_at IS NOT NULL AND retrieved_at IS NOT NULL) OR "
            "(status='failure' AND error_code IS NOT NULL AND entry_count=0)", name="kev_outcome"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(index=True)
    completed_at: Mapped[datetime]
    status: Mapped[str] = mapped_column(String(8))
    error_code: Mapped[str | None] = mapped_column(String(64))
    source_url: Mapped[str]
    catalog_version: Mapped[str | None] = mapped_column(String(32))
    released_at: Mapped[datetime | None]
    retrieved_at: Mapped[datetime | None]
    entry_count: Mapped[int]


class NvdEnrichment(Base):
    __tablename__ = "nvd_enrichments"
    __table_args__ = (
        CheckConstraint("base_score BETWEEN 0 AND 10", name="valid_nvd_score"),
        CheckConstraint("cvss_version IN ('4.0','3.1','3.0','2.0')", name="valid_cvss_version"),
    )

    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"), primary_key=True)
    description: Mapped[str | None]
    status: Mapped[str] = mapped_column(String(128))
    published_at: Mapped[datetime]
    last_modified: Mapped[datetime]
    base_score: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    severity: Mapped[str | None] = mapped_column(String(16))
    cvss_version: Mapped[str | None] = mapped_column(String(3))
    vector: Mapped[str | None] = mapped_column(String(1024))
    metric_source: Mapped[str | None] = mapped_column(String(256))
    metric_type: Mapped[str | None] = mapped_column(String(16))
    retrieved_at: Mapped[datetime] = mapped_column(index=True)


class NvdRun(Base):
    __tablename__ = "nvd_runs"
    __table_args__ = (
        CheckConstraint(
            "(status='success' AND error_code IS NULL AND enriched + cardinality(missing_ids) = "
            "cardinality(requested_ids)) OR (status='failure' AND error_code IS NOT NULL AND enriched=0)",
            name="nvd_outcome",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    started_at: Mapped[datetime]
    completed_at: Mapped[datetime] = mapped_column(index=True)
    requested_ids: Mapped[list[str]] = mapped_column(ARRAY(String(28)))
    missing_ids: Mapped[list[str]] = mapped_column(ARRAY(String(28)))
    enriched: Mapped[int]
    status: Mapped[str] = mapped_column(String(8))
    error_code: Mapped[str | None] = mapped_column(String(64))
    http_status: Mapped[int | None]


class IntelligenceAssessment(Base):
    __tablename__ = "intelligence_assessments"
    __table_args__ = (
        CheckConstraint("relevance_score BETWEEN 0 AND 100", name="assessment_relevance"),
        CheckConstraint("max_cvss BETWEEN 0 AND 10", name="assessment_cvss"),
        CheckConstraint("triage_score BETWEEN 0 AND 100", name="assessment_score"),
        CheckConstraint("priority IN ('Low','Medium','High','Urgent')", name="assessment_priority"),
        Index("assessments_by_score", "model_version", "profile_version", "triage_score"),
    )

    item_id: Mapped[int] = mapped_column(ForeignKey("intelligence_items.id"), primary_key=True)
    model_version: Mapped[str] = mapped_column(String(32), primary_key=True)
    profile_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(64)))
    classification_reasons: Mapped[dict] = mapped_column(JSONB)
    relevance_score: Mapped[int]
    matched_indicators: Mapped[dict] = mapped_column(JSONB)
    max_cvss: Mapped[Decimal | None] = mapped_column(Numeric(3, 1))
    max_cvss_ids: Mapped[list[str]] = mapped_column(ARRAY(String(28)))
    kev_evidence: Mapped[list[str]] = mapped_column(ARRAY(String(28)))
    reporting_cues: Mapped[dict] = mapped_column(JSONB)
    triage_score: Mapped[int]
    priority: Mapped[str] = mapped_column(String(6))
    factors: Mapped[dict] = mapped_column(JSONB)
    missing_evidence: Mapped[list[str]] = mapped_column(ARRAY(String(64)))
    assessed_at: Mapped[datetime]


class AiAnalysis(Base):
    __tablename__ = "ai_analyses"
    __table_args__ = (
        CheckConstraint("evidence_fingerprint ~ '^[0-9a-f]{64}$'", name="ai_fingerprint"),
        CheckConstraint(
            "(status='success' AND reason IS NULL AND output IS NOT NULL"
            " AND output @> '{\"ai_generated\": true, \"requires_analyst_review\": true}'::jsonb)"
            " OR (status IN ('failure','quarantined') AND reason IS NOT NULL AND output IS NULL)",
            name="ai_outcome",
        ),
        Index("ai_success", "item_id", "evidence_fingerprint", "model_id", "prompt_version",
              unique=True, postgresql_where=text("status = 'success'")),
        Index("ai_item_history", "item_id", "analyzed_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("intelligence_items.id"))
    evidence_fingerprint: Mapped[str] = mapped_column(String(64))
    model_id: Mapped[str] = mapped_column(String(128))
    prompt_version: Mapped[str] = mapped_column(String(32))
    output: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(64))
    analyzed_at: Mapped[datetime]
