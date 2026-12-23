import json
from hashlib import sha256

from sqlalchemy import Connection, select

from threatcortex.db.models import (
    IntelligenceAssessment, IntelligenceItem, ItemMention, KevEntry, NvdEnrichment, SourceObservation,
)

from . import AnalysisError, Quarantine
from .guards import MAX_REFERENCES, screen

MAX_EVIDENCE = 4608


def build(conn: Connection, item_id: int) -> dict:
    item = IntelligenceItem
    article = conn.execute(select(item.title, item.description, item.published_at)
                           .where(item.id == item_id)).one_or_none()
    if not article:
        raise AnalysisError("item_not_found")
    publishers = conn.scalars(select(SourceObservation.source_name)
                              .where(SourceObservation.item_id == item_id)
                              .order_by(SourceObservation.source_id).limit(5)).all()
    evidence = {"article": dict(title=article.title, description=article.description,
                                publishers=publishers, published_at=article.published_at)}

    assessment = IntelligenceAssessment
    row = conn.execute(select(assessment.categories, assessment.triage_score, assessment.priority,
                              assessment.relevance_score, assessment.assessed_at)
                       .where(assessment.item_id == item_id, assessment.model_version == "v1",
                              assessment.profile_version == "enterprise-v1")).mappings().first()
    if row:
        evidence["assessment"] = dict(row)

    kev, nvd = KevEntry, NvdEnrichment
    refs = (select(ItemMention.cve_id, kev.vendor, kev.product, kev.vulnerability_name,
                   kev.date_added, kev.due_date, kev.ransomware_use, nvd.base_score,
                   nvd.severity, nvd.cvss_version, nvd.metric_type)
            .select_from(ItemMention)
            .outerjoin(kev, kev.cve_id == ItemMention.cve_id)
            .outerjoin(nvd, nvd.cve_id == ItemMention.cve_id)
            .where(ItemMention.item_id == item_id)
            .order_by(ItemMention.cve_id).limit(MAX_REFERENCES + 1))
    for ref in conn.execute(refs):
        record = {}
        if ref.date_added:
            record["kev"] = dict(vendor=ref.vendor, product=ref.product, name=ref.vulnerability_name,
                                 added=ref.date_added, due=ref.due_date, ransomware=ref.ransomware_use)
        if ref.base_score is not None:
            record["nvd"] = dict(score=str(ref.base_score), severity=ref.severity,
                                 version=ref.cvss_version, metric_type=ref.metric_type)
        evidence[ref.cve_id] = record
    return evidence


def encode(evidence: dict) -> bytes:
    return json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str).encode()


def fingerprint(evidence: dict) -> str:
    return sha256(encode(evidence)).hexdigest()


def check(evidence: dict):
    if (len(encode(evidence)) > MAX_EVIDENCE
            or sum(key.startswith("CVE-") for key in evidence) > MAX_REFERENCES
            or len(evidence["article"]["publishers"]) > 4):
        raise Quarantine("evidence_limit")

    def strings(value):
        if isinstance(value, dict):
            for child in value.values():
                yield from strings(child)
        elif isinstance(value, list):
            for child in value:
                yield from strings(child)
        elif isinstance(value, str):
            yield value

    texts = list(strings(evidence))
    for value in texts:
        screen(value)
    screen(" ".join(texts))
