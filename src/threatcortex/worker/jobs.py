"""Bounded service calls. Return only counts and an internal AI scan cursor."""
import asyncio
from datetime import UTC, datetime

from sqlalchemy import Engine, text

from threatcortex.analysis.config import Settings
from threatcortex.analysis.service import analyze_pending
from threatcortex.assessment.profile import load_profile
from threatcortex.assessment.scoring import MODEL_VERSION
from threatcortex.assessment.service import generate
from threatcortex.db.service import collect_persisted
from threatcortex.ingestion.fetch import fetch
from threatcortex.ingestion.parse import parse_feed
from threatcortex.kev.sync import sync
from threatcortex.nvd.service import enrich

from .config import Config

# Article text is immutable and mentions are additive. Compare scoring inputs,
# not refresh timestamps (an identical refresh must not invalidate a draft).
PENDING = text("""
    SELECT i.id FROM intelligence_items i
    LEFT JOIN intelligence_assessments a ON a.item_id=i.id
        AND a.model_version=:model AND a.profile_version=:profile
    WHERE a.item_id IS NULL
       OR ('kev_catalog_unavailable'=ANY(a.missing_evidence)
           AND EXISTS (SELECT 1 FROM kev_entries))
       OR (a.assessed_at < i.published_at AND i.published_at <= :now)
       OR EXISTS (
           SELECT 1 FROM (VALUES (1),(7),(30)) AS boundary(days)
           WHERE a.assessed_at <= i.published_at + days * interval '1 day'
             AND i.published_at + days * interval '1 day' < :now
       )
       OR EXISTS (
           SELECT 1 FROM item_mentions m
           LEFT JOIN kev_entries k USING(cve_id)
           LEFT JOIN nvd_enrichments n USING(cve_id)
           WHERE m.item_id=i.id AND (
               'no_linked_cves'=ANY(a.missing_evidence)
               OR (k.cve_id IS NOT NULL) <> (m.cve_id=ANY(a.kev_evidence))
               OR (n.cve_id IS NULL) <> (('no_nvd:' || m.cve_id)=ANY(a.missing_evidence))
               OR (n.base_score IS NULL) <> (('no_cvss:' || m.cve_id)=ANY(a.missing_evidence))
               OR n.base_score > coalesce(a.max_cvss,-1)
               OR (m.cve_id=ANY(a.max_cvss_ids) AND n.base_score IS DISTINCT FROM a.max_cvss)
               OR (n.base_score=a.max_cvss AND NOT m.cve_id=ANY(a.max_cvss_ids))
           )
       )
    ORDER BY a.assessed_at NULLS FIRST, i.id
    LIMIT 500
""")


def assess_pending(engine: Engine):
    profile = load_profile()
    now = datetime.now(UTC)
    with engine.connect() as conn:
        ids = conn.scalars(PENDING, dict(model=MODEL_VERSION, profile=profile.version, now=now)).all()
    if not ids:
        return {"processed": 0, "written": 0}
    rows, written = generate(engine, profile, item_ids=list(ids), limit=500, persist=True, now=now)
    return {"processed": len(rows), "written": written}


def execute(engine: Engine, config: Config, job: str, source: str | None, cursor: int | None):
    if job == "rss" and source:
        def collect():
            return parse_feed(asyncio.run(fetch(source)), source)

        records, stats = collect_persisted(engine, source, collect)
        return dict(processed=len(records), inserted=stats["inserted"], duplicates=stats["duplicates"])
    if job == "kev":
        return dict(processed=sync(engine)["count"])
    if job == "nvd":
        stats = enrich(engine, config.nvd_limit)
        return dict(processed=stats["requested"], enriched=stats["enriched"], missing=len(stats["missing"]))
    if job == "assess":
        return assess_pending(engine)
    if job == "ai" and config.ai_enabled:
        results, cursor = analyze_pending(engine, Settings(unattended=True), limit=config.ai_limit, before_id=cursor)
        return dict(processed=len(results), cursor=cursor,
                    failed=sum(r["status"] in ("failure", "quarantined") for r in results))
    raise ValueError
