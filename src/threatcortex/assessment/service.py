from datetime import UTC, datetime
from itertools import groupby

from sqlalchemy import Engine, exists, or_, select
from sqlalchemy.dialects.postgresql import insert

from threatcortex.db.models import (
    IntelligenceAssessment, IntelligenceItem, ItemMention, KevEntry, NvdEnrichment,
)

from .profile import Profile
from .scoring import Reference, assess


def _evidence(limit: int, before_id: int | None, item_ids: list[int] | None = None):
    # Page items before expanding references so a CVE list is never split.
    query = select(IntelligenceItem)
    if item_ids is not None:
        query = query.where(IntelligenceItem.id.in_(item_ids))
    if before_id is not None:
        query = query.where(IntelligenceItem.id < before_id)
    items = query.order_by(IntelligenceItem.id.desc()).limit(limit).subquery()
    return (
        select(items.c.id, items.c.title, items.c.description, items.c.published_at,
               ItemMention.cve_id, NvdEnrichment.base_score,
               NvdEnrichment.cve_id.is_not(None).label("nvd_present"),
               KevEntry.cve_id.is_not(None).label("kev"),
               exists(select(KevEntry.cve_id).correlate(None)).label("kev_loaded"))
        .select_from(items)
        .outerjoin(ItemMention, ItemMention.item_id == items.c.id)
        .outerjoin(NvdEnrichment, NvdEnrichment.cve_id == ItemMention.cve_id)
        .outerjoin(KevEntry, KevEntry.cve_id == ItemMention.cve_id)
        .order_by(items.c.id.desc(), ItemMention.cve_id)
    )


def _upsert():
    table = IntelligenceAssessment.__table__
    new = insert(table)
    values = {c.name: new.excluded[c.name] for c in table.c if not c.primary_key}
    changed = or_(*(table.c[name].is_distinct_from(value) for name, value in values.items()
                    if name != "assessed_at"))
    return new.on_conflict_do_update(
        index_elements=list(table.primary_key), set_=values,
        where=changed & (new.excluded.assessed_at >= table.c.assessed_at),
    ).returning(table.c.item_id)


def generate(engine: Engine, profile: Profile, *, persist: bool = False, limit: int = 20,
             before_id: int | None = None, now: datetime | None = None,
             item_ids: list[int] | None = None) -> tuple[list[dict], int]:
    if not 1 <= limit <= 500 or (before_id is not None and not 1 <= before_id < 2**63):
        raise ValueError("Invalid page")
    if item_ids is not None and len(item_ids) > limit:
        raise ValueError("Too many items")
    now = now or datetime.now(UTC)
    results = []
    written = 0
    with engine.begin() as conn:
        if not persist:
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        rows = conn.execute(_evidence(limit, before_id, item_ids))
        for item_id, group in groupby(rows, key=lambda row: row.id):
            evidence = list(group)
            item = evidence[0]
            refs = [Reference(r.cve_id, r.base_score, r.kev, r.nvd_present)
                    for r in evidence if r.cve_id is not None]
            result = assess(title=item.title, description=item.description,
                            published_at=item.published_at, references=refs,
                            kev_loaded=item.kev_loaded, profile=profile, now=now)
            results.append(dict(item_id=item_id, **result))
        if persist and results:
            written = len(conn.scalars(_upsert(), results).all())
    return results, written
