from datetime import datetime

from sqlalchemy import Connection, Engine, func, select
from sqlalchemy.dialects.postgresql import insert

from threatcortex.kev.cve import extract_cves

from .models import IntelligenceItem, ItemMention, SourceObservation, Vulnerability


def observe(conn: Connection, ids: set[str], seen: datetime) -> None:
    if not ids:
        return
    table = Vulnerability.__table__
    new = insert(table)
    upsert = new.on_conflict_do_update(index_elements=[table.c.cve_id], set_={
        "first_seen": func.least(table.c.first_seen, new.excluded.first_seen),
        "last_seen": func.greatest(table.c.last_seen, new.excluded.last_seen),
    })
    conn.execute(upsert, [dict(cve_id=cve, first_seen=seen, last_seen=seen) for cve in sorted(ids)])


def correlate(conn: Connection, item_id: int, title: str, description: str, seen: datetime) -> int:
    ids = extract_cves(title, description)
    if not ids:
        return 0
    observe(conn, ids, seen)
    links = insert(ItemMention.__table__).values([
        dict(item_id=item_id, cve_id=cve) for cve in sorted(ids)
    ]).on_conflict_do_nothing()
    return len(conn.execute(links.returning(ItemMention.cve_id)).all())


def backfill(engine: Engine) -> int:
    items = IntelligenceItem.__table__.c
    obs = SourceObservation.__table__.c
    rows = select(items.id, items.title, items.description, items.first_seen).union_all(
        select(obs.item_id, obs.original_title, obs.original_description, obs.retrieved_at)
    )
    with engine.begin() as conn:
        with conn.execute(rows.execution_options(yield_per=250)) as result:
            return sum(correlate(conn, *row) for row in result)
