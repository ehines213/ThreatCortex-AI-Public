from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import Connection, Engine, exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from threatcortex.db.models import ItemMention, KevEntry, NvdEnrichment, NvdRun, Vulnerability
from threatcortex.ingestion import IngestionError

from .client import lookup
from .parse import BATCH_SIZE

MAX_RUN = 100
REFRESH = timedelta(hours=24)


def _pending(conn: Connection, now: datetime, limit: int) -> list[str]:
    cve = Vulnerability.cve_id
    mentioned = exists().where(ItemMention.cve_id == cve)
    # Defer missing records briefly so they cannot monopolize the first batch.
    missing = select(func.unnest(NvdRun.missing_ids)).where(
        NvdRun.completed_at > now - timedelta(hours=1)
    )
    query = (
        select(cve)
        .outerjoin(KevEntry, KevEntry.cve_id == cve)
        .outerjoin(NvdEnrichment, NvdEnrichment.cve_id == cve)
        .where(or_(NvdEnrichment.retrieved_at.is_(None), NvdEnrichment.retrieved_at <= now - REFRESH),
               cve.not_in(missing))
        .order_by(mentioned.desc(), KevEntry.date_added.desc().nulls_last(), cve)
        .limit(limit)
    )
    return list(conn.scalars(query))


def _store(conn: Connection, rows: list[dict]) -> None:
    if not rows:
        return
    table = NvdEnrichment.__table__
    new = insert(table)
    upsert = new.on_conflict_do_update(
        index_elements=[table.c.cve_id],
        set_={c.name: new.excluded[c.name] for c in table.c if c.name != "cve_id"},
        where=(new.excluded.last_modified >= table.c.last_modified)
              & (new.excluded.retrieved_at >= table.c.retrieved_at),
    ).returning(table.c.cve_id)
    saved = conn.scalars(upsert, sorted(rows, key=lambda row: row["cve_id"])).all()
    if len(saved) != len(rows):
        raise IngestionError("stale_nvd_response", "Older NVD data rejected")


def enrich(engine: Engine, limit: int = BATCH_SIZE) -> dict:
    if type(limit) is not int or not 1 <= limit <= MAX_RUN:
        raise IngestionError("invalid_limit", "Limit must be between 1 and 100")
    started = datetime.now(UTC)
    run_id = uuid4()
    requested = []
    rows = {}
    missing = []

    def history(error=None):
        return insert(NvdRun.__table__).values(
            id=run_id, started_at=started, completed_at=datetime.now(UTC),
            status="failure" if error else "success", requested_ids=requested,
            missing_ids=missing, enriched=0 if error else len(rows),
            error_code=error.code if error else None,
            http_status=error.details.get("http_status") if error else None,
        )

    try:
        with engine.connect() as conn:
            pending = _pending(conn, started, limit)
        for start in range(0, len(pending), BATCH_SIZE):
            batch = pending[start:start + BATCH_SIZE]
            requested.extend(batch)
            found = lookup(batch)
            missing.extend(i for i in batch if i not in found)
            rows.update(found)
        with engine.begin() as conn:
            _store(conn, list(rows.values()))
            conn.execute(history())
        return dict(run_id=str(run_id), requested=len(requested), enriched=len(rows), missing=missing)
    except IngestionError as exc:
        failure = exc
    except (SQLAlchemyError, ValueError, OSError):
        failure = IngestionError("database_error", "Database operation failed")
    try:
        with engine.begin() as conn:
            conn.execute(history(failure))
    except (SQLAlchemyError, ValueError, OSError):
        failure.details["history_saved"] = False
    raise failure from None
