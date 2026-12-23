from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import Connection, Engine, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from threatcortex.db.mentions import observe
from threatcortex.db.models import KevEntry, KevSyncRun
from threatcortex.ingestion import IngestionError
from threatcortex.ingestion.fetch import KEV_URL

from .catalog import Catalog, collect


def _apply(conn: Connection, catalog: Catalog, retrieved: datetime) -> None:
    # Serialize snapshot checks and writes across concurrent collectors.
    conn.execute(select(func.pg_advisory_xact_lock(0x4B4556)))
    ids = {e.cveID for e in catalog.vulnerabilities}
    table = KevEntry.__table__
    previous = set(conn.scalars(select(table.c.cve_id)))
    if not previous <= ids:
        raise IngestionError("incomplete_catalog", "KEV catalog omits stored identifiers")
    latest = conn.scalar(select(func.max(table.c.released_at)))
    if latest and catalog.dateReleased < latest:
        raise IngestionError("stale_catalog", "Older KEV release rejected")

    observe(conn, ids, retrieved)
    rows = [dict(
        cve_id=e.cveID, vendor=e.vendorProject, product=e.product,
        vulnerability_name=e.vulnerabilityName, short_description=e.shortDescription,
        date_added=e.dateAdded, due_date=e.dueDate, required_action=e.requiredAction,
        ransomware_use=e.knownRansomwareCampaignUse, catalog_version=catalog.catalogVersion,
        released_at=catalog.dateReleased, retrieved_at=retrieved,
    ) for e in catalog.vulnerabilities]
    new = insert(table)
    conn.execute(new.on_conflict_do_update(
        index_elements=[table.c.cve_id],
        set_={key: new.excluded[key] for key in rows[0] if key != "cve_id"},
        where=(new.excluded.released_at > table.c.released_at) |
              (new.excluded.retrieved_at > table.c.retrieved_at),
    ), rows)


def sync(engine: Engine) -> dict:
    run_id = uuid4()
    started = datetime.now(UTC)
    catalog = retrieved = None

    def history(error=None):
        return insert(KevSyncRun.__table__).values(
            id=run_id, source_url=KEV_URL, started_at=started, completed_at=datetime.now(UTC),
            status="failure" if error else "success", error_code=error,
            catalog_version=catalog.catalogVersion if catalog else None,
            released_at=catalog.dateReleased if catalog else None, retrieved_at=retrieved,
            entry_count=0 if error else catalog.count,
        )

    try:
        catalog, retrieved = collect()
        with engine.begin() as conn:
            _apply(conn, catalog, retrieved)
            conn.execute(history())
        return {"run_id": str(run_id), "count": catalog.count, "version": catalog.catalogVersion}
    except IngestionError as exc:
        failure = exc
    except (SQLAlchemyError, ValueError, OSError):
        failure = IngestionError("database_error", "Database operation failed")

    try:
        with engine.begin() as conn:
            conn.execute(history(failure.code))
    except (SQLAlchemyError, ValueError, OSError):
        failure.details["history_saved"] = False
    raise failure from None
