from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import Connection, Engine, func, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from threatcortex.ingestion import IngestionError
from threatcortex.ingestion.normalize import IntelligenceRecord
from threatcortex.ingestion.sources import lookup

from .mentions import correlate
from .models import CollectionRun, IntelligenceItem, SourceObservation


def _store(conn: Connection, record: IntelligenceRecord) -> bool:
    item = IntelligenceItem.__table__
    seen = record.retrieved_at
    fingerprint = record.fingerprint
    create = insert(item).values(
        fingerprint=fingerprint, canonical_url=record.canonical_url,
        title=record.title, description=record.description,
        published_at=record.published_at, first_seen=seen, last_seen=seen,
    ).on_conflict_do_nothing(index_elements=[item.c.fingerprint]).returning(item.c.id)
    item_id = conn.scalar(create)
    inserted = item_id is not None
    if not inserted:
        # A separate statement sees the winning insert under READ COMMITTED.
        touch = update(item).where(item.c.fingerprint == fingerprint).values(
            first_seen=func.least(item.c.first_seen, seen),
            last_seen=func.greatest(item.c.last_seen, seen),
        ).returning(item.c.id)
        item_id = conn.execute(touch).scalar_one()

    obs = SourceObservation.__table__
    fields = dict(
        source_name=record.source_name, original_url=record.original_url,
        original_title=record.title, original_description=record.description,
        source_entry_id=record.source_entry_id, published_at=record.published_at,
        retrieved_at=seen,
    )
    statement = insert(obs).values(item_id=item_id, source_id=record.source_id, **fields)
    conn.execute(statement.on_conflict_do_update(
        index_elements=[obs.c.item_id, obs.c.source_id], set_=fields,
        where=obs.c.retrieved_at < seen,
    ))
    correlate(conn, item_id, record.title, record.description, seen)
    return inserted


def collect_persisted(
    engine: Engine, source_id: str, collect: Callable[[], list[IntelligenceRecord]],
) -> tuple[list[IntelligenceRecord], dict]:
    source = lookup(source_id)
    run_id = uuid4()
    started = datetime.now(UTC)
    accepted = 0
    runs = CollectionRun.__table__

    def history(inserted: int = 0, error_code: str | None = None):
        return insert(runs).values(
            id=run_id, source_id=source.id, started_at=started, completed_at=datetime.now(UTC),
            status="failure" if error_code else "success", error_code=error_code,
            accepted=accepted, inserted=inserted, duplicates=0 if error_code else accepted - inserted,
        )

    try:
        records = collect()  # Never hold a transaction open during network I/O.
        accepted = len(records)
        with engine.begin() as conn:
            inserted = 0
            for record in sorted(records, key=lambda r: r.fingerprint):
                if (record.source_id, record.source_name) != (source.id, source.name):
                    raise IngestionError("source_mismatch", "Unexpected record source")
                inserted += _store(conn, record)
            conn.execute(history(inserted))
        return records, {"run_id": str(run_id), "inserted": inserted, "duplicates": accepted - inserted}
    except IngestionError as exc:
        failure = exc
    except (SQLAlchemyError, ValueError, OSError):
        failure = IngestionError("database_error", "Database operation failed")

    # The failed transaction has already rolled back. Never store exception text.
    try:
        with engine.begin() as conn:
            conn.execute(history(error_code=failure.code))
    except (SQLAlchemyError, ValueError, OSError):
        failure.details["history_saved"] = False
    raise failure from None
