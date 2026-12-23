from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import Engine, exists, select
from sqlalchemy.dialects.postgresql import insert

from threatcortex.db.models import AiAnalysis, IntelligenceItem

from . import AnalysisError, OutputRejection, Quarantine
from .client import PROMPT_VERSION, infer
from .config import Settings
from .evidence import build, check, fingerprint

SCAN_LIMIT = 30
TRANSIENT = {"model_busy", "model_timeout", "model_unavailable"}
RETRY_DELAY = timedelta(minutes=30)


def _skip_scheduled(conn, table, key):
    # At most one later retry, only when the sole recorded attempt was transient.
    history = conn.execute(select(table.c.status, table.c.reason, table.c.analyzed_at)
                           .filter_by(**key).limit(2)).all()
    if not history:
        return False
    row = history[0]
    return (len(history) != 1 or row.status != "failure" or row.reason not in TRANSIENT
            or row.analyzed_at > datetime.now(UTC) - RETRY_DELAY)


def _process(engine: Engine, settings: Settings, item_id: int, persist: bool,
             *, scheduled: bool = False) -> dict:
    table = AiAnalysis.__table__
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        evidence = build(conn, item_id)
        key = dict(item_id=item_id, evidence_fingerprint=fingerprint(evidence),
                   model_id=settings.model, prompt_version=PROMPT_VERSION)
        if persist:
            previous = select(table.c.id).filter_by(**key)
            if scheduled and _skip_scheduled(conn, table, key):
                return dict(item_id=item_id, status="skipped")
            if not scheduled and conn.scalar(previous.filter_by(status="success")):
                return dict(item_id=item_id, status="cached", ai_generated=True,
                            requires_analyst_review=True)

    # No open database transaction or credential-bearing object enters the client.
    output = reason = diagnostic = None
    try:
        check(evidence)
        output = infer(settings, evidence)
        status = "success"
    except Quarantine as exc:
        status, reason = "quarantined", str(exc)
    except OutputRejection as exc:
        status, reason = "failure", str(exc)
        diagnostic = {"field": exc.field, "rule": exc.rule}
    except AnalysisError as exc:
        status, reason = "failure", str(exc)

    result = dict(item_id=item_id, status=status, reason=reason)
    if diagnostic:
        result["diagnostic"] = diagnostic
    if persist:
        statement = insert(table).values(
            **key, id=uuid4(), status=status, reason=reason, output=output,
            analyzed_at=datetime.now(UTC),
        ).on_conflict_do_nothing().returning(table.c.id)
        with engine.begin() as conn:
            if conn.scalar(statement) is None:
                result["status"] = "cached"
    if output is not None:
        if persist:
            result.update(ai_generated=True, requires_analyst_review=True)
        else:
            result["output"] = output
    return result


def analyze(engine: Engine, settings: Settings, *, item_id: int | None = None,
            limit: int = 1, persist: bool = False) -> list[dict]:
    if not 1 <= limit <= 3 or (item_id is not None and (not 1 <= item_id < 2**63 or limit != 1)):
        raise AnalysisError("invalid_selection")
    if item_id is None:
        with engine.connect() as conn:
            ids = list(conn.scalars(select(IntelligenceItem.id)
                                    .order_by(IntelligenceItem.id.desc()).limit(limit)))
    else:
        ids = [item_id]
    return [_process(engine, settings, i, persist) for i in ids]


def analyze_pending(engine: Engine, settings: Settings, *, limit: int,
                    before_id: int | None = None) -> tuple[list[dict], int | None]:
    """Rotate through bounded evidence checks. Never resubmit a rejected draft."""
    if not settings.api_key:
        raise AnalysisError("invalid_ai_credentials")
    if not 1 <= limit <= 3:
        raise AnalysisError("invalid_selection")
    newest = select(IntelligenceItem.id).order_by(IntelligenceItem.id.desc())
    results = []
    with engine.connect() as conn:
        priority = []
        if before_id is not None and limit > 1:
            # Reserve at least one attempt for the rotating backlog.
            attempted = exists().where(AiAnalysis.item_id == IntelligenceItem.id,
                                       AiAnalysis.model_id == settings.model,
                                       AiAnalysis.prompt_version == PROMPT_VERSION)
            priority = conn.scalars(newest.where(IntelligenceItem.id >= before_id,
                                                 ~attempted).limit(limit - 1)).all()
        if before_id is not None:
            newest = newest.where(IntelligenceItem.id < before_id)
        # One extra ID distinguishes the end of the scan from a full page.
        ids = [*priority, *conn.scalars(newest.limit(SCAN_LIMIT + 1 - len(priority)))]
    for index, item_id in enumerate(ids[:SCAN_LIMIT], start=1):
        result = _process(engine, settings, item_id, True, scheduled=True)
        if result["status"] != "skipped":
            results.append(result)
        if len(results) == limit or index == SCAN_LIMIT:
            return results, item_id if index < len(ids) else None
    return results, None
