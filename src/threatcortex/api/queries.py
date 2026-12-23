"""Fixed PostgreSQL projections. Only application constants form SQL fragments."""
from sqlalchemy import Connection, text

from threatcortex.analysis import AnalysisError, evidence
from threatcortex.analysis.guards import validate_output

from .models import Filters, Pagination, VulnerabilityFilters

ASSESSMENT = """
LEFT JOIN intelligence_assessments a ON a.item_id=i.id
 AND a.model_version='v1' AND a.profile_version='enterprise-v1'
"""
CATALOG = "EXISTS (SELECT 1 FROM kev_sync_runs WHERE status='success')"
ARTICLES = f"""
SELECT i.id,i.title,i.description,i.published_at,i.first_seen,i.last_seen,
       ARRAY(SELECT left(s.source_name, 160) FROM source_observations s
             WHERE s.item_id=i.id ORDER BY s.source_id LIMIT 4) AS source_names,
       a.categories[1:16] AS categories,a.priority,a.relevance_score,a.triage_score,
       a.max_cvss,a.assessed_at,
       CASE WHEN EXISTS (SELECT 1 FROM item_mentions m JOIN kev_entries k USING(cve_id)
                         WHERE m.item_id=i.id) THEN true
            WHEN {CATALOG} AND EXISTS (SELECT 1 FROM item_mentions m WHERE m.item_id=i.id)
            THEN false END AS kev
FROM intelligence_items i {ASSESSMENT}
"""
VULNERABILITIES = f"""
SELECT v.cve_id,v.first_seen,v.last_seen,n.status AS nvd_status,n.base_score,n.severity,
       n.cvss_version,n.retrieved_at AS nvd_retrieved_at,k.date_added AS kev_date_added,
       CASE WHEN k.cve_id IS NOT NULL THEN true WHEN {CATALOG} THEN false END AS kev
FROM vulnerabilities v LEFT JOIN nvd_enrichments n USING(cve_id)
LEFT JOIN kev_entries k USING(cve_id)
"""
KEV = """
SELECT cve_id,vendor,product,vulnerability_name,date_added,due_date,ransomware_use,
       catalog_version,retrieved_at FROM kev_entries ORDER BY date_added DESC,cve_id
"""
SOURCES = """
SELECT source_id,left(max(source_name),160) AS source_name,count(*) AS item_count,
       max(retrieved_at) AS last_retrieved FROM source_observations
GROUP BY source_id ORDER BY source_id
"""


def page(conn: Connection, sql: str, params: Pagination, **values):
    rows = conn.execute(text(sql + " LIMIT :size OFFSET :start"),
                        dict(size=params.limit + 1, start=params.offset, **values)).mappings().all()
    return dict(items=rows[:params.limit], limit=params.limit, offset=params.offset,
                has_more=len(rows) > params.limit)


def vulnerabilities(conn: Connection, filters: VulnerabilityFilters):
    order = {
        "cve_id": "v.cve_id",
        "last_seen": "v.last_seen DESC, v.cve_id",
        "nvd": "n.retrieved_at DESC NULLS LAST, v.cve_id",
        "cvss": "n.base_score DESC NULLS LAST, v.cve_id",
        "kev_added": "k.date_added DESC NULLS LAST, v.cve_id",
    }[filters.sort]
    where = " WHERE v.cve_id = :cve" if filters.cve else ""
    values = {"cve": filters.cve} if filters.cve else {}
    return page(conn, VULNERABILITIES + where + " ORDER BY " + order, filters, **values)


def articles(conn: Connection, filters: Filters):
    conditions = {
        "q": "strpos(lower(title || ' ' || description),lower(:q)) > 0",
        "source": "EXISTS (SELECT 1 FROM source_observations WHERE item_id=r.id AND source_id=:source)",
        "category": ":category = ANY(categories)",
        "priority": "priority=:priority",
        "published_from": "published_at >= :published_from",
        "published_to": "published_at < CAST(:published_to AS date) + 1",
        "cve": "EXISTS (SELECT 1 FROM item_mentions WHERE item_id=r.id AND cve_id=:cve)",
    }
    values = filters.model_dump(include=set(conditions), exclude_none=True)
    predicates = [conditions[key] for key in values]
    if filters.kev:
        predicates.append({"true": "kev IS TRUE", "false": "kev IS FALSE",
                           "unknown": "kev IS NULL"}[filters.kev])
    where = " AND ".join(predicates) or "TRUE"
    column = {"published_at": "published_at", "last_seen": "last_seen",
              "id": "id", "triage_score": "triage_score"}[filters.sort]
    direction = "ASC" if filters.order == "asc" else "DESC"
    return page(conn, f"SELECT * FROM ({ARTICLES}) r WHERE {where} "
                f"ORDER BY {column} {direction} NULLS LAST, id ASC", filters, **values)


def draft(conn: Connection, item_id: int):
    if not conn.scalar(text("SELECT EXISTS (SELECT 1 FROM api_summaries WHERE item_id=:id)"),
                       {"id": item_id}):
        return None
    snapshot = evidence.build(conn, item_id)
    row = conn.execute(text("""
        SELECT output,analyzed_at,prompt_version FROM api_summaries
        WHERE item_id=:id AND evidence_fingerprint=:fingerprint
        ORDER BY analyzed_at DESC,id LIMIT 1
    """), dict(id=item_id, fingerprint=evidence.fingerprint(snapshot))).first()
    if not row or not isinstance(row.output, dict):
        return None
    data = row.output.copy()
    if data.pop("ai_generated", None) is not True or data.pop("requires_analyst_review", None) is not True:
        return None
    try:
        evidence.check(snapshot)
        result = validate_output(data, snapshot)
    except AnalysisError:
        return None
    return dict(result, analyzed_at=row.analyzed_at, prompt_version=row.prompt_version)


def report(conn: Connection, item_id: int):
    args = {"id": item_id}
    article = conn.execute(text(ARTICLES + " WHERE i.id=:id"), args).mappings().first()
    if not article:
        return None
    sources = conn.execute(text("""
        SELECT source_id,left(source_name,160) AS source_name,published_at,retrieved_at
        FROM source_observations WHERE item_id=:id ORDER BY source_id LIMIT 17
    """), args).mappings().all()
    links = conn.execute(text(VULNERABILITIES + """
        JOIN item_mentions m USING(cve_id) WHERE m.item_id=:id ORDER BY v.cve_id LIMIT 51
    """), args).mappings().all()
    return dict(article, provenance=sources[:16], provenance_truncated=len(sources) > 16,
                vulnerabilities=links[:50], vulnerabilities_truncated=len(links) > 50,
                ai_summary=draft(conn, item_id))


def statistics(conn: Connection):
    totals = conn.execute(text("""
        SELECT (SELECT count(*) FROM intelligence_items) AS intelligence,
               (SELECT count(DISTINCT source_id) FROM source_observations) AS sources,
               (SELECT count(*) FROM vulnerabilities) AS vulnerabilities,
               (SELECT count(*) FROM kev_entries) AS kev_entries,
               (SELECT max(retrieved_at) FROM kev_sync_runs WHERE status='success') AS kev_last_sync,
               (SELECT count(*) FROM nvd_enrichments) AS enriched
    """)).mappings().one()
    counts = dict(conn.execute(text(f"""
        SELECT a.priority,count(*) FROM intelligence_items i {ASSESSMENT} GROUP BY a.priority
    """)).all())
    return dict(totals, unassessed=counts.pop(None, 0), by_priority=counts)
