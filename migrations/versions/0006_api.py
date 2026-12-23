"""Expose only the projections used by the read API."""
from alembic import op

revision = "0006"
down_revision = "0005"

COLUMNS = {
    "intelligence_items": "id,title,description,published_at,first_seen,last_seen",
    "source_observations": "item_id,source_id,source_name,published_at,retrieved_at",
    "intelligence_assessments": (
        "item_id,model_version,profile_version,categories,relevance_score,triage_score,"
        "priority,max_cvss,assessed_at"
    ),
    "item_mentions": "item_id,cve_id",
    "vulnerabilities": "cve_id,first_seen,last_seen",
    "kev_entries": (
        "cve_id,vendor,product,vulnerability_name,date_added,due_date,ransomware_use,"
        "catalog_version,retrieved_at"
    ),
    "nvd_enrichments": "cve_id,status,base_score,severity,cvss_version,metric_type,retrieved_at",
    "kev_sync_runs": "status,retrieved_at",
}


def upgrade():
    op.execute("GRANT USAGE ON SCHEMA intelligence TO tc_api")
    for table, columns in COLUMNS.items():
        op.execute(f"GRANT SELECT ({columns}) ON {table} TO tc_api")
    op.execute("""
        CREATE VIEW api_summaries WITH (security_barrier=true) AS
        SELECT id,item_id,evidence_fingerprint,prompt_version,analyzed_at,output
        FROM ai_analyses WHERE status='success' AND reason IS NULL
        AND octet_length(output::text) <= 32768
    """)
    op.execute("GRANT SELECT ON api_summaries TO tc_api")


def downgrade():
    op.execute("DROP VIEW api_summaries")
    for table, columns in COLUMNS.items():
        op.execute(f"REVOKE SELECT ({columns}) ON {table} FROM tc_api")
    op.execute("REVOKE USAGE ON SCHEMA intelligence FROM tc_api")
