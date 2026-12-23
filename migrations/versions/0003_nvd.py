"""nvd

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-21 15:47:36.959187

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('nvd_runs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('completed_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('requested_ids', postgresql.ARRAY(sa.String(length=28)), nullable=False),
    sa.Column('missing_ids', postgresql.ARRAY(sa.String(length=28)), nullable=False),
    sa.Column('enriched', sa.Integer(), nullable=False),
    sa.Column('status', sa.String(length=8), nullable=False),
    sa.Column('error_code', sa.String(length=64), nullable=True),
    sa.Column('http_status', sa.Integer(), nullable=True),
    sa.CheckConstraint("(status='success' AND error_code IS NULL AND enriched + cardinality(missing_ids) = cardinality(requested_ids)) OR (status='failure' AND error_code IS NOT NULL AND enriched=0)", name='nvd_outcome'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_nvd_runs_completed_at'), 'nvd_runs', ['completed_at'], unique=False)
    op.create_table('nvd_enrichments',
    sa.Column('cve_id', sa.String(length=28), nullable=False),
    sa.Column('description', sa.String(), nullable=True),
    sa.Column('status', sa.String(length=128), nullable=False),
    sa.Column('published_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_modified', sa.DateTime(timezone=True), nullable=False),
    sa.Column('base_score', sa.Numeric(precision=3, scale=1), nullable=True),
    sa.Column('severity', sa.String(length=16), nullable=True),
    sa.Column('cvss_version', sa.String(length=3), nullable=True),
    sa.Column('vector', sa.String(length=1024), nullable=True),
    sa.Column('metric_source', sa.String(length=256), nullable=True),
    sa.Column('metric_type', sa.String(length=16), nullable=True),
    sa.Column('retrieved_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("cvss_version IN ('4.0','3.1','3.0','2.0')", name='valid_cvss_version'),
    sa.CheckConstraint('base_score BETWEEN 0 AND 10', name='valid_nvd_score'),
    sa.ForeignKeyConstraint(['cve_id'], ['vulnerabilities.cve_id'], ),
    sa.PrimaryKeyConstraint('cve_id')
    )
    op.create_index(op.f('ix_nvd_enrichments_retrieved_at'), 'nvd_enrichments', ['retrieved_at'], unique=False)
    op.execute("GRANT SELECT, INSERT ON nvd_runs, nvd_enrichments TO tc_runtime")
    op.execute(
        "GRANT UPDATE (description, status, published_at, last_modified, base_score, severity, "
        "cvss_version, vector, metric_source, metric_type, retrieved_at) ON nvd_enrichments TO tc_runtime"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_nvd_enrichments_retrieved_at'), table_name='nvd_enrichments')
    op.drop_table('nvd_enrichments')
    op.drop_index(op.f('ix_nvd_runs_completed_at'), table_name='nvd_runs')
    op.drop_table('nvd_runs')
