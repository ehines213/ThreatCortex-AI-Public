"""assessments

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-21 16:06:26.616256

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('intelligence_assessments',
    sa.Column('item_id', sa.BigInteger(), nullable=False),
    sa.Column('model_version', sa.String(length=32), nullable=False),
    sa.Column('profile_version', sa.String(length=64), nullable=False),
    sa.Column('categories', postgresql.ARRAY(sa.String(length=64)), nullable=False),
    sa.Column('classification_reasons', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('relevance_score', sa.Integer(), nullable=False),
    sa.Column('matched_indicators', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('max_cvss', sa.Numeric(precision=3, scale=1), nullable=True),
    sa.Column('max_cvss_ids', postgresql.ARRAY(sa.String(length=28)), nullable=False),
    sa.Column('kev_evidence', postgresql.ARRAY(sa.String(length=28)), nullable=False),
    sa.Column('reporting_cues', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('triage_score', sa.Integer(), nullable=False),
    sa.Column('priority', sa.String(length=6), nullable=False),
    sa.Column('factors', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
    sa.Column('missing_evidence', postgresql.ARRAY(sa.String(length=64)), nullable=False),
    sa.Column('assessed_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("priority IN ('Low','Medium','High','Urgent')", name='assessment_priority'),
    sa.CheckConstraint('max_cvss BETWEEN 0 AND 10', name='assessment_cvss'),
    sa.CheckConstraint('relevance_score BETWEEN 0 AND 100', name='assessment_relevance'),
    sa.CheckConstraint('triage_score BETWEEN 0 AND 100', name='assessment_score'),
    sa.ForeignKeyConstraint(['item_id'], ['intelligence_items.id'], ),
    sa.PrimaryKeyConstraint('item_id', 'model_version', 'profile_version')
    )
    op.create_index('assessments_by_score', 'intelligence_assessments', ['model_version', 'profile_version', 'triage_score'], unique=False)
    op.execute("GRANT SELECT, INSERT ON intelligence_assessments TO tc_runtime")
    op.execute(
        "GRANT UPDATE (categories, classification_reasons, relevance_score, matched_indicators, "
        "max_cvss, max_cvss_ids, kev_evidence, reporting_cues, triage_score, priority, factors, "
        "missing_evidence, assessed_at) ON intelligence_assessments TO tc_runtime"
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('assessments_by_score', table_name='intelligence_assessments')
    op.drop_table('intelligence_assessments')
