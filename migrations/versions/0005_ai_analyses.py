"""ai_analyses

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-21 16:24:21.938424

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('ai_analyses',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('item_id', sa.BigInteger(), nullable=False),
    sa.Column('evidence_fingerprint', sa.String(length=64), nullable=False),
    sa.Column('model_id', sa.String(length=128), nullable=False),
    sa.Column('prompt_version', sa.String(length=32), nullable=False),
    sa.Column('output', postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('reason', sa.String(length=64), nullable=True),
    sa.Column('analyzed_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("evidence_fingerprint ~ '^[0-9a-f]{64}$'", name='ai_fingerprint'),
    sa.CheckConstraint('(status=\'success\' AND reason IS NULL AND output IS NOT NULL AND output @> \'{"ai_generated": true, "requires_analyst_review": true}\'::jsonb) OR (status IN (\'failure\',\'quarantined\') AND reason IS NOT NULL AND output IS NULL)', name='ai_outcome'),
    sa.ForeignKeyConstraint(['item_id'], ['intelligence_items.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ai_item_history', 'ai_analyses', ['item_id', 'analyzed_at'], unique=False)
    op.create_index('ai_success', 'ai_analyses', ['item_id', 'evidence_fingerprint', 'model_id', 'prompt_version'], unique=True, postgresql_where=sa.text("status = 'success'"))
    op.execute("GRANT SELECT, INSERT ON ai_analyses TO tc_runtime")


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('ai_success', table_name='ai_analyses', postgresql_where=sa.text("status = 'success'"))
    op.drop_index('ai_item_history', table_name='ai_analyses')
    op.drop_table('ai_analyses')
