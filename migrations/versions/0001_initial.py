"""initial

Revision ID: 0001
Revises:
Create Date: 2026-12-21 15:09:11.116625

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0001'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('collection_runs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('source_id', sa.String(length=64), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('completed_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('status', sa.String(length=8), nullable=False),
    sa.Column('accepted', sa.Integer(), nullable=False),
    sa.Column('inserted', sa.Integer(), nullable=False),
    sa.Column('duplicates', sa.Integer(), nullable=False),
    sa.Column('error_code', sa.String(length=64), nullable=True),
    sa.CheckConstraint("(status = 'success' AND error_code IS NULL AND accepted = inserted + duplicates) OR (status = 'failure' AND error_code IS NOT NULL AND inserted = 0 AND duplicates = 0)", name='run_outcome'),
    sa.CheckConstraint('accepted >= 0 AND inserted >= 0 AND duplicates >= 0', name='counts'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('runs_by_source', 'collection_runs', ['source_id', 'started_at'], unique=False)
    op.create_table('intelligence_items',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('fingerprint', sa.String(length=64), nullable=False),
    sa.Column('canonical_url', sa.String(), nullable=False),
    sa.Column('title', sa.String(length=240), nullable=False),
    sa.Column('description', sa.String(length=500), nullable=False),
    sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name='valid_fingerprint'),
    sa.CheckConstraint('first_seen <= last_seen', name='ordered_seen'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('fingerprint')
    )
    op.create_index(op.f('ix_intelligence_items_last_seen'), 'intelligence_items', ['last_seen'], unique=False)
    op.create_index(op.f('ix_intelligence_items_published_at'), 'intelligence_items', ['published_at'], unique=False)
    op.create_table('source_observations',
    sa.Column('item_id', sa.BigInteger(), nullable=False),
    sa.Column('source_id', sa.String(length=64), nullable=False),
    sa.Column('source_name', sa.String(), nullable=False),
    sa.Column('original_url', sa.String(), nullable=False),
    sa.Column('original_title', sa.String(length=240), nullable=False),
    sa.Column('original_description', sa.String(length=500), nullable=False),
    sa.Column('source_entry_id', sa.String(length=1024), nullable=True),
    sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('retrieved_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['item_id'], ['intelligence_items.id'], ),
    sa.PrimaryKeyConstraint('item_id', 'source_id')
    )
    op.create_index('observations_by_source', 'source_observations', ['source_id', 'retrieved_at'], unique=False)
    op.execute("GRANT SELECT, INSERT ON intelligence_items, source_observations, collection_runs TO tc_runtime")
    op.execute("GRANT UPDATE (first_seen, last_seen) ON intelligence_items TO tc_runtime")
    op.execute("GRANT UPDATE (source_name, original_url, original_title, original_description, source_entry_id, published_at, retrieved_at) ON source_observations TO tc_runtime")
    op.execute("GRANT USAGE ON SEQUENCE intelligence_items_id_seq TO tc_runtime")


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index('observations_by_source', table_name='source_observations')
    op.drop_table('source_observations')
    op.drop_index(op.f('ix_intelligence_items_published_at'), table_name='intelligence_items')
    op.drop_index(op.f('ix_intelligence_items_last_seen'), table_name='intelligence_items')
    op.drop_table('intelligence_items')
    op.drop_index('runs_by_source', table_name='collection_runs')
    op.drop_table('collection_runs')
