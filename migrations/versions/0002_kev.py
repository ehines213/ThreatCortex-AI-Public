"""kev

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-21 15:26:17.708236

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0002'
down_revision: Union[str, Sequence[str], None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table('kev_sync_runs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('completed_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('status', sa.String(length=8), nullable=False),
    sa.Column('error_code', sa.String(length=64), nullable=True),
    sa.Column('source_url', sa.String(), nullable=False),
    sa.Column('catalog_version', sa.String(length=32), nullable=True),
    sa.Column('released_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('retrieved_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('entry_count', sa.Integer(), nullable=False),
    sa.CheckConstraint("(status='success' AND error_code IS NULL AND entry_count > 0 AND catalog_version IS NOT NULL AND released_at IS NOT NULL AND retrieved_at IS NOT NULL) OR (status='failure' AND error_code IS NOT NULL AND entry_count=0)", name='kev_outcome'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_kev_sync_runs_started_at'), 'kev_sync_runs', ['started_at'], unique=False)
    op.create_table('vulnerabilities',
    sa.Column('cve_id', sa.String(length=28), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'", name='valid_cve'),
    sa.CheckConstraint('first_seen <= last_seen', name='ordered_cve_seen'),
    sa.PrimaryKeyConstraint('cve_id')
    )
    op.create_table('item_mentions',
    sa.Column('item_id', sa.BigInteger(), nullable=False),
    sa.Column('cve_id', sa.String(length=28), nullable=False),
    sa.ForeignKeyConstraint(['cve_id'], ['vulnerabilities.cve_id'], ),
    sa.ForeignKeyConstraint(['item_id'], ['intelligence_items.id'], ),
    sa.PrimaryKeyConstraint('item_id', 'cve_id')
    )
    op.create_index(op.f('ix_item_mentions_cve_id'), 'item_mentions', ['cve_id'], unique=False)
    op.create_table('kev_entries',
    sa.Column('cve_id', sa.String(length=28), nullable=False),
    sa.Column('vendor', sa.String(length=512), nullable=False),
    sa.Column('product', sa.String(length=512), nullable=False),
    sa.Column('vulnerability_name', sa.String(length=512), nullable=False),
    sa.Column('short_description', sa.String(length=8192), nullable=False),
    sa.Column('date_added', sa.Date(), nullable=False),
    sa.Column('due_date', sa.Date(), nullable=False),
    sa.Column('required_action', sa.String(length=8192), nullable=False),
    sa.Column('ransomware_use', sa.String(length=7), nullable=False),
    sa.Column('catalog_version', sa.String(length=32), nullable=False),
    sa.Column('released_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('retrieved_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['cve_id'], ['vulnerabilities.cve_id'], ),
    sa.PrimaryKeyConstraint('cve_id')
    )
    op.create_index(op.f('ix_kev_entries_due_date'), 'kev_entries', ['due_date'], unique=False)
    op.execute("GRANT SELECT, INSERT ON vulnerabilities, item_mentions, kev_entries, kev_sync_runs TO tc_runtime")
    op.execute("GRANT UPDATE (first_seen, last_seen) ON vulnerabilities TO tc_runtime")
    op.execute("GRANT UPDATE (vendor, product, vulnerability_name, short_description, date_added, due_date, required_action, ransomware_use, catalog_version, released_at, retrieved_at) ON kev_entries TO tc_runtime")


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_kev_entries_due_date'), table_name='kev_entries')
    op.drop_table('kev_entries')
    op.drop_index(op.f('ix_item_mentions_cve_id'), table_name='item_mentions')
    op.drop_table('item_mentions')
    op.drop_table('vulnerabilities')
    op.drop_index(op.f('ix_kev_sync_runs_started_at'), table_name='kev_sync_runs')
    op.drop_table('kev_sync_runs')
