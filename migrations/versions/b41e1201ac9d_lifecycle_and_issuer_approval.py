"""Preserve v1 signatures and private key paths during lifecycle upgrade."""
from alembic import op
import sqlalchemy as sa

revision = 'b41e1201ac9d'
down_revision = '9dc4f4a9e5bd'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('certificate', sa.Column('retired_at', sa.DateTime()))
    op.add_column('document_signature', sa.Column('manifest', sa.Text()))
    op.create_table(
        'issuer_approval',
        sa.Column('user_id', sa.Integer(), sa.ForeignKey('user.id'), primary_key=True),
        sa.Column('actor_id', sa.Integer(), sa.ForeignKey('user.id'), nullable=False),
        sa.Column('grant_id', sa.String(32), nullable=False, unique=True),
        sa.Column('role', sa.String(16), nullable=False),
        sa.Column('reference', sa.String(80), nullable=False),
        sa.Column('created', sa.DateTime(), nullable=False),
    )


def downgrade():
    # A v1 app cannot honor retirement or validate manifests.
    for table, predicate in [('certificate', 'retired_at IS NOT NULL'),
                             ('document_signature', 'manifest IS NOT NULL'),
                             ('issuer_approval', '1=1')]:
        if op.get_bind().execute(sa.text(f'SELECT 1 FROM {table} WHERE {predicate} LIMIT 1')).first():
            raise RuntimeError('Lifecycle data exists. Restore a matching pre-upgrade backup.')
    op.drop_table('issuer_approval')
    # Native DROP COLUMN preserves the child foreign keys pointing to these tables.
    op.drop_column('document_signature', 'manifest')
    op.drop_column('certificate', 'retired_at')
