"""Identify desktop-started runs independently of expiring website jobs."""
from alembic import op
import sqlalchemy as sa

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('check_runs') as batch:
        batch.add_column(sa.Column('client_run_id', sa.String(36), nullable=True))
        batch.add_column(sa.Column('payload_hash', sa.String(64), nullable=True))
        batch.create_unique_constraint('uq_device_client_run', ['device_id', 'client_run_id'])
    # Findings plus OS/check timestamps and next actions can exceed 500 characters.
    with op.batch_alter_table('results') as batch:
        batch.alter_column('explanation', existing_type=sa.String(500), type_=sa.Text(), existing_nullable=False)


def downgrade():
    op.execute(sa.text('UPDATE results SET explanation = substr(explanation, 1, 500) WHERE length(explanation) > 500'))
    with op.batch_alter_table('results') as batch:
        batch.alter_column('explanation', existing_type=sa.Text(), type_=sa.String(500), existing_nullable=False)
    with op.batch_alter_table('check_runs') as batch:
        batch.drop_constraint('uq_device_client_run', type_='unique')
        batch.drop_column('payload_hash')
        batch.drop_column('client_run_id')
