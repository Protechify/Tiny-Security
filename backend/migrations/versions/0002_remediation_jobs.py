from alembic import op
import sqlalchemy as sa

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('check_jobs', sa.Column('job_type', sa.String(24), nullable=False, server_default='check'))
    op.add_column('check_jobs', sa.Column('job_data', sa.JSON(), nullable=True))
    op.alter_column('check_jobs', 'job_type', server_default=None)


def downgrade():
    op.drop_column('check_jobs', 'job_data')
    op.drop_column('check_jobs', 'job_type')
