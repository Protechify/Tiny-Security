"""Initial schema. Frozen column definitions rather than live ORM metadata."""
from alembic import op
import sqlalchemy as sa

revision = '0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    def table(name, *columns, constraints=()):
        op.create_table(name, sa.Column('id', sa.String(36), primary_key=True), sa.Column('created_at', sa.DateTime(), nullable=False), *columns, *constraints)
    def text(name, size=100, nullable=False, unique=False):
        return sa.Column(name, sa.String(size), nullable=nullable, unique=unique)
    def fk(name, target, nullable=False, unique=False):
        return sa.Column(name, sa.String(36), sa.ForeignKey(target + '.id'), nullable=nullable, unique=unique)
    def date(name, nullable=False):
        return sa.Column(name, sa.DateTime(), nullable=nullable)
    def data(name):
        return sa.Column(name, sa.JSON(), nullable=False)
    table('organizations', text('name', 160))
    table('users', fk('org_id', 'organizations'), text('email', 254, unique=True), text('role', 16), text('name'))
    table('invitations', fk('user_id', 'users'), date('expires_at'), date('accepted_at', True))
    table('login_challenges', fk('user_id', 'users'), text('code_hash', 64), date('expires_at'), sa.Column('attempts', sa.Integer(), nullable=False), date('used_at', True))
    table('login_attempts', text('bucket', 64))
    table('sessions', fk('user_id', 'users'), text('token_hash', 64, unique=True), text('csrf', 64), date('expires_at'))
    table('devices', fk('org_id', 'organizations'), fk('user_id', 'users'), text('platform', 24), text('name'), text('model', 120), date('last_seen', True))
    table('pairing_codes', fk('device_id', 'devices'), text('code_hash', 64, unique=True), date('expires_at'), date('used_at', True))
    table('device_credentials', fk('device_id', 'devices'), text('token_hash', 64, unique=True), date('revoked_at', True))
    op.create_table('check_definitions', sa.Column('id', sa.String(50), primary_key=True), text('title'), text('instructions', 2000))
    table('rule_versions', fk('org_id', 'organizations'), sa.Column('version', sa.Integer(), nullable=False), data('data'), constraints=(sa.UniqueConstraint('org_id', 'version'),))
    table('check_jobs', fk('device_id', 'devices'), fk('rule_id', 'rule_versions'), text('status', 20), data('check_ids'), text('progress', 200), date('expires_at'))
    table('check_runs', fk('device_id', 'devices'), fk('job_id', 'check_jobs', nullable=True, unique=True), fk('rule_id', 'rule_versions'), text('helper_version', 40), date('collected_at'))
    table('results', fk('run_id', 'check_runs'), sa.Column('check_id', sa.String(50), sa.ForeignKey('check_definitions.id'), nullable=False), data('observed'), text('outcome', 40), text('source', 40), text('review_status', 20), text('error_code', 60), text('explanation', 500))
    table('evidence', fk('result_id', 'results', unique=True), text('filename'), text('mime', 40), text('storage_key', 80), date('expires_at'))
    table('evidence_reviews', fk('result_id', 'results'), fk('user_id', 'users'), text('decision', 20), text('reason', 500))
    table('help_requests', fk('device_id', 'devices'), fk('user_id', 'users'), text('message', 2000), text('status', 20), text('response', 2000))
    table('firmware_references', fk('org_id', 'organizations'), text('model', 120), text('version', 80), text('source_url', 500), date('verified_at'), constraints=(sa.UniqueConstraint('org_id', 'model'),))
    table('audit_events', fk('org_id', 'organizations'), text('actor_id', 36), text('action', 80), text('target_id'))
    for name, fields in {'users': ['org_id'], 'login_challenges': ['user_id'], 'login_attempts': ['bucket'], 'devices': ['org_id', 'user_id'], 'device_credentials': ['device_id'], 'rule_versions': ['org_id'], 'check_jobs': ['device_id'], 'check_runs': ['device_id'], 'results': ['run_id'], 'evidence_reviews': ['result_id'], 'audit_events': ['org_id']}.items():
        for field in fields:
            op.create_index(f'ix_{name}_{field}', name, [field])


def downgrade():
    for name in ['audit_events', 'firmware_references', 'help_requests', 'evidence_reviews', 'evidence', 'results', 'check_runs', 'check_jobs', 'rule_versions', 'check_definitions', 'device_credentials', 'pairing_codes', 'devices', 'sessions', 'login_attempts', 'login_challenges', 'invitations', 'users', 'organizations']:
        op.drop_table(name)
