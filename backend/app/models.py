from datetime import datetime, timezone
from uuid import uuid4
from sqlalchemy import String, Text, DateTime, JSON, ForeignKey, Integer, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def uid():
    return str(uuid4())


class Identity:
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now)


class Organization(Identity, Base):
    __tablename__ = 'organizations'
    name: Mapped[str] = mapped_column(String(160))


class User(Identity, Base):
    __tablename__ = 'users'
    org_id: Mapped[str] = mapped_column(ForeignKey('organizations.id'), index=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    role: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(100))


class Invitation(Identity, Base):
    __tablename__ = 'invitations'
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class LoginChallenge(Identity, Base):
    __tablename__ = 'login_challenges'
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class LoginAttempt(Identity, Base):
    __tablename__ = 'login_attempts'
    bucket: Mapped[str] = mapped_column(String(64), index=True)


class Session(Identity, Base):
    __tablename__ = 'sessions'
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class Device(Identity, Base):
    __tablename__ = 'devices'
    org_id: Mapped[str] = mapped_column(ForeignKey('organizations.id'), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'), index=True)
    platform: Mapped[str] = mapped_column(String(24))
    name: Mapped[str] = mapped_column(String(100))
    model: Mapped[str] = mapped_column(String(120), default='')
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class PairingCode(Identity, Base):
    __tablename__ = 'pairing_codes'
    device_id: Mapped[str] = mapped_column(ForeignKey('devices.id'))
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DeviceCredential(Identity, Base):
    __tablename__ = 'device_credentials'
    device_id: Mapped[str] = mapped_column(ForeignKey('devices.id'), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class CheckDefinition(Base):
    __tablename__ = 'check_definitions'
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    title: Mapped[str] = mapped_column(String(100))
    instructions: Mapped[str] = mapped_column(String(2000))


class RuleVersion(Identity, Base):
    __tablename__ = 'rule_versions'
    org_id: Mapped[str] = mapped_column(ForeignKey('organizations.id'), index=True)
    version: Mapped[int] = mapped_column(Integer)
    data: Mapped[dict] = mapped_column(JSON)
    __table_args__ = (UniqueConstraint('org_id', 'version'),)


class CheckJob(Identity, Base):
    __tablename__ = 'check_jobs'
    device_id: Mapped[str] = mapped_column(ForeignKey('devices.id'), index=True)
    rule_id: Mapped[str] = mapped_column(ForeignKey('rule_versions.id'))
    status: Mapped[str] = mapped_column(String(20), default='pending')
    job_type: Mapped[str] = mapped_column(String(24), default='check')
    check_ids: Mapped[list] = mapped_column(JSON)
    job_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    progress: Mapped[str] = mapped_column(String(200), default='Waiting for helper')
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class CheckRun(Identity, Base):
    __tablename__ = 'check_runs'
    device_id: Mapped[str] = mapped_column(ForeignKey('devices.id'), index=True)
    job_id: Mapped[str | None] = mapped_column(ForeignKey('check_jobs.id'), unique=True, nullable=True)
    rule_id: Mapped[str] = mapped_column(ForeignKey('rule_versions.id'))
    helper_version: Mapped[str] = mapped_column(String(40))
    collected_at: Mapped[datetime] = mapped_column(DateTime)
    client_run_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    payload_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    __table_args__ = (UniqueConstraint('device_id', 'client_run_id', name='uq_device_client_run'),)


class Result(Identity, Base):
    __tablename__ = 'results'
    run_id: Mapped[str] = mapped_column(ForeignKey('check_runs.id'), index=True)
    check_id: Mapped[str] = mapped_column(ForeignKey('check_definitions.id'))
    observed: Mapped[dict] = mapped_column(JSON)
    outcome: Mapped[str] = mapped_column(String(40))
    source: Mapped[str] = mapped_column(String(40))
    review_status: Mapped[str] = mapped_column(String(20), default='not_required')
    error_code: Mapped[str] = mapped_column(String(60), default='')
    explanation: Mapped[str] = mapped_column(Text, default='')


class Evidence(Identity, Base):
    __tablename__ = 'evidence'
    result_id: Mapped[str] = mapped_column(ForeignKey('results.id'), unique=True)
    filename: Mapped[str] = mapped_column(String(100))
    mime: Mapped[str] = mapped_column(String(40))
    storage_key: Mapped[str] = mapped_column(String(80))
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class EvidenceReview(Identity, Base):
    __tablename__ = 'evidence_reviews'
    result_id: Mapped[str] = mapped_column(ForeignKey('results.id'), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    decision: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(String(500))


class HelpRequest(Identity, Base):
    __tablename__ = 'help_requests'
    device_id: Mapped[str] = mapped_column(ForeignKey('devices.id'))
    user_id: Mapped[str] = mapped_column(ForeignKey('users.id'))
    message: Mapped[str] = mapped_column(String(2000))
    status: Mapped[str] = mapped_column(String(20), default='open')
    response: Mapped[str] = mapped_column(String(2000), default='')


class FirmwareReference(Identity, Base):
    __tablename__ = 'firmware_references'
    org_id: Mapped[str] = mapped_column(ForeignKey('organizations.id'))
    model: Mapped[str] = mapped_column(String(120))
    version: Mapped[str] = mapped_column(String(80))
    source_url: Mapped[str] = mapped_column(String(500))
    verified_at: Mapped[datetime] = mapped_column(DateTime)
    __table_args__ = (UniqueConstraint('org_id', 'model'),)


class AuditEvent(Identity, Base):
    __tablename__ = 'audit_events'
    org_id: Mapped[str] = mapped_column(ForeignKey('organizations.id'), index=True)
    actor_id: Mapped[str] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(80))
    target_id: Mapped[str] = mapped_column(String(100))
