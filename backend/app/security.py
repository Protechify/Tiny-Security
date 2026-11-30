import hashlib
import hmac
import secrets
import smtplib
from urllib.parse import urlsplit
from email.message import EmailMessage
from datetime import timedelta
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select, func
from .config import settings
from .db import get_db
from .models import Session, User, Device, DeviceCredential, LoginAttempt, AuditEvent, now


def digest(value):
    return hmac.new(settings().secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()


def token():
    return secrets.token_urlsafe(32)


def send_mail(email, subject, body):
    config = settings()
    config.validate_environment()
    if config.environment != 'production' and config.dev_email_mode == 'console':
        print(f'\n--- Local development email to {email} ---\nSubject: {subject}\n\n{body}\n--- End local email ---\n', flush=True)
        return
    if not config.smtp_host:
        raise RuntimeError('Configure SMTP_HOST or use development console email.')
    msg = EmailMessage()
    msg['From'], msg['To'], msg['Subject'] = config.mail_from, email, subject
    msg.set_content(body)
    with smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=10) as smtp:
        if config.smtp_starttls:
            smtp.starttls()
        if config.smtp_username:
            smtp.login(config.smtp_username, config.smtp_password)
        smtp.send_message(msg)


def throttle(db, bucket, limit, minutes=15):
    key = digest(bucket)
    # Serialize requests for a bucket across API workers in PostgreSQL.
    if db.bind.dialect.name == 'postgresql':
        from sqlalchemy import text
        db.execute(text('SELECT pg_advisory_xact_lock(:key)'), {'key': int(key[:15], 16)})
    count = db.scalar(select(func.count()).select_from(LoginAttempt).where(LoginAttempt.bucket == key, LoginAttempt.created_at > now() - timedelta(minutes=minutes)))
    if count >= limit:
        raise HTTPException(429, 'Too many attempts. Please try again later.')
    db.add(LoginAttempt(bucket=key))
    db.commit()


def current_user(request: Request, db=Depends(get_db)):
    raw = request.cookies.get('security_session', '')
    session = db.scalar(select(Session).where(Session.token_hash == digest(raw), Session.expires_at > now())) if raw else None
    if not session:
        raise HTTPException(401, 'Please sign in.')
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        allowed_origins = {settings().web_origin}
        origin = request.headers.get('origin', '')
        origin_ok = origin in allowed_origins
        if settings().environment == 'development':
            try:
                parts = urlsplit(origin)
                origin_ok = origin_ok or (parts.scheme == 'http' and parts.hostname in ('localhost', '127.0.0.1', '::1') and not parts.username and not parts.password)
            except ValueError:
                origin_ok = False
        csrf_ok = hmac.compare_digest(request.headers.get('x-csrf-token', ''), session.csrf)
        if not origin_ok:
            raise HTTPException(403, 'Open the local site using localhost or 127.0.0.1, then try again.')
        if not csrf_ok:
            raise HTTPException(403, 'This request could not be verified. Refresh and try again.')
    request.state.session = session
    return db.get(User, session.user_id)


def manager(user=Depends(current_user)):
    if user.role != 'manager':
        raise HTTPException(403, 'Manager access is required.')
    return user


def device_for(db, user, device_id, owner_only=False):
    device = db.get(Device, device_id)
    if not device or device.org_id != user.org_id or (device.user_id != user.id and (owner_only or user.role != 'manager')):
        raise HTTPException(404, 'Device not found.')
    return device


def helper_device(request: Request, db=Depends(get_db)):
    auth = request.headers.get('authorization', '')
    if not auth.startswith('Bearer '):
        raise HTTPException(401, 'Pair this helper first.')
    cred = db.scalar(select(DeviceCredential).where(DeviceCredential.token_hash == digest(auth[7:]), DeviceCredential.revoked_at.is_(None)))
    if not cred:
        raise HTTPException(401, 'The helper credential is invalid or revoked.')
    return db.get(Device, cred.device_id)


def audit(db, user, action, target):
    db.add(AuditEvent(org_id=user.org_id, actor_id=user.id, action=action, target_id=target))
