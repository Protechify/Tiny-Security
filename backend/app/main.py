import io
import json
import secrets
import smtplib
import ipaddress
import logging
import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Request, Response, UploadFile, File, Form, Query, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse, JSONResponse, RedirectResponse
from sqlalchemy import select, delete
from sqlalchemy.exc import IntegrityError
from PIL import Image, UnidentifiedImageError
from openpyxl import Workbook
from openpyxl.utils import get_column_letter
from .config import settings
from .db import get_db
from .models import *
from .schemas import *
from .security import current_user, manager, helper_device, device_for, digest, token, throttle, send_mail, audit
from .rules import AUTO_CHECKS, DEFINITIONS, current_rules, evaluate
from .services import stamp, result_dict, device_view, visible_devices, validate_observed, system_evidence_at, system_evidence_label, normalize_windows_dates
from .middleware import BodyLimitMiddleware

app = FastAPI(title='TinyMagiq Security Check', version='0.1.0')
logger = logging.getLogger(__name__)
app.add_middleware(CORSMiddleware, allow_origins=[settings().web_origin], allow_credentials=True,
                   allow_methods=['GET', 'POST', 'PATCH', 'PUT', 'DELETE'], allow_headers=['Content-Type', 'X-CSRF-Token'])
app.add_middleware(BodyLimitMiddleware)


@app.middleware('http')
async def headers(request, call_next):
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Cache-Control'] = 'no-store'
    if settings().secure_cookies:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    return response


@app.exception_handler(IntegrityError)
async def conflict(request, exc):
    return JSONResponse(status_code=409, content={'detail': 'This record already exists or was changed. Refresh and try again.'})


@app.get('/api/health')
def health(db=Depends(get_db)):
    from sqlalchemy import text
    db.execute(text('SELECT 1'))
    return {'status': 'ok'}


def email_user(db, email):
    return db.scalar(select(User).where(User.email == email.lower().strip()))


def is_manager_email(email):
    normalized = str(email).lower().strip()
    return normalized in {settings().manager_email.lower().strip(), 'admin@tinymagiq.com'}


def is_allowed_login_email(email):
    normalized = str(email).lower().strip()
    return is_manager_email(normalized) or normalized.endswith('@tinymagiq.com')


def active_invitation(db, user):
    if user.role == 'manager':
        return True
    invitation = db.scalar(select(Invitation).where(Invitation.user_id == user.id).order_by(Invitation.created_at.desc()).limit(1))
    return bool(invitation and (invitation.accepted_at or invitation.expires_at > now()))


@app.post('/api/auth/request-code')
def request_code(data: EmailInput, request: Request, response: Response, db=Depends(get_db)):
    if not is_allowed_login_email(data.email):
        raise HTTPException(403, 'You’re not on tinymagiq.com.')
    if not (settings().email_only_login and is_manager_email(data.email)):
        throttle(db, 'login-ip:' + (request.client.host if request.client else 'unknown'), 30)
        throttle(db, 'login-email:' + data.email.lower(), 5)
    user = email_user(db, data.email)
    if not user and is_manager_email(data.email):
        user = db.scalar(select(User).where(User.role == 'manager'))
    normalized_email = str(data.email).lower().strip()
    temporary_test_users = {'mohamed.ibrahim@tinymagiq.com'}
    if settings().email_only_login and not user and normalized_email in temporary_test_users:
        manager_user = db.scalar(select(User).where(User.role == 'manager'))
        if manager_user:
            display_name = normalized_email.split('@', 1)[0].replace('.', ' ').replace('_', ' ').title()
            user = User(org_id=manager_user.org_id, email=normalized_email, role='employee', name=display_name[:100])
            db.add(user)
            db.flush()
            db.add(Invitation(user_id=user.id, expires_at=now() + timedelta(days=3650), accepted_at=now()))
    if user and (active_invitation(db, user) or settings().email_only_login):
        if settings().email_only_login:
            raw = token()
            session = Session(user_id=user.id, token_hash=digest(raw), csrf=token(), expires_at=now() + timedelta(hours=settings().session_hours))
            db.add(session)
            audit(db, user, 'email_only_session', user.id)
            db.commit()
            response.set_cookie('security_session', raw, httponly=True, secure=settings().secure_cookies,
                                samesite='none' if settings().secure_cookies else 'strict',
                                max_age=settings().session_hours * 3600, path='/')
            return {'user': {'id': user.id, 'email': user.email, 'name': user.name, 'role': user.role,
                             'organization': db.get(Organization, user.org_id).name}, 'csrf': session.csrf,
                    'email_only': True}
        code = f'{secrets.randbelow(1000000):06d}'
        db.execute(delete(LoginChallenge).where(LoginChallenge.user_id == user.id))
        challenge = LoginChallenge(user_id=user.id, code_hash=digest(user.id + ':' + code), expires_at=now() + timedelta(minutes=10))
        db.add(challenge)
        # Commit only after delivery succeeds. Never return codes to the browser or logs.
        try:
            send_mail(user.email, 'Your TinyMagiq sign-in code', f'Your sign-in code is {code}. It expires in 10 minutes and can be used once. If you did not request it, ignore this email.')
        except (OSError, smtplib.SMTPException):
            db.rollback()
            # Keep the same response to avoid disclosing invited addresses.
            return {'message': 'If your email has access, a sign-in code will arrive shortly. Contact your manager if it does not arrive.'}
        db.commit()
    return {'message': 'If your email has access, a sign-in code will arrive shortly. Contact your manager if it does not arrive.'}


@app.get('/api/auth/dev-mode')
def dev_mode():
    return {'enabled': settings().environment == 'development', 'email_only': settings().email_only_login}


@app.post('/api/auth/dev-session')
def dev_session(data: EmailInput, request: Request, response: Response, db=Depends(get_db)):
    if settings().environment != 'development':
        raise HTTPException(404, 'Not found.')
    try:
        remote = ipaddress.ip_address(request.client.host if request.client else '')
    except ValueError:
        raise HTTPException(403, 'Local development access is only available on this computer.')
    if not remote.is_loopback:
        raise HTTPException(403, 'Local development access is only available on this computer.')
    user = email_user(db, str(data.email))
    if not user and is_manager_email(data.email):
        user = db.scalar(select(User).where(User.role == 'manager'))
    if not is_allowed_login_email(data.email):
        raise HTTPException(403, 'You’re not on tinymagiq.com.')
    if not user:
        raise HTTPException(404, 'No account uses this email. Ask the manager to create the account first.')
    if user.role == 'manager' and not is_manager_email(user.email):
        raise HTTPException(403, 'Manager access is reserved for the configured manager account.')
    if is_manager_email(user.email) and user.role != 'manager':
        raise HTTPException(403, 'This account is reserved for the manager.')
    raw = token()
    session = Session(user_id=user.id, token_hash=digest(raw), csrf=token(), expires_at=now() + timedelta(hours=settings().session_hours))
    db.add(session)
    audit(db, user, 'local_development_session', user.id)
    db.commit()
    response.set_cookie('security_session', raw, httponly=True, secure=False, samesite='strict', max_age=settings().session_hours * 3600, path='/')
    return {'user': {'id': user.id, 'email': user.email, 'name': user.name, 'role': user.role, 'organization': db.get(Organization, user.org_id).name, 'local_development': True}, 'csrf': session.csrf}


@app.post('/api/auth/verify')
def verify(data: VerifyInput, request: Request, response: Response, db=Depends(get_db)):
    if not is_allowed_login_email(data.email):
        raise HTTPException(403, 'You’re not on tinymagiq.com.')
    throttle(db, 'verify-ip:' + (request.client.host if request.client else 'unknown'), 30)
    user = email_user(db, data.email)
    challenge = db.scalar(select(LoginChallenge).where(LoginChallenge.user_id == user.id).order_by(LoginChallenge.created_at.desc()).with_for_update().limit(1)) if user else None
    if not user or not active_invitation(db, user) or not challenge or challenge.used_at or challenge.expires_at < now() or challenge.attempts >= 5:
        raise HTTPException(400, 'The code is invalid or expired. Request a new code.')
    challenge.attempts += 1
    if not secrets.compare_digest(challenge.code_hash, digest(user.id + ':' + data.code)):
        db.commit()
        raise HTTPException(400, 'The code is invalid or expired. Request a new code.')
    challenge.used_at = now()
    invitation = db.scalar(select(Invitation).where(Invitation.user_id == user.id).order_by(Invitation.created_at.desc()).limit(1))
    if invitation and not invitation.accepted_at:
        invitation.accepted_at = now()
    raw = token()
    session = Session(user_id=user.id, token_hash=digest(raw), csrf=token(), expires_at=now() + timedelta(hours=settings().session_hours))
    db.add(session)
    audit(db, user, 'signed_in', user.id)
    db.commit()
    response.set_cookie('security_session', raw, httponly=True, secure=settings().secure_cookies,
                        samesite='none' if settings().secure_cookies else 'strict',
                        max_age=settings().session_hours * 3600, path='/')
    return {'user': {'id': user.id, 'email': user.email, 'name': user.name, 'role': user.role}, 'csrf': session.csrf}


@app.get('/api/auth/me')
def me(request: Request, user=Depends(current_user), db=Depends(get_db)):
    return {'user': {'id': user.id, 'email': user.email, 'name': user.name, 'role': user.role,
                     'organization': db.get(Organization, user.org_id).name}, 'csrf': request.state.session.csrf}


@app.post('/api/auth/logout')
def logout(request: Request, response: Response, user=Depends(current_user), db=Depends(get_db)):
    db.delete(request.state.session)
    db.commit()
    response.delete_cookie('security_session', path='/')
    return {'message': 'Signed out.'}


@app.get('/api/employees')
def employees(offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100), user=Depends(manager), db=Depends(get_db)):
    users = db.scalars(select(User).where(User.org_id == user.org_id).order_by(User.name).offset(offset).limit(limit)).all()
    return [{'id': u.id, 'name': u.name, 'email': u.email, 'role': u.role} for u in users]


@app.delete('/api/employees/{employee_id}', status_code=204)
def delete_employee(employee_id: str, user=Depends(manager), db=Depends(get_db)):
    employee = db.get(User, employee_id)
    if not employee or employee.org_id != user.org_id or employee.role != 'employee':
        raise HTTPException(404, 'Employee not found.')
    devices = db.scalars(select(Device).where(Device.user_id == employee.id)).all()
    evidence_paths = []
    for device in devices:
        run_ids = select(CheckRun.id).where(CheckRun.device_id == device.id)
        result_ids = select(Result.id).where(Result.run_id.in_(run_ids))
        evidence_rows = db.scalars(select(Evidence).where(Evidence.result_id.in_(result_ids))).all()
        evidence_paths.extend(Path(settings().private_dir) / row.storage_key for row in evidence_rows)
        db.execute(delete(EvidenceReview).where(EvidenceReview.result_id.in_(result_ids)))
        db.execute(delete(Evidence).where(Evidence.result_id.in_(result_ids)))
        db.execute(delete(Result).where(Result.run_id.in_(run_ids)))
        db.execute(delete(CheckRun).where(CheckRun.device_id == device.id))
        db.execute(delete(CheckJob).where(CheckJob.device_id == device.id))
        db.execute(delete(PairingCode).where(PairingCode.device_id == device.id))
        db.execute(delete(DeviceCredential).where(DeviceCredential.device_id == device.id))
        db.execute(delete(HelpRequest).where(HelpRequest.device_id == device.id))
        db.delete(device)
    db.execute(delete(Session).where(Session.user_id == employee.id))
    db.execute(delete(LoginChallenge).where(LoginChallenge.user_id == employee.id))
    db.execute(delete(Invitation).where(Invitation.user_id == employee.id))
    audit(db, user, 'employee_deleted', employee.id)
    db.delete(employee)
    db.commit()
    for path in evidence_paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    return Response(status_code=204)


@app.post('/api/invitations', status_code=201)
def invite(data: InviteInput, user=Depends(manager), db=Depends(get_db)):
    existing = email_user(db, data.email)
    if existing:
        raise HTTPException(409, 'An account already uses this email.')
    employee = User(org_id=user.org_id, email=data.email.lower(), role='employee', name=data.name.strip())
    db.add(employee)
    db.flush()
    db.add(Invitation(user_id=employee.id, expires_at=now() + timedelta(days=7)))
    if settings().email_only_login:
        audit(db, user, 'employee_invited', employee.id)
        db.commit()
        return {'message': 'Employee added. Email-only login is enabled; no invitation email was sent.'}
    try:
        send_mail(employee.email, 'You are invited to TinyMagiq Security Check', f'Your manager invited you to Security Check. Sign in at {settings().web_origin} using this email and the code sent to you. Your invitation expires in 7 days.')
    except (OSError, smtplib.SMTPException):
        db.rollback()
        raise HTTPException(503, 'Could not send the invitation. Check the SMTP configuration and try again.')
    audit(db, user, 'employee_invited', employee.id)
    db.commit()
    return {'message': 'Invitation sent.'}


@app.get('/api/devices')
def devices(offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100), user=Depends(current_user), db=Depends(get_db)):
    return [device_view(db, d) for d in db.scalars(visible_devices(db, user).offset(offset).limit(limit)).all()]


@app.post('/api/devices', status_code=201)
def add_device(data: DeviceInput, user=Depends(current_user), db=Depends(get_db)):
    if data.platform == 'airpods' and not data.model.strip():
        raise HTTPException(422, 'Enter the exact AirPods model identifier.')
    device = Device(org_id=user.org_id, user_id=user.id, **data.model_dump())
    db.add(device)
    db.flush()
    audit(db, user, 'device_registered', device.id)
    db.commit()
    return device_view(db, device)


@app.get('/api/devices/{device_id}')
def get_device(device_id: str, user=Depends(current_user), db=Depends(get_db)):
    return device_view(db, device_for(db, user, device_id))


@app.delete('/api/devices/{device_id}', status_code=204)
def delete_device(device_id: str, user=Depends(current_user), db=Depends(get_db)):
    device = device_for(db, user, device_id)
    run_ids = select(CheckRun.id).where(CheckRun.device_id == device.id)
    result_ids = select(Result.id).where(Result.run_id.in_(run_ids))
    evidence_rows = db.scalars(select(Evidence).where(Evidence.result_id.in_(result_ids))).all()
    evidence_paths = [Path(settings().private_dir) / row.storage_key for row in evidence_rows]

    db.execute(delete(EvidenceReview).where(EvidenceReview.result_id.in_(result_ids)))
    db.execute(delete(Evidence).where(Evidence.result_id.in_(result_ids)))
    db.execute(delete(Result).where(Result.run_id.in_(run_ids)))
    db.execute(delete(CheckRun).where(CheckRun.device_id == device.id))
    db.execute(delete(CheckJob).where(CheckJob.device_id == device.id))
    db.execute(delete(PairingCode).where(PairingCode.device_id == device.id))
    db.execute(delete(DeviceCredential).where(DeviceCredential.device_id == device.id))
    db.execute(delete(HelpRequest).where(HelpRequest.device_id == device.id))
    audit(db, user, 'device_deleted', device.id)
    db.delete(device)
    db.commit()

    for path in evidence_paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    return Response(status_code=204)


@app.get('/api/downloads/{platform}')
def download_helper(platform: str, release: str | None = Query(default=None), user=Depends(current_user)):
    if platform == 'windows':
        repo_root = Path(__file__).resolve().parents[2]
        if release is not None and release != 'revised-2.0.0':
            raise HTTPException(422, 'Unknown Windows installer release.')
        if release == 'revised-2.0.0':
            # A revised button must never fall back to an old file or redirect.
            executable = repo_root / 'desktop/releases/Tinymagiq_revised_exe.exe'
        else:
            if settings().windows_helper_url:
                return RedirectResponse(settings().windows_helper_url, status_code=307, headers={'Cache-Control': 'private, no-store'})
            executable = Path(settings().windows_helper_exe)
        if not executable.is_absolute():
            executable = repo_root / executable
        if not executable.is_file():
            raise HTTPException(503, 'The requested Windows installer is not available on this server. Deploy Tinymagiq_revised_exe.exe for the revised download.')
        headers = {'Cache-Control': 'private, no-store'}
        if release:
            headers['X-TinyMagiq-Release'] = release
        return FileResponse(executable, media_type='application/vnd.microsoft.portable-executable', filename=executable.name, headers=headers)
    if platform == 'macos':
        disk_image = Path(settings().macos_helper_dmg)
        if not disk_image.is_absolute():
            disk_image = Path(__file__).resolve().parents[2] / disk_image
        if not disk_image.is_file():
            raise HTTPException(503, 'The macOS desktop app has not been packaged for this server yet.')
        return FileResponse(disk_image, media_type='application/x-apple-diskimage', filename='TinyMagiqSecurityCheck.dmg')
    if platform == 'android':
        repo_root = Path(__file__).resolve().parents[2]
        # Prefer the current companion build.  Some deployment providers do
        # not materialize Git-LFS files, so keep the normal checked-in APK as
        # a fallback instead of accidentally serving an LFS pointer/old path.
        candidates = [
            repo_root / 'mobile/companion/releases/TinyMagiqSecurityCheck-android-preview.apk',
            repo_root / 'mobile/android_security.apk',
        ]
        configured_apk = Path(settings().android_helper_apk)
        if not configured_apk.is_absolute():
            configured_apk = repo_root / configured_apk
        candidates.append(configured_apk)
        apk = next((candidate for candidate in candidates if candidate.is_file() and candidate.stat().st_size > 1_000_000), candidates[0])
        if not apk.is_file():
            raise HTTPException(503, 'The Android test APK has not been built for this server yet.')
        return FileResponse(apk, media_type='application/vnd.android.package-archive', filename='TinyMagiqSecurityCheck-android-preview.apk',
                            headers={'Cache-Control': 'no-store, no-cache, must-revalidate'})
    if platform == 'ios':
        ipa = Path(settings().ios_helper_ipa)
        if not ipa.is_absolute():
            ipa = Path(__file__).resolve().parents[2] / ipa
        if not ipa.is_file():
            raise HTTPException(503, 'The signed iPhone/iPad app has not been built for this server yet.')
        return FileResponse(ipa, media_type='application/octet-stream', filename='TinyMagiqSecurityCheck-ios-preview.ipa')
    raise HTTPException(404, 'A packaged helper is not available for this platform yet.')


@app.post('/api/devices/{device_id}/pairing')
def pairing(device_id: str, user=Depends(current_user), db=Depends(get_db)):
    device = device_for(db, user, device_id, owner_only=True)
    if device.platform not in AUTO_CHECKS:
        raise HTTPException(409, 'This category currently uses guided checks. Native companion integration is unfinished.')
    db.execute(delete(PairingCode).where(PairingCode.device_id == device.id, PairingCode.used_at.is_(None)))
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    while True:
        code = ''.join(secrets.choice(alphabet) for _ in range(6))
        if not db.scalar(select(PairingCode.id).where(PairingCode.code_hash == digest(code))):
            break
    expires = now() + timedelta(minutes=5)
    db.add(PairingCode(device_id=device.id, code_hash=digest(code), expires_at=expires))
    audit(db, user, 'pairing_created', device.id)
    db.commit()
    return {'code': code, 'expires_at': stamp(expires)}


@app.post('/api/helpers/pair')
def pair_helper(data: PairInput, request: Request, db=Depends(get_db)):
    throttle(db, 'pair:' + (request.client.host if request.client else 'unknown'), 15)
    expected_origin = settings().api_origin.rstrip('/')
    code = data.code.strip().upper()
    if not code.isascii() or not code.isalnum() or len(code) != 6:
        raise HTTPException(400, 'Enter the six-character pairing code shown for this device.')
    if settings().environment == 'production' and not expected_origin.startswith('https://'):
        raise HTTPException(400, 'Pair your helper through the deployed HTTPS TinyMagiq website.')
    pair = db.scalar(select(PairingCode).where(PairingCode.code_hash == digest(code.upper()), PairingCode.used_at.is_(None)).with_for_update())
    if not pair or pair.used_at or pair.expires_at < now():
        raise HTTPException(400, 'Pairing code is invalid or expired.')
    device = db.get(Device, pair.device_id)
    if data.platform != device.platform:
        raise HTTPException(400, 'Register the correct device platform before pairing.')
    for cred in db.scalars(select(DeviceCredential).where(DeviceCredential.device_id == device.id, DeviceCredential.revoked_at.is_(None))):
        cred.revoked_at = now()
    pair.used_at = now()
    raw = token()
    db.add(DeviceCredential(device_id=device.id, token_hash=digest(raw)))
    device.last_seen = now()
    db.commit()
    return {'credential': raw, 'device_id': device.id, 'name': device.name, 'platform': device.platform,
            'server': expected_origin, 'web_origin': settings().web_origin.rstrip('/')}


@app.post('/api/devices/{device_id}/unpair')
def unpair(device_id: str, user=Depends(current_user), db=Depends(get_db)):
    device_for(db, user, device_id)
    for cred in db.scalars(select(DeviceCredential).where(DeviceCredential.device_id == device_id, DeviceCredential.revoked_at.is_(None))):
        cred.revoked_at = now()
    for code in db.scalars(select(PairingCode).where(PairingCode.device_id == device_id, PairingCode.used_at.is_(None))):
        code.used_at = now()
    for job in db.scalars(select(CheckJob).where(CheckJob.device_id == device_id, CheckJob.status.in_(['pending', 'running']))):
        job.status = 'cancelled'
        job.progress = 'The helper was unpaired, so this check was cancelled.'
    device = db.get(Device, device_id)
    device.last_seen = None
    audit(db, user, 'helper_unpaired', device_id)
    db.commit()
    return {'message': 'Helper access revoked.'}


@app.post('/api/helpers/unpair')
def self_unpair(device=Depends(helper_device), db=Depends(get_db)):
    for cred in db.scalars(select(DeviceCredential).where(DeviceCredential.device_id == device.id, DeviceCredential.revoked_at.is_(None))):
        cred.revoked_at = now()
    device.last_seen = None
    for job in db.scalars(select(CheckJob).where(CheckJob.device_id == device.id, CheckJob.status.in_(['pending', 'running']))):
        job.status = 'cancelled'
        job.progress = 'The helper was unpaired, so this check was cancelled.'
    db.commit()
    return {'message': 'Helper access revoked.'}


def create_job(db, device, check_ids=None):
    if device.platform not in AUTO_CHECKS:
        raise HTTPException(409, 'Use guided checks for this device.')
    db.scalar(select(Device).where(Device.id == device.id).with_for_update())
    selected = check_ids or AUTO_CHECKS[device.platform]
    if not selected or len(set(selected)) != len(selected) or any(check_id not in AUTO_CHECKS[device.platform] for check_id in selected):
        raise HTTPException(422, 'Choose supported checks for this device.')
    pending = db.scalar(select(CheckJob).where(CheckJob.device_id == device.id, CheckJob.status.in_(['pending', 'running']), CheckJob.expires_at > now()))
    if pending:
        if pending.status == 'running' and pending.progress == 'Helper received the job' and pending.created_at < now() - timedelta(minutes=2):
            pending.status = 'timed_out'
            pending.progress = 'The helper did not start the checks. Update or reopen the Windows app, then retry.'
            db.flush()
            pending = None
    if pending:
        if pending.check_ids != selected:
            raise HTTPException(409, 'A different check request is already in progress for this device.')
        return pending
    job = CheckJob(device_id=device.id, rule_id=current_rules(db, device.org_id).id, job_type='check', check_ids=selected, job_data=None, expires_at=now() + timedelta(minutes=30))
    db.add(job)
    db.commit()
    return job


def create_remediation_job(db, device, check_ids, job_type, job_data=None):
    if device.platform != 'windows':
        raise HTTPException(409, 'Automatic fixes are currently available for Windows devices only.')
    selected = list(dict.fromkeys(check_ids))
    if not selected or any(check_id not in {'defender', 'firewall', 'bitlocker', 'screen_lock'} for check_id in selected):
        raise HTTPException(422, 'Choose only supported Windows fixes.')
    pending = db.scalar(select(CheckJob).where(CheckJob.device_id == device.id, CheckJob.status.in_(['pending', 'running']), CheckJob.expires_at > now()))
    if pending:
        raise HTTPException(409, 'A check or fix request is already in progress for this device.')
    job = CheckJob(device_id=device.id, rule_id=current_rules(db, device.org_id).id, job_type=job_type,
                   check_ids=selected, job_data=job_data, expires_at=now() + timedelta(minutes=30))
    db.add(job)
    db.commit()
    return job


@app.post('/api/devices/{device_id}/jobs')
def start_job(device_id: str, data: CheckJobInput | None = Body(default=None), user=Depends(current_user), db=Depends(get_db)):
    if user.role == 'manager':
        raise HTTPException(403, 'Managers can view device results, but employees must run checks from their paired device app.')
    device = device_for(db, user, device_id)
    if device.platform not in AUTO_CHECKS:
        raise HTTPException(409, 'Manager-initiated checks are not available for this device platform yet.')
    job = create_job(db, device, data.check_ids if data and data.check_ids else None)
    return {'id': job.id, 'status': job.status, 'message': 'Check requested.' if device.last_seen and device.last_seen > now() - timedelta(seconds=45) else 'Open the helper on this device to continue.'}


@app.post('/api/devices/{device_id}/fixes')
def start_fix(device_id: str, data: FixJobInput, user=Depends(current_user), db=Depends(get_db)):
    device = device_for(db, user, device_id)
    job = create_remediation_job(db, device, data.check_ids, 'fix', {'actions': data.check_ids})
    audit(db, user, 'fix_requested', device.id)
    db.commit()
    return {'id': job.id, 'status': job.status, 'message': 'Fix request queued. The Windows helper will ask for approval before changing settings.'}


@app.post('/api/devices/{device_id}/update-schedule', deprecated=True)
def schedule_updates(device_id: str, data: UpdateScheduleInput, user=Depends(current_user), db=Depends(get_db)):
    device_for(db, user, device_id)
    raise HTTPException(409, 'Schedule updates and restarts in the paired desktop app, where the user confirms the plan and installation is verified before restarting.')


@app.post('/api/devices/{device_id}/jobs/cancel')
def cancel_job(device_id: str, user=Depends(current_user), db=Depends(get_db)):
    if user.role == 'manager':
        raise HTTPException(403, 'Managers cannot cancel employee device checks.')
    device = device_for(db, user, device_id)
    job = db.scalar(select(CheckJob).where(
        CheckJob.device_id == device.id,
        CheckJob.status.in_(['pending', 'running']),
        CheckJob.expires_at > now(),
    ).order_by(CheckJob.created_at.desc()).with_for_update())
    if not job:
        raise HTTPException(409, 'There is no active check request to cancel.')
    job.status = 'cancelled'
    job.progress = 'The check was cancelled by the manager.'
    audit(db, user, 'check_cancelled', device.id)
    db.commit()
    return {'id': job.id, 'status': job.status, 'message': 'Check request cancelled.'}


@app.post('/api/helpers/jobs')
def helper_start(device=Depends(helper_device), db=Depends(get_db)):
    job = create_job(db, device)
    return {'id': job.id, 'status': job.status}


@app.get('/api/helpers/jobs/next')
def next_job(device=Depends(helper_device), db=Depends(get_db)):
    device.last_seen = now()
    stalled = db.scalar(select(CheckJob).where(
        CheckJob.device_id == device.id,
        CheckJob.status == 'running',
        CheckJob.progress == 'Helper received the job',
        CheckJob.created_at < now() - timedelta(minutes=2),
    ).with_for_update())
    if stalled:
        stalled.status = 'timed_out'
        stalled.progress = 'The helper received this request but did not start a check. Update or reopen the Windows app, then retry.'
    job = db.scalar(select(CheckJob).where(CheckJob.device_id == device.id, CheckJob.status == 'pending', CheckJob.expires_at > now()).order_by(CheckJob.created_at).with_for_update(skip_locked=True).limit(1))
    if job:
        job.status, job.progress = 'running', 'Helper received the job'
    db.commit()
    return {'job': {'id': job.id, 'type': job.job_type, 'check_ids': job.check_ids, 'data': job.job_data or {}} if job else None}


def owned_job(db, device, job_id):
    job = db.scalar(select(CheckJob).where(CheckJob.id == job_id).with_for_update())
    if not job or job.device_id != device.id:
        raise HTTPException(404, 'Check job not found.')
    if job.status == 'cancelled':
        raise HTTPException(409, 'This check was cancelled by the manager.')
    if job.status != 'running' or job.expires_at < now():
        raise HTTPException(409, 'This check job is completed, expired, or not running.')
    return job


def save_windows_receipt(db, device, result, saved, observed, outcome):
    # A receipt image is supplemental evidence; an image-rendering issue must not discard collected check results.
    try:
        from PIL import ImageDraw, ImageFont
        receipt = Image.new('RGB', (1200, 760), '#f4f7f5')
        draw = ImageDraw.Draw(receipt)
        font = ImageFont.load_default()
        def write(x, y, text, fill):
            safe = str(text).encode('latin-1', 'replace').decode('latin-1')
            draw.text((x, y), safe, fill=fill, font=font)
        draw.rounded_rectangle((38, 38, 1162, 722), radius=24, fill='white', outline='#d7e1da', width=2)
        write(76, 78, 'TinyMagiq - Windows check receipt', '#174b40')
        write(76, 126, f'Device: {device.name}', '#182d29')
        write(76, 164, f'Check: {DEFINITIONS[result.check_id][0]}', '#182d29')
        write(76, 202, f'Checked at (UTC): {observed["checked_at"]}', '#182d29')
        write(76, 240, f'Result: {outcome}', '#182d29')
        write(76, 278, 'Collected values:', '#58736a')
        lines = json.dumps({k: v for k, v in observed.items() if k != 'checked_at'}, ensure_ascii=True, indent=2, default=str).splitlines()
        for line_no, line in enumerate(lines[:20]):
            write(92, 316 + line_no * 18, line[:145], '#263b36')
        write(76, 674, 'Generated from read-only helper data. Not a capture of the Windows desktop.', '#788980')
        image_data = io.BytesIO()
        receipt.save(image_data, format='PNG')
        key = uid() + '.png'
        root = Path(settings().private_dir)
        root.mkdir(parents=True, exist_ok=True)
        (root / key).write_bytes(image_data.getvalue())
        db.add(Evidence(result_id=saved.id, filename=f'{result.check_id}-check-receipt.png', mime='image/png', storage_key=key, expires_at=now() + timedelta(days=settings().evidence_retention_days)))
    except Exception:
        logger.exception('Could not create supplemental Windows receipt for result %s', saved.id)


def add_result_timing(explanation, check_id, observed):
    """Keep OS event time distinct from the time TinyMagiq collected the state."""
    report_time = observed.get('checked_at')
    system_time = system_evidence_at(check_id, observed)
    lines = []
    lines.append(f'{system_evidence_label(check_id)}: {excel_time(system_time)}' if system_time else f'{system_evidence_label(check_id)}: unavailable')
    lines.append(f'TinyMagiq check time: {excel_time(report_time)}' if report_time else 'TinyMagiq check time: unavailable')
    timing = '\n'.join(lines)
    marker = '\nWhat to do: '
    if marker in explanation:
        before, after = explanation.split(marker, 1)
        return before + '\n' + timing + marker + after
    return explanation + '\n' + timing


@app.post('/api/helpers/jobs/{job_id}/progress')
def progress(job_id: str, data: ProgressInput, device=Depends(helper_device), db=Depends(get_db)):
    job = owned_job(db, device, job_id)
    if data.check_id not in job.check_ids:
        raise HTTPException(422, 'Unexpected check identifier.')
    job.progress = 'Checking ' + DEFINITIONS[data.check_id][0].lower()
    device.last_seen = now()
    db.commit()
    return {'message': 'Progress received.'}


@app.post('/api/helpers/jobs/{job_id}/results', status_code=201)
def submit(job_id: str, data: SubmitInput, device=Depends(helper_device), db=Depends(get_db)):
    existing = db.scalar(select(CheckJob).where(CheckJob.id == job_id, CheckJob.device_id == device.id))
    if existing and existing.status == 'completed':
        return {'message': 'Results were already accepted for this check job.'}
    job = owned_job(db, device, job_id)
    ids = [r.check_id for r in data.results]
    if len(set(ids)) != len(ids) or set(ids) != set(job.check_ids):
        raise HTTPException(422, 'Submit exactly the requested checks, including errors for checks that could not run.')
    if data.collected_at.tzinfo is None:
        raise HTTPException(422, 'Collection time must include a timezone.')
    collected = data.collected_at.astimezone(timezone.utc).replace(tzinfo=None)
    if collected < job.created_at - timedelta(minutes=2) or collected > now() + timedelta(minutes=2):
        raise HTTPException(422, 'Collection time is outside this check job. Check the device clock.')
    rule = db.get(RuleVersion, job.rule_id)
    run = CheckRun(device_id=device.id, job_id=job.id, rule_id=rule.id, helper_version=data.helper_version[:40], collected_at=collected)
    db.add(run)
    db.flush()
    for result in data.results:
        observed = normalize_windows_dates(dict(result.observed))
        check_time = result.checked_at or data.collected_at
        if check_time.tzinfo is None:
            raise HTTPException(422, 'Each check time must include a timezone and fall within this check job.')
        check_time_utc = check_time.astimezone(timezone.utc).replace(tzinfo=None)
        if check_time_utc < collected - timedelta(minutes=2) or check_time_utc > now() + timedelta(minutes=2):
            raise HTTPException(422, 'Each check time must include a timezone and fall within this check job.')
        observed['checked_at'] = stamp(check_time_utc)
        validate_observed(result.check_id, observed)
        requirement = rule.data['platforms'].get(device.platform, {}).get(result.check_id)
        outcome, explanation = evaluate(db, device, result.check_id, observed, requirement, result.error_code) if requirement else (('Verification incomplete', 'Could not collect this informational value.') if result.error_code else ('Not applicable', 'Informational collection; this check is not required by this rule version.'))
        explanation = add_result_timing(explanation, result.check_id, observed)
        saved = Result(run_id=run.id, check_id=result.check_id, observed=observed, outcome=outcome,
                       source='automatic', error_code=result.error_code, explanation=explanation)
        db.add(saved)
        db.flush()
        if device.platform == 'windows':
            save_windows_receipt(db, device, result, saved, observed, outcome)
    job.status, job.progress = 'completed', 'Results received and evaluated'
    device.last_seen = now()
    db.commit()
    return {'run_id': run.id, 'device_id': device.id, 'accepted_checks': len(ids), 'check_ids': ids,
            'message': 'Results received and evaluated.'}


@app.post('/api/helpers/jobs/{job_id}/failure')
def helper_job_failure(job_id: str, device=Depends(helper_device), db=Depends(get_db)):
    job = owned_job(db, device, job_id)
    job.status = 'failed'
    job.progress = 'The website could not save the check results. Start a new check request and retry.'
    device.last_seen = now()
    db.commit()
    return {'message': 'Check failure recorded.'}


@app.get('/api/helpers/config')
def desktop_config(device=Depends(helper_device), db=Depends(get_db)):
    rule = current_rules(db, device.org_id)
    device.last_seen = now()
    db.commit()
    return {'device_id': device.id, 'name': device.name, 'platform': device.platform, 'capabilities': {'windows_update_v1': True},
            'rule_id': rule.id, 'rule_version': rule.version,
            'checks': [{'id': key, 'title': DEFINITIONS[key][0], 'instructions': DEFINITIONS[key][1],
                        'requirement': rule.data['platforms'].get(device.platform, {}).get(key)}
                       for key in AUTO_CHECKS.get(device.platform, [])]}


@app.post('/api/helpers/update-workflows')
def report_update_workflow(data: UpdateWorkflowInput, device=Depends(helper_device), db=Depends(get_db)):
    if device.platform != 'windows':
        raise HTTPException(422, 'Windows update progress requires a Windows device.')
    for value in (data.start_at, data.created_at, data.reported_at):
        if value.tzinfo is None:
            raise HTTPException(422, 'Update workflow times require a timezone.')
    created = data.created_at.astimezone(timezone.utc).replace(tzinfo=None)
    reported = data.reported_at.astimezone(timezone.utc).replace(tzinfo=None)
    starts = data.start_at.astimezone(timezone.utc).replace(tzinfo=None)
    if created > now() + timedelta(minutes=2) or reported < created or reported > now() + timedelta(minutes=2) or starts < created - timedelta(minutes=2) or starts > created + timedelta(days=7, minutes=2):
        raise HTTPException(422, 'Invalid update workflow timestamps.')
    db.scalar(select(Device).where(Device.id == device.id).with_for_update())
    job_id = str(data.client_job_id)
    job = db.get(CheckJob, job_id)
    if job and (job.device_id != device.id or job.job_type != 'local_update'):
        raise HTTPException(404, 'Update workflow not found.')
    payload = data.model_dump(mode='json')
    if job and (job.job_data or {}).get('revision', 0) >= data.revision:
        if job.job_data['revision'] == data.revision and job.job_data != payload:
            raise HTTPException(409, 'This update revision already has different content.')
        return {'client_job_id': job.id, 'revision': job.job_data['revision']}
    if not job:
        job = CheckJob(id=job_id, device_id=device.id, rule_id=current_rules(db, device.org_id).id,
                       created_at=created, job_type='local_update', check_ids=['updates'], expires_at=starts + timedelta(days=7))
        db.add(job)
    job.status, job.progress, job.job_data = data.status, data.message, payload
    device.last_seen = now()
    db.commit()
    return {'client_job_id': job.id, 'revision': data.revision}


@app.post('/api/helpers/runs', status_code=201)
def desktop_run(data: DesktopRunInput, device=Depends(helper_device), db=Depends(get_db)):
    # Serialize submissions for this device; retries use the same client UUID.
    db.scalar(select(Device).where(Device.id == device.id).with_for_update())
    client_id = str(data.client_run_id)
    payload_hash = hashlib.sha256(json.dumps(data.model_dump(mode='json'), sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    existing = db.scalar(select(CheckRun).where(CheckRun.device_id == device.id, CheckRun.client_run_id == client_id))
    if existing:
        if existing.payload_hash != payload_hash:
            raise HTTPException(409, 'This check ID was already used for different results.')
        return desktop_run_receipt(db, existing)
    if device.platform not in ('windows', 'macos'):
        raise HTTPException(422, 'Desktop runs require a Windows or macOS device.')
    rule = db.get(RuleVersion, str(data.rule_id))
    if not rule or rule.org_id != device.org_id:
        raise HTTPException(422, 'The cached company policy does not belong to this device.')
    ids = [r.check_id for r in data.results]
    if len(set(ids)) != len(ids) or set(ids) != set(AUTO_CHECKS[device.platform]):
        raise HTTPException(422, 'Submit every supported desktop check, including errors.')
    if data.collected_at.tzinfo is None:
        raise HTTPException(422, 'Collection time must include a timezone.')
    collected = data.collected_at.astimezone(timezone.utc).replace(tzinfo=None)
    if collected < rule.created_at - timedelta(minutes=2) or collected > now() + timedelta(minutes=2):
        raise HTTPException(422, 'Invalid collection time. Check the device clock.')
    prepared = []
    for result in data.results:
        check_time = result.checked_at or data.collected_at
        if check_time.tzinfo is None:
            raise HTTPException(422, 'Each check time must include a timezone.')
        checked = check_time.astimezone(timezone.utc).replace(tzinfo=None)
        if checked < collected - timedelta(minutes=2) or checked > min(collected + timedelta(minutes=30), now() + timedelta(minutes=2)):
            raise HTTPException(422, 'Check time falls outside this run.')
        observed = normalize_windows_dates(dict(result.observed))
        observed['checked_at'] = stamp(checked)
        validate_observed(result.check_id, observed)
        requirement = rule.data['platforms'].get(device.platform, {}).get(result.check_id)
        outcome, explanation = evaluate(db, device, result.check_id, observed, requirement, result.error_code) if requirement else (
            ('Verification incomplete', 'Could not collect this informational value.') if result.error_code else
            ('Not applicable', 'Informational collection; this check is not required by this rule version.'))
        prepared.append((result, observed, outcome, add_result_timing(explanation, result.check_id, observed)))
    run = CheckRun(device_id=device.id, rule_id=rule.id, helper_version=data.helper_version[:40],
                   collected_at=collected, client_run_id=client_id, payload_hash=payload_hash)
    db.add(run)
    db.flush()
    for result, observed, outcome, explanation in prepared:
        saved = Result(run_id=run.id, check_id=result.check_id, observed=observed, outcome=outcome,
                       source='automatic', error_code=result.error_code, explanation=explanation)
        db.add(saved)
        db.flush()
        if device.platform == 'windows':
            save_windows_receipt(db, device, result, saved, observed, outcome)
    device.last_seen = now()
    db.commit()
    return desktop_run_receipt(db, run)


def desktop_run_receipt(db, run):
    return {'client_run_id': run.client_run_id, 'run_id': run.id, 'device_id': run.device_id,
            'received_at': stamp(run.created_at), 'rule_version': db.get(RuleVersion, run.rule_id).version,
            'results': [{'check_id': r.check_id, 'outcome': r.outcome, 'explanation': r.explanation}
                        for r in db.scalars(select(Result).where(Result.run_id == run.id))]}


@app.get('/api/devices/{device_id}/history')
def history(device_id: str, offset: int = Query(0, ge=0), limit: int = Query(30, ge=1, le=100), user=Depends(current_user), db=Depends(get_db)):
    device_for(db, user, device_id)
    runs = db.scalars(select(CheckRun).where(CheckRun.device_id == device_id).order_by(CheckRun.created_at.desc()).offset(offset).limit(limit)).all()
    return [{'id': r.id, 'collected_at': stamp(r.collected_at), 'received_at': stamp(r.created_at),
             'client_run_id': r.client_run_id, 'rule_version': db.get(RuleVersion, r.rule_id).version,
             'results': [result_dict(db, v) for v in db.scalars(select(Result).where(Result.run_id == r.id))]} for r in runs]


@app.post('/api/devices/{device_id}/evidence', status_code=201)
def evidence(device_id: str, check_id: str = Form(...), confirmed: bool = Form(False), firmware: str = Form('', max_length=80),
             screenshot: UploadFile | None = File(None), user=Depends(current_user), db=Depends(get_db)):
    device = device_for(db, user, device_id, owner_only=True)
    rules = current_rules(db, user.org_id)
    rule = rules.data['platforms'][device.platform].get(check_id)
    source = 'screenshot' if screenshot else 'confirmation'
    if not rule or source not in rule['accepted_sources']:
        raise HTTPException(422, 'This evidence type is not accepted for this check.')
    image_bytes, mime = None, None
    if screenshot:
        payload = screenshot.file.read(5 * 1024 * 1024 + 1)
        if len(payload) > 5 * 1024 * 1024:
            raise HTTPException(413, 'Choose an image smaller than 5 MB.')
        try:
            with Image.open(io.BytesIO(payload)) as image:
                if image.format not in ('PNG', 'JPEG') or image.width * image.height > 16000000:
                    raise ValueError('Unsupported image')
                image.load()
                clean = io.BytesIO()
                image.convert('RGB').save(clean, format='PNG')
                image_bytes, mime = clean.getvalue(), 'image/png'
        except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
            raise HTTPException(422, 'Choose a valid PNG or JPEG screenshot, up to 16 megapixels.')
    observed = {'firmware': firmware.strip()} if check_id == 'firmware' else {'confirmed': confirmed}
    if check_id == 'firmware':
        ref = db.scalar(select(FirmwareReference).where(FirmwareReference.org_id == user.org_id, FirmwareReference.model == device.model))
        observed['reference'] = {'model': ref.model, 'version': ref.version, 'source_url': ref.source_url, 'verified_at': stamp(ref.verified_at)} if ref else None
    # Guided evidence is a declaration about the requirement, not an OS measurement.
    evaluation_rule = rule if check_id == 'firmware' else {**rule, 'condition': 'confirmed'}
    outcome, explanation = evaluate(db, device, check_id, observed, evaluation_rule)
    run = CheckRun(device_id=device.id, rule_id=rules.id, helper_version='web-guided-0.1', collected_at=now())
    db.add(run)
    db.flush()
    result = Result(run_id=run.id, check_id=check_id, observed=observed, outcome=outcome, explanation=explanation,
                    source=source, review_status='pending' if rule['review_required'] else 'not_required')
    db.add(result)
    db.flush()
    if image_bytes:
        key = uid() + '.png'
        root = Path(settings().private_dir)
        root.mkdir(parents=True, exist_ok=True)
        (root / key).write_bytes(image_bytes)
        db.add(Evidence(result_id=result.id, filename='screenshot.png', mime=mime, storage_key=key, expires_at=now() + timedelta(days=settings().evidence_retention_days)))
    audit(db, user, 'evidence_submitted', result.id)
    db.commit()
    return {'message': 'Evidence submitted.', 'review_status': result.review_status}


@app.get('/api/reviews')
def reviews(offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100), user=Depends(manager), db=Depends(get_db)):
    rows = db.execute(select(Result, Device).join(CheckRun, Result.run_id == CheckRun.id).join(Device, CheckRun.device_id == Device.id).where(Device.org_id == user.org_id, Result.review_status == 'pending').order_by(Result.created_at).offset(offset).limit(limit)).all()
    return [{**result_dict(db, r), 'device_id': d.id, 'device_name': d.name, 'employee': db.get(User, d.user_id).name} for r, d in rows]


@app.post('/api/reviews/{result_id}')
def review(result_id: str, data: ReviewInput, user=Depends(manager), db=Depends(get_db)):
    result = db.scalar(select(Result).where(Result.id == result_id).with_for_update())
    if not result:
        raise HTTPException(404, 'Evidence not found.')
    run = db.get(CheckRun, result.run_id)
    device_for(db, user, run.device_id)
    if result.source == 'automatic' or result.review_status != 'pending':
        raise HTTPException(409, 'This result is not awaiting review.')
    result.review_status = data.decision
    db.add(EvidenceReview(result_id=result.id, user_id=user.id, decision=data.decision, reason=data.reason))
    audit(db, user, 'evidence_' + data.decision, result.id)
    db.commit()
    return {'message': 'Review saved.'}


@app.get('/api/evidence/{evidence_id}')
def download_evidence(evidence_id: str, user=Depends(current_user), db=Depends(get_db)):
    value = db.get(Evidence, evidence_id)
    if not value:
        raise HTTPException(404, 'Evidence not found.')
    result = db.get(Result, value.result_id)
    device_for(db, user, db.get(CheckRun, result.run_id).device_id)
    path = Path(settings().private_dir) / value.storage_key
    if value.expires_at < now() or not path.is_file():
        raise HTTPException(410, 'This evidence has expired or is no longer available.')
    return FileResponse(path, media_type=value.mime, filename=value.filename, content_disposition_type='inline')


@app.get('/api/rules')
def get_rules(user=Depends(current_user), db=Depends(get_db)):
    rule = current_rules(db, user.org_id)
    return {'version': rule.version, 'data': rule.data}


@app.put('/api/rules')
def update_rules(data: RulesInput, user=Depends(manager), db=Depends(get_db)):
    db.scalar(select(Organization).where(Organization.id == user.org_id).with_for_update())
    current = current_rules(db, user.org_id)
    rule = RuleVersion(org_id=user.org_id, version=current.version + 1, data=data.model_dump())
    db.add(rule)
    db.flush()
    audit(db, user, 'rules_changed', rule.id)
    db.commit()
    return {'version': rule.version, 'data': rule.data}


@app.get('/api/check-definitions')
def check_definitions(user=Depends(current_user)):
    return [{'id': key, 'title': value[0], 'instructions': value[1]} for key, value in DEFINITIONS.items() if key not in ('os_version', 'security_patch')]


@app.post('/api/devices/{device_id}/help', status_code=201)
def ask_help(device_id: str, data: HelpInput, user=Depends(current_user), db=Depends(get_db)):
    device_for(db, user, device_id)
    value = HelpRequest(device_id=device_id, user_id=user.id, message=data.message)
    db.add(value)
    db.commit()
    return {'message': 'Help request sent.'}


@app.get('/api/help')
def help_requests(offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100), user=Depends(current_user), db=Depends(get_db)):
    rows = db.execute(select(HelpRequest, Device).join(Device, HelpRequest.device_id == Device.id).where(Device.id.in_(visible_devices(db, user).with_only_columns(Device.id))).order_by(HelpRequest.created_at.desc()).offset(offset).limit(limit)).all()
    return [{'id': h.id, 'message': h.message, 'status': h.status, 'response': h.response, 'device_id': d.id, 'device_name': d.name, 'created_at': stamp(h.created_at)} for h, d in rows]


@app.patch('/api/help/{help_id}')
def update_help(help_id: str, data: HelpUpdate, user=Depends(manager), db=Depends(get_db)):
    value = db.get(HelpRequest, help_id)
    if not value:
        raise HTTPException(404, 'Help request not found.')
    device_for(db, user, value.device_id)
    value.status, value.response = data.status, data.response
    audit(db, user, 'help_updated', value.id)
    db.commit()
    return {'message': 'Help request updated.'}


@app.get('/api/firmware')
def firmware_references(user=Depends(manager), db=Depends(get_db)):
    return [{'id': r.id, 'model': r.model, 'version': r.version, 'source_url': r.source_url, 'verified_at': stamp(r.verified_at)} for r in db.scalars(select(FirmwareReference).where(FirmwareReference.org_id == user.org_id))]


@app.post('/api/firmware')
def save_firmware(data: FirmwareInput, user=Depends(manager), db=Depends(get_db)):
    if data.verified_at.tzinfo is None:
        raise HTTPException(422, 'Verification time must include a timezone.')
    verified = data.verified_at.astimezone(timezone.utc).replace(tzinfo=None)
    if verified > now() + timedelta(minutes=2):
        raise HTTPException(422, 'Verification time cannot be in the future.')
    ref = db.scalar(select(FirmwareReference).where(FirmwareReference.org_id == user.org_id, FirmwareReference.model == data.model))
    if not ref:
        ref = FirmwareReference(org_id=user.org_id, model=data.model)
        db.add(ref)
    ref.version, ref.source_url, ref.verified_at = data.version.strip(), data.source_url, verified
    db.flush()
    audit(db, user, 'firmware_reference_saved', ref.id)
    db.commit()
    return {'message': 'Firmware reference saved.'}


def excel_safe(value):
    if isinstance(value, str) and value.lstrip().startswith(('=', '+', '-', '@', '\t', '\r', '\n')):
        return "'" + value
    return value


def split_guidance(text):
    text = text or ''
    marker = '\nWhat to do: '
    if marker not in text:
        return text, ''
    finding, next_step = text.split(marker, 1)
    finding = finding.removeprefix('What needs attention:\n')
    return finding, next_step


def excel_time(value):
    """Render stored timestamps as readable date and time for the TinyMagiq India workspace."""
    if not value:
        return ''
    if isinstance(value, datetime):
        parsed = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    else:
        try:
            normalized = normalize_windows_dates(value)
            parsed = datetime.fromisoformat(str(normalized).replace('Z', '+00:00'))
        except ValueError:
            return value
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone(timedelta(hours=5, minutes=30))).strftime('%d %b %Y, %I:%M %p IST').replace(' 0', ' ')


SUMMARY_CHECKS = [
    ('defender', 'Antivirus protection'),
    ('firewall', 'Firewall'),
    ('updates', 'Software updates'),
    ('bitlocker', 'Drive encryption'),
    ('screen_lock', 'Screen lock'),
]


def summary_check_cells(view, platform):
    checks = {check.get('check_id'): check for check in view.get('checks', [])}
    cells = []
    for check_id, _title in SUMMARY_CHECKS:
        check = checks.get(check_id)
        if platform != 'windows':
            cells.extend(['Not applicable', '', '', 'This Windows check does not apply to this platform.'])
            continue
        if not check or (check.get('source') is None and not check.get('collected_at')):
            cells.extend(['Not checked yet', '', '', 'Run this check to collect evidence.'])
            continue
        observed = check.get('observed') if isinstance(check.get('observed'), dict) else {}
        finding, next_step = split_guidance(check.get('explanation', ''))
        details = finding or 'No readable result was returned.'
        if next_step:
            details += ' Action: ' + next_step
        remediation = observed.get('remediation') if isinstance(observed.get('remediation'), dict) else None
        if remediation:
            details += ' Remediation: ' + str(remediation.get('status', 'recorded')).replace('_', ' ')
            if remediation.get('scheduled_for'):
                details += ' for ' + excel_time(remediation['scheduled_for'])
        cells.extend([
            check.get('outcome') or 'Not checked yet',
            excel_time(system_evidence_at(check_id, observed)),
            excel_time(observed.get('checked_at') or check.get('collected_at')),
            details,
        ])
    return cells


def excel_check_row(employee, email, device_name, platform, value, outcome=None):
    observed = value.get('observed') if isinstance(value.get('observed'), dict) else {}
    profiles = observed.get('profiles') if isinstance(observed.get('profiles'), dict) else {}
    check_id = value.get('check_id', '')
    label = lambda item: 'Enabled' if item is True else 'Disabled' if item is False else item
    source_time = system_evidence_at(check_id, observed)
    update_status = {'up_to_date': 'Up to date', 'updates_available': 'Updates available'}.get(observed.get('status'), observed.get('status'))
    finding, next_step = split_guidance(value.get('explanation', ''))
    row = [
        employee, email, device_name, platform, value.get('title', ''), outcome or value.get('outcome', ''), finding, next_step,
        value.get('source') or '', 'Available' if value.get('evidence_available') else 'No file',
        excel_time(source_time), excel_time(observed.get('checked_at') or value.get('collected_at')), excel_time(value.get('received_at')),
        json.dumps(observed, ensure_ascii=False, sort_keys=True) if observed else '',
        json.dumps(value.get('requirement', {}), ensure_ascii=False, sort_keys=True),
        label(observed.get('antivirus_enabled')), label(observed.get('service_enabled')), label(observed.get('real_time_protection')),
        observed.get('signature_age_days'), excel_time(observed.get('signature_last_updated')), observed.get('quick_scan_age_days'),
        excel_time(observed.get('quick_scan_end_time')), observed.get('full_scan_age_days'), excel_time(observed.get('full_scan_end_time')),
        label(profiles.get('Domain')), label(profiles.get('Private')), label(profiles.get('Public')),
        observed.get('volume_status'), {'On': 'Enabled', 'Off': 'Disabled'}.get(observed.get('protection_status'), observed.get('protection_status')), observed.get('encryption_percentage'),
        label(observed.get('enabled')) if check_id == 'filevault' else None,
        label(observed.get('enabled')) if check_id == 'mac_firewall' else None,
        observed.get('version'), observed.get('confirmed') if check_id == 'screen_lock' else None,
        observed.get('patch_date'), observed.get('confirmed') if check_id == 'updates' else None,
        update_status if check_id == 'updates' else None, excel_time(observed.get('last_checked_at')) if check_id == 'updates' else None,
        observed.get('pending_count') if check_id == 'updates' else None,
        label(observed.get('screen_saver_active')) if check_id == 'screen_lock' else None,
        label(observed.get('require_logon_on_resume')) if check_id == 'screen_lock' else None,
        observed.get('timeout_seconds') if check_id == 'screen_lock' else None,
        observed.get('signin_after_sleep') if check_id == 'screen_lock' else None,
        observed.get('firmware'), value.get('review_status') or '', value.get('review_reason') or '',
        value.get('rule_version') or '', value.get('helper_version') or '', value.get('error_code') or '',
    ]
    return [excel_safe(cell) for cell in row]


@app.get('/api/reports/excel')
def export(device_id: str | None = None, employee: str | None = None, platform: str | None = None, status: str | None = None,
           date_from: str | None = None, date_to: str | None = None, user=Depends(current_user), db=Depends(get_db)):
    query = visible_devices(db, user)
    if device_id:
        device_for(db, user, device_id)
        query = query.where(Device.id == device_id)
    if employee:
        query = query.where(Device.user_id == employee)
    if platform:
        query = query.where(Device.platform == platform)
    def parse_date(value):
        if not value:
            return None
        from datetime import datetime
        try:
            return datetime.strptime(value, '%Y-%m-%d')
        except ValueError:
            raise HTTPException(422, 'Use YYYY-MM-DD dates.')
    start, end = parse_date(date_from), parse_date(date_to)
    workbook = Workbook()
    workbook.remove(workbook.active)
    summary = workbook.create_sheet('Device summary')
    from openpyxl.styles import Alignment, Font, PatternFill
    summary_base = ['Employee', 'Email', 'Device', 'Platform', 'Status', 'Overall scan (IST)', 'Evidence coverage']
    summary_subheaders = ['Result', 'System evidence time (IST)', 'TinyMagiq scan time (IST)', 'Details / next action']
    summary.cell(row=1, column=1, value='Employee')
    summary.cell(row=1, column=2, value='Email')
    summary.cell(row=1, column=3, value='Device')
    summary.cell(row=1, column=4, value='Platform')
    summary.cell(row=1, column=5, value='Status')
    summary.cell(row=1, column=6, value='Overall scan (IST)')
    summary.cell(row=1, column=7, value='Evidence coverage')
    for column in range(1, len(summary_base) + 1):
        summary.merge_cells(start_row=1, start_column=column, end_row=2, end_column=column)
    summary_column = len(summary_base) + 1
    for _check_id, title in SUMMARY_CHECKS:
        start_column = summary_column
        summary.merge_cells(start_row=1, start_column=start_column, end_row=1, end_column=start_column + 3)
        summary.cell(row=1, column=start_column, value=title)
        for offset, label in enumerate(summary_subheaders):
            summary.cell(row=2, column=start_column + offset, value=label)
        summary_column += 4
    sheets = {name: workbook.create_sheet(name) for name in ['Check details', 'Needs attention', 'Evidence and review status', 'History']}
    columns = ['Employee', 'Email', 'Device', 'Platform', 'Check', 'Outcome', 'Finding / result', 'Recommended next step', 'Evidence source', 'Evidence file', 'System evidence time', 'TinyMagiq check time', 'Report received time', 'Observed result', 'Required condition',
               'Antivirus enabled', 'Defender service enabled', 'Real-time protection', 'Definition age (days)', 'Definitions last updated',
               'Last quick scan age (days)', 'Last quick scan completed', 'Last full scan age (days)', 'Last full scan completed',
               'Domain firewall enabled', 'Private firewall enabled', 'Public firewall enabled', 'Drive volume status', 'Drive protection status', 'Drive encryption (%)',
               'FileVault enabled', 'macOS firewall enabled', 'OS version', 'Secure screen lock (guided)', 'Android security patch date', 'Software update confirmed (guided)', 'Windows Update status', 'Windows Update last success', 'Pending Windows updates', 'Screen saver active', 'Require logon on resume', 'Screen saver timeout seconds', 'Sign-in after sleep', 'Firmware version',
               'Review status', 'Review reason', 'Rule version', 'Helper version', 'Error code']
    for sheet in sheets.values():
        sheet.append(columns)
    for device in db.scalars(query):
        view = device_view(db, device)
        if status and view['status'] != status:
            continue
        summary_row = [
            view['employee'], view['email'], device.name, device.platform, view['status'],
            excel_time(view['last_checked']), f"{view['passed']}/{view['required']}",
            *summary_check_cells(view, device.platform),
        ]
        summary.append([excel_safe(v) for v in summary_row])
        result_columns = [len(summary_base) + 1 + (index * 4) for index in range(len(SUMMARY_CHECKS))]
        status_fills = {
            'Passed': PatternFill('solid', fgColor='E2F0D9'),
            'Needs attention': PatternFill('solid', fgColor='FFF2CC'),
            'Verification incomplete': PatternFill('solid', fgColor='FCE4D6'),
            'Check outdated': PatternFill('solid', fgColor='DDEBF7'),
            'Not checked yet': PatternFill('solid', fgColor='E7E6E6'),
            'Not applicable': PatternFill('solid', fgColor='E7E6E6'),
        }
        for column in result_columns:
            cell = summary.cell(row=summary.max_row, column=column)
            cell.fill = status_fills.get(str(cell.value), PatternFill('solid', fgColor='E7E6E6'))
            cell.font = Font(bold=True)
        for column in range(len(summary_base) + 1, summary.max_column + 1):
            summary.cell(row=summary.max_row, column=column).alignment = Alignment(wrap_text=True, vertical='top')
        runs = db.scalars(select(CheckRun).where(CheckRun.device_id == device.id).order_by(CheckRun.created_at.desc())).all()
        latest_ids = {c.get('id'): c for c in view['checks'] if c.get('id')}
        for run in runs:
            if start and run.collected_at < start or end and run.collected_at >= end + timedelta(days=1):
                continue
            for result in db.scalars(select(Result).where(Result.run_id == run.id)):
                value = result_dict(db, result)
                if result.source == 'automatic':
                    historical_rule = db.get(RuleVersion, run.rule_id)
                    requirement = historical_rule.data['platforms'].get(device.platform, {}).get(result.check_id, {}) if historical_rule else {}
                    if requirement:
                        historical_outcome, historical_explanation = evaluate(db, device, result.check_id, result.observed, requirement, result.error_code)
                        value.update(outcome=historical_outcome, explanation=historical_explanation, requirement=requirement)
                row = excel_check_row(view['employee'], view['email'], device.name, device.platform, value)
                sheets['History'].append(row)
                if result.id in latest_ids:
                    latest = latest_ids[result.id]
                    current_value = {**value, 'explanation': latest['explanation']}
                    current = excel_check_row(view['employee'], view['email'], device.name, device.platform, current_value, latest['outcome'])
                    sheets['Check details'].append(current)
                    if latest_ids[result.id]['outcome'] == 'Needs attention':
                        sheets['Needs attention'].append(current)
                if result.source != 'automatic':
                    sheets['Evidence and review status'].append(row)
        for check in view['checks']:
            if not check.get('id'):
                current = {'check_id': check['check_id'], 'title': check['title'], 'observed': {}, 'requirement': check['requirement'], 'outcome': check['outcome'], 'rule_version': view['rule_version']}
                sheets['Check details'].append(excel_check_row(view['employee'], view['email'], device.name, device.platform, current))
    for sheet in workbook:
        if sheet is summary:
            sheet.freeze_panes = 'H3'
            sheet.auto_filter.ref = f'A2:{get_column_letter(sheet.max_column)}{sheet.max_row}'
            for row_number in (1, 2):
                for cell in sheet[row_number]:
                    cell.font = Font(bold=True, color='FFFFFF')
                    cell.fill = PatternFill('solid', fgColor='173D38')
                    cell.alignment = Alignment(wrap_text=True, vertical='center', horizontal='center')
            sheet.row_dimensions[1].height = 30
            sheet.row_dimensions[2].height = 36
        else:
            sheet.freeze_panes = 'A2'
            sheet.auto_filter.ref = sheet.dimensions
            for cell in sheet[1]:
                cell.font = Font(bold=True, color='FFFFFF')
                cell.fill = PatternFill('solid', fgColor='173D38')
        for column_index, column in enumerate(sheet.columns, start=1):
            width = min(55, max(16, max(len(str(c.value or '')) for c in column) + 2))
            if sheet is summary and column_index >= len(summary_base) + 1:
                width = min(48, max(18, width))
            sheet.column_dimensions[get_column_letter(column_index)].width = width
    output = io.BytesIO()
    workbook.save(output)
    output.seek(0)
    audit(db, user, 'excel_exported', device_id or 'organization')
    db.commit()
    return StreamingResponse(output, media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', headers={'Content-Disposition': 'attachment; filename="security-report.xlsx"'})
