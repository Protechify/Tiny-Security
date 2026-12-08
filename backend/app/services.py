from datetime import datetime, timedelta, timezone
import re
from fastapi import HTTPException
from sqlalchemy import select
from .models import Device, User, CheckRun, Result, Evidence, RuleVersion, CheckJob, DeviceCredential, FirmwareReference, now
from .rules import DEFINITIONS, current_rules, evaluate, overall


def stamp(value):
    return value.isoformat(timespec='seconds') + 'Z' if value else None


WINDOWS_DATE_RE = re.compile(r'^/Date\((-?\d+)(?:[+-]\d+)?\)/$')
WINDOWS_DATE_TEXT_RE = re.compile(r'/Date\((-?\d+)(?:[+-]\d+)?\)/')


def normalize_windows_dates(value):
    """Convert PowerShell/.NET /Date(milliseconds)/ values to ISO UTC strings."""
    if isinstance(value, dict):
        return {key: normalize_windows_dates(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize_windows_dates(item) for item in value]
    if isinstance(value, str):
        match = WINDOWS_DATE_RE.fullmatch(value.strip())
        if match:
            try:
                return datetime.fromtimestamp(int(match.group(1)) / 1000, tz=timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
            except (OverflowError, OSError, ValueError):
                return value
    return value


def system_evidence_at(check_id, observed):
    """Return the timestamp reported by the operating system for a check.

    ``checked_at`` is the time TinyMagiq collected the current state. Defender
    and Windows Update expose a more useful OS event time, so prefer those
    values when they are available. Other checks are point-in-time state
    observations and therefore use the helper collection time.
    """
    observed = observed if isinstance(observed, dict) else {}
    if check_id == 'defender':
        return observed.get('quick_scan_end_time') or observed.get('full_scan_end_time') or observed.get('signature_last_updated') or observed.get('checked_at')
    if check_id == 'updates':
        return observed.get('last_checked_at') or observed.get('checked_at')
    return observed.get('checked_at')


def system_evidence_label(check_id):
    return {
        'defender': 'Last Microsoft Defender scan / definitions update',
        'updates': 'Last Windows Update search',
        'firewall': 'Firewall state observed',
        'bitlocker': 'Drive encryption state observed',
        'screen_lock': 'Screen-lock state observed',
    }.get(check_id, 'System evidence time')


def readable_time(value):
    if not value:
        return 'unavailable'
    try:
        normalized = normalize_windows_dates(value)
        parsed = datetime.fromisoformat(str(normalized).replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone(timedelta(hours=5, minutes=30))).strftime('%d %b %Y, %I:%M %p IST').replace(' 0', ' ')
    except (TypeError, ValueError):
        return str(value)


def normalize_windows_date_text(value):
    if not isinstance(value, str):
        return value
    return WINDOWS_DATE_TEXT_RE.sub(lambda match: readable_time(normalize_windows_dates(match.group(0))), value)


def timing_explanation(explanation, check_id, observed):
    """Append clear source and collection timestamps to the reader-facing result."""
    system_time = system_evidence_at(check_id, observed)
    collected_time = observed.get('checked_at') if isinstance(observed, dict) else None
    lines = [
        f'{system_evidence_label(check_id)}: {readable_time(system_time)}',
        f'TinyMagiq check time: {readable_time(collected_time)}',
    ]
    marker = '\nWhat to do: '
    text = explanation or ''
    if marker in text:
        before, after = text.split(marker, 1)
        return before + '\n' + '\n'.join(lines) + marker + after
    return text + '\n' + '\n'.join(lines)


def result_dict(db, result):
    run = db.get(CheckRun, result.run_id)
    rule = db.get(RuleVersion, run.rule_id)
    evidence = db.scalar(select(Evidence).where(Evidence.result_id == result.id))
    from .models import EvidenceReview
    review = db.scalar(select(EvidenceReview).where(EvidenceReview.result_id == result.id).order_by(EvidenceReview.created_at.desc()).limit(1))
    observed = normalize_windows_dates(result.observed)
    return {'id': result.id, 'run_id': run.id, 'check_id': result.check_id,
            'title': DEFINITIONS[result.check_id][0], 'observed': observed,
            'system_evidence_at': system_evidence_at(result.check_id, observed),
            'system_evidence_label': system_evidence_label(result.check_id),
            'outcome': result.outcome, 'source': result.source, 'review_status': result.review_status,
            'error_code': result.error_code, 'explanation': normalize_windows_date_text(result.explanation),
            'review_reason': review.reason if review else '',
            'collected_at': stamp(run.collected_at), 'received_at': stamp(run.created_at),
            'helper_version': run.helper_version, 'rule_version': rule.version,
            'evidence_id': evidence.id if evidence else None,
            'evidence_available': bool(evidence and evidence.expires_at > now()),
            'requirement': rule.data['platforms'].get(db.get(Device, run.device_id).platform, {}).get(result.check_id, {})}


def device_view(db, device):
    current = current_rules(db, device.org_id)
    rules = current.data['platforms'].get(device.platform, {})
    rows = db.execute(select(Result, CheckRun).join(CheckRun, Result.run_id == CheckRun.id).where(CheckRun.device_id == device.id).order_by(CheckRun.collected_at.desc(), CheckRun.created_at.desc(), Result.created_at.desc())).all()
    latest = {}
    for result, run in rows:
        latest.setdefault(result.check_id, (result, run))
    checks = []
    for check_id, rule in rules.items():
        item = {'check_id': check_id, 'title': DEFINITIONS[check_id][0], 'instructions': DEFINITIONS[check_id][1],
                'required': rule['required'], 'requirement': rule, 'outcome': 'Verification incomplete',
                'explanation': 'No accepted result yet.', 'source': None, 'collected_at': None}
        if check_id in latest:
            result, run = latest[check_id]
            item.update(result_dict(db, result))
            item['requirement'] = rule
            if run.rule_id != current.id:
                item.update(outcome='Verification incomplete', explanation='Company rules changed. Run this check again.')
            elif result.source not in rule['accepted_sources']:
                item.update(outcome='Verification incomplete', explanation='This evidence source is not accepted by the current rule.')
            elif result.review_status in ('pending', 'rejected'):
                item.update(outcome='Verification incomplete', explanation='Evidence is awaiting review.' if result.review_status == 'pending' else 'Evidence was rejected. Review the reason and submit again.')
            elif run.collected_at < now() - timedelta(days=rule['freshness_days']):
                item.update(outcome='Check outdated', explanation='Evidence has expired. Check this device again.')
            elif result.source == 'screenshot' and not item['evidence_available']:
                item.update(outcome='Check outdated', explanation='The screenshot retention period has ended. Submit fresh evidence.')
            elif result.source == 'automatic':
                outcome, explanation = evaluate(db, device, check_id, result.observed, rule, result.error_code)
                item.update(outcome=outcome, explanation=timing_explanation(explanation, check_id, result.observed))
            elif check_id == 'firmware':
                ref = db.scalar(select(FirmwareReference).where(FirmwareReference.org_id == device.org_id, FirmwareReference.model == device.model))
                snapshot = result.observed.get('reference')
                if not ref or ref.verified_at < now() - timedelta(days=30) or not snapshot or snapshot.get('version') != ref.version:
                    item.update(outcome='Verification incomplete', explanation='Could not verify. The exact-model firmware reference is missing, outdated, or changed. Ask your manager and submit fresh evidence.')
        checks.append(item)
    for check_id, (result, run) in latest.items():
        if check_id in rules:
            continue
        item = {'check_id': check_id, 'title': DEFINITIONS[check_id][0], 'instructions': DEFINITIONS[check_id][1],
                'required': False, 'requirement': {}, 'outcome': result.outcome, 'explanation': result.explanation}
        item.update(result_dict(db, result))
        checks.append(item)
    user = db.get(User, device.user_id)
    job = db.scalar(select(CheckJob).where(CheckJob.device_id == device.id, CheckJob.job_type != 'local_update').order_by(CheckJob.created_at.desc()).limit(1))
    update_job = db.scalar(select(CheckJob).where(CheckJob.device_id == device.id, CheckJob.job_type == 'local_update').order_by(CheckJob.created_at.desc()).limit(1))
    if job and job.status in ('pending', 'running') and job.expires_at < now():
        job.status, job.progress = 'timed_out', 'The check timed out. Open the helper and try again.'
        db.commit()
    paired = bool(db.scalar(select(DeviceCredential.id).where(DeviceCredential.device_id == device.id, DeviceCredential.revoked_at.is_(None)).limit(1)))
    return {'id': device.id, 'name': device.name, 'platform': device.platform, 'model': device.model,
            'employee': user.name, 'email': user.email, 'user_id': user.id,
            'status': overall(checks), 'last_checked': stamp(rows[0][1].collected_at) if rows else None,
            'last_seen': stamp(device.last_seen), 'online': bool(device.last_seen and device.last_seen > now() - timedelta(seconds=45)),
            'paired': paired,
            'passed': sum(c['outcome'] == 'Passed' and c['required'] for c in checks),
            'required': sum(c['required'] for c in checks), 'checks': checks, 'rule_version': current.version,
            'job': {'id': job.id, 'type': job.job_type, 'status': job.status, 'progress': job.progress, 'data': job.job_data or {}} if job else None,
            'update_workflow': update_job.job_data if update_job else None}


def visible_devices(db, user):
    query = select(Device).where(Device.org_id == user.org_id)
    if user.role != 'manager':
        query = query.where(Device.user_id == user.id)
    return query.order_by(Device.created_at.desc())


def validate_observed(check_id, observed):
    fields = {
        'defender': {'antivirus_enabled', 'service_enabled', 'real_time_protection', 'signature_age_days',
                     'signature_last_updated', 'quick_scan_end_time', 'full_scan_end_time',
                     'quick_scan_age_days', 'full_scan_age_days'},
        'firewall': {'profiles'}, 'bitlocker': {'volume_status', 'protection_status', 'encryption_percentage'},
        'filevault': {'enabled'}, 'mac_firewall': {'enabled'}, 'os_version': {'version'}, 'security_patch': {'patch_date'},
        'updates': {'status', 'last_checked_at', 'pending_count', 'required_update_count', 'optional_update_count', 'driver_update_count', 'hidden_update_count', 'reboot_required', 'scan_source', 'downloaded_count', 'error_detail'},
        'screen_lock': {'confirmed', 'screen_saver_active', 'require_logon_on_resume', 'timeout_seconds', 'screen_saver_file', 'signin_after_sleep'},
    }
    if check_id not in fields or set(observed) - fields[check_id] - {'checked_at', 'remediation'}:
        raise HTTPException(422, 'Unexpected collected fields.')
    if len(str(observed)) > 1000:
        raise HTTPException(422, 'Collected value is too large.')
    if 'remediation' in observed and (not isinstance(observed['remediation'], dict) or len(str(observed['remediation'])) > 500):
        raise HTTPException(422, 'Invalid remediation details.')
    for key in ('antivirus_enabled', 'service_enabled', 'real_time_protection', 'enabled', 'confirmed', 'screen_saver_active', 'require_logon_on_resume', 'reboot_required'):
        if key in observed and observed[key] is not None and type(observed[key]) is not bool:
            raise HTTPException(422, 'Expected a boolean collected value.')
    if 'profiles' in observed:
        profiles = observed['profiles']
        if not isinstance(profiles, dict) or set(profiles) - {'Domain', 'Private', 'Public'} or any(type(v) is not bool for v in profiles.values()):
            raise HTTPException(422, 'Invalid firewall profile values.')
    for key in ('signature_age_days', 'encryption_percentage', 'quick_scan_age_days', 'full_scan_age_days', 'pending_count', 'required_update_count', 'optional_update_count', 'driver_update_count', 'hidden_update_count', 'timeout_seconds', 'downloaded_count'):
        if key in observed and observed[key] is not None and (type(observed[key]) not in (int, float) or not 0 <= observed[key] <= 100000):
            raise HTTPException(422, 'Invalid numeric collected value.')
    for key in ('version', 'volume_status', 'protection_status', 'patch_date', 'signature_last_updated', 'quick_scan_end_time', 'full_scan_end_time', 'status', 'last_checked_at', 'signin_after_sleep'):
        if key in observed and observed[key] is not None and (not isinstance(observed[key], str) or len(observed[key]) > 100):
            raise HTTPException(422, 'Invalid collected text.')
    for key in ('version', 'volume_status', 'protection_status', 'patch_date'):
        if key in observed and (not isinstance(observed[key], str) or len(observed[key]) > 100):
            raise HTTPException(422, 'Invalid collected text.')
    if 'scan_source' in observed and observed['scan_source'] not in ('online', 'cached', 'unavailable'):
        raise HTTPException(422, 'Invalid Windows Update source.')
    if 'error_detail' in observed and (not isinstance(observed['error_detail'], str) or len(observed['error_detail']) > 250):
        raise HTTPException(422, 'Invalid Windows Update error detail.')
