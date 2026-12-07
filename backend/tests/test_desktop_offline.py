from datetime import datetime, timedelta, timezone
from uuid import uuid4
from fastapi.testclient import TestClient
from sqlalchemy import select, func
from app.main import app
from app.models import CheckRun, Result, RuleVersion, now
from test_platform import device, paired


def setup(env):
    d = device(env)
    helper, _ = paired(env, d['id'])
    config = helper.get('/api/helpers/config').json()
    payload = {'client_run_id': str(uuid4()), 'rule_id': config['rule_id'],
               'collected_at': datetime.now(timezone.utc).isoformat(), 'helper_version': 'desktop-test-2',
               'results': [{'check_id': c['id'], 'observed': {}, 'error_code': 'permission_denied'} for c in config['checks']]}
    return d, helper, config, payload


def test_offline_upload_is_idempotent_and_keeps_original_times(env):
    d, helper, config, payload = setup(env)
    with env['db']() as db:
        db.get(RuleVersion, config['rule_id']).created_at = now() - timedelta(days=3)
        db.commit()
    checked = datetime.now(timezone.utc) - timedelta(days=2)
    payload['collected_at'] = checked.isoformat()
    first = helper.post('/api/helpers/runs', json=payload)
    assert first.status_code == 201, first.text
    receipt = first.json()
    assert receipt['client_run_id'] == payload['client_run_id']
    assert receipt['device_id'] == d['id']
    assert len(receipt['results']) == 5
    assert helper.post('/api/helpers/runs', json=payload).json()['run_id'] == receipt['run_id']
    with env['db']() as db:
        assert db.scalar(select(func.count()).select_from(CheckRun)) == 1
        assert db.scalar(select(func.count()).select_from(Result)) == 5
    history = env['client']().get(f"/api/devices/{d['id']}/history").json()[0]
    assert history['collected_at'] == checked.replace(microsecond=0).isoformat().replace('+00:00', 'Z')
    assert history['received_at'] != history['collected_at']
    assert history['rule_version'] == 1


def test_same_id_with_changed_content_is_rejected(env):
    _, helper, _, payload = setup(env)
    assert helper.post('/api/helpers/runs', json=payload).status_code == 201
    payload['helper_version'] = 'changed'
    assert helper.post('/api/helpers/runs', json=payload).status_code == 409


def test_upload_requires_device_authentication(env):
    d, helper, _, payload = setup(env)
    assert TestClient(app).post('/api/helpers/runs', json=payload).status_code == 401
    assert TestClient(app).get('/api/helpers/config').status_code == 401
    env['client']().post(f"/api/devices/{d['id']}/unpair")
    assert helper.post('/api/helpers/runs', json=payload).status_code == 401


def test_foreign_policy_is_rejected(env):
    _, helper, _, payload = setup(env)
    with env['db']() as db:
        foreign = db.scalar(select(RuleVersion).where(RuleVersion.org_id == env['people']['outsider'].org_id))
        payload['rule_id'] = foreign.id
    assert helper.post('/api/helpers/runs', json=payload).status_code == 422


def test_missing_duplicate_or_unsupported_checks_are_rejected(env):
    _, helper, _, payload = setup(env)
    original = list(payload['results'])
    for invalid in (original[:-1], original + [original[0]], original[:-1] + [{'check_id': 'filevault', 'observed': {}}]):
        payload['results'] = invalid
        assert helper.post('/api/helpers/runs', json=payload).status_code == 422


def test_invalid_times_and_unexpected_observations_are_rejected(env):
    _, helper, _, payload = setup(env)
    original = payload['collected_at']
    for invalid in (datetime.now().isoformat(), (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), '2000-01-01T00:00:00Z'):
        payload['collected_at'] = invalid
        assert helper.post('/api/helpers/runs', json=payload).status_code == 422
    payload['collected_at'] = original
    payload['results'][0]['observed'] = {'password': 'not-allowed'}
    assert helper.post('/api/helpers/runs', json=payload).status_code == 422
    with env['db']() as db:
        assert db.scalar(select(func.count()).select_from(CheckRun)) == 0


def test_delayed_old_upload_does_not_replace_newer_device_result(env):
    d, helper, config, payload = setup(env)
    with env['db']() as db:
        db.get(RuleVersion, config['rule_id']).created_at = now() - timedelta(days=3)
        db.commit()
    payload['results'] = [
        {'check_id': 'defender', 'observed': {'antivirus_enabled': True, 'service_enabled': True, 'real_time_protection': True, 'signature_age_days': 1}},
        {'check_id': 'updates', 'observed': {'status': 'up_to_date', 'pending_count': 0}},
        {'check_id': 'firewall', 'observed': {'profiles': {'Domain': True, 'Private': True, 'Public': True}}},
        {'check_id': 'bitlocker', 'observed': {'volume_status': 'FullyEncrypted', 'protection_status': 'On', 'encryption_percentage': 100}},
        {'check_id': 'screen_lock', 'observed': {'screen_saver_active': True, 'require_logon_on_resume': True, 'timeout_seconds': 600, 'screen_saver_file': 'scrnsave.scr'}},
    ]
    newer = payload['collected_at']
    assert helper.post('/api/helpers/runs', json=payload).status_code == 201
    payload['client_run_id'] = str(uuid4())
    payload['collected_at'] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    payload['results'][2]['observed']['profiles']['Public'] = False
    assert helper.post('/api/helpers/runs', json=payload).status_code == 201
    view = env['client']().get(f"/api/devices/{d['id']}").json()
    firewall = next(c for c in view['checks'] if c['check_id'] == 'firewall')
    assert firewall['outcome'] == 'Passed'
    assert view['last_checked'] == datetime.fromisoformat(newer).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


def test_cached_old_policy_is_preserved_and_requires_recheck_under_new_rules(env):
    d, helper, config, payload = setup(env)
    with env['db']() as db:
        old = db.get(RuleVersion, config['rule_id'])
        db.add(RuleVersion(org_id=old.org_id, version=2, data=old.data))
        db.commit()
    assert helper.post('/api/helpers/runs', json=payload).status_code == 201
    view = env['client']().get(f"/api/devices/{d['id']}").json()
    assert view['rule_version'] == 2
    assert all(c['explanation'] == 'Company rules changed. Run this check again.' for c in view['checks'])


def test_detailed_findings_keep_next_actions_and_timestamps_without_a_database_length_error(env):
    _, helper, _, payload = setup(env)
    payload['results'][0] = {'check_id': 'defender', 'observed': {
        'antivirus_enabled': True, 'service_enabled': False, 'real_time_protection': False,
        'signature_age_days': 20, 'signature_last_updated': payload['collected_at'],
        'quick_scan_end_time': payload['collected_at'], 'full_scan_end_time': payload['collected_at'],
    }}
    response = helper.post('/api/helpers/runs', json=payload)
    assert response.status_code == 201, response.text
    defender = next(r for r in response.json()['results'] if r['check_id'] == 'defender')
    assert defender['outcome'] == 'Needs attention'
    assert len(defender['explanation']) > 500
    assert 'What to do:' in defender['explanation']
