import io
import json
import re
from datetime import timedelta, datetime, timezone
from types import SimpleNamespace
import subprocess
import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from PIL import Image
from sqlalchemy import select
from app.main import app
from app.models import PairingCode, DeviceCredential, CheckRun, Result, LoginChallenge, Session, RuleVersion, Evidence, User, now
from app.rules import overall, starter_rules
from helpers.windows.checks import parse, collect
from helpers.macos.checks import parse as parse_mac
from helpers.common.client import server_url


def device(env, platform='windows', name='Work laptop', who='alex'):
    res=env['client'](who).post('/api/devices',json={'name':name,'platform':platform,'model':'A-test' if platform=='airpods' else ''})
    assert res.status_code==201,res.text
    return res.json()


def paired(env, device_id, platform='windows'):
    code=env['client']().post(f'/api/devices/{device_id}/pairing').json()['code']
    res=TestClient(app).post('/api/helpers/pair',json={'code':code,'platform':platform})
    assert res.status_code==200,res.text
    helper=TestClient(app)
    helper.headers['Authorization']='Bearer '+res.json()['credential']
    return helper,code


def results():
    return {'collected_at':datetime.now(timezone.utc).isoformat(),'helper_version':'test-1','results':[
        {'check_id':'defender','observed':{'antivirus_enabled':True,'service_enabled':True,'real_time_protection':True,'signature_age_days':1,
            'signature_last_updated':'2026-11-26T08:00:00Z','quick_scan_age_days':1,'quick_scan_end_time':'2026-11-26T07:30:00Z',
            'full_scan_age_days':14,'full_scan_end_time':'2026-11-12T05:30:00Z'}},
        {'check_id':'firewall','observed':{'profiles':{'Domain':True,'Private':True,'Public':True}}},
        {'check_id':'bitlocker','observed':{'volume_status':'FullyEncrypted','protection_status':'On','encryption_percentage':100}}]}


def run_check(env,d,payload=None):
    helper,_=paired(env,d['id'])
    job=env['client']().post(f"/api/devices/{d['id']}/jobs").json()
    assert helper.get('/api/helpers/jobs/next').json()['job']['id']==job['id']
    response=helper.post(f"/api/helpers/jobs/{job['id']}/results",json=payload or results())
    assert response.status_code==201,response.text
    return helper,job


def test_windows_vertical_slice_and_excel(env):
    d=device(env,name='=HYPERLINK("bad")')
    helper,job=run_check(env,d)
    employee=env['client']()
    view=employee.get('/api/devices/'+d['id']).json()
    assert view['status']=='Passed required checks'
    assert view['passed']==3
    assert env['client']('manager').get('/api/devices/'+d['id']).status_code==200
    response=env['client']('manager').get('/api/reports/excel')
    assert response.status_code==200
    workbook=load_workbook(io.BytesIO(response.content))
    assert workbook.sheetnames==['Device summary','Check details','Needs attention','Evidence and review status','History']
    assert workbook['Device summary']['C2'].value.startswith("'=")
    assert workbook['Device summary']['C2'].data_type=='s'
    assert workbook['Check details'].max_row==4
    detail_headers=[cell.value for cell in workbook['Check details'][1]]
    defender_row=next(row for row in workbook['Check details'].iter_rows(min_row=2,values_only=True) if row[4]=='Antivirus protection')
    assert 'Definitions last updated' in detail_headers and 'Last quick scan completed' in detail_headers and 'Last full scan completed' in detail_headers
    assert defender_row[detail_headers.index('Definitions last updated')]=='2026-11-26T08:00:00Z'
    assert defender_row[detail_headers.index('Last quick scan completed')]=='2026-11-26T07:30:00Z'
    assert defender_row[detail_headers.index('Last full scan completed')]=='2026-11-12T05:30:00Z'
    assert 'Software update confirmed' in detail_headers
    assert len(employee.get('/api/devices/'+d['id']+'/history').json())==1
    assert helper.post(f"/api/helpers/jobs/{job['id']}/results",json=results()).status_code==409


def test_macos_firewall_check_is_evaluated_as_automatic(env):
    d=device(env,platform='macos',name='MacBook')
    helper,_=paired(env,d['id'],'macos')
    job=env['client']().post(f"/api/devices/{d['id']}/jobs").json()
    assert set(helper.get('/api/helpers/jobs/next').json()['job']['check_ids'])=={'os_version','filevault','mac_firewall'}
    payload={'collected_at':datetime.now(timezone.utc).isoformat(),'helper_version':'test-mac-1','results':[
        {'check_id':'os_version','observed':{'version':'15.1'}},
        {'check_id':'filevault','observed':{'enabled':True}},
        {'check_id':'mac_firewall','observed':{'enabled':True}},
    ]}
    response=helper.post(f"/api/helpers/jobs/{job['id']}/results",json=payload)
    assert response.status_code==201,response.text
    view=env['client']().get('/api/devices/'+d['id']).json()
    assert view['status']=='Passed required checks'
    check=next(c for c in view['checks'] if c['check_id']=='mac_firewall')
    assert check['source']=='automatic' and check['outcome']=='Passed'


@pytest.mark.parametrize('who',['priya','outsider'])
def test_cross_user_and_org_access_denied(env,who):
    d=device(env)
    client=env['client'](who)
    for path in [f"/devices/{d['id']}",f"/devices/{d['id']}/history",f"/reports/excel?device_id={d['id']}"]:
        assert client.get('/api'+path).status_code==404
    assert client.post(f"/api/devices/{d['id']}/jobs").status_code==404
    assert client.get('/api/devices').json()==[]


def test_employee_cannot_use_manager_endpoints_or_assign_role(env):
    c=env['client']()
    assert c.get('/api/employees').status_code==403
    assert c.get('/api/reviews').status_code==403
    assert c.put('/api/rules',json=starter_rules()).status_code==403
    assert c.post('/api/invitations',json={'email':'x@tinymagiq.com','name':'X'}).status_code==403
    assert env['client']('manager').post('/api/invitations',json={'email':'x@tinymagiq.com','name':'X','role':'manager'}).status_code==422


def test_csrf_required(env):
    c=env['client']();c.headers.pop('X-CSRF-Token')
    assert c.post('/api/devices',json={'name':'Laptop','platform':'windows'}).status_code==403


def test_pairing_expiry_reuse_platform_and_revocation(env):
    d=device(env)
    helper,code=paired(env,d['id'])
    assert TestClient(app).post('/api/helpers/pair',json={'code':code,'platform':'windows'}).status_code==400
    assert env['client']().post(f"/api/devices/{d['id']}/unpair").status_code==200
    assert helper.get('/api/helpers/jobs/next').status_code==401
    code=env['client']().post(f"/api/devices/{d['id']}/pairing").json()['code']
    assert TestClient(app).post('/api/helpers/pair',json={'code':code,'platform':'macos'}).status_code==400
    with env['db']() as db:
        value=db.scalar(select(PairingCode).where(PairingCode.used_at.is_(None)));value.expires_at=now()-timedelta(seconds=1);db.commit()
    assert TestClient(app).post('/api/helpers/pair',json={'code':code,'platform':'windows'}).status_code==400


@pytest.mark.parametrize('change',['duplicate','extra_field','missing_check','bad_type','future'])
def test_submission_validation(env,change):
    d=device(env);helper,_=paired(env,d['id']);job=env['client']().post(f"/api/devices/{d['id']}/jobs").json();helper.get('/api/helpers/jobs/next')
    data=results()
    if change=='duplicate':data['results'].append(data['results'][0])
    if change=='extra_field':data['results'][0]['observed']['recovery_key']='never-collect'
    if change=='missing_check':data['results'].pop()
    if change=='bad_type':data['results'][1]['observed']['profiles']['Public']='false'
    if change=='future':data['collected_at']=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    assert helper.post(f"/api/helpers/jobs/{job['id']}/results",json=data).status_code==422


def test_helper_cannot_submit_for_another_device(env):
    a=device(env);b=device(env,name='Second laptop');helper,_=paired(env,a['id']);job=env['client']().post(f"/api/devices/{b['id']}/jobs").json()
    assert helper.post(f"/api/helpers/jobs/{job['id']}/results",json=results()).status_code==404


def test_inactive_defender_is_unknown_not_failed(env):
    d=device(env);data=results();data['results'][0]['observed']['antivirus_enabled']=False
    run_check(env,d,data)
    view=env['client']().get('/api/devices/'+d['id']).json()
    assert view['status']=='Verification incomplete'
    assert 'Third-party' in view['checks'][0]['explanation']


def test_permission_denied_is_incomplete(env):
    d=device(env);data=results();data['results'][2]={'check_id':'bitlocker','observed':{},'error_code':'permission_denied'}
    run_check(env,d,data)
    assert env['client']().get('/api/devices/'+d['id']).json()['status']=='Verification incomplete'


def test_rules_snapshot_and_new_rule_requires_recheck(env):
    d=device(env);run_check(env,d)
    rules=starter_rules();rules['platforms']['windows']['defender']['max_signature_age_days']=3
    assert env['client']('manager').put('/api/rules',json=rules).status_code==200
    assert env['client']().get('/api/devices/'+d['id']).json()['status']=='Verification incomplete'
    history=env['client']().get('/api/devices/'+d['id']+'/history').json()
    assert history[0]['results'][0]['rule_version']==1


def test_evidence_expiry(env):
    d=device(env);run_check(env,d)
    with env['db']() as db:
        run=db.scalar(select(CheckRun));run.collected_at=now()-timedelta(days=31);db.commit()
    assert env['client']().get('/api/devices/'+d['id']).json()['status']=='Check outdated'


def test_screenshot_review_access_and_source_preserved(env):
    d=device(env,platform='ios')
    png=io.BytesIO();Image.new('RGB',(12,12),'white').save(png,format='PNG')
    c=env['client']()
    assert c.post(f"/api/devices/{d['id']}/evidence",data={'check_id':'screen_lock','confirmed':'true'},files={'screenshot':('screen.png',png.getvalue(),'image/png')}).status_code==201
    r=env['client']('manager').get('/api/reviews').json()[0]
    assert env['client']('priya').get('/api/evidence/'+r['evidence_id']).status_code==404
    assert env['client']('outsider').post('/api/reviews/'+r['id'],json={'decision':'accepted','reason':'Checked evidence'}).status_code==404
    assert c.get('/api/evidence/'+r['evidence_id']).headers['content-type']=='image/png'
    assert env['client']('manager').post('/api/reviews/'+r['id'],json={'decision':'accepted','reason':'Screen lock visible'}).status_code==200
    view=c.get('/api/devices/'+d['id']).json()
    check=next(c for c in view['checks'] if c['check_id']=='screen_lock')
    assert check['outcome']=='Passed' and check['source']=='screenshot'
    with env['db']() as db:
        evidence=db.get(Evidence,r['evidence_id']);evidence.expires_at=now()-timedelta(seconds=1);db.commit()
    assert c.get('/api/evidence/'+r['evidence_id']).status_code==410
    view=c.get('/api/devices/'+d['id']).json()
    assert next(c for c in view['checks'] if c['check_id']=='screen_lock')['outcome']=='Check outdated'


def test_invalid_upload(env):
    d=device(env,platform='ios')
    response=env['client']().post(f"/api/devices/{d['id']}/evidence",data={'check_id':'screen_lock','confirmed':'true'},files={'screenshot':('image.png',b'<script>bad</script>','image/png')})
    assert response.status_code==422


def test_email_code_signin_single_use_and_invitation(env):
    client=TestClient(app)
    assert client.post('/api/auth/request-code',json={'email':'alex@tinymagiq.com'}).status_code==200
    code=re.search(r'\b\d{6}\b',env['mail'][-1][2]).group()
    response=client.post('/api/auth/verify',json={'email':'alex@tinymagiq.com','code':code})
    assert response.status_code==200,response.text
    assert response.json()['user']['role']=='employee'
    assert 'httponly' in response.headers['set-cookie'].lower()
    assert client.get('/api/auth/me').status_code==200
    assert client.post('/api/auth/verify',json={'email':'alex@tinymagiq.com','code':code}).status_code==400
    headers={'Origin':'http://localhost:5173','X-CSRF-Token':response.json()['csrf']}
    assert client.post('/api/auth/logout',headers=headers).status_code==200
    assert client.get('/api/auth/me').status_code==401


def test_email_only_login_skips_code(monkeypatch, env):
    from app.config import settings
    monkeypatch.setattr(settings(), 'email_only_login', True)
    client=TestClient(app)
    response=client.post('/api/auth/request-code',json={'email':'alex@tinymagiq.com'})
    assert response.status_code==200
    assert response.json()['email_only'] is True
    assert response.json()['user']['role']=='employee'
    assert client.get('/api/auth/me').status_code==200


def test_email_only_login_auto_provisions_company_user(monkeypatch, env):
    from app.config import settings
    monkeypatch.setattr(settings(), 'email_only_login', True)
    client=TestClient(app)
    response=client.post('/api/auth/request-code',json={'email':'mohamed.ibrahim@tinymagiq.com'})
    assert response.status_code==200
    assert response.json()['email_only'] is True
    assert response.json()['user']['role']=='employee'


def test_unknown_email_and_rate_limit(env):
    c=TestClient(app)
    for _ in range(5):assert c.post('/api/auth/request-code',json={'email':'unknown@tinymagiq.com'}).status_code==200
    assert not env['mail']
    assert c.post('/api/auth/request-code',json={'email':'unknown@tinymagiq.com'}).status_code==429


def test_expired_login_code_and_attempt_limit(env):
    c=TestClient(app);c.post('/api/auth/request-code',json={'email':'alex@tinymagiq.com'})
    code=re.search(r'\b\d{6}\b',env['mail'][-1][2]).group()
    wrong='999999' if code!='999999' else '111111'
    for _ in range(5):assert c.post('/api/auth/verify',json={'email':'alex@tinymagiq.com','code':wrong}).status_code==400
    assert c.post('/api/auth/verify',json={'email':'alex@tinymagiq.com','code':code}).status_code==400
    with env['db']() as db:
        ch=db.scalar(select(LoginChallenge));ch.attempts=0;ch.expires_at=now()-timedelta(minutes=1);db.commit()
    assert c.post('/api/auth/verify',json={'email':'alex@tinymagiq.com','code':code}).status_code==400


def test_manager_invites_employee(env):
    c=env['client']('manager')
    assert c.post('/api/invitations',json={'name':'New person','email':'new@tinymagiq.com'}).status_code==201
    assert env['mail'][-1][0]=='new@tinymagiq.com'
    assert c.post('/api/invitations',json={'name':'New person','email':'new@tinymagiq.com'}).status_code==409


def test_manager_can_delete_employee_and_access(env):
    c=env['client']('manager')
    employee=env['people']['alex']
    d=device(env, name='Alex laptop')
    response=c.delete('/api/employees/'+employee.id)
    assert response.status_code==204
    assert env['client']('manager').get('/api/employees').json()
    assert all(row['id']!=employee.id for row in env['client']('manager').get('/api/employees').json())
    assert c.get('/api/devices/'+d['id']).status_code==404
    assert env['client']('alex').get('/api/devices').status_code==401


@pytest.mark.parametrize('statuses,expected',[
    (['Passed','Needs attention','Verification incomplete'],'Needs attention'),
    (['Passed','Verification incomplete','Check outdated'],'Verification incomplete'),
    (['Passed','Check outdated'],'Check outdated'),
    (['Passed','Passed'],'Passed required checks'),([], 'Verification incomplete')])
def test_status_priority(statuses,expected):
    assert overall([{'required':True,'outcome':s} for s in statuses])==expected


def test_windows_parsing_and_fixed_commands():
    defender=parse('defender',json.dumps({'AntivirusEnabled':True,'AMServiceEnabled':True,'RealTimeProtectionEnabled':True,'AntivirusSignatureAge':1,
        'AntivirusSignatureLastUpdated':'2026-11-26T08:00:00Z','QuickScanAge':1,'QuickScanEndTime':'2026-11-26T07:30:00Z','FullScanAge':14,'FullScanEndTime':'2026-11-12T05:30:00Z'}))
    assert defender['quick_scan_end_time']=='2026-11-26T07:30:00Z' and defender['full_scan_age_days']==14
    assert parse('firewall',json.dumps([{'Name':n,'Enabled':True} for n in ('Domain','Private','Public')]))['profiles']['Domain'] is True
    value=parse('bitlocker',json.dumps({'VolumeStatus':'FullyEncrypted','ProtectionStatus':'On','EncryptionPercentage':100,'KeyProtector':'do not submit'}))
    assert 'KeyProtector' not in value
    calls=[]
    def runner(args,**kwargs):calls.append((args,kwargs));return SimpleNamespace(returncode=1,stderr='Access is denied',stdout='')
    assert collect('bitlocker',runner)['error_code']=='permission_denied'
    assert calls[0][1]['shell'] is False
    assert collect('arbitrary;command',runner)['error_code']=='unsupported'
    assert len(calls)==1
    def timeout(*a,**kw):raise subprocess.TimeoutExpired('fixed',45)
    assert collect('defender',timeout)['error_code']=='timeout'
    with pytest.raises(ValueError):parse('firewall','[]')
    with pytest.raises(ValueError):parse('defender','not json')


def test_macos_parser_honest_unknown():
    assert parse_mac('filevault','FileVault is On.')=={'enabled':True}
    assert parse_mac('mac_firewall','Firewall is enabled. (State = 1)')=={'enabled':True}
    assert parse_mac('mac_firewall','Firewall is disabled. (State = 0)')=={'enabled':False}
    calls=[]
    def runner(args,**kwargs):
        calls.append((args,kwargs))
        return SimpleNamespace(returncode=0,stdout='Firewall is enabled. (State = 1)',stderr='')
    from helpers.macos.checks import collect as collect_mac, COMMANDS as MAC_COMMANDS
    assert collect_mac('mac_firewall',runner)=={'check_id':'mac_firewall','observed':{'enabled':True},'error_code':''}
    assert calls[0][0]==MAC_COMMANDS['mac_firewall'] and calls[0][1]['shell'] is False
    with pytest.raises(ValueError):parse_mac('filevault','Encryption in progress')
    with pytest.raises(ValueError):parse_mac('mac_firewall','unknown output')


@pytest.mark.parametrize('url',['http://company.example','https://user:secret@company.example','https://company.example/?token=x','file:///tmp/a'])
def test_helper_rejects_unsafe_server_url(url):
    with pytest.raises(ValueError):server_url(url)


def test_airpods_missing_reference_incomplete(env):
    d=device(env,platform='airpods')
    c=env['client']();assert c.post(f"/api/devices/{d['id']}/evidence",data={'check_id':'firmware','firmware':'FAKE-VERSION'}).status_code==201
    r=env['client']('manager').get('/api/reviews').json()[0]
    env['client']('manager').post('/api/reviews/'+r['id'],json={'decision':'accepted','reason':'Reviewed submission'})
    assert c.get('/api/devices/'+d['id']).json()['status']=='Verification incomplete'


def test_help_request_scoping(env):
    d=device(env);c=env['client']()
    assert c.post(f"/api/devices/{d['id']}/help",json={'message':'Need help with BitLocker'}).status_code==201
    item=env['client']('manager').get('/api/help').json()[0]
    assert env['client']('priya').get('/api/help').json()==[]
    assert env['client']('outsider').patch('/api/help/'+item['id'],json={'status':'resolved','response':'Done'}).status_code==404
    assert env['client']('manager').patch('/api/help/'+item['id'],json={'status':'resolved','response':'Please recheck'}).status_code==200
    assert c.get('/api/help').json()[0]['response']=='Please recheck'


@pytest.mark.parametrize('platform,observations',[
    ('android', [{'check_id':'screen_lock','observed':{'confirmed':True}}, {'check_id':'os_version','observed':{'version':'16'}}, {'check_id':'security_patch','observed':{'patch_date':'2026-10-05'}}]),
    ('ios', [{'check_id':'os_version','observed':{'version':'19.0'}}]),
    ('macos', [{'check_id':'os_version','observed':{'version':'15.4'}}, {'check_id':'filevault','observed':{'enabled':True}}, {'check_id':'mac_firewall','observed':{'enabled':True}}]),
])
def test_other_companion_protocols(env,platform,observations):
    d=device(env,platform=platform)
    helper,_=paired(env,d['id'],platform)
    job=env['client']().post(f"/api/devices/{d['id']}/jobs").json()
    helper.get('/api/helpers/jobs/next')
    response=helper.post(f"/api/helpers/jobs/{job['id']}/results",json={'collected_at':datetime.now(timezone.utc).isoformat(),'helper_version':'fixture-only','results':observations})
    assert response.status_code==201,response.text
    view=env['client']().get('/api/devices/'+d['id']).json()
    if platform=='android':
        assert next(c for c in view['checks'] if c['check_id']=='screen_lock')['outcome']=='Passed'
        assert view['status']=='Verification incomplete'  # Software Update still needs evidence.
    if platform=='ios':assert view['status']=='Verification incomplete'  # OS version is not a passcode check.
    if platform=='macos':assert view['status']=='Passed required checks'


def test_manual_windows_evidence_remains_manual(env):
    rules=starter_rules();rules['platforms']['windows']['bitlocker']['accepted_sources']=['confirmation','screenshot'];rules['platforms']['windows']['bitlocker']['review_required']=True
    assert env['client']('manager').put('/api/rules',json=rules).status_code==200
    d=device(env)
    response=env['client']().post(f"/api/devices/{d['id']}/evidence",data={'check_id':'bitlocker','confirmed':'true'})
    assert response.status_code==201
    r=env['client']('manager').get('/api/reviews').json()[0]
    assert env['client']('manager').post('/api/reviews/'+r['id'],json={'decision':'accepted','reason':'Reviewed manual declaration'}).status_code==200
    view=env['client']().get('/api/devices/'+d['id']).json()
    check=next(c for c in view['checks'] if c['check_id']=='bitlocker')
    assert check['outcome']=='Passed' and check['source']=='confirmation'
    assert check['review_reason']=='Reviewed manual declaration'


def test_airpods_exact_model_and_reference_expiry(env):
    manager=env['client']('manager')
    body={'model':'A-test','version':'ABC123','source_url':'https://support.apple.com/en-us/106340','verified_at':datetime.now(timezone.utc).isoformat()}
    assert manager.post('/api/firmware',json=body).status_code==200
    d=device(env,platform='airpods')
    c=env['client']();c.post(f"/api/devices/{d['id']}/evidence",data={'check_id':'firmware','firmware':'ABC123'})
    r=manager.get('/api/reviews').json()[0];manager.post('/api/reviews/'+r['id'],json={'decision':'accepted','reason':'Exact model and version checked'})
    assert c.get('/api/devices/'+d['id']).json()['status']=='Passed required checks'
    body['verified_at']=(datetime.now(timezone.utc)-timedelta(days=31)).isoformat()
    assert manager.post('/api/firmware',json=body).status_code==200
    assert c.get('/api/devices/'+d['id']).json()['status']=='Verification incomplete'
    body['source_url']='https://support.apple.com.evil.example/firmware'
    assert manager.post('/api/firmware',json=body).status_code==422


def test_rules_reject_unsupported_automatic_claims(env):
    data=starter_rules();data['platforms']['ios']['screen_lock']['accepted_sources']=['automatic']
    assert env['client']('manager').put('/api/rules',json=data).status_code==422


def test_helper_download_serves_only_a_built_installer(env,monkeypatch,tmp_path):
    from app.config import settings
    monkeypatch.setattr(settings(),'windows_helper_exe',str(tmp_path/'TinyMagiqSecurityCheck-Setup.exe'))
    res=env['client']().get('/api/downloads/windows')
    assert res.status_code==503
    installer=tmp_path/'TinyMagiqSecurityCheck-Setup.exe'
    installer.write_bytes(b'test installer bytes')
    res=env['client']().get('/api/downloads/windows')
    assert res.status_code==200
    assert res.headers['content-disposition'].endswith('filename="TinyMagiqSecurityCheck-Setup.exe"')
    assert res.content==b'test installer bytes'


def test_large_request_rejected(env):
    response=env['client']().post('/api/devices',content=b'{}',headers={'Content-Type':'application/json','Content-Length':str(7*1024*1024)})
    assert response.status_code==413


def test_concurrent_pairing_code_consumed_once(env):
    if env['engine'].dialect.name!='postgresql':
        pytest.skip('PostgreSQL row-lock concurrency test')
    from concurrent.futures import ThreadPoolExecutor
    d=device(env);code=env['client']().post(f"/api/devices/{d['id']}/pairing").json()['code']
    def redeem(_):
        with TestClient(app) as c:return c.post('/api/helpers/pair',json={'code':code,'platform':'windows'}).status_code
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(redeem,range(2)))==[200,400]
