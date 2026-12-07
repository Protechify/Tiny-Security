from datetime import datetime, timedelta, timezone
from uuid import uuid4
from fastapi.testclient import TestClient
from app.main import app
from test_platform import device, paired
from test_desktop_offline import setup


def progress():
    current=datetime.now(timezone.utc)
    return {'client_job_id':str(uuid4()),'revision':1,'mode':'update','status':'scheduled',
            'start_at':(current+timedelta(minutes=5)).isoformat(),'created_at':current.isoformat(),'reported_at':current.isoformat(),
            'allow_restart':True,'percent':0,'message':'Starts after five minutes.','cancel_requested':False}


def test_update_progress_is_authenticated_owned_and_idempotent(env):
    d=device(env); helper,_=paired(env,d['id']); payload=progress()
    assert TestClient(app).post('/api/helpers/update-workflows',json=payload).status_code==401
    first=helper.post('/api/helpers/update-workflows',json=payload)
    assert first.status_code==200,first.text
    assert helper.post('/api/helpers/update-workflows',json=payload).json()==first.json()
    view=env['client']().get('/api/devices/'+d['id']).json()
    assert view['update_workflow']['status']=='scheduled'
    assert view['job'] is None
    assert env['client']('priya').get('/api/devices/'+d['id']).status_code==404


def test_stale_progress_does_not_replace_newer_revision(env):
    d=device(env); helper,_=paired(env,d['id']); payload=progress()
    assert helper.post('/api/helpers/update-workflows',json=payload).status_code==200
    newer={**payload,'revision':2,'status':'downloading','percent':30}
    assert helper.post('/api/helpers/update-workflows',json=newer).status_code==200
    assert helper.post('/api/helpers/update-workflows',json=payload).json()['revision']==2
    assert env['client']().get('/api/devices/'+d['id']).json()['update_workflow']['percent']==30
    assert helper.post('/api/helpers/update-workflows',json={**newer,'percent':99}).status_code==409


def test_progress_cannot_reuse_another_devices_id(env):
    first=device(env); h1,_=paired(env,first['id']); payload=progress()
    assert h1.post('/api/helpers/update-workflows',json=payload).status_code==200
    second=device(env,name='Second laptop'); h2,_=paired(env,second['id'])
    assert h2.post('/api/helpers/update-workflows',json=payload).status_code==404


def test_invalid_progress_and_timestamps_are_rejected(env):
    d=device(env); helper,_=paired(env,d['id']); payload=progress()
    for change in ({'percent':101},{'status':'arbitrary-command'},{'created_at':datetime.now().isoformat()},
                   {'reported_at':(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()}, {'command':'shutdown'}):
        assert helper.post('/api/helpers/update-workflows',json={**payload,**change}).status_code==422


def test_update_progress_does_not_queue_remote_commands(env):
    d=device(env); helper,_=paired(env,d['id']); payload=progress()
    assert helper.post('/api/helpers/update-workflows',json=payload).status_code==200
    assert helper.get('/api/helpers/jobs/next').json()['job'] is None


def test_revoked_helper_cannot_upload_update_progress(env):
    d=device(env); helper,_=paired(env,d['id']); env['client']().post('/api/devices/'+d['id']+'/unpair')
    assert helper.post('/api/helpers/update-workflows',json=progress()).status_code==401


def test_cached_update_results_do_not_pass_and_pending_restart_needs_attention(env):
    d,helper,_,payload=setup(env)
    payload['results'][1]={'check_id':'updates','observed':{'status':'up_to_date','pending_count':0,'scan_source':'cached','reboot_required':False,'downloaded_count':0,'error_detail':'Offline'}}
    response=helper.post('/api/helpers/runs',json=payload)
    assert response.status_code==201,response.text
    update=next(r for r in response.json()['results'] if r['check_id']=='updates')
    assert update['outcome']=='Verification incomplete'
    payload['client_run_id']=str(uuid4()); payload['results'][1]['observed']['reboot_required']=True
    response=helper.post('/api/helpers/runs',json=payload)
    assert response.status_code==201,response.text
    assert next(r for r in response.json()['results'] if r['check_id']=='updates')['outcome']=='Needs attention'


def test_online_update_result_requires_known_restart_state(env):
    _,helper,_,payload=setup(env)
    payload['results'][1]={'check_id':'updates','observed':{'status':'up_to_date','pending_count':0,'scan_source':'online','reboot_required':None}}
    response=helper.post('/api/helpers/runs',json=payload)
    assert response.status_code==201,response.text
    assert next(r for r in response.json()['results'] if r['check_id']=='updates')['outcome']=='Verification incomplete'


def test_legacy_scan_and_timed_restart_endpoint_is_disabled(env):
    d=device(env); helper,_=paired(env,d['id'])
    response=env['client']().post('/api/devices/'+d['id']+'/update-schedule',json={'start_at':datetime.now(timezone.utc).isoformat(),'restart_mode':'scheduled'})
    assert response.status_code==409
    assert helper.get('/api/helpers/jobs/next').json()['job'] is None
