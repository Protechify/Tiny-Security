const test = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs');
const { UpdateWorkflow, runUpdateJob, currentJob, changeJob, wireJob } = require('../src/update-workflow.cjs');
const { evaluateLocal } = require('../src/local-evaluation.cjs');

function fixture() {
  const values = new Map(), calls = [];
  const store = { getState: key => structuredClone(values.get(key) || null), setState: (key, value) => values.set(key, structuredClone(value)),
    updateState(key, change) { const value = change(this.getState(key)); if (value !== undefined) this.setState(key, value); return value; },
    listState: prefix => [...values.entries()].filter(([key]) => key.startsWith(prefix)).map(([,value]) => structuredClone(value)),
  };
  let clock = Date.now(), required = false, boot = 'boot-a', confirmed = true, warning = true;
  const runner = { session: { device_id: 'device-a', server: 'https://example.invalid', credential: 'secret', config: {} }, account: 'account-a' };
  const native = {
    ensureAdmin: async () => { calls.push('admin'); },
    rebootStatus: async () => ({ reboot_required: required, boot_id: boot }),
    register: async job => { calls.push(['register',job.id,job.start_at]); }, launch: async id => { calls.push(['launch',id]); },
    cancel: id => { calls.push(['cancel',id]); }, remove: async id => { calls.push(['remove',id]); },
    search: async () => { calls.push('search'); return { updates: [{ id: randomUUID(), downloaded: false }], pending_count: 1, manual_count: 0, scan_source: 'online', reboot_required: false }; },
    download: async (_job,_ids,_online,progress) => { calls.push('download'); progress(50); return { success: true }; },
    install: async (_job,_ids,_online,progress) => { calls.push('install'); progress(80); required = true; return { success: true }; },
    restart: async () => { calls.push('restart'); },
  };
  const workflow = new UpdateWorkflow({ store, native, runner, now: () => clock, emit: () => {}, confirm: async () => confirmed,
    request: async (_server,_path,_credential,body) => ({ client_job_id: body.client_job_id, revision: body.revision }),
  });
  return { store, native, runner, workflow, calls,
    advance(ms) { clock += ms; }, setRequired(value) { required = value; }, setBoot(value) { boot = value; },
    setConfirm(value) { confirmed = value; }, setWarning(value) { warning = value; },
    async plan(mode='update', delay=0, allow_restart=true) { await workflow.schedule({ mode, start_at: delay ? new Date(clock + delay).toISOString() : null, allow_restart }); return currentJob(store); },
    run(id=currentJob(store).id, extra={}) { return runUpdateJob({ store, native, id, now: () => clock, confirmRestart: async () => { calls.push('warning'); return warning; }, ...extra }); },
    job: () => currentJob(store),
  };
}

test('update after five minutes persists a task, then downloads, installs and restarts in order', async () => {
  const f=fixture(); const job=await f.plan('update',300000);
  assert.equal(f.job().status,'scheduled'); assert.equal(f.calls.some(c=>Array.isArray(c)&&c[0]==='register'),true);
  assert.equal(f.calls.includes('download'),false); f.advance(300000); await f.run(job.id);
  assert.deepEqual(f.calls.filter(c=>typeof c==='string'), ['admin','admin','search','download','install','warning','restart']);
  assert.equal(f.job().status,'restart_requested');
});
test('update now launches a detached worker rather than an in-window timer',async()=>{
  const f=fixture(); await f.plan(); assert.ok(f.calls.some(c=>Array.isArray(c)&&c[0]==='launch'));
});
test('failed download never installs or restarts',async()=>{
  const f=fixture(); await f.plan(); f.native.download=async()=>({success:false}); await f.run();
  assert.equal(f.job().status,'failed'); assert.equal(f.calls.includes('install'),false); assert.equal(f.calls.includes('restart'),false);
});
test('failed installation never restarts',async()=>{
  const f=fixture(); await f.plan(); f.native.install=async()=>({success:false}); await f.run();
  assert.equal(f.job().status,'failed'); assert.equal(f.calls.includes('restart'),false);
});
test('restart is not performed when installation does not require it',async()=>{
  const f=fixture(); await f.plan(); f.native.install=async()=>({success:true}); await f.run();
  assert.equal(f.job().status,'completed'); assert.equal(f.calls.includes('warning'),false); assert.equal(f.calls.includes('restart'),false);
});
test('no restart consent leaves a restart-required result',async()=>{
  const f=fixture(); await f.plan('update',0,false); await f.run();
  assert.equal(f.job().status,'waiting_for_restart'); assert.equal(f.calls.includes('restart'),false);
  f.setRequired(true); await f.plan('restart'); assert.equal(f.job().mode,'restart');
});
test('cancelling the final warning never invokes restart',async()=>{
  const f=fixture(); await f.plan(); f.setWarning(false); await f.run();
  assert.equal(f.job().status,'restart_cancelled'); assert.equal(f.calls.includes('restart'),false);
});
test('scheduled restart works without an update download or an online search',async()=>{
  const f=fixture(); f.setRequired(true); const job=await f.plan('restart',300000); f.advance(300000); await f.run(job.id);
  assert.equal(f.calls.includes('search'),false); assert.equal(f.calls.includes('download'),false); assert.equal(f.calls.includes('restart'),true);
});
test('unknown or absent restart requirement cannot schedule restart',async()=>{
  const f=fixture(); await assert.rejects(f.plan('restart'),/does not currently confirm/);
  f.setRequired(null); await assert.rejects(f.plan('restart'),/does not currently confirm/);
  assert.equal(f.calls.includes('restart'),false);
});
test('restart requirement is rechecked immediately before restarting',async()=>{
  const f=fixture(); f.setRequired(true); await f.plan('restart');
  await f.run(undefined,{ confirmRestart:async()=>{ f.setRequired(false); return true; } });
  assert.equal(f.calls.includes('restart'),false); assert.equal(f.job().status,'completed');
});
test('offline downloaded updates can install without trying a new download',async()=>{
  const f=fixture(); await f.plan(); f.native.search=async()=>({updates:[{id:randomUUID(),downloaded:true}],manual_count:0,scan_source:'cached',reboot_required:false});
  await f.run(); assert.equal(f.calls.includes('download'),false); assert.equal(f.calls.includes('install'),true);
});
test('offline empty cache is never treated as fully updated',async()=>{
  const f=fixture(); await f.plan(); f.native.search=async()=>({updates:[],manual_count:0,scan_source:'cached',reboot_required:false});
  await f.run(); assert.equal(f.job().status,'failed'); assert.equal(f.calls.includes('restart'),false);
});
test('updates needing manual approval do not produce an automatic restart',async()=>{
  const f=fixture(); await f.plan(); f.native.search=async()=>({updates:[],manual_count:1,scan_source:'online',reboot_required:false});
  await f.run(); assert.equal(f.job().status,'manual_action'); assert.equal(f.calls.includes('restart'),false);
});
test('cancelled scheduled task cannot run even if Windows invokes its old action',async()=>{
  const f=fixture(); const job=await f.plan('update',300000); await f.workflow.cancel(job.id); f.advance(300000); await f.run(job.id);
  assert.equal(f.job().status,'cancelled'); assert.equal(f.calls.includes('download'),false);
});
test('cancellation during download prevents installation and restart',async()=>{
  const f=fixture(); const job=await f.plan(); f.native.download=async()=>{await f.workflow.cancel(job.id); return {success:false};};
  await f.run(); assert.equal(f.job().status,'cancelled'); assert.equal(f.calls.includes('install'),false); assert.equal(f.calls.includes('restart'),false);
});
test('cancellation during installation waits for it to return and suppresses restart',async()=>{
  const f=fixture(); const job=await f.plan(); let completed=false;
  f.native.install=async()=>{await f.workflow.cancel(job.id); completed=true; return {success:true};};
  await f.run(); assert.equal(completed,true); assert.equal(f.job().status,'cancelled'); assert.equal(f.calls.includes('restart'),false);
});
test('missed schedules do not perform unexpected late updates or restarts',async()=>{
  const f=fixture(); const job=await f.plan('update',300000); f.advance(500000); await f.run(job.id);
  assert.equal(f.job().status,'missed'); assert.equal(f.calls.includes('download'),false); assert.equal(f.calls.includes('restart'),false);
});
test('early and duplicate worker invocations cannot execute the same plan twice',async()=>{
  const f=fixture(); const job=await f.plan('update',300000); await f.run(job.id); assert.equal(f.calls.includes('download'),false);
  f.advance(300000); await Promise.all([f.run(job.id),f.run(job.id)]);
  assert.equal(f.calls.filter(c=>c==='install').length,1); assert.equal(f.calls.filter(c=>c==='restart').length,1);
});
test('changing schedule cancels the old task and creates one new approved task',async()=>{
  const f=fixture(); const old=await f.plan('update',300000);
  await f.workflow.schedule({mode:'update',start_at:new Date(Date.parse(old.start_at)+300000).toISOString(),allow_restart:true,replace_id:old.id});
  assert.notEqual(f.job().id,old.id); assert.equal(f.store.getState(`wu-job:${old.id}`).status,'cancelled');
  await f.run(old.id); assert.equal(f.calls.includes('download'),false);
});
test('schedule change cannot replace an installation that started during confirmation',async()=>{
  const f=fixture(); const old=await f.plan('update',300000);
  f.workflow.confirm=async()=>{changeJob(f.store,old.id,j=>({...j,status:'installing'}));return true;};
  await assert.rejects(f.workflow.schedule({mode:'update',start_at:new Date(Date.parse(old.start_at)+300000).toISOString(),allow_restart:true,replace_id:old.id}),/already started/);
  assert.equal(f.job().id,old.id);
});
test('cancelled confirmation and missing admin permission never register a task',async()=>{
  const f=fixture(); f.setConfirm(false); assert.equal((await f.workflow.schedule({mode:'update',start_at:null,allow_restart:true})).cancelled,true);
  assert.equal(f.job(),null); f.setConfirm(true); f.native.ensureAdmin=async()=>{throw Error('Run as administrator');};
  await assert.rejects(f.plan(),/Run as administrator/); assert.equal(f.job(),null);
});
test('new jobs cannot be scheduled while another is active or with invalid parameters',async()=>{
  const f=fixture(); await assert.rejects(f.workflow.schedule({mode:'arbitrary',allow_restart:true}),/valid/);
  await assert.rejects(f.workflow.schedule({mode:'update',allow_restart:'yes'}),/valid/);
  await assert.rejects(f.workflow.schedule({mode:'update',allow_restart:true,start_at:'invalid'}),/Choose a time/);
  await f.plan('update',300000); await assert.rejects(f.plan(),/existing/);
});
test('a stopped worker becomes interrupted rather than being retried automatically',async()=>{
  const f=fixture(); const job=await f.plan(); changeJob(f.store,job.id,j=>({...j,status:'downloading'})); f.advance(100000);
  await f.workflow.reconcile(); assert.equal(f.job().status,'interrupted'); assert.equal(f.calls.includes('download'),false);
});
test('reopening after reboot verifies a changed boot ID before marking completion',async()=>{
  const f=fixture(); await f.plan(); await f.run(); f.setBoot('boot-b'); f.setRequired(false); await f.workflow.reconcile();
  assert.equal(f.job().status,'completed'); assert.equal(f.job().needs_recheck,true);
});
test('blocked or cancelled OS restart is not reported as successful',async()=>{
  const f=fixture(); await f.plan(); await f.run(); f.advance(130000); await f.workflow.reconcile();
  assert.equal(f.job().status,'restart_cancelled');
});
test('progress retries after website outage without discarding local progress',async()=>{
  const f=fixture(); await f.plan(); f.workflow.request=async()=>{throw Error('API offline');}; await f.workflow.sync();
  assert.equal(f.job().synced_revision,0);
  f.advance(30001); f.workflow.request=async(_o,_p,_c,body)=>({client_job_id:body.client_job_id,revision:body.revision}); await f.workflow.sync();
  assert.equal(f.job().synced_revision,f.job().revision); assert.equal('credential' in wireJob(f.job()),false);
});
test('offline zero pending updates and unknown restart state never pass local evaluation',()=>{
  const rule={condition:'updates',accepted_sources:['automatic']};
  for(const observed of [{status:'up_to_date',scan_source:'cached',pending_count:0,reboot_required:false},{status:'up_to_date',scan_source:'online',pending_count:0,reboot_required:null}])
    assert.equal(evaluateLocal({check_id:'updates',observed},rule).outcome,'Could not check');
  assert.equal(evaluateLocal({check_id:'updates',observed:{scan_source:'cached',reboot_required:true}},rule).outcome,'Needs attention');
});
test('native script preserves cancellation, per-user task and no-force restart safeguards',()=>{
  const script=fs.readFileSync(require('node:path').join(__dirname,'../src/windows-update.ps1'),'utf8');
  assert.ok(script.includes('$settings.StartWhenAvailable=$false')); assert.ok(script.includes('$settings.WakeToRun=$false'));
  assert.ok(script.includes('-LogonType Interactive')); assert.ok(script.includes('/r /t 0 /d p:2:17'));
  assert.equal(script.includes('AcceptEula('),false); assert.equal(script.includes('Restart-Computer -Force'),false);
});
