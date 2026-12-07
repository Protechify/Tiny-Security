const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { createCipheriv, createDecipheriv, randomBytes } = require('node:crypto');
const { LocalStore } = require('../src/local-store.cjs');
const { DesktopChecks } = require('../src/desktop-checks.cjs');
const { evaluateLocal } = require('../src/local-evaluation.cjs');

function encryptedStorage() {
  const key = randomBytes(32);
  return {
    isEncryptionAvailable: () => true,
    encryptString(value) { const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv); const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]); return Buffer.concat([iv, cipher.getAuthTag(), data]); },
    decryptString(value) { const cipher = createDecipheriv('aes-256-gcm', key, value.subarray(0, 12)); cipher.setAuthTag(value.subarray(12, 28)); return Buffer.concat([cipher.update(value.subarray(28)), cipher.final()]).toString('utf8'); },
  };
}
function fixture(t, options = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'tinymagiq-test-'));
  const filename = path.join(dir, 'results.db');
  const secure = encryptedStorage();
  let store = new LocalStore(filename, secure);
  t.after(() => { store.close(); rmSync(dir, { recursive: true, force: true }); });
  let clock = Date.now();
  let network = 'offline', calls = [], revoked = 0;
  const session = { server: 'https://test.invalid', credential: 'device-secret', device_id: 'device-a', name: 'Laptop A', config: {
    rule_id: 'rule-a', rule_version: 1, checks: [{ id: 'firewall', requirement: { condition: 'firewall', accepted_sources: ['automatic'], required: true } }],
  } };
  function make() {
    return new DesktopChecks({ store, now: () => clock, checkIds: ['firewall'],
      emit: () => {}, saveSession: () => {}, revoked: () => { revoked++; },
      collect: options.collect || (async id => ({ check_id: id, observed: { profiles: { Domain: true, Private: true, Public: true } }, error_code: '' })),
      request: async (server, endpoint, credential, payload) => {
        calls.push({ endpoint, payload });
        if (network === 'offline') throw new Error('Network unreachable');
        if (typeof network === 'number') { const error = new Error('API rejected upload'); error.status = network; throw error; }
        if (endpoint === '/helpers/config') return { ...session.config, device_id: session.device_id, name: session.name };
        return { client_run_id: payload.client_run_id, device_id: session.device_id, received_at: new Date(clock).toISOString(), run_id: 'server-run', results: [{ check_id: 'firewall', outcome: 'Passed', explanation: 'API evaluated' }] };
      },
    });
  }
  let runner = make(); runner.setSession(session);
  return { get runner() { return runner; }, get store() { return store; }, session, filename,
    get calls() { return calls; }, get revoked() { return revoked; },
    network(value) { network = value; }, advance(ms) { clock += ms; },
    restart() { store.close(); store = new LocalStore(filename, secure); runner = make(); runner.setSession(session); },
  };
}

test('offline run persists encrypted results and uploads after restart without another click', async t => {
  const f = fixture(t);
  await f.runner.run(); await f.runner.sync('test-v1');
  assert.equal(f.runner.snapshot().latest.status, 'pending');
  assert.equal(f.runner.snapshot().latest.results[0].outcome, 'Passed');
  assert.equal(f.runner.snapshot().pending, 1);
  const id = f.runner.snapshot().latest.id, checked = f.runner.snapshot().latest.collected_at;
  f.restart(); f.advance(6000); f.network('online'); await f.runner.sync('test-v2');
  const run = f.runner.snapshot().latest;
  assert.equal(run.status, 'synced'); assert.equal(run.id, id); assert.equal(run.collected_at, checked);
  assert.equal(run.payload.helper_version, 'test-v1'); assert.ok(run.received_at);
  assert.equal(run.results[0].explanation, 'API evaluated');
  f.store.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  const bytes = readFileSync(f.filename);
  assert.equal(bytes.includes(Buffer.from('API evaluated')), false);
  assert.equal(bytes.includes(Buffer.from('Domain')), false);
});

test('network failures back off and retry the identical payload and ID', async t => {
  const f = fixture(t); await f.runner.run(); await f.runner.sync('v1');
  const original = structuredClone(f.calls[0].payload);
  await f.runner.sync('v2'); assert.equal(f.calls.length, 1);
  f.advance(5001); await f.runner.sync('v2');
  assert.deepEqual(f.calls[1].payload, original);
  assert.equal(f.runner.snapshot().latest.attempts, 2);
});

test('API validation error stays saved and stops retrying that run', async t => {
  const f = fixture(t); await f.runner.run(); f.network(422); await f.runner.sync('v1');
  assert.equal(f.runner.snapshot().latest.status, 'blocked');
  f.advance(400000); await f.runner.sync('v1'); assert.equal(f.calls.length, 1);
});

test('revoked credential stops uploads and retains the local result', async t => {
  const f = fixture(t); await f.runner.run(); f.network(401); await f.runner.sync('v1');
  assert.equal(f.revoked, 1); assert.equal(f.runner.snapshot().paired, false);
  assert.equal(f.runner.snapshot().latest.status, 'pending');
  f.advance(10000); await f.runner.sync('v1'); assert.equal(f.calls.length, 1);
});

test('pairing a different device never uploads another device’s results', async t => {
  const f = fixture(t); await f.runner.run();
  f.runner.setSession({ ...f.session, device_id: 'device-b' });
  f.network('online'); await f.runner.sync('v1');
  assert.equal(f.calls.length, 0); assert.equal(f.runner.snapshot().latest, null);
  f.runner.setSession(f.session); assert.equal(f.runner.snapshot().pending, 1);
});

test('interrupted collection is retained but never uploaded', async t => {
  const f = fixture(t); await f.runner.run();
  const run = f.runner.snapshot().latest; run.status = 'collecting';
  f.store.put(f.runner.account, run); f.restart();
  assert.equal(f.runner.snapshot().latest.status, 'interrupted');
  f.network('online'); await f.runner.sync('v1'); assert.equal(f.calls.length, 0);
});

test('repeated clicks cannot start simultaneous collections', async t => {
  let finish;
  const f = fixture(t, { collect: () => new Promise(resolve => { finish = resolve; }) });
  const checking = f.runner.run();
  await assert.rejects(f.runner.run(), /already in progress/);
  finish({ check_id: 'firewall', observed: {}, error_code: 'permission_denied' }); await checking;
  assert.equal(f.runner.snapshot().latest.results[0].outcome, 'Could not check');
});

test('one collection failure still produces a saved result', async t => {
  const f = fixture(t, { collect: async () => { throw new Error('Command unavailable'); } });
  await f.runner.run();
  assert.equal(f.runner.snapshot().latest.status, 'pending');
  assert.equal(f.runner.snapshot().latest.results[0].error_code, 'collection_failed');
});

test('secure-storage failure prevents collection and upload', async t => {
  const f = fixture(t); f.store.secureStorage.isEncryptionAvailable = () => false;
  await assert.rejects(f.runner.run(), /cannot be saved safely/);
  assert.equal(f.runner.busy, false); assert.equal(f.calls.length, 0);
});

test('disk-write failure leaves runner unlocked and reports save failure', async t => {
  const f = fixture(t); f.store.put = () => { throw new Error('Disk full'); };
  await assert.rejects(f.runner.run(), /Disk full/);
  assert.match(f.runner.snapshot().problem, /could not be saved/); assert.equal(f.runner.busy, false);
});

test('cached policy allows local checks when refreshing config fails', async t => {
  const f = fixture(t); await f.runner.refreshConfig(true); await f.runner.run();
  assert.equal(f.runner.snapshot().latest.rule_version, 1);
  assert.equal(f.runner.snapshot().connection, 'Website unavailable');
});

test('missing policy blocks offline collection instead of inventing rules', async t => {
  const f = fixture(t); f.runner.setSession({ ...f.session, config: null });
  await assert.rejects(f.runner.run(), /download the company check policy/);
});

test('provisional evaluation never passes missing protection evidence', () => {
  const rule = { condition: 'firewall', accepted_sources: ['automatic'] };
  assert.equal(evaluateLocal({ observed: { profiles: { Domain: true } } }, rule).outcome, 'Could not check');
  assert.equal(evaluateLocal({ observed: { profiles: { Domain: true, Private: false, Public: true } } }, rule).outcome, 'Needs attention');
  assert.equal(evaluateLocal({ observed: {}, error_code: 'permission_denied' }, rule).outcome, 'Could not check');
});

test('encrypted workflow state is shared transactionally between app and worker connections', t => {
  const f=fixture(t);
  f.store.setState('wu-job:test',{revision:1,message:'Private update state'});
  const worker=new LocalStore(f.filename,f.store.secureStorage);
  try {
    worker.updateState('wu-job:test',value=>({...value,revision:value.revision+1}));
    assert.equal(f.store.getState('wu-job:test').revision,2);
    assert.equal(f.store.listState('wu-job:').length,1);
    assert.throws(()=>worker.updateState('wu-job:test',()=>{throw Error('Stop');}),/Stop/);
    assert.equal(f.store.getState('wu-job:test').revision,2);
  } finally { worker.close(); }
  f.store.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  assert.equal(readFileSync(f.filename).includes(Buffer.from('Private update state')),false);
});

test('older API compatibility does not turn cached updates into a pass',async t=>{
  const f=fixture(t); f.runner.checkIds=['updates'];
  f.runner.session.config.checks=[{id:'updates',requirement:{condition:'updates',accepted_sources:['automatic']}}];
  f.runner.collect=async()=>({check_id:'updates',error_code:'',observed:{status:'up_to_date',pending_count:0,reboot_required:false,scan_source:'cached',last_checked_at:null}});
  await f.runner.run(); f.network('online'); await f.runner.sync('v2.1');
  assert.equal(f.calls[0].payload.results[0].observed.status,'unknown');
  assert.equal('scan_source' in f.calls[0].payload.results[0].observed,false);
});
