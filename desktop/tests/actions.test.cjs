const test = require('node:test');
const assert = require('node:assert/strict');
const { DesktopChecks } = require('../src/desktop-checks.cjs');
const { DesktopActions } = require('../src/desktop-actions.cjs');

async function fixture(checkId = 'firewall') {
  const rows = new Map();
  const store = { put(account, run) { rows.set(run.id, { account, run: structuredClone(run) }); },
    list(account) { return [...rows.values()].filter(row => row.account === account).map(row => structuredClone(row.run)).sort((a, b) => b.collected_at.localeCompare(a.collected_at)); } };
  let clock = Date.now(), enabled = false, applied = 0, opened = [], confirmed = true, remote = false;
  const runner = new DesktopChecks({ store, now: () => ++clock, checkIds: [checkId], emit: () => {}, saveSession: () => {}, revoked: () => {},
    request: async () => { throw new Error('Offline'); },
    collect: async id => ({ check_id: id, error_code: '', observed: id === 'firewall' ? { profiles: { Domain: true, Private: true, Public: enabled } } : { status: 'updates_available', pending_count: 1 } }),
  });
  runner.setSession({ device_id: 'test-device', server: 'https://example.invalid', credential: 'test', config: { rule_id: 'test-policy', rule_version: 1,
    checks: [{ id: checkId, requirement: { condition: checkId, required: true, accepted_sources: ['automatic'] } }] } });
  await runner.run();
  const actions = new DesktopActions({ runner, remoteBusy: () => remote, emit: () => {},
    confirm: async () => confirmed, applyFix: async () => { applied++; enabled = true; }, openSettings: async uri => { opened.push(uri); },
  });
  return { runner, actions, get applied() { return applied; }, opened, setConfirm(value) { confirmed = value; }, setRemote(value) { remote = value; } };
}

test('confirmed fix rechecks actual settings and saves a new pending report', async () => {
  const f = await fixture(); const original = f.runner.snapshot().latest.id;
  const response = await f.actions.execute('firewall');
  assert.equal(response.changed, true); assert.equal(f.applied, 1);
  const current = f.runner.snapshot().latest;
  assert.notEqual(current.id, original); assert.equal(current.status, 'pending');
  assert.equal(current.results[0].outcome, 'Passed');
  assert.equal(current.results[0].observed.remediation.status, 'applied');
  assert.equal(f.runner.snapshot().pending, 2);
});

test('cancelled confirmation runs no fix and creates no report', async () => {
  const f = await fixture(); const original = f.runner.snapshot().latest.id; f.setConfirm(false);
  assert.equal((await f.actions.execute('firewall')).cancelled, true);
  assert.equal(f.applied, 0); assert.equal(f.runner.snapshot().latest.id, original); assert.equal(f.actions.busy, false);
});

test('Windows Update opens only its allowlisted settings page', async () => {
  const f = await fixture('updates'); const original = f.runner.snapshot().latest.id;
  const response = await f.actions.execute('updates');
  assert.equal(response.changed, false); assert.equal(f.applied, 0);
  assert.deepEqual(f.opened, ['ms-settings:windowsupdate']);
  assert.equal(f.runner.snapshot().latest.id, original);
});

test('encryption opens Windows Settings and never starts automatic encryption', async () => {
  const f = await fixture(); const latest = f.runner.snapshot().latest;
  latest.results = [{ check_id: 'bitlocker', outcome: 'Needs attention' }]; f.runner.store.put(f.runner.account, latest);
  await f.actions.execute('bitlocker');
  assert.equal(f.applied, 0); assert.deepEqual(f.opened, ['ms-settings:deviceencryption']);
});

test('failed fix still rechecks, saves failure evidence and releases the action lock', async () => {
  const f = await fixture(); f.actions.applyFix = async () => { throw new Error('Access denied'); };
  await assert.rejects(f.actions.execute('firewall'), /Access denied/);
  const current = f.runner.snapshot().latest;
  assert.equal(current.status, 'pending'); assert.equal(current.results[0].outcome, 'Needs attention');
  assert.equal(current.results[0].observed.remediation.status, 'failed'); assert.equal(f.actions.busy, false);
});

test('successful command alone never fabricates a passed result', async () => {
  const f = await fixture(); f.actions.applyFix = async () => {};
  await f.actions.execute('firewall');
  assert.equal(f.runner.snapshot().latest.results[0].outcome, 'Needs attention');
});

test('unsupported IDs, passed checks, busy runs and unpaired devices cannot change settings', async () => {
  const f = await fixture();
  await assert.rejects(f.actions.execute('firewall; arbitrary-command'), /cannot be fixed/);
  await assert.rejects(f.actions.execute('screen_lock'), /not currently marked/);
  f.setRemote(true); await assert.rejects(f.actions.execute('firewall'), /Wait for/); f.setRemote(false);
  f.runner.session = null; await assert.rejects(f.actions.execute('firewall'), /Pair this device/);
  assert.equal(f.applied, 0);
});

test('repeated fix clicks cannot overlap while confirmation is pending', async () => {
  const f = await fixture(); let release;
  f.actions.confirm = () => new Promise(resolve => { release = resolve; });
  const pending = f.actions.execute('firewall');
  await assert.rejects(f.actions.execute('firewall'), /Wait for/);
  release(false); await pending;
  assert.equal(f.applied, 0); assert.equal(f.actions.busy, false);
});

test('revocation during confirmation prevents the fix', async () => {
  const f = await fixture();
  f.actions.confirm = async () => { f.runner.session = null; return true; };
  await assert.rejects(f.actions.execute('firewall'), /Device access changed/);
  assert.equal(f.applied, 0);
});
