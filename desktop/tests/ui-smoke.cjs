// Run with Electron, never against employee credentials or real OS collectors.
const { app, BrowserWindow, ipcMain, safeStorage } = require('electron');
const path = require('node:path');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { LocalStore } = require('../src/local-store.cjs');
const { DesktopChecks } = require('../src/desktop-checks.cjs');
const { DesktopActions, ACTIONS } = require('../src/desktop-actions.cjs');
const { UpdateWorkflow, runUpdateJob, currentJob } = require('../src/update-workflow.cjs');
const root = path.resolve(__dirname, '../..');
const output = path.join(root, 'work', 'revised-desktop-qa');
fs.mkdirSync(output, { recursive: true });
app.setPath('userData', path.join(output, 'electron-test-profile'));
app.disableHardwareAcceleration();

app.whenReady().then(async () => {
  let store, win, actions, workflow;
  let exitCode = 0;
  try {
    store = new LocalStore(path.join(output, `smoke-${Date.now()}.db`), safeStorage);
    let online = false, clock = Date.now(), allowFix = false, fixes = 0;
    const openedSettings = [];
    const tasks = [], restartRequests = [];
    let rebootRequired = false;
    const ids = ['defender', 'updates', 'firewall', 'bitlocker', 'screen_lock'];
    const observations = {
      defender: { antivirus_enabled: true, service_enabled: true, real_time_protection: true, signature_age_days: 1 },
      updates: { status: 'updates_available', pending_count: 2, scan_source: 'cached', reboot_required: false, last_checked_at: new Date(clock - 86400000).toISOString() },
      firewall: { profiles: { Domain: true, Private: true, Public: false } },
      bitlocker: { volume_status: 'FullyEncrypted', protection_status: 'On', encryption_percentage: 100 },
      screen_lock: { screen_saver_active: true, require_logon_on_resume: true, timeout_seconds: 600, screen_saver_file: 'scrnsave.scr' },
    };
    const runner = new DesktopChecks({ store, now: () => clock, checkIds: ids,
      collect: async id => ({ check_id: id, observed: observations[id], error_code: '' }),
      request: async (_server, endpoint, _credential, payload) => {
        if (!online) throw new Error('Offline test');
        if (endpoint === '/helpers/update-workflows') return { client_job_id: payload.client_job_id, revision: payload.revision };
        return { client_run_id: payload.client_run_id, device_id: 'smoke-device', run_id: 'smoke-run', received_at: new Date().toISOString(),
          results: payload.results.map(result => ({ check_id: result.check_id, outcome: result.check_id === 'updates' ? 'Needs attention' : 'Passed', explanation: 'Verified test evidence' })) };
      },
      emit: state => { if (win) win.webContents.send('companion:update', { type: 'state', state: { ...state, fixing: actions?.checkId || '', windowsUpdate: workflow?.snapshot(), updateStatus: observations.updates } }); },
      saveSession: () => {}, revoked: () => {},
    });
    runner.setSession({ server: 'https://example.invalid', credential: 'smoke-only', device_id: 'smoke-device', name: 'QA work laptop',
      config: { rule_id: 'smoke-policy', rule_version: 1, capabilities: { windows_update_v1: true }, checks: ids.map(id => ({ id, requirement: { condition: id, required: true, accepted_sources: ['automatic'] } })) } });
    const publish = () => { if (win) win.webContents.send('companion:update', { type: 'state', state: { ...runner.snapshot(), fixing: actions?.checkId || '', windowsUpdate: workflow?.snapshot(), updateStatus: observations.updates } }); };
    actions = new DesktopActions({ runner, remoteBusy: () => false, emit: publish,
      confirm: async () => allowFix, applyFix: async id => { assert.equal(id, 'firewall'); fixes++; observations.firewall.profiles.Public = true; },
      openSettings: async uri => { openedSettings.push(uri); },
    });
    const native = { ensureAdmin: async () => {}, rebootStatus: async () => ({ reboot_required: rebootRequired, boot_id: 'smoke-boot' }),
      register: async job => { tasks.push(job); }, remove: async () => {}, cancel: () => {}, launch: async id => { tasks.push({ id }); },
      search: async () => ({ updates: [{ id: '00000000-0000-0000-0000-000000000001', downloaded: false }], manual_count: 0, scan_source: 'online', reboot_required: false }),
      download: async (_job,_ids,_online,progress) => { progress(50); return { success: true }; },
      install: async (_job,_ids,_online,progress) => { progress(80); rebootRequired=true; return { success: true }; },
      restart: async () => { restartRequests.push('requested'); },
    };
    workflow = new UpdateWorkflow({ store, native, runner, now: () => clock, request: runner.request, emit: publish, confirm: async () => true });
    ipcMain.handle('companion:get-info', () => ({ platform: 'Windows', build: 'QA · isolated test', fixIds: Object.keys(ACTIONS).filter(id=>id!=='updates'), updateAutomation: true }));
    ipcMain.handle('companion:get-status', () => ({ ...runner.snapshot(), windowsUpdate: workflow.snapshot(), updateStatus: observations.updates }));
    ipcMain.handle('companion:check', async () => { await runner.run(); await runner.sync('smoke-test'); });
    ipcMain.handle('companion:network-online', () => {});
    ipcMain.handle('companion:fix', async (_event, id) => { const result = await actions.execute(id); await runner.sync('smoke-test'); return result; });
    ipcMain.handle('companion:update-plan', (_event, plan) => workflow.schedule(plan));
    ipcMain.handle('companion:update-cancel', (_event, id) => workflow.cancel(id));
    ipcMain.handle('companion:update-settings', () => { openedSettings.push('ms-settings:windowsupdate'); return { message: 'Windows Update opened' }; });
    win = new BrowserWindow({ show: false, width: 680, height: 1100, webPreferences: { preload: path.join(root, 'desktop/src/preload.cjs'), contextIsolation: true, nodeIntegration: false, sandbox: true, offscreen: true, backgroundThrottling: false } });
    const errors = [];
    win.webContents.on('console-message', (_event, level, message) => { if (level === 3) errors.push(message); });
    await win.loadFile(path.join(root, 'desktop/renderer-dist/index.html'));
    const evaluate = source => win.webContents.executeJavaScript(source);
    const waitFor = async source => {
      for (let i = 0; i < 80; i++) { if (await evaluate(source)) return; await new Promise(resolve => setTimeout(resolve, 50)); }
      throw new Error(`UI condition timed out: ${source}`);
    };
    await waitFor("document.querySelectorAll('.check-row').length === 5");
    assert.equal(await evaluate("[...document.querySelectorAll('button')].some(b => b.textContent.includes('Sync now'))"), false);
    await evaluate("document.querySelector('.check-action button').click()");
    await waitFor("document.body.textContent.includes('Pending upload')");
    assert.equal(runner.snapshot().latest.status, 'pending');
    await new Promise(resolve => setTimeout(resolve, 300));
    await fs.promises.writeFile(path.join(output, 'offline-results.png'), (await win.webContents.capturePage()).toPNG());
    assert.equal(await evaluate("Boolean(document.querySelector('.fix-button[data-check-id=firewall]'))"), true);
    const original = runner.snapshot().latest.id;
    await evaluate("document.querySelector('.fix-button[data-check-id=firewall]').click()");
    await waitFor("!document.querySelector('.fix-button[data-check-id=firewall]').disabled");
    assert.equal(fixes, 0); assert.equal(runner.snapshot().latest.id, original);
    allowFix = true; clock += 10000;
    await evaluate("document.querySelector('.fix-button[data-check-id=firewall]').click()");
    await waitFor("!document.querySelector('.fix-button[data-check-id=firewall]') && !document.querySelector('.check-action button').disabled");
    assert.equal(fixes, 1);
    assert.equal(runner.snapshot().latest.results.find(row => row.check_id === 'firewall').outcome, 'Passed');
    await evaluate("document.querySelector('.wu-open-settings').click()");
    await waitFor("document.body.textContent.includes('Windows Update opened')");
    assert.deepEqual(openedSettings, ['ms-settings:windowsupdate']);
    assert.equal(await evaluate("Boolean(document.querySelector('.fix-button[data-check-id=updates]'))"), false);
    await evaluate("document.querySelector('.wu-checkbox input').click(); document.querySelector('.wu-submit').click()");
    await waitFor("document.body.textContent.includes('Scheduled') && !document.querySelector('.wu-job button').disabled");
    const firstPlan=currentJob(store);
    assert.equal(firstPlan.allow_restart,true); assert.ok(Date.parse(firstPlan.start_at)-clock > 280000); assert.equal(tasks.length,1);
    await evaluate("[...document.querySelectorAll('.wu-job button')].find(b=>b.textContent==='Change time').click()");
    await waitFor("document.querySelector('.wu-submit').textContent==='Confirm changed schedule'");
    await evaluate("document.querySelector('.wu-submit').click()");
    await waitFor("document.querySelector('.wu-submit').textContent==='Confirm schedule' && !document.querySelector('.wu-job button').disabled");
    assert.notEqual(currentJob(store).id,firstPlan.id); assert.equal(store.getState(`wu-job:${firstPlan.id}`).status,'cancelled');
    await evaluate("[...document.querySelectorAll('.wu-job button')].find(b=>b.textContent.includes('Cancel schedule')).click()");
    await waitFor("document.querySelector('.wu-job strong').textContent==='Cancelled'");
    rebootRequired=true; observations.updates.reboot_required=true; publish();
    await waitFor("Boolean(document.querySelector('.wu-restart-now')) && !document.querySelector('.wu-restart-now').disabled");
    await evaluate("document.querySelector('.wu-restart-now').click()");
    await waitFor("document.querySelector('.wu-job strong').textContent==='Scheduled' && !document.querySelector('.wu-job button').disabled");
    await runUpdateJob({ store, native, id: currentJob(store).id, now: () => clock, confirmRestart: async()=>false }); publish();
    await waitFor("document.querySelector('.wu-job strong').textContent==='Restart postponed'");
    assert.equal(restartRequests.length,0);
    await evaluate("document.querySelector('.wu-section').scrollIntoView({block:'start'})");
    await new Promise(resolve=>setTimeout(resolve,300));
    await fs.promises.writeFile(path.join(output,'update-controls.png'),(await win.webContents.capturePage()).toPNG());
    // The same engine uploads when connectivity returns, without a UI click.
    online = true; clock += 6000; await runner.sync('smoke-test');
    await waitFor("document.body.textContent.includes('Synced ✓')");
    assert.equal(runner.snapshot().latest.status, 'synced');
    await new Promise(resolve => setTimeout(resolve, 300));
    await fs.promises.writeFile(path.join(output, 'synced-results.png'), (await win.webContents.capturePage()).toPNG());
    win.setSize(500, 1000);
    assert.equal(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'), true);
    assert.deepEqual(errors, []);
    console.log('Electron UI smoke passed: five checks, encrypted offline save, cancelled fix, confirmed fix and recheck, manual settings shortcut, automatic sync, no renderer errors.');
  } catch (error) { console.error(error); exitCode = 1; }
  finally { win?.destroy(); store?.close(); app.exit(exitCode); }
});
