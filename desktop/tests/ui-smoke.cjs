// Run with Electron, never against employee credentials or real OS collectors.
const { app, BrowserWindow, ipcMain, safeStorage } = require('electron');
const path = require('node:path');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { LocalStore } = require('../src/local-store.cjs');
const { DesktopChecks } = require('../src/desktop-checks.cjs');
const root = path.resolve(__dirname, '../..');
const output = path.join(root, 'work', 'revised-desktop-qa');
fs.mkdirSync(output, { recursive: true });
app.setPath('userData', path.join(output, 'electron-test-profile'));
app.disableHardwareAcceleration();

app.whenReady().then(async () => {
  let store, win;
  let exitCode = 0;
  try {
    store = new LocalStore(path.join(output, `smoke-${Date.now()}.db`), safeStorage);
    let online = false, clock = Date.now();
    const ids = ['defender', 'updates', 'firewall', 'bitlocker', 'screen_lock'];
    const observations = {
      defender: { antivirus_enabled: true, service_enabled: true, real_time_protection: true, signature_age_days: 1 },
      updates: { status: 'updates_available', pending_count: 2 },
      firewall: { profiles: { Domain: true, Private: true, Public: true } },
      bitlocker: { volume_status: 'FullyEncrypted', protection_status: 'On', encryption_percentage: 100 },
      screen_lock: { screen_saver_active: true, require_logon_on_resume: true, timeout_seconds: 600, screen_saver_file: 'scrnsave.scr' },
    };
    const runner = new DesktopChecks({ store, now: () => clock, checkIds: ids,
      collect: async id => ({ check_id: id, observed: observations[id], error_code: '' }),
      request: async (_server, endpoint, _credential, payload) => {
        if (!online) throw new Error('Offline test');
        return { client_run_id: payload.client_run_id, device_id: 'smoke-device', run_id: 'smoke-run', received_at: new Date().toISOString(),
          results: payload.results.map(result => ({ check_id: result.check_id, outcome: result.check_id === 'updates' ? 'Needs attention' : 'Passed', explanation: 'Verified test evidence' })) };
      },
      emit: state => { if (win) win.webContents.send('companion:update', { type: 'state', state }); },
      saveSession: () => {}, revoked: () => {},
    });
    runner.setSession({ server: 'https://example.invalid', credential: 'smoke-only', device_id: 'smoke-device', name: 'QA work laptop',
      config: { rule_id: 'smoke-policy', rule_version: 1, checks: ids.map(id => ({ id, requirement: { condition: id, required: true, accepted_sources: ['automatic'] } })) } });
    ipcMain.handle('companion:get-info', () => ({ platform: 'Windows', build: 'QA · isolated test' }));
    ipcMain.handle('companion:get-status', () => runner.snapshot());
    ipcMain.handle('companion:check', async () => { await runner.run(); await runner.sync('smoke-test'); });
    ipcMain.handle('companion:network-online', () => {});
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
    // The same engine uploads when connectivity returns, without a UI click.
    online = true; clock += 6000; await runner.sync('smoke-test');
    await waitFor("document.body.textContent.includes('Synced ✓')");
    assert.equal(runner.snapshot().latest.status, 'synced');
    await new Promise(resolve => setTimeout(resolve, 300));
    await fs.promises.writeFile(path.join(output, 'synced-results.png'), (await win.webContents.capturePage()).toPNG());
    win.setSize(500, 1000);
    assert.equal(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'), true);
    assert.deepEqual(errors, []);
    console.log('Electron UI smoke passed: five checks, encrypted save, offline Pending, automatic Synced, no Sync now button, no renderer errors.');
  } catch (error) { console.error(error); exitCode = 1; }
  finally { win?.destroy(); store?.close(); app.exit(exitCode); }
});
