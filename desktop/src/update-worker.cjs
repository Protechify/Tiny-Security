const path = require('node:path');
const fs = require('node:fs');
const { LocalStore } = require('./local-store.cjs');
const { WindowsUpdateNative } = require('./windows-update-native.cjs');
const { UpdateWorkflow, runUpdateJob, changeJob } = require('./update-workflow.cjs');

function nativeFor(app) {
  return new WindowsUpdateNative({ script: app.isPackaged ? path.join(process.resourcesPath, 'windows-update.ps1') : path.join(__dirname, 'windows-update.ps1'),
    executable: process.execPath, appDirectory: app.getAppPath(), dataRoot: app.getPath('userData'), packaged: app.isPackaged });
}
function restartWarning(electron, cancelled) {
  return new Promise(resolve => {
    const { BrowserWindow, ipcMain } = electron;
    const window = new BrowserWindow({ width: 480, height: 355, resizable: false, alwaysOnTop: true, autoHideMenuBar: true,
      webPreferences: { preload: path.join(__dirname, 'restart-warning-preload.cjs'), contextIsolation: true, nodeIntegration: false, sandbox: true } });
    let finished = false;
    const finish = accepted => {
      if (finished) return;
      finished = true; clearInterval(check); ipcMain.removeListener('update-warning:decision', decision);
      if (!window.isDestroyed()) window.destroy(); resolve(accepted);
    };
    const decision = (event, value) => { if (event.sender === window.webContents && ['cancel','restart'].includes(value)) finish(value === 'restart'); };
    ipcMain.on('update-warning:decision', decision);
    window.on('closed', () => finish(false));
    window.webContents.on('will-navigate', event => event.preventDefault());
    window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    const check = setInterval(() => { if (cancelled()) finish(false); }, 500);
    window.loadFile(path.join(__dirname, 'restart-warning.html')).catch(() => finish(false));
  });
}
function startWorker(electron, id) {
  const { app, safeStorage } = electron;
  // Closing the warning must resolve the workflow, not terminate its worker first.
  app.on('window-all-closed', () => {});
  app.whenReady().then(async () => {
    let store;
    try {
      if (process.platform !== 'win32') throw new Error('Windows Update worker requires Windows.');
      store = new LocalStore(path.join(app.getPath('userData'), 'security-results.db'), safeStorage);
      const native = nativeFor(app);
      const load = () => {
        try { return JSON.parse(safeStorage.decryptString(fs.readFileSync(path.join(app.getPath('userData'), 'device-credential.bin')))); }
        catch { return null; }
      };
      const job = store.getState(`wu-job:${id}`);
      if (!job) throw new Error('Approved update job not found.');
      const runner = { session: load(), account: job.account };
      const request = async (origin, endpoint, credential, body) => {
        const url = new URL(origin);
        if (url.username || url.password || (url.protocol !== 'https:' && !['localhost','127.0.0.1'].includes(url.hostname))) throw new Error('Untrusted API origin.');
        const response = await fetch(`${url.origin}/api${endpoint}`, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(5000),
          headers: { Authorization: `Bearer ${credential}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        if (response.status === 401) { changeJob(store, id, value => ({ ...value, cancel_requested: true })); native.cancel(id); }
        if (!response.ok) throw new Error(`Progress upload failed (${response.status}).`);
        return response.json();
      };
      const workflow = new UpdateWorkflow({ store, native, runner, request, emit: () => {}, confirm: async () => false });
      await runUpdateJob({ store, native, id, report: () => workflow.sync(),
        identityValid: value => { const credential = load(); return credential?.device_id === value.device_id && credential?.server === runner.session?.server; },
        confirmRestart: (_job, cancelled) => restartWarning(electron, cancelled) });
    } catch (error) { console.error(`Update worker stopped: ${error.message}`); }
    finally { store?.close(); app.quit(); }
  }).catch(() => app.quit());
}
module.exports = { nativeFor, startWorker, restartWarning };
