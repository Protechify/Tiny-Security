const { app, BrowserWindow, ipcMain, safeStorage, shell } = require('electron');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const SCHEME = 'tinymagiq-security-check';
const CHECKS = process.platform === 'win32' ? ['defender', 'firewall', 'bitlocker'] : ['os_version', 'filevault', 'mac_firewall'];
const TITLES = { defender: 'Antivirus protection', firewall: 'Windows firewall', bitlocker: 'Drive encryption', os_version: 'macOS version', filevault: 'FileVault', mac_firewall: 'macOS firewall' };
let win;
let credentials = null;
let polling = false;
let pollTimer;

function appRoot() { return app.getPath('userData'); }
function credentialPath() { return path.join(appRoot(), 'device-credential.bin'); }
function send(type, message, paired) { if (win && !win.isDestroyed()) win.webContents.send('companion:update', { type, message, paired }); }
function trustedOrigin(value) {
  const url = new URL(value.trim());
  if (url.username || url.password || url.search || url.hash || !['', '/'].includes(url.pathname)) throw new Error('Enter a website origin without a path, credentials, or query string.');
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) throw new Error('HTTPS is required. HTTP is allowed only for local development on this computer.');
  return url.origin;
}
async function request(origin, endpoint, credential, body) {
  const headers = { Accept: 'application/json', 'User-Agent': 'TinyMagiq-Electron/1.0.0' };
  if (credential) headers.Authorization = `Bearer ${credential}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(`${origin}/api${endpoint}`, { method: body === undefined ? 'GET' : 'POST', headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(60000) });
  const payload = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) { const error = new Error(payload?.detail || `The website returned HTTP ${response.status}.`); error.status = response.status; throw error; }
  return payload;
}
function saveCredential(value) {
  if (!safeStorage.isEncryptionAvailable()) throw new Error('Secure operating system storage is unavailable. Pairing was not saved.');
  fs.mkdirSync(appRoot(), { recursive: true });
  fs.writeFileSync(credentialPath(), safeStorage.encryptString(JSON.stringify(value)), { mode: 0o600 });
}
function loadCredential() {
  try {
    if (!safeStorage.isEncryptionAvailable()) return null;
    return JSON.parse(safeStorage.decryptString(fs.readFileSync(credentialPath())));
  } catch { return null; }
}

function collectWindows(checkId) {
  const scripts = {
    defender: 'Get-MpComputerStatus | Select-Object AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge,QuickScanEndTime,FullScanAge,FullScanEndTime | ConvertTo-Json -Compress',
    firewall: 'Get-NetFirewallProfile | Select-Object Name,@{Name="Enabled";Expression={[bool]$_.Enabled}} | ConvertTo-Json -Compress',
    bitlocker: 'Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object @{Name="VolumeStatus";Expression={$_.VolumeStatus.ToString()}},@{Name="ProtectionStatus";Expression={$_.ProtectionStatus.ToString()}},EncryptionPercentage | ConvertTo-Json -Compress',
  };
  if (!Object.hasOwn(scripts, checkId)) throw new Error('Rejected an unsupported Windows check.');
  const powershell = `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  try {
    const text = execFileSync(powershell, ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ${scripts[checkId]}`], { encoding: 'utf8', timeout: 45000, maxBuffer: 65536, windowsHide: true });
    const data = JSON.parse(text.replace(/^\uFEFF/, '').trim());
    if (checkId === 'defender') {
      const observed = {
        antivirus_enabled: data.AntivirusEnabled,
        service_enabled: data.AMServiceEnabled,
        real_time_protection: data.RealTimeProtectionEnabled,
        signature_age_days: data.AntivirusSignatureAge,
        signature_last_updated: data.AntivirusSignatureLastUpdated || null,
        quick_scan_age_days: data.QuickScanAge,
        quick_scan_end_time: data.QuickScanEndTime || null,
        full_scan_age_days: data.FullScanAge,
        full_scan_end_time: data.FullScanEndTime || null,
      };
      if (![observed.antivirus_enabled, observed.service_enabled, observed.real_time_protection].every(v => typeof v === 'boolean') || typeof observed.signature_age_days !== 'number') throw new Error('Invalid Defender response.');
      for (const key of ['quick_scan_age_days', 'full_scan_age_days']) if (typeof observed[key] !== 'number' || observed[key] < 0 || observed[key] > 100000) observed[key] = null;
      return observed;
    }
    if (checkId === 'firewall') {
      const rows = Array.isArray(data) ? data : [data];
      const profiles = Object.fromEntries(rows.filter(v => ['Domain', 'Private', 'Public'].includes(v.Name)).map(v => [v.Name, v.Enabled]));
      if (!['Domain', 'Private', 'Public'].every(k => typeof profiles[k] === 'boolean')) throw new Error('One or more firewall profiles could not be read.');
      return { profiles };
    }
    if (!data || typeof data.VolumeStatus !== 'string' || typeof data.ProtectionStatus !== 'string') throw new Error('Invalid BitLocker response.');
    return { volume_status: data.VolumeStatus, protection_status: data.ProtectionStatus, encryption_percentage: data.EncryptionPercentage };
  } catch (error) {
    const text = String(error.stderr || error.message || '').toLowerCase();
    const code = text.includes('access denied') || text.includes('administrator') || text.includes('unauthorized') ? 'permission_denied' : error.killed ? 'timeout' : 'collection_failed';
    return { error_code: code, observed: {} };
  }
}

function collectMac(checkId) {
  const commands = {
    os_version: ['/usr/bin/sw_vers', ['-productVersion']],
    filevault: ['/usr/bin/fdesetup', ['status']],
    mac_firewall: ['/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate']],
  };
  if (!Object.hasOwn(commands, checkId)) throw new Error('Rejected an unsupported macOS check.');
  try {
    const [bin, args] = commands[checkId];
    const output = execFileSync(bin, args, { encoding: 'utf8', timeout: 30000, maxBuffer: 32768, env: { ...process.env, LANG: 'C', LC_ALL: 'C' } }).trim();
    if (checkId === 'os_version' && /^[0-9.]{1,100}$/.test(output)) return { version: output };
    if (checkId === 'filevault' && output === 'FileVault is On.') return { enabled: true };
    if (checkId === 'filevault' && output === 'FileVault is Off.') return { enabled: false };
    if (checkId === 'mac_firewall') {
      const state = output.match(/\bState\s*=\s*([01])\b/);
      if (state) return { enabled: state[1] === '1' };
    }
    throw new Error('The operating system returned an unknown value.');
  } catch (error) {
    const text = String(error.stderr || error.message || '').toLowerCase();
    return { error_code: text.includes('permission') || text.includes('denied') ? 'permission_denied' : error.killed ? 'timeout' : 'collection_failed', observed: {} };
  }
}

function runCheck(checkId) {
  const result = process.platform === 'win32' ? collectWindows(checkId) : collectMac(checkId);
  return { check_id: checkId, observed: result.observed || result, error_code: result.error_code || '' };
}
async function pollOnce() {
  if (!credentials || polling) return;
  polling = true;
  try {
    const response = await request(credentials.server, '/helpers/jobs/next', credentials.credential);
    const job = response.job;
    if (!job) { send('status', 'Connected. Waiting for a check request.', true); return; }
    if (!Array.isArray(job.check_ids) || !job.check_ids.length || job.check_ids.length !== new Set(job.check_ids).size || job.check_ids.some(id => !CHECKS.includes(id))) {
      send('status', 'A job requested an unsupported check. No commands were run.', true); return;
    }
    const collectedAt = new Date().toISOString();
    const results = [];
    for (const checkId of job.check_ids) {
      send('status', `Checking ${TITLES[checkId]}…`, true);
      await request(credentials.server, `/helpers/jobs/${job.id}/progress`, credentials.credential, { check_id: checkId });
      const result = runCheck(checkId);
      results.push(result);
      send('event', `${TITLES[checkId]}: ${result.error_code ? `Could not check (${result.error_code})` : 'Collected'}`);
    }
    await request(credentials.server, `/helpers/jobs/${job.id}/results`, credentials.credential, { collected_at: collectedAt, helper_version: '1.0.0', results });
    send('status', 'Results submitted. View the company evaluation on the website.', true);
  } catch (error) {
    if (error.status === 401) { credentials = null; try { fs.unlinkSync(credentialPath()); } catch {} send('status', 'Helper access was revoked. Pair this device again.', false); }
    else send('status', `${error.message}. Check the website or network and try again.`, Boolean(credentials));
  } finally { polling = false; }
}
function beginPolling() { if (pollTimer) clearInterval(pollTimer); pollOnce(); pollTimer = setInterval(pollOnce, 5000); }

function validSender(event) {
  const url = event.senderFrame?.url || '';
  if (app.isPackaged) return url.startsWith('file://');
  return url.startsWith('http://127.0.0.1:5174/') || url.startsWith('http://localhost:5174/');
}
function handle(channel, callback) { ipcMain.handle(channel, (event, ...args) => { if (!validSender(event)) throw new Error('Rejected an untrusted app request.'); return callback(...args); }); }

handle('companion:get-info', () => ({ platform: process.platform === 'win32' ? 'Windows' : 'macOS' }));
handle('companion:get-status', () => ({ paired: Boolean(credentials), server: credentials?.server || '' }));
handle('companion:pair', async input => {
  if (!input || typeof input.server !== 'string' || typeof input.code !== 'string' || !/^[A-Fa-f0-9]{8,32}$/.test(input.code.replace(/\s/g, ''))) throw new Error('Enter the current pairing code from your device page.');
  const server = trustedOrigin(input.server);
  const platform = process.platform === 'win32' ? 'windows' : 'macos';
  const paired = await request(server, '/helpers/pair', null, { code: input.code.replace(/\s/g, '').toUpperCase(), platform });
  const value = { server, credential: paired.credential };
  try { saveCredential(value); } catch (error) { await request(server, '/helpers/unpair', paired.credential, {}); throw error; }
  credentials = value; beginPolling(); return { server };
});
handle('companion:unpair', async () => {
  if (credentials) await request(credentials.server, '/helpers/unpair', credentials.credential, {});
  credentials = null; if (pollTimer) clearInterval(pollTimer); pollTimer = null;
  try { fs.unlinkSync(credentialPath()); } catch {}
});

function openWindow() {
  win = new BrowserWindow({ width: 680, height: 850, minWidth: 500, minHeight: 680, title: 'TinyMagiq Security Check', backgroundColor: '#f4f7f5', webPreferences: { preload: path.join(__dirname, 'preload.cjs'), contextIsolation: true, nodeIntegration: false, sandbox: true } });
  win.webContents.setWindowOpenHandler(({ url }) => { if (url.startsWith('https://')) shell.openExternal(url); return { action: 'deny' }; });
  win.webContents.on('will-navigate', (event, url) => {
    const allowed = app.isPackaged ? url.startsWith('file://') : url.startsWith('http://127.0.0.1:5174/') || url.startsWith('http://localhost:5174/');
    if (!allowed) event.preventDefault();
  });
  if (app.isPackaged) win.loadFile(path.join(__dirname, '../renderer-dist/index.html'));
  else win.loadURL('http://127.0.0.1:5174');
  win.on('closed', () => { win = null; if (pollTimer) clearInterval(pollTimer); pollTimer = null; });
}

if (process.platform === 'win32' && !app.isPackaged) app.setAsDefaultProtocolClient(SCHEME, process.execPath, [path.resolve(process.argv[1] || '.')]);
else app.setAsDefaultProtocolClient(SCHEME);
if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', (_event, argv) => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } if (argv.some(value => value.startsWith(`${SCHEME}://`))) send('status', 'Opened from your TinyMagiq website. Enter the current pairing code if needed.', Boolean(credentials)); });
  app.whenReady().then(() => { credentials = loadCredential(); openWindow(); if (credentials) beginPolling(); });
  app.on('open-url', (event, url) => {
    event.preventDefault();
    if (!url.startsWith(`${SCHEME}://`)) return;
    if (!win) openWindow();
    win.show(); win.focus();
  });
  app.on('activate', () => { if (!win) openWindow(); if (credentials) beginPolling(); });
  app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
  app.on('before-quit', () => { if (pollTimer) clearInterval(pollTimer); });
}
