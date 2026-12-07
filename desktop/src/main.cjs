const { app, BrowserWindow, ipcMain, safeStorage, shell } = require('electron');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { LocalStore } = require('./local-store.cjs');
const { DesktopChecks } = require('./desktop-checks.cjs');
const { DesktopActions, ACTIONS } = require('./desktop-actions.cjs');
const { UpdateWorkflow, currentJob, changeJob } = require('./update-workflow.cjs');
const { nativeFor, startWorker } = require('./update-worker.cjs');

const HELPER_BUILD = 'desktop-update-2.1.0';
const HOSTED_API_ORIGIN = 'https://tinymagiq-api.onrender.com';
const CHECKS = process.platform === 'win32' ? ['defender', 'updates', 'firewall', 'bitlocker', 'screen_lock'] : ['os_version', 'filevault', 'mac_firewall'];
const FIXABLE = new Set(['defender', 'firewall', 'bitlocker', 'screen_lock']);
const TITLES = { defender: 'Antivirus protection', updates: 'Windows Update status', firewall: 'Windows firewall', bitlocker: 'Drive encryption', screen_lock: 'Screen lock', os_version: 'macOS version', filevault: 'FileVault', mac_firewall: 'macOS firewall' };
let win;
let credentials = null;
let polling = false;
let pollTimer;
let lastProblem = '';
let activeJobId = '';
let localStore;
let desktopChecks;
let desktopActions;
let updateNative;
let updateWorkflow;
let ticking = false;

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
function decodePairingCode(value) {
  const code = String(value || '').trim().toUpperCase();
  if (!/^[A-Z0-9]{6}$/.test(code)) throw new Error('Enter the current six-character pairing code from the device page.');
  // Packaged installers always use the deployed API. The environment override
  // is intentionally available only for local, unpackaged development builds.
  const configured = app.isPackaged ? HOSTED_API_ORIGIN : (process.env.TINYMAGIQ_SERVER_ORIGIN || HOSTED_API_ORIGIN);
  return { server: trustedOrigin(configured), code };
}
async function request(origin, endpoint, credential, body) {
  const headers = { Accept: 'application/json', 'User-Agent': 'TinyMagiq-Electron/1.0.0' };
  if (credential) headers.Authorization = `Bearer ${credential}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(`${origin}/api${endpoint}`, { method: body === undefined ? 'GET' : 'POST', headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(body === undefined ? 5000 : 20000) });
  const payload = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    const detail = Array.isArray(payload?.detail)
      ? payload.detail.map(item => item?.msg || item?.type || String(item)).join('; ')
      : typeof payload?.detail === 'object' ? JSON.stringify(payload.detail) : payload?.detail;
    const error = new Error(detail || `The website returned HTTP ${response.status}.`);
    error.status = response.status;
    throw error;
  }
  return payload;
}
async function submitResultsWithRetry(server, credential, jobId, payload) {
  let lastError;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try { return await request(server, `/helpers/jobs/${jobId}/results`, credential, payload); }
    catch (error) {
      lastError = error;
      if (error.status && error.status < 500) throw error;
      if (attempt < 3) { send('status', `Website did not accept the results yet. Retrying submission (${attempt + 1}/3)…`, true); await new Promise(resolve => setTimeout(resolve, 1500 * attempt)); }
    }
  }
  throw lastError;
}
function saveCredential(value) {
  if (!safeStorage.isEncryptionAvailable()) throw new Error('Secure operating system storage is unavailable. Pairing was not saved.');
  fs.mkdirSync(appRoot(), { recursive: true });
  fs.writeFileSync(credentialPath(), safeStorage.encryptString(JSON.stringify(value)), { mode: 0o600 });
}
function loadCredential() {
  try {
    if (!safeStorage.isEncryptionAvailable()) return null;
    const value = JSON.parse(safeStorage.decryptString(fs.readFileSync(credentialPath())));
    // A previous build could have saved a localhost server. Never reuse that
    // credential in the hosted installer; force a fresh pairing instead.
    if (app.isPackaged && value?.server !== HOSTED_API_ORIGIN) {
      try { fs.unlinkSync(credentialPath()); } catch {}
      return null;
    }
    return value;
  } catch { return null; }
}

function runWindowsPowerShell(script, timeout = 60000) {
  const powershell = `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  return new Promise((resolve, reject) => {
    const child = spawn(powershell, ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ${script}`], { windowsHide: true });
    let stdout = ''; let stderr = ''; let settled = false;
    const finish = (fn, value) => { if (settled) return; settled = true; clearTimeout(timer); fn(value); };
    const timer = setTimeout(() => { child.kill(); const error = new Error(`The Windows command timed out after ${Math.ceil(timeout / 1000)} seconds.`); error.killed = true; error.stdout = stdout; error.stderr = stderr; finish(reject, error); }, timeout);
    child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
    child.on('error', error => { error.stdout = stdout; error.stderr = stderr; finish(reject, error); });
    child.on('close', code => {
      if (code === 0) return finish(resolve, stdout.replace(/^\uFEFF/, '').trim());
      const error = new Error(stderr.trim() || `Windows command exited with code ${code}.`); error.code = code; error.stdout = stdout; error.stderr = stderr; finish(reject, error);
    });
  });
}
function commandFailureMessage(error) {
  const stderr = Buffer.isBuffer(error?.stderr) ? error.stderr.toString('utf8') : String(error?.stderr || '');
  const stdout = Buffer.isBuffer(error?.stdout) ? error.stdout.toString('utf8') : String(error?.stdout || '');
  const fallback = String(error?.message || 'The Windows command failed.');
  const text = (stderr || stdout || fallback).replace(/^Command failed:[\s\S]*?\r?\n/, '').replace(/\s+/g, ' ').trim();
  return text.slice(0, 300) || 'The Windows command failed.';
}

function screenLockFixScript() {
  return `$signature = @'
using System;
using System.Runtime.InteropServices;
public static class TinyMagiqScreenParameters {
  [DllImport("user32.dll", EntryPoint = "SystemParametersInfoW", SetLastError = true)]
  public static extern bool Set(uint action, uint uiParam, IntPtr pvParam, uint flags);
}
'@
Add-Type -TypeDefinition $signature -ErrorAction SilentlyContinue
$key = "HKCU:\\Control Panel\\Desktop"
$flags = 3
if (-not [TinyMagiqScreenParameters]::Set(0x0011, 1, [IntPtr]::Zero, $flags)) { throw "Windows could not enable the screen saver." }
if (-not [TinyMagiqScreenParameters]::Set(0x000F, 600, [IntPtr]::Zero, $flags)) { throw "Windows could not set the screen saver timeout." }
if (-not [TinyMagiqScreenParameters]::Set(0x0077, 1, [IntPtr]::Zero, $flags)) { throw "Windows could not enable login on screen-saver resume." }
Set-ItemProperty -Path $key -Name ScreenSaveActive -Value "1" -Type String -Force
Set-ItemProperty -Path $key -Name ScreenSaverIsSecure -Value "1" -Type String -Force
Set-ItemProperty -Path $key -Name ScreenSaveTimeOut -Value "600" -Type String -Force
if (Test-Path "$env:SystemRoot\\System32\\scrnsave.scr") { Set-ItemProperty -Path $key -Name SCRNSAVE.EXE -Value "$env:SystemRoot\\System32\\scrnsave.scr" -Type String -Force }
& "$env:SystemRoot\\System32\\rundll32.exe" user32.dll,UpdatePerUserSystemParameters`;
}

async function fixWindows(checkId) {
  const scripts = {
    defender: 'Start-Service -Name WinDefend -ErrorAction Stop; Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop',
    firewall: 'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction Stop',
    bitlocker: '$volume=Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; if($volume.VolumeStatus -eq "FullyEncrypted"){if($volume.ProtectionStatus.ToString() -ne "On"){Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction Stop}} elseif($volume.VolumeStatus -eq "FullyDecrypted"){ $tpm=Get-Tpm -ErrorAction Stop; if(-not $tpm.TpmPresent){throw "This computer has no available TPM. Enable TPM in UEFI/BIOS first."}; if(-not $tpm.TpmReady){throw "The TPM is present but not ready. Initialize it in Windows Security or ask IT."}; Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector -SkipHardwareTest -Confirm:$false -ErrorAction Stop } else { throw "BitLocker is already changing state; let that operation finish before retrying." }',
    screen_lock: '$key="HKCU:\\Control Panel\\Desktop"; Set-ItemProperty -Path $key -Name ScreenSaveActive -Value "1" -Type String -Force; Set-ItemProperty -Path $key -Name ScreenSaverIsSecure -Value "1" -Type String -Force; Set-ItemProperty -Path $key -Name ScreenSaveTimeOut -Value "600" -Type String -Force; if(Test-Path "$env:SystemRoot\\System32\\scrnsave.scr"){Set-ItemProperty -Path $key -Name SCRNSAVE.EXE -Value "$env:SystemRoot\\System32\\scrnsave.scr" -Type String -Force}; & "$env:SystemRoot\\System32\\rundll32.exe" user32.dll,UpdatePerUserSystemParameters',
  };
  scripts.screen_lock = screenLockFixScript();
  if (!Object.hasOwn(scripts, checkId)) throw new Error('This Windows fix is not supported by the helper.');
  try {
    await runWindowsPowerShell(scripts[checkId], checkId === 'bitlocker' ? 120000 : 60000);
    if (checkId === 'screen_lock') {
      const verified = await collectWindows('screen_lock');
      const observed = verified.observed || verified;
      if (verified.error_code) throw new Error('Windows screen-lock settings could not be verified after the change. Run the helper under the employee Windows account and check for a company policy override.');
      if (observed.screen_saver_active !== true || observed.require_logon_on_resume !== true || observed.timeout_seconds !== 600 || !observed.screen_saver_file) {
        throw new Error('Windows did not accept the screen-lock settings. A company policy may be overriding this user account.');
      }
    }
  } catch (error) {
    if (checkId === 'bitlocker') {
      void shell.openExternal('ms-settings:deviceencryption').catch(() => {});
      throw new Error(`${commandFailureMessage(error)} Windows Device encryption settings were opened for recovery-key or policy setup.`);
    }
    throw error;
  }
}

async function scheduleWindowsUpdate() {
  throw new Error('Use the Windows Update and restart controls in the desktop app. Legacy scan-and-restart jobs are no longer supported.');
}

async function collectWindows(checkId) {
  if (checkId === 'updates') {
    const observed = await updateNative.status();
    const cached = localStore.getState('wu-status');
    if (observed.scan_source !== 'online') observed.last_checked_at = cached?.last_online_at || null;
    localStore.setState('wu-status', { observed, last_online_at: observed.scan_source === 'online' ? observed.last_checked_at : cached?.last_online_at || null });
    return observed;
  }
  const scripts = {
     defender: 'Get-MpComputerStatus | Select-Object AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge,QuickScanEndTime,FullScanAge,FullScanEndTime | ConvertTo-Json -Compress',
    firewall: 'Get-NetFirewallProfile | Select-Object Name,@{Name="Enabled";Expression={[bool]$_.Enabled}} | ConvertTo-Json -Compress',
    bitlocker: 'Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object @{Name="VolumeStatus";Expression={$_.VolumeStatus.ToString()}},@{Name="ProtectionStatus";Expression={$_.ProtectionStatus.ToString()}},EncryptionPercentage | ConvertTo-Json -Compress',
    updates: '$session=New-Object -ComObject Microsoft.Update.Session; $searcher=$session.CreateUpdateSearcher(); $found=$searcher.Search("IsInstalled=0 and IsHidden=0 and Type=\'Software\'"); $last=$null; try { $candidate=$searcher.LastSearchSuccessDate; if($candidate){$last=([datetime]$candidate).ToUniversalTime().ToString(\'o\')} } catch {}; if(-not $last){ try { $raw=(Get-ItemProperty -Path \'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Detect\' -Name LastSuccessTime -ErrorAction Stop).LastSuccessTime; if($raw){$last=([datetime]::Parse($raw)).ToUniversalTime().ToString(\'o\')} } catch {} }; if(-not $last){ try { $raw=(Get-ItemProperty -Path \'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings\' -Name LastUpdateCheckTime -ErrorAction Stop).LastUpdateCheckTime; if($raw){$last=([datetime]::FromFileTimeUtc([int64]$raw)).ToString(\'o\')} } catch {} }; [PSCustomObject]@{Status=$(if($found.Updates.Count -gt 0){\'updates_available\'}else{\'up_to_date\'}); PendingCount=$found.Updates.Count; LastCheckedAt=$last} | ConvertTo-Json -Compress',
    screen_lock: '$key=Get-ItemProperty -Path \'HKCU:\\Control Panel\\Desktop\' -ErrorAction Stop; [PSCustomObject]@{Active=($key.ScreenSaveActive -eq \'1\'); RequireLogon=($key.ScreenSaverIsSecure -eq \'1\'); TimeoutSeconds=$(try{[int]$key.ScreenSaveTimeOut}catch{0}); ScreenSaverFile=[string]$key.\'SCRNSAVE.EXE\'; SigninAfterSleep=$null} | ConvertTo-Json -Compress',
  };
  if (!Object.hasOwn(scripts, checkId)) throw new Error('Rejected an unsupported Windows check.');
  try {
    const data = JSON.parse(await runWindowsPowerShell(scripts[checkId], checkId === 'updates' ? 120000 : 45000));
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
    if (checkId === 'updates') return { status: data.Status, last_checked_at: data.LastCheckedAt || null, pending_count: Number(data.PendingCount) };
    if (checkId === 'screen_lock') return { screen_saver_active: data.Active === true, require_logon_on_resume: data.RequireLogon === true, timeout_seconds: Number(data.TimeoutSeconds) || 0, screen_saver_file: String(data.ScreenSaverFile || ''), signin_after_sleep: null };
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

async function runCheck(checkId) {
  const result = process.platform === 'win32' ? await collectWindows(checkId) : collectMac(checkId);
  return { check_id: checkId, observed: result.observed || result, error_code: result.error_code || '' };
}
async function pollOnce() {
  if (!credentials || polling || desktopChecks?.busy || desktopChecks?.syncing || desktopActions?.busy || updateWorkflow?.snapshot().running || updateWorkflow?.changing) return;
  polling = true;
  publishDesktopState();
  try {
    const response = await request(credentials.server, '/helpers/jobs/next', credentials.credential);
    const job = response.job;
    if (!job) { lastProblem = ''; send('status', 'Connected. Waiting for a check request.', true); return; }
    if (!Array.isArray(job.check_ids) || !job.check_ids.length || job.check_ids.length !== new Set(job.check_ids).size || job.check_ids.some(id => !CHECKS.includes(id))) {
      lastProblem = 'This helper version cannot run all checks in the request. Install the latest Windows helper and retry.';
      send('status', lastProblem, true); return;
    }
    const jobType = job.type || 'check';
    if (jobType === 'fix' && job.check_ids.some(id => !FIXABLE.has(id))) throw new Error('This helper received an unsupported fix request.');
    if (jobType === 'update_schedule' && (job.check_ids.length !== 1 || job.check_ids[0] !== 'updates')) throw new Error('This helper received an invalid Windows Update request.');
    activeJobId = job.id;
    lastProblem = '';
    if (win && !win.isDestroyed()) win.focus();
    const collectedAt = new Date().toISOString();
    const results = [];
    for (const checkId of job.check_ids) {
      let remediation = null;
      if (jobType === 'fix') {
        send('status', `Requesting administrator permission to fix ${TITLES[checkId]}…`, true);
        try {
          await fixWindows(checkId);
          remediation = { type: 'fix', action: checkId, status: 'applied', message: 'The requested change completed.' };
          send('event', `${TITLES[checkId]}: Fix command completed and verified locally`);
        } catch (error) {
          remediation = { type: 'fix', action: checkId, status: 'failed', message: commandFailureMessage(error) };
          send('event', `${TITLES[checkId]}: Fix could not be applied — ${remediation.message}`);
        }
      } else if (jobType === 'update_schedule') {
        send('status', 'Starting Windows Update scan and applying the restart schedule…', true);
        try {
          const scheduled = await scheduleWindowsUpdate(job.data || {});
          remediation = { type: 'windows_update_schedule', status: 'scheduled', ...scheduled };
          send('event', `Windows Update: ${scheduled.restart_scheduled ? 'Restart scheduled' : 'Scan started; restart will be requested by Windows'}`);
        } catch (error) {
          remediation = { type: 'windows_update_schedule', status: 'failed', message: commandFailureMessage(error) };
          send('event', `Windows Update: Schedule could not be applied — ${remediation.message}`);
        }
      }
      send('status', `Checking ${TITLES[checkId]}…`, true);
      await request(credentials.server, `/helpers/jobs/${job.id}/progress`, credentials.credential, { check_id: checkId });
      const checkedAt = new Date().toISOString();
      const result = await runCheck(checkId);
      if (remediation) result.observed = { ...result.observed, remediation };
      results.push({ ...result, checked_at: checkedAt });
      send('event', `${TITLES[checkId]}: ${result.error_code ? `Could not check (${result.error_code})` : 'Collected locally'}`);
    }
    send('status', 'Submitting results to the TinyMagiq website…', true);
    await submitResultsWithRetry(credentials.server, credentials.credential, job.id, { collected_at: collectedAt, helper_version: HELPER_BUILD, results });
    send('event', 'Website accepted all check results');
    activeJobId = '';
    send('status', 'Website accepted the results. View the company evaluation on the website.', true);
  } catch (error) {
    const cancelled = error?.status === 409 && /cancelled/i.test(error.message || '');
    if (activeJobId && credentials && error.status !== 401 && !cancelled) {
      try { await request(credentials.server, `/helpers/jobs/${activeJobId}/failure`, credentials.credential, {}); } catch {}
    }
    activeJobId = '';
    if (error.status === 401) { desktopChecks.handleError(error, desktopChecks.session); lastProblem = 'Helper access was revoked. Pair this device again.'; send('status', lastProblem, false); }
    else if (cancelled) { lastProblem = 'Check cancelled by the manager. No results were submitted.'; send('event', lastProblem); send('status', lastProblem, Boolean(credentials)); }
    else { desktopChecks.handleError(error, desktopChecks.session); lastProblem = `Website request did not finish: ${error.message}. Local checks remain available.`; send('event', lastProblem); send('status', lastProblem, Boolean(credentials)); }
  } finally { polling = false; publishDesktopState(); }
}
function publishDesktopState() {
  if (desktopChecks && win && !win.isDestroyed()) win.webContents.send('companion:update', { type: 'state', state: desktopState() });
}
function desktopState() { return { ...desktopChecks.snapshot(), remoteBusy: polling, fixing: desktopActions?.checkId || '',
  windowsUpdate: updateWorkflow?.snapshot(), updateStatus: localStore?.getState('wu-status')?.observed || null }; }
async function tick() {
  if (ticking || !desktopChecks || desktopChecks.busy || polling || desktopActions?.busy) return;
  ticking = true;
  try {
    if (updateWorkflow) { await updateWorkflow.reconcile(); await updateWorkflow.sync(); }
    if (updateWorkflow?.snapshot().running || updateWorkflow?.changing) return;
    await desktopChecks.refreshConfig();
    if (desktopActions?.busy || updateWorkflow?.changing || updateWorkflow?.snapshot().running) return;
    await desktopChecks.sync(HELPER_BUILD);
    const job = currentJob(localStore);
    if (job?.needs_recheck && job.device_id === credentials?.device_id && !updateWorkflow?.snapshot().running) {
      await desktopChecks.run();
      changeJob(localStore, job.id, value => ({ ...value, needs_recheck: false }), Date.now, false);
      await desktopChecks.sync(HELPER_BUILD);
    }
    if (desktopChecks.connection === 'Connected') await pollOnce();
  } catch (error) {
    lastProblem = `Local results need attention: ${error.message}`;
    send('status', lastProblem, Boolean(credentials));
  } finally { ticking = false; }
}
function beginPolling() { if (pollTimer) clearInterval(pollTimer); void tick(); pollTimer = setInterval(() => void tick(), 5000); }

function validSender(event) {
  const url = event.senderFrame?.url || '';
  if (app.isPackaged) return url.startsWith('file://');
  return url.startsWith('http://127.0.0.1:5174/') || url.startsWith('http://localhost:5174/');
}
function handle(channel, callback) { ipcMain.handle(channel, (event, ...args) => { if (!validSender(event)) throw new Error('Rejected an untrusted app request.'); return callback(...args); }); }

handle('companion:get-info', () => ({ platform: process.platform === 'win32' ? 'Windows' : 'macOS', build: HELPER_BUILD,
  fixIds: process.platform === 'win32' ? Object.keys(ACTIONS).filter(id => id !== 'updates') : [], updateAutomation: process.platform === 'win32' }));
handle('companion:get-status', () => desktopState());
handle('companion:check', async () => {
  if (polling || desktopActions.busy || updateWorkflow?.snapshot().running || updateWorkflow?.changing) throw new Error('A check, fix or update is running. Wait for it to finish.');
  const result = await desktopChecks.run();
  void tick();
  return result;
});
handle('companion:fix', async checkId => {
  if (process.platform !== 'win32') throw new Error('Desktop fixes are available for Windows devices only.');
  if (updateWorkflow?.snapshot().running || updateWorkflow?.changing) throw new Error('Wait for the Windows Update operation to finish.');
  try { return await desktopActions.execute(checkId); }
  finally { void tick(); }
});
handle('companion:update-plan', async data => {
  if (!updateWorkflow) throw new Error('Windows Update automation requires Windows.');
  try { return await updateWorkflow.schedule(data); } finally { void tick(); }
});
handle('companion:update-cancel', async id => {
  if (!updateWorkflow) throw new Error('Windows Update automation requires Windows.');
  return updateWorkflow.cancel(id);
});
handle('companion:update-settings', async () => {
  if (process.platform !== 'win32') throw new Error('Windows Update settings require Windows.');
  await shell.openExternal('ms-settings:windowsupdate');
  return { message: 'Windows Update opened. Complete any manual approval there, then check this device again.' };
});
handle('companion:network-online', () => {
  if (desktopChecks.account) for (const run of localStore.list(desktopChecks.account)) {
    if (run.status === 'pending') { run.next_attempt = 0; localStore.put(desktopChecks.account, run); }
  }
  desktopChecks.lastRefresh = 0;
  void tick();
});
handle('companion:pair', async input => {
  if (desktopChecks.busy || desktopChecks.syncing || polling || desktopChecks.refreshing || desktopActions.busy || updateWorkflow?.snapshot().active || updateWorkflow?.changing) throw new Error('Finish or cancel the current operation before pairing.');
  if (!input || typeof input.code !== 'string') throw new Error('Enter the current one-time pairing code from the device page.');
  const { server, code } = decodePairingCode(input.code.replace(/\s/g, ''));
  const platform = process.platform === 'win32' ? 'windows' : 'macos';
  const paired = await request(server, '/helpers/pair', null, { code, platform });
  const value = { server, credential: paired.credential, device_id: paired.device_id, name: paired.name };
  try { saveCredential(value); } catch (error) { await request(server, '/helpers/unpair', paired.credential, {}); throw error; }
  credentials = value;
  desktopChecks.setSession(value);
  await desktopChecks.refreshConfig(true);
  beginPolling(); return { server };
});
handle('companion:unpair', async () => {
  if (desktopChecks.busy || desktopChecks.syncing || polling || desktopChecks.refreshing || desktopActions.busy || updateWorkflow?.snapshot().active || updateWorkflow?.changing) throw new Error('Finish or cancel the current operation before unpairing.');
  if (credentials) await request(credentials.server, '/helpers/unpair', credentials.credential, {});
  credentials = null; if (pollTimer) clearInterval(pollTimer); pollTimer = null;
  desktopChecks.setSession(null);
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
  win.on('closed', () => { win = null; });
}
function disableAutoStart() {
  if (process.platform !== 'win32') return;
  try { app.setLoginItemSettings({ openAtLogin: false }); } catch {}
}
const workerArgument = process.argv.find(value => value.startsWith('--update-worker='));
if (workerArgument) startWorker(require('electron'), workerArgument.slice('--update-worker='.length));
else if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.show(); win.focus(); } });
  app.whenReady().then(() => {
    disableAutoStart();
    fs.mkdirSync(appRoot(), { recursive: true });
    localStore = new LocalStore(path.join(appRoot(), 'security-results.db'), safeStorage);
    if (process.platform === 'win32') updateNative = nativeFor(app);
    desktopChecks = new DesktopChecks({ store: localStore, request, collect: runCheck, checkIds: CHECKS,
      emit: () => publishDesktopState(),
      saveSession: value => { saveCredential(value); credentials = value; },
      revoked: () => { credentials = null; try { fs.unlinkSync(credentialPath()); } catch {} },
    });
    desktopActions = new DesktopActions({ runner: desktopChecks, applyFix: fixWindows,
      openSettings: uri => shell.openExternal(uri), remoteBusy: () => polling, emit: publishDesktopState,
      confirm: async action => {
        const choice = await require('electron').dialog.showMessageBox(win, { type: 'question',
          buttons: ['Cancel', 'Fix setting'], defaultId: 0, cancelId: 0,
          title: 'Confirm setting change', message: `Fix ${action.title.toLowerCase()} on this computer?`,
          detail: `${action.detail}\n\nThe app will check again and save new results afterward. Some changes require running the app as administrator under the same Windows account.` });
        return choice.response === 1;
      },
    });
    if (updateNative) updateWorkflow = new UpdateWorkflow({ store: localStore, native: updateNative, runner: desktopChecks, request,
      emit: publishDesktopState, busy: () => polling || desktopChecks.busy || desktopChecks.syncing || desktopActions.busy,
      confirm: async plan => {
        const choice = await require('electron').dialog.showMessageBox(win, { type: 'question', buttons: ['Cancel', 'Confirm plan'], defaultId: 0, cancelId: 0,
          title: 'Confirm Windows Update plan', message: plan.mode === 'restart' ? 'Schedule this computer to restart?' : 'Download and install Windows updates?',
          detail: `Start: ${new Date(plan.start_at).toLocaleString()} (${Intl.DateTimeFormat().resolvedOptions().timeZone})\n${plan.allow_restart ? 'A restart is approved only if Windows requires it. A 60-second cancellation warning will appear first.' : 'Do not restart automatically. The app will ask you to choose a restart time.'}\n${plan.replacing ? 'This replaces the previous schedule.\n' : ''}Scheduled work can run with this app closed while you remain signed in. Save your work. Company policies and manual update approvals are respected.` });
        return choice.response === 1;
      },
    });
    credentials = loadCredential(); desktopChecks.setSession(credentials);
    openWindow(); if (credentials) beginPolling();
  }).catch(error => {
    require('electron').dialog.showErrorBox('TinyMagiq could not open local storage', `${error.message}\nSaved results were not deleted. Ask IT to check secure storage and disk access.`);
    app.quit();
  });
  app.on('activate', () => { if (!win) openWindow(); if (credentials) beginPolling(); });
  app.on('window-all-closed', () => { app.quit(); });
  app.on('before-quit', () => { if (pollTimer) clearInterval(pollTimer); });
  app.on('will-quit', () => { localStore?.close(); });
}
