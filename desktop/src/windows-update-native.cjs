const path = require('node:path');
const fs = require('node:fs');
const { spawn } = require('node:child_process');

class WindowsUpdateNative {
  constructor({ script, executable, appDirectory, dataRoot, packaged }) {
    Object.assign(this, { script, executable, appDirectory, dataRoot, packaged });
  }
  command(action, data = {}, progress = () => {}) {
    if (!['Status','RebootStatus','Search','Download','Install','Admin','RegisterTask','RemoveTask','Restart'].includes(action)) return Promise.reject(new Error('Unsupported Windows Update operation.'));
    const powershell = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32/WindowsPowerShell/v1.0/powershell.exe');
    return new Promise((resolve, reject) => {
      // Fixed packaged commands work under Windows' default script-file restriction.
      // Managed Restricted/AllSigned policies are refused, never changed or bypassed.
      const managedPolicy = "$blocked=@(Get-ExecutionPolicy -List | Where-Object { $_.Scope -in 'MachinePolicy','UserPolicy' -and $_.ExecutionPolicy -in 'Restricted','AllSigned' }); if($blocked.Count){[Console]::WriteLine('{\"kind\":\"error\",\"message\":\"Company policy requires an approved signed update helper. Ask IT.\",\"hresult\":\"policy\"}'); exit 1};";
      const source = fs.readFileSync(this.script, 'utf8').replace(/^\uFEFF/, '');
      const encodedData = Buffer.from(JSON.stringify(data)).toString('base64');
      const child = spawn(powershell, ['-NoProfile','-NonInteractive','-Command','-'], { windowsHide: true });
      child.stdin.on('error', () => {});
      child.stdin.end(`${managedPolicy}\n& {\n${source}\n} -Action ${action} -Data '${encodedData}'\n\n`);
      let pending = '', stderr = '', result, failure;
      const timeout = ['Download','Install'].includes(action) ? null : setTimeout(() => {
        child.kill(); reject(new Error(`Windows Update ${action.toLowerCase()} timed out.`));
      }, action === 'Status' && !data.offline_only ? 120000 : ['Search','RegisterTask'].includes(action) ? 180000 : 30000);
      child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
      child.stdout.on('data', chunk => {
        pending += chunk;
        let newline;
        while ((newline = pending.indexOf('\n')) >= 0) {
          const line = pending.slice(0, newline).replace(/^\uFEFF/, '').trim(); pending = pending.slice(newline + 1);
          if (!line) continue;
          try {
            const value = JSON.parse(line);
            if (value.kind === 'result') result = value;
            else if (value.kind === 'error') failure = `${value.message} (${value.hresult})`;
            else if (value.kind === 'progress') progress(value.percent);
          } catch (error) { failure = `Windows Update response failed: ${error.message}`; }
        }
      });
      child.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-1000); });
      child.on('error', error => { clearTimeout(timeout); reject(error); });
      // Windows owns long-running installs. Do not kill one on a short scan timeout.
      child.on('close', code => { clearTimeout(timeout); code === 0 && result && !failure ? resolve(result) : reject(new Error(failure || stderr.slice(0,250) || `Windows Update operation failed (${code}).`)); });
    });
  }
  async ensureAdmin() {
    if (!(await this.command('Admin')).admin) throw new Error('Close this app and reopen it with Run as administrator under the same Windows account to update or schedule restarts.');
  }
  async status() {
    let value;
    try { value = await this.command('Status'); }
    catch (error) {
      try { value = await this.command('Status', { offline_only: true }); value.error_detail = error.message.slice(0,250); }
      catch {
        const reboot = await this.rebootStatus().catch(() => ({ reboot_required: null }));
        value = { ...reboot, status: 'unknown', pending_count: null, downloaded_count: 0, scan_source: 'unavailable', last_checked_at: null, error_detail: error.message.slice(0,250) };
      }
    }
    const { kind, boot_id, ...observed } = value;
    return observed;
  }
  rebootStatus() { return this.command('RebootStatus'); }
  search() { return this.command('Search'); }
  cancelPath(id) {
    if (!/^[a-f0-9-]{36}$/.test(id)) throw new Error('Invalid update job ID.');
    return path.join(this.dataRoot, `update-cancel-${id}`);
  }
  cancel(id) { fs.writeFileSync(this.cancelPath(id), 'cancel'); }
  download(job, ids, online, progress) { return this.command('Download', { ids, online, cancel_path: this.cancelPath(job.id) }, progress); }
  install(job, ids, online, progress) { return this.command('Install', { ids, online, cancel_path: this.cancelPath(job.id) }, progress); }
  register(job) {
    if (!this.packaged) throw new Error('Build and install the desktop EXE before scheduling Windows updates. Development previews use simulated tasks only.');
    return this.command('RegisterTask', { id: job.id, start_at: job.start_at, executable: this.executable, immediate: false });
  }
  remove(id) { return this.command('RemoveTask', { id }); }
  launch(id) {
    if (!this.packaged) throw new Error('Install the packaged desktop app before starting updates.');
    return this.command('RegisterTask', { id, start_at: new Date(Date.now() + 30000).toISOString(), executable: this.executable, immediate: true });
  }
  restart() { return this.command('Restart'); }
}
module.exports = { WindowsUpdateNative };
