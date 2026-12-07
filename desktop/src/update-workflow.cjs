const { randomUUID } = require('node:crypto');
const TERMINAL = new Set(['completed','cancelled','failed','manual_action','missed','interrupted','restart_cancelled','waiting_for_restart']);
const key = id => `wu-job:${id}`;
const validId = id => typeof id === 'string' && /^[a-f0-9-]{36}$/.test(id);
const active = job => job && !TERMINAL.has(job.status);
function changeJob(store, id, change, now = Date.now, revise = true) {
  return store.updateState(key(id), old => {
    if (!old) throw new Error('Update schedule not found.');
    const next = change(structuredClone(old));
    if (!next) return undefined;
    if (revise) { next.revision = old.revision + 1; next.updated_at = new Date(now()).toISOString(); }
    return next;
  });
}
function currentJob(store) { const pointer = store.getState('wu-current'); return pointer ? store.getState(key(pointer.id)) : null; }
function wireJob(job) {
  return { client_job_id: job.id, revision: job.revision, mode: job.mode, status: job.status,
    start_at: job.start_at, created_at: job.created_at, reported_at: job.updated_at,
    allow_restart: job.allow_restart, percent: job.percent || 0, message: (job.message || '').slice(0,180),
    cancel_requested: Boolean(job.cancel_requested) };
}

class UpdateWorkflow {
  constructor({ store, native, runner, confirm, request, emit, busy = () => false, now = Date.now }) {
    Object.assign(this, { store, native, runner, confirm, request, emit, busy, now });
    this.changing = false; this.syncing = false; this.nextSync = 0;
  }
  snapshot() {
    const job = currentJob(this.store);
    return { job, active: active(job), running: active(job) && job.status !== 'scheduled', changing: this.changing };
  }
  async schedule(data) {
    if (!data || Object.keys(data).some(k => !['mode','start_at','allow_restart','replace_id'].includes(k)) || !['update','restart'].includes(data.mode) || typeof data.allow_restart !== 'boolean') throw new Error('Choose a valid update or restart schedule.');
    if (this.changing || this.busy()) throw new Error('Wait for the current operation to finish.');
    if (!this.runner.session?.config) throw new Error('Pair this device and download its policy first.');
    const previous = currentJob(this.store);
    const replacing = previous?.status === 'scheduled' && data.replace_id === previous.id;
    if (active(previous) && !replacing) throw new Error('Cancel the existing update or restart schedule first.');
    const start = data.start_at == null ? this.now() : Date.parse(data.start_at);
    if (!Number.isFinite(start) || start < this.now() - 5000 || start > this.now() + 7 * 86400000) throw new Error('Choose a time between now and seven days from now.');
    const delayed = start > this.now() + 5000;
    if (delayed && start < this.now() + 30000) throw new Error('Choose a scheduled time at least 30 seconds from now.');
    this.changing = true; this.emit();
    try {
      await this.native.ensureAdmin();
      if (data.mode === 'restart' && (await this.native.rebootStatus()).reboot_required !== true) throw new Error('Windows does not currently confirm that an update restart is required.');
      const draft = { mode: data.mode, start_at: new Date(start).toISOString(), allow_restart: data.mode === 'restart' || data.allow_restart, replacing };
      if (!await this.confirm(draft)) return { cancelled: true };
      if (!this.runner.session?.config) throw new Error('Pair this device again before scheduling.');
      if (this.busy()) throw new Error('Another operation started. Wait for it to finish.');
      if (replacing) await this.cancel(previous.id, true);
      const timestamp = new Date(this.now()).toISOString();
      const job = { id: randomUUID(), device_id: this.runner.session.device_id, account: this.runner.account,
        ...draft, created_at: timestamp, updated_at: timestamp, revision: 1, synced_revision: 0,
        status: 'scheduled', percent: 0, cancel_requested: false, needs_recheck: false,
        message: delayed ? 'Scheduled. The same Windows user must remain signed in.' : 'Starting the approved operation.' };
      this.store.setState(key(job.id), job); this.store.setState('wu-current', { id: job.id }); this.emit();
      try { if (delayed) await this.native.register(job); else await this.native.launch(job.id); }
      catch (error) {
        try { await this.native.remove(job.id); } catch {}
        changeJob(this.store, job.id, value => ({ ...value, status: 'failed', message: error.message.slice(0,180) }), this.now);
        throw error;
      }
      if (this.store.getState(key(job.id)).cancel_requested) {
        try { await this.native.remove(job.id); } catch {}
        return { message: 'The schedule was cancelled before the operation started.' };
      }
      return { message: delayed ? 'Schedule saved in Windows Task Scheduler. It can run with this app closed while you remain signed in.' : 'Update worker started. You can close this window; progress is saved locally.' };
    } finally { this.changing = false; this.emit(); }
  }
  async cancel(id, scheduledOnly = false) {
    if (!validId(id)) throw new Error('Invalid update schedule.');
    const job = this.store.getState(key(id));
    if (!job || currentJob(this.store)?.id !== id) throw new Error('This update schedule is no longer current.');
    if (!active(job)) return { message: 'This operation has already ended.' };
    changeJob(this.store, id, value => {
      if (scheduledOnly && value.status !== 'scheduled') throw new Error('The scheduled operation already started. Cancel its remaining work before scheduling another one.');
      return { ...value, cancel_requested: true,
      status: value.status === 'scheduled' ? 'cancelled' : value.status,
      message: value.status === 'installing' ? 'Cancellation requested. Installation will finish safely; automatic restart is cancelled.' : 'Cancellation requested. No automatic restart will run.' };
    }, this.now);
    this.native.cancel(id);
    try { await this.native.remove(id); } catch { /* Persisted cancellation also blocks a later task invocation. */ }
    this.emit();
    return { message: 'Cancellation saved. If Windows is installing, it will finish that operation safely without an automatic restart.' };
  }
  async reconcile() {
    const job = currentJob(this.store);
    if (!job) return;
    const stale = this.now() - Date.parse(job.heartbeat_at || job.updated_at);
    if (job.status === 'scheduled' && this.now() > Date.parse(job.start_at) + 120000) {
      changeJob(this.store, job.id, v => v.status !== 'scheduled' ? null : ({ ...v, status: 'missed', message: 'Scheduled time was missed. Choose a new time; the app will not restart unexpectedly.' }), this.now);
      try { await this.native.remove(job.id); } catch {}
    } else if (job.status === 'restart_requested') {
      const state = await this.native.rebootStatus();
      if (state.boot_id && job.boot_id && state.boot_id !== job.boot_id) {
        changeJob(this.store, job.id, v => ({ ...v, status: state.reboot_required === false ? 'completed' : 'manual_action', needs_recheck: true,
          message: state.reboot_required === false ? 'Computer restarted. Fresh device checks are pending.' : 'Computer restarted, but Windows still needs attention.' }), this.now);
      } else if (stale > 120000) {
        changeJob(this.store, job.id, v => ({ ...v, status: 'restart_cancelled', needs_recheck: true, message: 'Restart did not complete. Save your work and try again.' }), this.now);
      }
    } else if (active(job) && job.status !== 'scheduled' && stale > 90000) {
      changeJob(this.store, job.id, v => ({ ...v, status: 'interrupted', needs_recheck: true, message: 'Update worker stopped. Check Windows Update before starting another operation.' }), this.now);
    }
    this.emit();
  }
  async sync() {
    if (this.syncing || !this.runner.session || this.now() < this.nextSync) return;
    this.syncing = true;
    try {
      const session = this.runner.session;
      for (const job of this.store.listState('wu-job:').filter(j => j.device_id === session.device_id && j.account === this.runner.account && j.revision > (j.synced_revision || 0))) {
        const receipt = await this.request(session.server, '/helpers/update-workflows', session.credential, wireJob(job));
        if (receipt.client_job_id !== job.id || receipt.revision < job.revision) throw new Error('Website did not acknowledge the update progress.');
        changeJob(this.store, job.id, value => ({ ...value, synced_revision: Math.max(value.synced_revision || 0, job.revision) }), this.now, false);
      }
      this.nextSync = this.now() + 5000;
    } catch { this.nextSync = this.now() + 30000; }
    finally { this.syncing = false; }
  }
}

async function runUpdateJob({ store, native, id, confirmRestart, identityValid = () => true, report = async () => {}, now = Date.now }) {
  if (!validId(id)) throw new Error('Invalid update worker ID.');
  const owner = randomUUID();
  const claimed = changeJob(store, id, job => {
    if (currentJob(store)?.id !== id || job.status !== 'scheduled' || job.cancel_requested || !identityValid(job)) return null;
    const late = now() - Date.parse(job.start_at);
    if (late < -5000) return null;
    if (late > 120000) return { ...job, status: 'missed', message: 'Schedule missed. No restart or installation was started.' };
    return { ...job, status: job.mode === 'restart' ? 'checking_restart' : 'searching', owner, heartbeat_at: new Date(now()).toISOString(), message: 'Worker started.' };
  }, now);
  if (!claimed || claimed.owner !== owner) return;
  const cancelled = () => {
    const job = store.getState(key(id));
    return !job || currentJob(store)?.id !== id || job.owner !== owner || job.cancel_requested || !identityValid(job);
  };
  const save = patch => {
    const value = changeJob(store, id, job => job.owner === owner ? { ...job, ...patch, heartbeat_at: new Date(now()).toISOString() } : null, now);
    void report().catch(() => {}); return value;
  };
  const stop = () => { if (cancelled()) { const error = new Error('Operation cancelled.'); error.cancelled = true; throw error; } };
  const heartbeat = setInterval(() => {
    try {
      changeJob(store, id, job => job.owner === owner ? { ...job, heartbeat_at: new Date(now()).toISOString() } : null, now, false);
      if (cancelled()) native.cancel(id);
    } catch {}
  }, 10000);
  heartbeat.unref?.();
  try {
    await native.ensureAdmin(); stop();
    let reboot = await native.rebootStatus();
    if (claimed.mode === 'update' && reboot.reboot_required !== true) {
      const found = await native.search(); stop();
      if (found.reboot_required !== true) {
        const updates = found.updates || [];
        if (found.scan_source !== 'online' && !updates.length) throw new Error('Offline: no downloaded updates are ready. Connect to check and download new updates.');
        const ids = updates.map(update => update.id);
        if (ids.length) {
          if (updates.some(update => !update.downloaded)) {
            save({ status: 'downloading', message: 'Downloading updates through Windows Update.', percent: 0 });
            const downloaded = await native.download(claimed, ids, found.scan_source === 'online', percent => save({ percent }));
            stop(); if (!downloaded.success) throw new Error('Download did not complete successfully. Restart was not requested.');
          }
          stop(); save({ status: 'installing', message: 'Installing downloaded updates. Cancellation will prevent restart after this step.', percent: 0 });
          const installed = await native.install(claimed, ids, found.scan_source === 'online', percent => save({ percent }));
          stop(); if (!installed.success) throw new Error('Installation did not complete successfully. Restart was not requested.');
          save({ needs_recheck: true, percent: 100 });
        }
        if (found.manual_count > 0) {
          save({ status: 'manual_action', needs_recheck: true, message: 'Some updates need manual approval in Windows Update. No automatic restart was requested.' }); return;
        }
      }
      reboot = await native.rebootStatus();
    }
    stop();
    if (reboot.reboot_required === null || reboot.reboot_required === undefined) throw new Error('Windows restart requirement could not be verified. Restart was not requested.');
    if (reboot.reboot_required !== true) { save({ status: 'completed', needs_recheck: true, percent: 100, message: 'Operation finished. Windows does not require an update restart.' }); return; }
    if (!claimed.allow_restart) { save({ status: 'waiting_for_restart', needs_recheck: true, message: 'Updates are ready. Choose Restart now or Schedule restart.' }); return; }
    save({ status: 'restart_warning', message: 'Restart is ready. Save your work; cancel in the restart warning to postpone.' });
    if (!await confirmRestart(claimed, cancelled) || cancelled()) { save({ status: 'restart_cancelled', needs_recheck: true, message: 'Restart cancelled. Installed updates may still need a restart.' }); return; }
    stop(); reboot = await native.rebootStatus();
    if (reboot.reboot_required !== true) { save({ status: 'completed', needs_recheck: true, message: 'Restart is no longer required.' }); return; }
    save({ status: 'restart_requested', boot_id: reboot.boot_id, needs_recheck: true, percent: 100, message: 'Restart requested. Applications are not force-closed. Results will be checked after reopening.' });
    await report().catch(() => {}); stop(); await native.restart();
  } catch (error) {
    save({ status: error.cancelled || cancelled() ? 'cancelled' : 'failed', needs_recheck: true, message: error.message.slice(0,180) });
  } finally { clearInterval(heartbeat); try { await native.remove(id); } catch {} await report().catch(() => {}); }
}
module.exports = { UpdateWorkflow, runUpdateJob, currentJob, changeJob, wireJob, active, TERMINAL };
