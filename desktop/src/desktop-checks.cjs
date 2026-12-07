const { randomUUID, createHash } = require('node:crypto');
const { evaluateLocal } = require('./local-evaluation.cjs');

class DesktopChecks {
  constructor({ store, request, collect, checkIds, emit, saveSession, revoked, now = () => Date.now() }) {
    Object.assign(this, { store, request, collect, checkIds, emit, saveSession, revoked, now });
    this.busy = false;
    this.syncing = false;
    this.refreshing = false;
    this.connection = 'Connecting';
    this.lastRefresh = 0;
    this.problem = '';
    this.progress = null;
  }
  setSession(session) {
    this.session = session;
    this.lastRefresh = 0;
    this.connection = session ? 'Connecting' : 'Not paired';
    if (session?.device_id) {
      this.account = createHash('sha256').update(`${session.server}\n${session.device_id}`).digest('hex');
      // A process that stopped during collection never uploads a partial run.
      for (const run of this.store.list(this.account)) {
        if (run.status === 'collecting') { run.status = 'interrupted'; this.store.put(this.account, run); }
      }
    } else this.account = null;
    this.publish();
  }
  snapshot() {
    const runs = this.account ? this.store.list(this.account) : [];
    return { paired: Boolean(this.session), server: this.session?.server || '', name: this.session?.name || 'This computer',
      connection: this.connection, busy: this.busy, syncing: this.syncing, problem: this.problem,
      checks: this.checkIds.map(id => this.session?.config?.checks?.find(check => check.id === id) || { id }),
      ruleVersion: this.session?.config?.rule_version, policyReady: Boolean(this.session?.config),
      latest: runs[0] || null, pending: runs.filter(run => run.status === 'pending' || run.status === 'blocked').length,
      progress: this.progress };
  }
  publish() { this.emit(this.snapshot()); }
  async refreshConfig(force = false) {
    if (!this.session || this.refreshing || (!force && this.now() - this.lastRefresh < 60000)) return;
    this.refreshing = true;
    this.lastRefresh = this.now();
    const session = this.session;
    try {
      const config = await this.request(session.server, '/helpers/config', session.credential);
      if (this.session !== session) return;
      if (config.device_id !== session.device_id && session.device_id) throw new Error('The website returned a different device identity. Pair again.');
      if (!config.rule_id || !Array.isArray(config.checks) || this.checkIds.some(id => !config.checks.some(check => check.id === id))) throw new Error('The website returned an incompatible check policy.');
      const updated = { ...session, device_id: config.device_id, name: config.name, config };
      this.saveSession(updated);
      this.session = updated;
      if (!this.account) this.account = createHash('sha256').update(`${session.server}\n${config.device_id}`).digest('hex');
      this.connection = 'Connected'; this.problem = '';
    } catch (error) { this.handleError(error, session); }
    finally { this.refreshing = false; this.publish(); }
  }
  handleError(error, session) {
    if (this.session !== session) return;
    if (error.status === 401) {
      this.session = null; this.connection = 'Pair again'; this.problem = 'Device access was revoked. Pair this device again to upload.'; this.revoked();
    } else if (!error.status || error.status >= 500 || [408, 429].includes(error.status)) {
      this.connection = 'Website unavailable';
      this.problem = 'Saved results will upload automatically when the website is reachable.';
    } else {
      this.connection = 'Connected';
      this.problem = error.status === 404 ? 'This website needs the revised desktop API deployed before it can accept these results.' : error.message;
    }
  }
  async run({ remediations = {} } = {}) {
    if (this.busy || this.syncing) throw new Error('A check or upload is already in progress.');
    if (!this.session?.config || !this.account) throw new Error('Connect once to download the company check policy before checking offline.');
    this.busy = true; this.problem = ''; this.progress = null;
    const session = this.session;
    const account = this.account;
    // Snapshot the cached policy so a refresh cannot change a run halfway through.
    const config = structuredClone(session.config);
    const run = { id: randomUUID(), collected_at: new Date(this.now()).toISOString(), status: 'collecting',
      device_id: session.device_id, rule_id: config.rule_id, rule_version: config.rule_version,
      results: [], attempts: 0, next_attempt: 0, error: '' };
    try {
      this.store.put(account, run);
      for (const id of this.checkIds) {
        this.progress = { id, completed: run.results.length, results: run.results };
        this.publish();
        let result;
        const checked_at = new Date(this.now()).toISOString();
        try { result = await this.collect(id); }
        catch { result = { check_id: id, observed: {}, error_code: 'collection_failed' }; }
        if (remediations[id]) result = { ...result, observed: { ...result.observed, remediation: remediations[id] } };
        const requirement = config.checks.find(check => check.id === id)?.requirement;
        run.results.push({ ...result, checked_at, ...evaluateLocal(result, requirement) });
        this.store.put(account, run);
      }
      run.status = 'pending'; this.store.put(account, run);
    } catch (error) {
      this.problem = `Check could not be saved: ${error.message}. Check available disk space and try again.`;
      throw error;
    } finally { this.busy = false; this.progress = null; this.publish(); }
    return this.snapshot();
  }
  async sync(helperVersion) {
    if (!this.session || !this.account || this.busy || this.syncing) return;
    const session = this.session;
    const account = this.account;
    const runs = this.store.list(account).filter(run => run.status === 'pending' && run.next_attempt <= this.now()).reverse();
    if (!runs.length) return;
    this.syncing = true; this.publish();
    try {
      for (const run of runs) {
        if (this.session !== session) break;
        // Freeze the exact submitted payload, including build version, across retries and upgrades.
        run.payload ||= { client_run_id: run.id, rule_id: run.rule_id, collected_at: run.collected_at,
          helper_version: helperVersion, results: run.results.map(({ check_id, observed, error_code, checked_at }) => {
            let wireObserved = observed;
            if (check_id === 'updates' && !session.config?.capabilities?.windows_update_v1 && observed.scan_source) {
              // Old API versions cannot validate the new fields. Never turn cached data or a pending restart into a legacy pass.
              wireObserved = { status: observed.scan_source === 'online' && observed.reboot_required === false ? observed.status : 'unknown',
                pending_count: observed.pending_count, last_checked_at: observed.last_checked_at };
            }
            return { check_id, observed: wireObserved, error_code, checked_at };
          }) };
        this.store.put(account, run);
        try {
          const receipt = await this.request(session.server, '/helpers/runs', session.credential, run.payload);
          if (receipt.client_run_id !== run.id || receipt.device_id !== session.device_id || !receipt.received_at || !Array.isArray(receipt.results)) throw new Error('Website did not confirm this result.');
          run.status = 'synced'; run.received_at = receipt.received_at; run.server_run_id = receipt.run_id; run.error = '';
          run.results = run.results.map(result => ({ ...result, ...receipt.results.find(item => item.check_id === result.check_id) }));
          this.connection = 'Connected'; this.problem = '';
          this.store.put(account, run);
        } catch (error) {
          run.attempts += 1;
          run.error = error.message;
          // Validation errors require attention; temporary network/server errors keep retrying.
          if (error.status && error.status < 500 && ![401, 404, 408, 429].includes(error.status)) run.status = 'blocked';
          run.next_attempt = this.now() + Math.min(300000, 5000 * 2 ** Math.min(run.attempts - 1, 6));
          this.store.put(account, run);
          this.handleError(error, session);
          break;
        }
      }
    } finally { this.syncing = false; this.publish(); }
  }
}
module.exports = { DesktopChecks };
