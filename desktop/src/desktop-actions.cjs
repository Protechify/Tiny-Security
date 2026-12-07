const ACTIONS = {
  defender: { title: 'Antivirus protection', uri: 'ms-settings:windowsdefender', detail: 'Windows Security opened. Review protection, then return and check this device again.', automatic: true },
  firewall: { title: 'Firewall', uri: 'ms-settings:network-firewall', detail: 'Windows Firewall settings opened. Enable the required profiles, then return and check this device again.', automatic: true },
  screen_lock: { title: 'Screen lock', uri: 'ms-settings:personalization-lockscreen', detail: 'Lock screen settings opened. Select a screen saver, enable sign-in on resume, and set the timeout, then return and check this device again.', automatic: true },
  updates: { title: 'Windows updates', uri: 'ms-settings:windowsupdate', detail: 'Windows Update opened. Install pending updates, then return and check this device again.' },
  bitlocker: { title: 'Drive encryption', uri: 'ms-settings:deviceencryption', detail: 'Device encryption settings opened. Enable or resume encryption, complete recovery-key setup if requested, then return and check this device again.' },
};

class DesktopActions {
  constructor({ runner, applyFix, openSettings, confirm, remoteBusy, emit, recheck = true }) {
    Object.assign(this, { runner, applyFix, openSettings, confirm, remoteBusy, emit, recheck });
    this.busy = false;
    this.checkId = '';
  }
  async execute(checkId) {
    if (typeof checkId !== 'string' || !Object.hasOwn(ACTIONS, checkId)) throw new Error('This setting cannot be fixed from the desktop app.');
    if (this.busy || this.runner.busy || this.runner.syncing || this.remoteBusy()) throw new Error('Wait for the current check or upload to finish.');
    if (!this.runner.session?.config) throw new Error('Pair this device and download its company policy first.');
    const latest = this.runner.snapshot().latest;
    const result = latest?.results.find(row => row.check_id === checkId);
    if (!result || !['Needs attention', 'Could not check', 'Verification incomplete'].includes(result.outcome)) throw new Error('Run a device check first. This setting is not currently marked as needing attention.');
    const action = ACTIONS[checkId];
    this.busy = true; this.checkId = checkId; this.emit();
    try {
      if (!action.automatic) {
        await this.openSettings(action.uri);
        return { message: action.detail, changed: false };
      }
      const deviceId = this.runner.session.device_id;
      if (!await this.confirm(action)) return { cancelled: true };
      if (!this.runner.session || this.runner.session.device_id !== deviceId) throw new Error('Device access changed. Pair this device again before fixing settings.');
      let failure;
      try { await this.applyFix(checkId); }
      catch (error) { failure = String(error.message || 'Windows could not apply the change.').slice(0, 200); }
      const remediation = { type: 'fix', action: checkId, status: failure ? 'failed' : 'applied',
        message: failure || 'The requested change completed. New check results verify the setting.' };
      if (this.recheck) await this.runner.run({ remediations: { [checkId]: remediation } });
      if (failure) throw new Error(`Fix could not complete: ${failure}. Fresh check results were saved. If permission was denied, reopen as administrator under the same Windows account.`);
      return { changed: true, message: this.recheck ? 'Fix completed. New check results are saved and will upload automatically.' : 'Change applied. Click Check this device to verify the result.' };
    } finally { this.busy = false; this.checkId = ''; this.emit(); }
  }
}
module.exports = { DesktopActions, ACTIONS };
