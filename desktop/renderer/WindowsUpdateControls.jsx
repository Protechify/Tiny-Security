import React, { useState } from 'react';

const LABELS = { scheduled: 'Scheduled', searching: 'Checking for updates', checking_restart: 'Checking restart requirement', downloading: 'Downloading updates', installing: 'Installing updates', waiting_for_restart: 'Restart required', restart_warning: 'Restart warning open', restart_requested: 'Restart requested', completed: 'Completed', cancelled: 'Cancelled', failed: 'Needs attention', manual_action: 'Manual approval needed', missed: 'Schedule missed', interrupted: 'Interrupted', restart_cancelled: 'Restart postponed' };
const localInput = value => {
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0,16);
};
export default function WindowsUpdateControls({ observed = {}, workflow = {}, disabled, onCheck, onMessage, onError }) {
  const [mode, setMode] = useState('update');
  const [when, setWhen] = useState('5');
  const [date, setDate] = useState(() => localInput(Date.now() + 3600000));
  const [restart, setRestart] = useState(false);
  const [replace, setReplace] = useState(null);
  const [working, setWorking] = useState(false);
  const job = workflow?.job;
  const blocked = disabled || working || (workflow?.active && !replace);
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  async function request(plan) {
    setWorking(true); onError('');
    try { const result = await window.companion.planUpdate(plan); if (!result.cancelled) { onMessage(result.message); setReplace(null); } }
    catch (error) { onError(error.message); }
    finally { setWorking(false); }
  }
  async function submit(event) {
    event.preventDefault();
    const starts = when === 'now' ? null : when === 'custom' ? new Date(date).toISOString() : new Date(Date.now() + Number(when) * 60000).toISOString();
    await request({ mode, start_at: starts, allow_restart: mode === 'restart' || restart, ...(replace ? { replace_id: replace } : {}) });
  }
  async function cancel() {
    setWorking(true); onError('');
    try { const result = await window.companion.cancelUpdate(job.id); onMessage(result.message); setReplace(null); }
    catch (error) { onError(error.message); }
    finally { setWorking(false); }
  }
  async function settings() {
    try { const result = await window.companion.openWindowsUpdate(); onMessage(result.message); }
    catch (error) { onError(error.message); }
  }
  function changeTime() {
    setReplace(job.id); setMode(job.mode); setRestart(job.allow_restart); setWhen('custom');
    setDate(localInput(Math.max(Date.parse(job.start_at), Date.now() + 300000)));
  }
  return <div className="wu-controls">
    {observed.scan_source && <p><strong>{observed.scan_source === 'online' ? 'Online update search' : observed.scan_source === 'cached' ? 'Cached update information — new updates unverified' : 'Update search unavailable'}</strong><br/>Last successful online check: {observed.last_checked_at ? new Date(observed.last_checked_at).toLocaleString() : 'Unknown'}<br/>Restart required: {observed.reboot_required === true ? 'Yes' : observed.reboot_required === false ? 'No' : 'Could not verify'}</p>}
    {job && <div className="wu-job" aria-live="polite"><strong>{LABELS[job.status] || job.status}</strong><p>{job.message}</p>{job.status === 'scheduled' && <p>Starts: {new Date(job.start_at).toLocaleString()} ({timezone})</p>}{['downloading','installing'].includes(job.status) && <><progress max="100" value={job.percent || 0}/><span> {job.percent || 0}%</span></>}{job.revision > (job.synced_revision || 0) && <p>Progress saved locally · website sync pending</p>}{workflow.active && <div className="wu-buttons">{job.status === 'scheduled' && <button type="button" className="fix-button" disabled={working} onClick={changeTime}>Change time</button>}<button type="button" className="fix-button" disabled={working || job.cancel_requested} onClick={cancel}>{job.cancel_requested ? 'Cancellation requested' : job.status === 'installing' ? 'Cancel remaining work / restart' : 'Cancel schedule / operation'}</button></div>}</div>}
    <div className="wu-buttons"><button type="button" className="fix-button wu-open-settings" disabled={working} onClick={settings}>Open Windows Update</button><button type="button" className="fix-button" disabled={disabled || working || workflow.running} onClick={onCheck}>Try check again</button>{observed.reboot_required === true && <button type="button" className="fix-button wu-restart-now" disabled={blocked} onClick={() => request({ mode: 'restart', start_at: null, allow_restart: true })}>Restart now</button>}</div>
    <form className="wu-plan" onSubmit={submit}>
      <label>Action<select value={mode} disabled={blocked} onChange={event => setMode(event.target.value)}><option value="update">Download and install updates</option><option value="restart" disabled={observed.reboot_required !== true}>Restart to finish installed updates</option></select></label>
      <label>Start<select value={when} disabled={blocked} onChange={event => setWhen(event.target.value)}><option value="now">Now</option><option value="5">After 5 minutes</option><option value="15">After 15 minutes</option><option value="30">After 30 minutes</option><option value="custom">Choose date and time</option></select></label>
      {when === 'custom' && <label>Date and time ({timezone})<input type="datetime-local" value={date} required disabled={blocked} onChange={event => setDate(event.target.value)}/></label>}
      {mode === 'update' && <label className="wu-checkbox"><input type="checkbox" checked={restart} disabled={blocked} onChange={event => setRestart(event.target.checked)}/> Restart automatically when installation succeeds and Windows requires it</label>}
      <p className="wu-note">This is the start time. Downloads and installation can take longer. New downloads need internet. Scheduled work needs this Windows user signed in; a missed schedule does not run unexpectedly.</p>
      <button className="fix-button wu-submit" disabled={blocked || (mode === 'restart' && observed.reboot_required !== true)}>{working ? 'Saving…' : replace ? 'Confirm changed schedule' : when === 'now' ? 'Confirm and start' : 'Confirm schedule'}</button>
      {replace && <button type="button" className="fix-button" onClick={() => setReplace(null)}>Keep existing schedule</button>}
    </form>
  </div>;
}
