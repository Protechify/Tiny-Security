import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { CheckCircle2, CircleHelp, HardDrive, Link2, LockKeyhole, RefreshCw, ShieldCheck, Unplug } from 'lucide-react';

const TITLES = { defender: 'Antivirus protection', updates: 'Windows updates', firewall: 'Firewall', bitlocker: 'Drive encryption', screen_lock: 'Screen lock', os_version: 'macOS version', filevault: 'FileVault', mac_firewall: 'macOS firewall' };
const time = value => value ? new Date(value).toLocaleString() : 'Not checked yet';
const displayOutcome = value => value === 'Verification incomplete' ? 'Could not check' : value === 'Not applicable' ? 'Informational' : value;
const GUIDED_FIXES = new Set(['updates', 'bitlocker']);

function App() {
  const [info, setInfo] = useState({ platform: 'Windows', build: '' });
  const [state, setState] = useState({ paired: false, checks: [], connection: 'Connecting', latest: null });
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [actionMessage, setActionMessage] = useState('');
  const [remoteStatus, setRemoteStatus] = useState('');
  const [fixDialog, setFixDialog] = useState(false);
  const [selectedFixes, setSelectedFixes] = useState([]);
  const [guidance, setGuidance] = useState(null);

  useEffect(() => {
    let mounted = true;
    const unlisten = window.companion.onUpdate(message => {
      if (message.type === 'state') setState(message.state);
      if (message.type === 'status') setRemoteStatus(message.message);
    });
    Promise.all([window.companion.getInfo(), window.companion.getStatus()]).then(([details, status]) => {
      if (mounted) { setInfo(details); setState(status); }
    }).catch(problem => { if (mounted) setError(problem.message); });
    const online = () => window.companion.networkOnline().catch(() => {});
    window.addEventListener('online', online);
    return () => { mounted = false; unlisten(); window.removeEventListener('online', online); };
  }, []);

  async function pair(event) {
    event.preventDefault(); setBusy(true); setError('');
    try { await window.companion.pair({ code }); setCode(''); setState(await window.companion.getStatus()); }
    catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }
  async function unpair() {
    if (!window.confirm('Unpair this device? Saved results stay on this computer and can upload only after pairing this same device again.')) return;
    setBusy(true); setError('');
    try { await window.companion.unpair(); setState(await window.companion.getStatus()); }
    catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }
  async function check() {
    setBusy(true); setError(''); setActionMessage('');
    try { await window.companion.checkDevice(); }
    catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }
  async function fix(checkId) {
    if (GUIDED_FIXES.has(checkId)) { setGuidance({ checkId, remaining: [], opened: false }); return; }
    setBusy(true); setError(''); setActionMessage('');
    try {
      const result = await window.companion.fixSetting(checkId);
      if (!result.cancelled) setActionMessage(result.message);
    } catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }
  function openFixDialog() {
    const candidates = results.filter(item => ['Needs attention', 'Could not check', 'Verification incomplete'].includes(item.outcome) && info.fixIds?.includes(item.check_id)).map(item => item.check_id);
    setSelectedFixes(candidates); setFixDialog(true);
  }
  async function runFixQueue(queue) {
    const [checkId, ...remaining] = queue;
    if (!checkId) return;
    if (GUIDED_FIXES.has(checkId)) { setGuidance({ checkId, remaining, opened: false }); return; }
    await fix(checkId);
    await runFixQueue(remaining);
  }
  async function fixSelected() { const selected = [...selectedFixes]; setFixDialog(false); await runFixQueue(selected); }
  async function openGuidanceSettings() {
    if (!guidance) return;
    setBusy(true); setError('');
    try { const result = await window.companion.openSetting(guidance.checkId); setActionMessage(result.message || 'Settings opened.'); setGuidance(current => current ? { ...current, opened: true } : current); }
    catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }
  async function completeGuidance() {
    const remaining = guidance?.remaining || [];
    setGuidance(null);
    await check();
    await runFixQueue(remaining);
  }

  const latest = state.latest;
  const results = state.busy ? state.progress?.results || [] : latest?.results || [];
  const locked = busy || state.busy || state.remoteBusy || state.syncing || Boolean(state.fixing);
  const upload = state.syncing ? 'Uploading saved results…' : latest?.status === 'synced' ? 'Synced ✓ — website confirmed receipt' : latest?.status === 'blocked' ? 'Upload needs attention — results remain saved' : latest?.status === 'pending' ? 'Pending upload — retries automatically while this app is open' : latest?.status === 'interrupted' ? 'Previous check was interrupted. Run a new check.' : 'No completed results yet';

  return <main className="shell">
    <header className="brand"><img className="brand-logo" src="tinymagiq_logo.png" alt="TinyMagiq"/><span><strong>TinyMagiq</strong><small>SECURITY CHECK</small></span><span className="platform">{info.platform} desktop<small>{info.build}</small></span></header>
    <section className="intro"><span className="eyebrow">DEVICE COMPANION</span><h1>Your device,<br/>checked.</h1><p>Check security settings, save results on this computer, and upload automatically when connected.</p></section>
    {(error || state.problem) && <p className="error" role="alert">{error || state.problem}</p>}
    {actionMessage && <p className="action-message" role="status">{actionMessage}</p>}
    {!state.paired && <section className="card">
      <div className="connection"><Link2 size={18}/><strong>Pair this device</strong></div>
      <p className="status">Open your device on the website and create a one-time pairing code. Pairing needs a connection.</p>
      <form onSubmit={pair}><label>6-character pairing code<input value={code} onChange={event => setCode(event.target.value.replace(/[^a-z0-9]/gi, '').toUpperCase().slice(0, 6))} maxLength={6} autoCapitalize="characters" spellCheck="false" placeholder="A7K2P9" required/></label><button className="primary" disabled={busy}>{busy ? <RefreshCw className="spin" size={17}/> : <LockKeyhole size={17}/>}Pair this device</button></form>
    </section>}
    {(state.paired || latest) && <section className="card device-card">
      <div className="device-heading"><div><strong>{state.name}</strong><p className="status">Website: {state.connection}</p></div><span className={`connection-label ${state.connection === 'Connected' ? 'connected' : ''}`}>{state.paired ? 'Paired' : 'Pair again'}</span></div>
      <div className="check-list" aria-live="polite">{state.checks.map(check => {
        const result = results.find(item => item.check_id === check.id);
        const checking = state.busy && state.progress?.id === check.id;
        const outcome = checking ? 'Checking…' : result ? displayOutcome(result.outcome) : state.busy ? 'Waiting' : 'Ready';
        const canFix = info.fixIds?.includes(check.id) && ['Needs attention', 'Could not check', 'Verification incomplete'].includes(outcome);
        return <article className="check-row" key={check.id}><div className="check-top"><strong>{check.title || TITLES[check.id]}</strong><span className={`result-label ${outcome === 'Passed' ? 'passed' : outcome === 'Needs attention' ? 'attention' : ''}`}>{checking ? <RefreshCw className="spin" size={14}/> : outcome === 'Passed' ? <CheckCircle2 size={14}/> : <CircleHelp size={14}/>} {outcome}</span></div>{result && <p>{result.explanation}</p>}{!result && <p>{check.requirement?.required ? 'Required by company policy' : check.requirement ? 'Included in company policy' : 'Informational check'}</p>}{canFix && <button className="fix-button" data-check-id={check.id} disabled={locked || !state.paired || !state.policyReady} onClick={() => fix(check.id)}>{state.fixing === check.id ? 'Fixing…' : 'Fix this setting'}</button>}</article>;
      })}</div>
      {state.remoteBusy && <p className="status" role="status">{remoteStatus || 'Communicating with the website…'}</p>}
      <div className="local-summary" aria-live="polite"><HardDrive size={19}/><div><strong>{latest ? latest.status === 'collecting' ? 'Saving check progress on this computer' : 'Results saved on this computer' : 'Results will be saved on this computer first'}</strong><p>Last checked: {time(latest?.collected_at)}</p><p>{upload}</p>{latest?.received_at && <p>Uploaded: {time(latest.received_at)}</p>}{state.pending > 0 && <p>{state.pending} saved report(s) waiting for upload.</p>}{latest?.status === 'blocked' && <p>{latest.error}</p>}</div></div>
      <div className="check-action"><button className="primary" disabled={locked || !state.paired || !state.policyReady} onClick={check}>{state.busy ? <RefreshCw className="spin" size={18}/> : <ShieldCheck size={18}/>} {state.busy ? `Checking ${(state.progress?.completed || 0) + 1} of ${state.checks.length}…` : latest ? 'Check device again' : 'Check device'}</button>{latest && results.some(item => ['Needs attention', 'Could not check', 'Verification incomplete'].includes(item.outcome) && info.fixIds?.includes(item.check_id)) && <button className="fix-all-button" disabled={locked || !state.paired || !state.policyReady} onClick={openFixDialog}>Fix all settings</button>}</div>
      {!state.policyReady && <p className="status">Connect once to download the company policy before running offline checks.</p>}
      {latest && latest.status !== 'synced' && <p className="status">Local evaluation uses cached company rules{latest.rule_version ? ` v${latest.rule_version}` : ''}. Website validation is pending.</p>}
      {state.paired && <button className="secondary" disabled={locked} onClick={unpair}><Unplug size={16}/>Unpair this device</button>}
    </section>}
    <section className="privacy"><ShieldCheck size={19}/><p><strong>Security settings and check results only.</strong><br/>Personal files, passwords and messages are not collected. Permission failures remain incomplete. Some checks, such as Windows Update, may need internet access.</p></section>
    {info.platform === 'Windows' && <p className="status">For checks that need higher permissions, reopen this app using <strong>Run as administrator</strong> under the same employee Windows account.</p>}
    <footer>Uploads run while this app is open and resume automatically after reopening.<br/>Check results are device-reported evidence, not proof that a device has no vulnerabilities.</footer>
    {fixDialog && <div className="dialog-backdrop" role="presentation"><section className="fix-dialog" role="dialog" aria-modal="true" aria-labelledby="fix-dialog-title"><h2 id="fix-dialog-title">Select settings to review</h2><p>Select the settings you want help with. Shell fixes ask for administrator confirmation; manual settings open Windows Settings.</p><div className="fix-options">{results.filter(item => ['Needs attention', 'Could not check', 'Verification incomplete'].includes(item.outcome) && info.fixIds?.includes(item.check_id)).map(item => <label key={item.check_id}><input type="checkbox" checked={selectedFixes.includes(item.check_id)} onChange={event => setSelectedFixes(current => event.target.checked ? [...new Set([...current, item.check_id])] : current.filter(id => id !== item.check_id))}/><span><strong>{TITLES[item.check_id] || item.check_id}</strong><small>{GUIDED_FIXES.has(item.check_id) ? 'Manual action - opens Windows Settings' : 'Shell fix - administrator confirmation'}</small></span></label>)}</div><div className="dialog-actions"><button className="secondary" onClick={() => setFixDialog(false)}>Cancel</button><button className="primary" disabled={!selectedFixes.length} onClick={fixSelected}>Continue</button></div></section></div>}
    {guidance && <div className="dialog-backdrop" role="presentation"><section className="fix-dialog guidance-dialog" role="dialog" aria-modal="true" aria-labelledby="guidance-title"><h2 id="guidance-title">Review {TITLES[guidance.checkId]}</h2>{guidance.checkId === 'updates' ? <><p>TinyMagiq will only open Windows Settings. It will not install updates or restart the computer.</p><ol><li>Open Windows Update.</li><li>Click <strong>Check for updates</strong>.</li><li>Install updates if available.</li><li>Restart if Windows requests it.</li><li>Return to TinyMagiq.</li></ol></> : guidance.checkId === 'bitlocker' ? <><p>TinyMagiq will only open the encryption page. It will not change encryption automatically.</p><ol><li>Open Device Encryption or BitLocker.</li><li>Select <strong>Turn on</strong> or <strong>Resume protection</strong>.</li><li>Save the recovery key safely.</li><li>Wait until encryption finishes.</li><li>Return to TinyMagiq.</li></ol><p className="status">Recovery keys are never collected.</p></> : guidance.checkId === 'screen_lock' ? <><p>TinyMagiq will only open Lock screen settings. It will not change the setting automatically.</p><ol><li>Select a screen saver.</li><li>Enable sign-in on resume.</li><li>Set the timeout to 10 minutes or less.</li><li>Return to TinyMagiq.</li></ol></> : guidance.checkId === 'firewall' ? <><p>TinyMagiq will only open Windows Firewall settings.</p><ol><li>Open Domain, Private, and Public firewall profiles.</li><li>Enable the profiles required by your company.</li><li>Return to TinyMagiq.</li></ol></> : <><p>TinyMagiq will only open Windows Security.</p><ol><li>Review antivirus and real-time protection.</li><li>Apply any approved Windows Security change.</li><li>Return to TinyMagiq.</li></ol></>}<div className="dialog-actions"><button className="secondary" onClick={() => { const remaining = guidance.remaining || []; setGuidance(null); void runFixQueue(remaining); }}>Skip</button><button className="secondary" onClick={openGuidanceSettings} disabled={busy}>{guidance.opened ? 'Settings opened' : 'Open Settings'}</button><button className="primary" onClick={completeGuidance} disabled={!guidance.opened || busy}>Completed - check again</button></div></section></div>}
  </main>;
}
createRoot(document.getElementById('root')).render(<App/>);
