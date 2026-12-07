import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { CheckCircle2, CircleHelp, HardDrive, Link2, LockKeyhole, RefreshCw, ShieldCheck, Unplug, X } from 'lucide-react';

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
  const [dismissedNotice, setDismissedNotice] = useState(false);
  const [guidance, setGuidance] = useState(null);

  useEffect(() => {
    let mounted = true;
    const unlisten = window.companion.onUpdate(message => {
      if (message.type === 'state') setState(message.state);
      if (message.type === 'status') { setRemoteStatus(message.message); setDismissedNotice(false); }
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
    catch (problem) { setError(problem.message); setDismissedNotice(false); }
    finally { setBusy(false); }
  }
  async function unpair() {
    if (!window.confirm('Unpair this device? Saved results stay on this computer and can upload only after pairing this same device again.')) return;
    setBusy(true); setError('');
    try { await window.companion.unpair(); setState(await window.companion.getStatus()); }
    catch (problem) { setError(problem.message); setDismissedNotice(false); }
    finally { setBusy(false); }
  }
  async function check() {
    setBusy(true); setError(''); setActionMessage('');
    try { await window.companion.checkDevice(); }
    catch (problem) { setError(problem.message); setDismissedNotice(false); }
    finally { setBusy(false); }
  }
  async function fix(checkId) {
    if (GUIDED_FIXES.has(checkId)) { setGuidance({ checkId, opened: false }); return; }
    setBusy(true); setError(''); setActionMessage('');
    try {
      const result = await window.companion.fixSetting(checkId);
      if (!result.cancelled) setActionMessage(result.message);
    } catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }
  async function openGuidanceSettings() {
    if (!guidance) return;
    setBusy(true); setError('');
    try { const result = await window.companion.openSetting(guidance.checkId); setActionMessage(result.message || 'Settings opened.'); setGuidance(current => current ? { ...current, opened: true } : current); }
    catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  }

  const latest = state.latest;
  const results = state.busy ? state.progress?.results || [] : latest?.results || [];
  const locked = busy || state.busy || state.remoteBusy || state.syncing || Boolean(state.fixing);
  const upload = state.syncing ? 'Uploading saved results…' : latest?.status === 'synced' ? 'Synced ✓ — website confirmed receipt' : latest?.status === 'blocked' ? 'Upload needs attention — results remain saved' : latest?.status === 'pending' ? 'Pending upload — retries automatically while this app is open' : latest?.status === 'interrupted' ? 'Previous check was interrupted. Run a new check.' : 'No completed results yet';

  return <main className="shell">
    <header className="brand"><img className="brand-logo" src="tinymagiq_logo.png" alt="TinyMagiq"/><span><strong>TinyMagiq</strong><small>SECURITY CHECK</small></span><span className="platform">{info.platform} desktop<small>{info.build}</small></span></header>
    <section className="intro"><span className="eyebrow">DEVICE COMPANION</span><h1>Your device,<br/>checked.</h1><p>Check security settings, save results on this computer, and upload automatically when connected.</p></section>
    {(error || state.problem) && !dismissedNotice && <p className="error" role="alert"><span>{error || state.problem}</span><button className="notice-dismiss" aria-label="Dismiss message" onClick={() => setDismissedNotice(true)}><X size={15}/></button></p>}
    {actionMessage && !dismissedNotice && <p className="action-message" role="status"><span>{actionMessage}</span><button className="notice-dismiss" aria-label="Dismiss message" onClick={() => setDismissedNotice(true)}><X size={15}/></button></p>}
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
      <div className="check-action"><button className="primary" disabled={locked || !state.paired || !state.policyReady} onClick={check}>{state.busy ? <RefreshCw className="spin" size={18}/> : <ShieldCheck size={18}/>} {state.busy ? `Checking ${(state.progress?.completed || 0) + 1} of ${state.checks.length}…` : latest ? 'Check device again' : 'Check device'}</button></div>
      {!state.policyReady && <p className="status">Connect once to download the company policy before running offline checks.</p>}
      {latest && latest.status !== 'synced' && <p className="status">Local evaluation uses cached company rules{latest.rule_version ? ` v${latest.rule_version}` : ''}. Website validation is pending.</p>}
      {state.paired && <button className="secondary" disabled={locked} onClick={unpair}><Unplug size={16}/>Unpair this device</button>}
    </section>}
    <section className="privacy"><ShieldCheck size={19}/><p><strong>Security settings and check results only.</strong><br/>Personal files, passwords and messages are not collected. Permission failures remain incomplete. Some checks, such as Windows Update, may need internet access.</p></section>
    {info.platform === 'Windows' && <p className="status">For checks that need higher permissions, reopen this app using <strong>Run as administrator</strong> under the same employee Windows account.</p>}
    <footer>Uploads run while this app is open and resume automatically after reopening.<br/>Check results are device-reported evidence, not proof that a device has no vulnerabilities.</footer>
    {guidance && <div className="dialog-backdrop" role="presentation" onClick={event => { if (event.target === event.currentTarget) setGuidance(null); }}><section className="fix-dialog guidance-dialog" role="dialog" aria-modal="true" aria-labelledby="guidance-title"><h2 id="guidance-title">Fix {TITLES[guidance.checkId]}</h2>{guidance.checkId === 'updates' ? <><p>TinyMagiq will only guide you. It will not install updates or restart the computer.</p><ol><li>Open Windows Update.</li><li>Click <strong>Check for updates</strong>.</li><li>Install updates if available.</li><li>Restart if Windows requests it.</li><li>Return and click Check this device manually.</li></ol></> : <><p>TinyMagiq will only guide you. It will not change this setting automatically.</p><ol><li>{guidance.checkId === 'bitlocker' ? 'Open Device Encryption or BitLocker.' : guidance.checkId === 'screen_lock' ? 'Open Lock screen settings.' : guidance.checkId === 'firewall' ? 'Open Windows Firewall settings.' : 'Open Windows Security.'}</li><li>{guidance.checkId === 'bitlocker' ? 'Turn on or resume protection and save the recovery key safely.' : guidance.checkId === 'screen_lock' ? 'Select a screen saver, enable sign-in on resume, and set the timeout.' : guidance.checkId === 'firewall' ? 'Review and enable the required firewall profiles.' : 'Review antivirus and real-time protection.'}</li><li>Return and click Check this device manually.</li></ol>{guidance.checkId === 'bitlocker' && <p className="status">Recovery keys are never collected.</p>}</>}<div className="dialog-actions"><button className="primary" onClick={openGuidanceSettings} disabled={busy}>{guidance.opened ? 'Settings opened' : 'Open Settings'}</button></div></section></div>}
  </main>;
}
createRoot(document.getElementById('root')).render(<App/>);
