import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Activity, CheckCircle2, CircleHelp, Download, Link2, LockKeyhole, RefreshCw, ShieldCheck, Unplug } from 'lucide-react';

function App() {
  const [platform, setPlatform] = useState('Windows');
  const [build, setBuild] = useState('');
  const [server, setServer] = useState('');
  const [code, setCode] = useState('');
  const [paired, setPaired] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('Open your device page on the website and enter its one-time pairing code. On Windows, run this app as administrator first.');
  const [events, setEvents] = useState([]);

  useEffect(() => {
    const unlisten = window.companion.onUpdate(message => {
      if (message.type === 'status') { setStatus(message.message); if (message.paired != null) setPaired(message.paired); }
      if (message.type === 'event') setEvents(old => [message.message, ...old].slice(0, 8));
    });
    window.companion.getInfo().then(info => { setPlatform(info.platform); setBuild(info.build || ''); return window.companion.getStatus(); }).then(result => {
      setPaired(result.paired); if (result.paired) { setServer(result.server); setStatus(`Connected to ${new URL(result.server).host}. Waiting for a check request from the website.`); }
    }).catch(error => setStatus(error.message));
    return unlisten;
  }, []);

  async function pair(event) {
    event.preventDefault(); setBusy(true);
    try { const result = await window.companion.pair({ code }); setServer(result.server); setCode(''); setPaired(true); setStatus(`Paired with ${new URL(result.server).host}. Ready for checks from the website.`); }
    catch (error) { setStatus(error.message); }
    finally { setBusy(false); }
  }
  async function unpair() {
    if (!window.confirm('Unpair this device? It will need a new code before sending results.')) return;
    setBusy(true); try { await window.companion.unpair(); setPaired(false); setStatus('Unpaired. Create a new code on the website to reconnect.'); }
    catch (error) { setStatus(error.message); } finally { setBusy(false); }
  }

  return <main className="shell">
    <header className="brand"><span className="mark"><ShieldCheck size={26}/></span><span><strong>TinyMagiq</strong><small>SECURITY CHECK</small></span><span className="platform">{platform} desktop<small>{build}</small></span></header>
    <section className="intro"><span className="eyebrow">DEVICE COMPANION</span><h1>Clear checks.<br/>On this device.</h1><p>Read-only security checks, started by you and reported to your TinyMagiq workspace.</p></section>
    <section className="card">
      {paired ? <>
        <div className="connection"><span className="dot"/><strong>Paired and ready</strong></div>
        <p className="status">{status}</p>
        <div className="activity"><Activity size={18}/><span>The website sends a check request. This app runs only approved checks while it is open.</span></div>
        {events.length > 0 && <div className="events" aria-live="polite">{events.map((item, index) => <div className="event" key={index}><CheckCircle2 size={15}/>{item}</div>)}</div>}
        <button className="secondary" disabled={busy} onClick={unpair}><Unplug size={17}/>Unpair this device</button>
      </> : <>
        <div className="connection"><Link2 size={18}/><strong>Pair this device</strong></div>
        <form onSubmit={pair}>
          <label>6-character one-time pairing code<input value={code} onChange={event => setCode(event.target.value.replace(/[^a-z0-9]/gi, '').toUpperCase().slice(0, 6))} maxLength={6} autoCapitalize="characters" spellCheck="false" placeholder="A7K2P9" required /></label>
          <button className="primary" disabled={busy}>{busy ? <RefreshCw className="spin" size={17}/> : <LockKeyhole size={17}/>}Pair this device</button>
        </form>
        <p className="status" aria-live="polite">{status}</p>
        {platform === 'Windows' && <p className="status">For checks that need elevated Windows permissions, close this app and relaunch it with <strong>Run as administrator</strong>. Use the same Windows account as the employee.</p>}
      </>}
    </section>
    <section className="privacy"><ShieldCheck size={19}/><p><strong>Only the checks shown on your device page.</strong><br/>No files, passwords, messages, or background monitoring. Permission errors are reported as incomplete.</p></section>
    <footer>Device-reported results are evidence, not proof that a device has no vulnerabilities.</footer>
  </main>;
}

createRoot(document.getElementById('root')).render(<App/>);
