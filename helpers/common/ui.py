"""Desktop helper. Credentials stay in the operating system's credential store."""
import json
import queue
import sys
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from pathlib import Path
import keyring
from .client import request, server_url

VERSION = '0.1.0'
SERVICE = 'TinyMagiq.SecurityCheck'
TITLES = {'defender': 'Antivirus protection', 'firewall': 'Windows firewall', 'bitlocker': 'Drive encryption', 'os_version': 'macOS version', 'filevault': 'FileVault', 'mac_firewall': 'macOS firewall'}
WINDOWS_PROTOCOL = 'tinymagiq-security-check'


def register_windows_protocol():
    if sys.platform != 'win32':
        raise RuntimeError('Website launch registration is available only on Windows.')
    import winreg
    executable = Path(sys.executable).resolve()
    if getattr(sys, 'frozen', False):
        command = f'"{executable}" --open-from-website "%1"'
    else:
        script = Path(sys.argv[0]).resolve()
        pythonw = executable.with_name('pythonw.exe')
        runner = pythonw if pythonw.is_file() else executable
        command = f'"{runner}" "{script}" --open-from-website "%1"'
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf'Software\Classes\{WINDOWS_PROTOCOL}') as key:
        winreg.SetValueEx(key, None, 0, winreg.REG_SZ, 'URL:TinyMagiq Security Check')
        winreg.SetValueEx(key, 'URL Protocol', 0, winreg.REG_SZ, '')
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf'Software\Classes\{WINDOWS_PROTOCOL}\shell\open\command') as key:
        winreg.SetValueEx(key, None, 0, winreg.REG_SZ, command)


class Helper:
    def __init__(self, platform, collect, allowlist):
        self.platform, self.collect, self.allowlist = platform, collect, set(allowlist)
        launch_from_website = platform == 'windows' and '--open-from-website' in sys.argv[1:]
        self.commands, self.events = queue.Queue(), queue.Queue()
        self.stop = threading.Event()
        self.root = tk.Tk()
        self.root.title('TinyMagiq Security Check - ' + platform)
        self.root.geometry('580x650')
        self.root.minsize(460, 520)
        frame = ttk.Frame(self.root, padding=24)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text='TinyMagiq Security Check', font=('Segoe UI', 18, 'bold')).pack(anchor='w')
        ttk.Label(frame, text='Read-only checks. Keep this helper open.', wraplength=470).pack(anchor='w', pady=(8, 18))
        ttk.Label(frame, text='Server address').pack(anchor='w')
        self.server = ttk.Entry(frame)
        self.server.insert(0, 'http://localhost:5173')
        self.server.pack(fill='x', pady=(5, 14))
        ttk.Label(frame, text='Single-use pairing code from the website').pack(anchor='w')
        self.code = ttk.Entry(frame)
        self.code.pack(fill='x', pady=(5, 14))
        if platform == 'windows':
            ttk.Button(frame, text='Enable Open helper link on this Windows account', command=self.enable_website_launch).pack(fill='x', pady=(0, 8))
        self.pair_button = ttk.Button(frame, text='Pair this device', command=lambda: self.enqueue('pair'))
        self.pair_button.pack(fill='x')
        default_status = 'Opened from the website. Enter the current code shown on the device page.' if launch_from_website else 'Not paired. Create a code on your device page.'
        self.status = tk.StringVar(value=default_status)
        ttk.Label(frame, textvariable=self.status, wraplength=470).pack(anchor='w', pady=18)
        self.check_button = ttk.Button(frame, text='Check and submit', command=lambda: self.enqueue('check'), state='disabled')
        self.check_button.pack(fill='x')
        self.output = tk.Text(frame, height=13, wrap='word', state='disabled', font=('Segoe UI', 10))
        self.output.pack(fill='both', expand=True, pady=18)
        self.unpair_button = ttk.Button(frame, text='Sign out and unpair', command=lambda: self.enqueue('unpair'), state='disabled')
        self.unpair_button.pack(fill='x')
        self.root.protocol('WM_DELETE_WINDOW', self.close)
        self.root.after(200, self.pump)
        threading.Thread(target=self.worker, daemon=True).start()

    def enable_website_launch(self):
        try:
            register_windows_protocol()
            messagebox.showinfo('Website link enabled', 'The Open helper link is now registered for this Windows account. Your browser may ask you to confirm before opening the helper.')
        except (OSError, RuntimeError) as exc:
            messagebox.showerror('Could not enable website link', str(exc))

    def enqueue(self, action):
        self.commands.put((action, self.server.get(), self.code.get()))

    def event(self, message, paired=None, line=None):
        self.events.put((message, paired, line))

    def pump(self):
        while not self.events.empty():
            message, paired, line = self.events.get_nowait()
            self.status.set(message)
            if paired is not None:
                self.check_button.configure(state='normal' if paired else 'disabled')
                self.unpair_button.configure(state='normal' if paired else 'disabled')
                self.pair_button.configure(state='disabled' if paired else 'normal')
                self.server.configure(state='disabled' if paired else 'normal')
                self.code.configure(state='disabled' if paired else 'normal')
            if line:
                self.output.configure(state='normal')
                self.output.insert('end', line + '\n\n')
                self.output.see('end')
                self.output.configure(state='disabled')
        if not self.stop.is_set():
            self.root.after(200, self.pump)

    def worker(self):
        config = None
        try:
            # Do not silently fall back to a plaintext file or a third-party keyring backend.
            backend = type(keyring.get_keyring()).__module__
            expected = 'keyring.backends.Windows' if self.platform == 'windows' else 'keyring.backends.macOS'
            if backend != expected:
                raise RuntimeError('The native credential store is unavailable. Install/configure the supported OS keyring backend.')
            raw = keyring.get_password(SERVICE, self.platform)
            config = json.loads(raw) if raw else None
            if config:
                server_url(config['server'])
                self.event('Paired. Connecting to the server...', True)
        except Exception:
            self.event('The native credential store could not be opened. Pairing requires Windows Credential Manager or macOS Keychain.', False)
            return
        while not self.stop.is_set():
            try:
                try:
                    action, server, code = self.commands.get(timeout=5 if config else 1)
                except queue.Empty:
                    action = 'poll'
                if action == 'pair':
                    origin = server_url(server)
                    response = request(origin, '/helpers/pair', data={'code': code.strip(), 'platform': self.platform})
                    config = {'server': origin, 'credential': response['credential']}
                    try:
                        keyring.set_password(SERVICE, self.platform, json.dumps(config))
                    except Exception:
                        request(origin, '/helpers/unpair', config['credential'], {})
                        config = None
                        raise RuntimeError('Could not save the device credential securely. Pairing was revoked.')
                    self.event('Paired. Ready for checks from the website.', True)
                if not config:
                    continue
                if action == 'unpair':
                    request(config['server'], '/helpers/unpair', config['credential'], {})
                    keyring.delete_password(SERVICE, self.platform)
                    config = None
                    self.event('Unpaired. The server credential has been revoked.', False)
                    continue
                if action == 'check':
                    request(config['server'], '/helpers/jobs', config['credential'], {})
                response = request(config['server'], '/helpers/jobs/next', config['credential'])
                job = response.get('job')
                if not job:
                    self.event('Connected. Waiting for a check request.', True)
                    continue
                checks = job.get('check_ids', [])
                if set(checks) - self.allowlist or not checks or len(checks) != len(set(checks)):
                    self.event('Rejected an unsupported check request. No commands were run.', True)
                    continue
                collected_at = datetime.now(timezone.utc).isoformat()
                results = []
                for check in checks:
                    self.event('Checking ' + TITLES[check] + '...', True)
                    request(config['server'], f"/helpers/jobs/{job['id']}/progress", config['credential'], {'check_id': check})
                    result = self.collect(check)
                    results.append(result)
                    if result['error_code']:
                        message = 'Could not check (' + result['error_code'] + '). Ask IT for help; this helper does not elevate permissions.'
                    else:
                        message = json.dumps(result['observed'], indent=2)
                    self.event('Collected ' + TITLES[check], True, TITLES[check] + '\n' + message)
                request(config['server'], f"/helpers/jobs/{job['id']}/results", config['credential'], {'collected_at': collected_at, 'helper_version': VERSION, 'results': results})
                self.event('Results submitted. View the company evaluation on the website.', True)
            except HTTPError as exc:
                if exc.code == 401 and config:
                    try:
                        keyring.delete_password(SERVICE, self.platform)
                    except Exception:
                        pass
                    config = None
                    self.event('Helper access was revoked. Pair this device again.', False)
                else:
                    try:
                        payload = json.loads(exc.read(8192).decode('utf-8'))
                        detail = payload.get('detail') if isinstance(payload, dict) else None
                    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                        detail = None
                    message = detail if isinstance(detail, str) and detail else f'The server could not accept this request (HTTP {exc.code}).'
                    self.event(message + ' Check the website or try again.', bool(config))
            except (URLError, OSError):
                self.event('Server offline or unreachable. Check the server address and network. No successful check is claimed.', bool(config))
            except Exception as exc:
                self.event('Could not complete the request. Check the address, pairing code, and native credential store.', bool(config))

    def close(self):
        self.stop.set()
        self.root.destroy()

    def run(self):
        self.root.mainloop()

