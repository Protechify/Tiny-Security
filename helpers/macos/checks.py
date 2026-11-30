import os
import re
import subprocess

COMMANDS = {
    'os_version': ['/usr/bin/sw_vers', '-productVersion'],
    'filevault': ['/usr/bin/fdesetup', 'status'],
    'mac_firewall': ['/usr/libexec/ApplicationFirewall/socketfilterfw', '--getglobalstate'],
}


def parse(check_id, output):
    text = output.strip()
    if check_id == 'os_version':
        if not text or len(text) > 100 or any(c not in '0123456789.' for c in text):
            raise ValueError('Invalid OS version')
        return {'version': text}
    if check_id == 'filevault':
        if text == 'FileVault is On.':
            return {'enabled': True}
        if text == 'FileVault is Off.':
            return {'enabled': False}
        raise ValueError('FileVault is unavailable or transitioning')
    if check_id == 'mac_firewall':
        state = re.search(r'\bState\s*=\s*([01])\b', text)
        if not state:
            raise ValueError('macOS firewall state could not be read')
        return {'enabled': state.group(1) == '1'}
    raise ValueError('Check is not allowlisted')


def collect(check_id, runner=subprocess.run):
    if check_id not in COMMANDS:
        return {'check_id': check_id, 'observed': {}, 'error_code': 'unsupported'}
    try:
        proc = runner(COMMANDS[check_id], capture_output=True, text=True, timeout=30, shell=False, env={**os.environ, 'LANG': 'C', 'LC_ALL': 'C'})
        if proc.returncode:
            return {'check_id': check_id, 'observed': {}, 'error_code': 'permission_denied' if 'permission' in proc.stderr.lower() else 'unsupported_or_failed'}
        return {'check_id': check_id, 'observed': parse(check_id, proc.stdout), 'error_code': ''}
    except subprocess.TimeoutExpired:
        return {'check_id': check_id, 'observed': {}, 'error_code': 'timeout'}
    except (OSError, ValueError):
        return {'check_id': check_id, 'observed': {}, 'error_code': 'collection_failed'}
