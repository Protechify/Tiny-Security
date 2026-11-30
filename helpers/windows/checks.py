"""Fixed read-only checks. Never interpolate server or employee input into commands."""
import json
import os
import subprocess

COMMANDS = {
    'defender': 'Get-MpComputerStatus | Select-Object AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge,QuickScanEndTime,FullScanAge,FullScanEndTime | ConvertTo-Json -Compress',
    'firewall': 'Get-NetFirewallProfile | Select-Object Name,@{Name="Enabled";Expression={[bool]$_.Enabled}} | ConvertTo-Json -Compress',
    'bitlocker': 'Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object @{Name="VolumeStatus";Expression={$_.VolumeStatus.ToString()}},@{Name="ProtectionStatus";Expression={$_.ProtectionStatus.ToString()}},EncryptionPercentage | ConvertTo-Json -Compress',
}


def parse(check_id, text):
    data = json.loads(text.lstrip('\ufeff').strip())
    if check_id == 'defender':
        if not isinstance(data, dict):
            raise ValueError('Expected an object')
        observed = {'antivirus_enabled': data.get('AntivirusEnabled'), 'service_enabled': data.get('AMServiceEnabled'),
                    'real_time_protection': data.get('RealTimeProtectionEnabled'), 'signature_age_days': data.get('AntivirusSignatureAge'),
                    'signature_last_updated': data.get('AntivirusSignatureLastUpdated'),
                    'quick_scan_age_days': data.get('QuickScanAge'), 'quick_scan_end_time': data.get('QuickScanEndTime'),
                    'full_scan_age_days': data.get('FullScanAge'), 'full_scan_end_time': data.get('FullScanEndTime')}
        if any(type(observed[k]) is not bool for k in ('antivirus_enabled', 'service_enabled', 'real_time_protection')):
            raise ValueError('Missing Defender status')
        if type(observed['signature_age_days']) not in (int, float) or observed['signature_age_days'] < 0:
            raise ValueError('Missing signature age')
        for key in ('quick_scan_age_days', 'full_scan_age_days'):
            if observed[key] is not None and (type(observed[key]) not in (int, float) or observed[key] < 0 or observed[key] > 100000):
                observed[key] = None
        return observed
    if check_id == 'firewall':
        rows = data if isinstance(data, list) else [data]
        if any(not isinstance(v, dict) or type(v.get('Enabled')) is not bool for v in rows):
            raise ValueError('Invalid profile')
        profiles = {v['Name']: v['Enabled'] for v in rows if v.get('Name') in ('Domain', 'Private', 'Public')}
        if set(profiles) != {'Domain', 'Private', 'Public'}:
            raise ValueError('Missing firewall profiles')
        return {'profiles': profiles}
    if check_id == 'bitlocker':
        if not isinstance(data, dict) or not isinstance(data.get('VolumeStatus'), str) or not isinstance(data.get('ProtectionStatus'), str):
            raise ValueError('Missing BitLocker status')
        return {'volume_status': data['VolumeStatus'], 'protection_status': data['ProtectionStatus'], 'encryption_percentage': data.get('EncryptionPercentage')}
    raise ValueError('Check is not allowlisted')


def collect(check_id, runner=subprocess.run):
    if check_id not in COMMANDS:
        return {'check_id': check_id, 'observed': {}, 'error_code': 'unsupported'}
    powershell = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    command = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + COMMANDS[check_id]
    try:
        completed = runner([powershell, '-NoProfile', '-NonInteractive', '-Command', command], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=45, shell=False,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if completed.returncode:
            error = completed.stderr.lower()
            code = 'permission_denied' if any(t in error for t in ('access is denied', 'access denied', 'unauthorized', 'administrator', 'elevated')) else 'unsupported_or_failed'
            return {'check_id': check_id, 'observed': {}, 'error_code': code}
        return {'check_id': check_id, 'observed': parse(check_id, completed.stdout), 'error_code': ''}
    except subprocess.TimeoutExpired:
        return {'check_id': check_id, 'observed': {}, 'error_code': 'timeout'}
    except (OSError, ValueError, TypeError, KeyError):
        return {'check_id': check_id, 'observed': {}, 'error_code': 'collection_failed'}
