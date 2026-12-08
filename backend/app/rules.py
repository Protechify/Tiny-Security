from datetime import datetime, timedelta, timezone
import re
from sqlalchemy import select
from .models import RuleVersion, CheckDefinition, FirmwareReference, now

PLATFORMS = ['windows', 'macos', 'android', 'ios', 'apple_watch', 'wear_os', 'other_watch', 'airpods']
AUTO_CHECKS = {'windows': ['defender', 'updates', 'firewall', 'bitlocker', 'screen_lock'], 'macos': ['os_version', 'filevault', 'mac_firewall'], 'android': ['screen_lock', 'os_version', 'security_patch'], 'ios': ['os_version']}
PLATFORM_CHECKS = {'windows': ['defender', 'firewall', 'bitlocker', 'screen_lock', 'updates'], 'macos': ['filevault', 'mac_firewall', 'screen_lock', 'updates'], 'android': ['screen_lock', 'os_version', 'security_patch'], 'ios': ['screen_lock', 'updates'], 'apple_watch': ['screen_lock', 'updates'], 'wear_os': ['screen_lock', 'updates'], 'other_watch': ['screen_lock', 'updates'], 'airpods': ['firmware']}
DEFINITIONS = {
    'defender': ('Antivirus protection', 'Open Windows Security > Virus & threat protection. Turn on antivirus and real-time protection, then update security definitions. If your organization uses another antivirus, make sure Windows Security recognizes it.'),
    'firewall': ('Windows firewall', 'Open Windows Security > Firewall & network protection. Select each network profile reported as Off and turn on Microsoft Defender Firewall.'),
    'bitlocker': ('Drive encryption', 'Device encryption is completed manually in Windows. On Windows Home, open Settings > Update & Security > Device encryption. On Pro, Enterprise, or Education, use BitLocker Drive Encryption. Turn on or resume encryption for the system drive, back up the recovery key, and never upload recovery keys. TinyMagiq checks the result but does not change encryption automatically.'),
    'filevault': ('FileVault encryption', 'Open System Settings > Privacy & Security > FileVault. Ask IT if protection is off.'),
    'mac_firewall': ('macOS firewall', 'The helper reads the built-in application firewall state. Ask IT if it is disabled; the helper never changes firewall settings.'),
    'os_version': ('Operating system version', 'Open the About page in device settings. This reports the version; it does not prove the device is fully updated.'),
    'security_patch': ('Reported Android security patch', 'This is the patch date reported by Android. It does not prove that the phone is fully updated. Review Software Update separately.'),
    'screen_lock': ('Screen lock', 'Open Screen Saver Settings. Turn on the screen saver, require sign-in when it resumes, and set the wait time to 10 minutes or less. This checks the current Windows user.'),
    'updates': ('Software update status', 'Open Settings > Windows Update and select Check for updates. Install available updates, restart Windows if prompted, then run the TinyMagiq check again.'),
    'firmware': ('AirPods firmware', '1. Connect your AirPods to an Apple device.\n2. Open Settings > Bluetooth > information beside your AirPods.\n3. Find the exact model number and firmware version.\n4. Enter the firmware and upload a screenshot. Never include serial numbers if unnecessary.'),
}


def starter_rules():
    def rule(condition='confirmed', automatic=False):
        return {'condition': condition, 'freshness_days': 30, 'required': True,
                'accepted_sources': ['automatic'] if automatic else ['confirmation', 'screenshot'],
                'review_required': not automatic}
    return {'label': 'Starter defaults — company review required', 'platforms': {
        'windows': {'defender': {**rule('defender', True), 'max_signature_age_days': 7}, 'updates': rule('updates', True), 'firewall': rule('firewall', True), 'bitlocker': rule('bitlocker', True), 'screen_lock': rule('screen_lock', True)},
        'macos': {'filevault': rule('filevault', True), 'mac_firewall': rule('mac_firewall', True)},
        'android': {'screen_lock': {**rule('confirmed', True)}, 'os_version': rule('os_version', True), 'security_patch': rule('security_patch', True)},
        'ios': {'screen_lock': rule(), 'updates': rule()},
        'apple_watch': {'screen_lock': rule(), 'updates': rule()},
        'wear_os': {'screen_lock': rule(), 'updates': rule()},
        'other_watch': {'screen_lock': rule(), 'updates': rule()},
        'airpods': {'firmware': rule('firmware')},
    }}


def seed_definitions(db):
    for key, (title, instructions) in DEFINITIONS.items():
        if not db.get(CheckDefinition, key):
            db.add(CheckDefinition(id=key, title=title, instructions=instructions))


def current_rules(db, org_id):
    current = db.scalar(select(RuleVersion).where(RuleVersion.org_id == org_id).order_by(RuleVersion.version.desc()).limit(1))
    if not current:
        return None
    # Older organizations were seeded with Android screen-lock + update rules.
    # Migrate that exact legacy shape on the first normal API request. Do not
    # overwrite a manager's later custom Android rule configuration.
    platforms = current.data.get('platforms', {})
    android = platforms.get('android', {})
    android_needs_upgrade = (
        ('updates' in android and 'os_version' not in android and 'security_patch' not in android)
        or android.get('screen_lock', {}).get('condition') != 'confirmed'
    )
    if android_needs_upgrade:
        upgraded = {**current.data, 'platforms': {**platforms, 'android': starter_rules()['platforms']['android']}}
        migrated = RuleVersion(org_id=org_id, version=current.version + 1, data=upgraded)
        db.add(migrated)
        db.commit()
        return migrated
    return current


def attention_message(issues, actions):
    finding = 'What needs attention:\n• ' + '\n• '.join(issues)
    next_step = ' '.join(dict.fromkeys(actions))
    if len(finding) + len('\nWhat to do: ') + len(next_step) > 480:
        next_step = 'Make the changes listed above in Windows Settings, then run this check again.'
    return finding + '\nWhat to do: ' + next_step


def defender_scan_time(value):
    if not value:
        return ''
    try:
        raw = str(value)
        dotnet = re.fullmatch(r'/Date\((-?\d+)(?:[+-]\d+)?\)/', raw.strip())
        if dotnet:
            parsed = datetime.fromtimestamp(int(dotnet.group(1)) / 1000, tz=timezone.utc)
        else:
            parsed = datetime.fromisoformat(raw.replace('Z', '+00:00'))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone(timedelta(hours=5, minutes=30)))
        return parsed.strftime('%d %b %Y, %I:%M %p IST').replace(' 0', ' ')
    except (TypeError, ValueError):
        return str(value)


def defender_scan_summary(observed):
    scans = []
    quick = defender_scan_time(observed.get('quick_scan_end_time'))
    full = defender_scan_time(observed.get('full_scan_end_time'))
    if quick:
        scans.append(f'Last quick scan: {quick}.')
    if full:
        scans.append(f'Last full scan: {full}.')
    return ' '.join(scans)


def evaluate(db, device, check_id, observed, rule, error=''):
    if error:
        if device.platform == 'windows':
            messages = {
                'defender': 'Antivirus settings could not be read.\nWhat to do: Open Windows Security > Virus & threat protection, confirm antivirus is on, then run this check again.',
                'firewall': 'Firewall profiles could not be read.\nWhat to do: Open Windows Security > Firewall & network protection, confirm the profiles are available, then run this check again.',
                'bitlocker': 'Drive encryption could not be read.\nWhat to do: Close TinyMagiq, reopen it with Run as administrator under the employee’s Windows account, then run this check again.',
                'updates': 'Windows Update could not be scanned.\nWhat to do: Open Settings > Windows Update, select Check for updates, then run this check again.',
                'screen_lock': 'Screen-lock settings could not be read for this Windows account.\nWhat to do: Run TinyMagiq under the employee’s Windows account, then run this check again.',
            }
            if check_id in messages:
                return 'Verification incomplete', messages[check_id]
        return 'Verification incomplete', 'This setting could not be checked. Run the check again and review the technical details if it still fails.'
    kind = rule.get('condition', 'confirmed')
    passed = False
    if kind == 'defender':
        if observed.get('antivirus_enabled') is None:
            return 'Verification incomplete', 'Antivirus status could not be confirmed.\nWhat to do: Open Windows Security > Virus & threat protection and confirm your antivirus status, then run this check again.'
        issues = []
        actions = []
        if observed.get('antivirus_enabled') is not True:
            issues.append('Microsoft Defender did not report antivirus protection as On.')
            actions.append('Turn on your organization’s antivirus in Windows Security. If you use another antivirus product, make sure Windows Security recognizes it.')
        if observed.get('service_enabled') is False:
            issues.append('The Microsoft Defender service is Off.')
            actions.append('Turn on the Microsoft Defender Antivirus service in Windows Security.')
        if observed.get('real_time_protection') is False:
            issues.append('Real-time protection is Off.')
            actions.append('Turn on Real-time protection under Windows Security > Virus & threat protection > Manage settings.')
        age = observed.get('signature_age_days')
        if not isinstance(age, (int, float)) or isinstance(age, bool) or age < 0:
            return 'Verification incomplete', 'Could not verify security-definition freshness.'
        max_age = rule.get('max_signature_age_days', 7)
        if age > max_age:
            issues.append(f'Security definitions are {int(age)} days old; the company limit is {max_age} days.')
            actions.append('Update security definitions under Windows Security > Virus & threat protection > Protection updates.')
        if observed.get('service_enabled') is None or observed.get('real_time_protection') is None:
            return 'Verification incomplete', 'Defender service or real-time protection could not be confirmed.\nWhat to do: Open Windows Security > Virus & threat protection, check these settings, then run this check again.'
        scan_summary = defender_scan_summary(observed)
        if issues:
            finding = attention_message(issues, actions)
            return 'Needs attention', finding + (f'\n{scan_summary}' if scan_summary else '')
        base = f'Microsoft Defender is On, real-time protection is On, and security definitions are {int(age)} days old (limit {max_age} days).'
        return 'Passed', base + (f' {scan_summary}' if scan_summary else '')
    elif kind == 'firewall':
        profiles = observed.get('profiles', {})
        if any(name not in profiles for name in ('Domain', 'Private', 'Public')):
            return 'Verification incomplete', 'One or more firewall profiles could not be read.\nWhat to do: Open Windows Security > Firewall & network protection, then run this check again.'
        disabled = [name for name in ('Domain', 'Private', 'Public') if profiles.get(name) is False]
        if disabled:
            names = ', '.join(disabled)
            return 'Needs attention', f'What needs attention:\n• Firewall is Off for: {names}.\nWhat to do: Turn on Microsoft Defender Firewall for the {" and ".join(disabled)} network profile(s) in Windows Security > Firewall & network protection.'
        return 'Passed', 'Windows firewall is On for Domain, Private, and Public network profiles.'
    elif kind == 'bitlocker':
        volume = observed.get('volume_status')
        protection = observed.get('protection_status')
        known_volumes = ('FullyEncrypted', 'FullyDecrypted', 'EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused')
        if volume not in known_volumes or protection not in ('On', 'Off'):
            return 'Verification incomplete', 'Drive encryption state could not be confirmed.\nWhat to do: Open Settings > Privacy & security > Device encryption or Control Panel > BitLocker Drive Encryption, then run this check again.'
        percentage = observed.get('encryption_percentage')
        if volume == 'FullyEncrypted' and protection == 'On':
            return 'Passed', 'The system drive is fully encrypted and drive protection is On.'
        issues = []
        actions = []
        if volume == 'FullyDecrypted':
            issues.append('The system drive is not encrypted.')
            actions.append('Turn on Device encryption or BitLocker for the system drive.')
        elif volume in ('EncryptionInProgress', 'EncryptionPaused'):
            progress = f' ({int(percentage)}% complete)' if isinstance(percentage, (int, float)) else ''
            issues.append(f'Drive encryption is {"paused" if volume == "EncryptionPaused" else "in progress"}{progress}.')
            actions.append('Resume encryption and let it finish.')
        elif volume in ('DecryptionInProgress', 'DecryptionPaused'):
            issues.append('The system drive is being decrypted or encryption is paused.')
            actions.append('Turn on or resume drive encryption and let it finish.')
        if protection == 'Off':
            issues.append('Drive protection is Off.')
            actions.append('Turn on drive protection in BitLocker Drive Encryption.')
        return 'Needs attention', attention_message(issues, actions)
    elif kind == 'updates':
        if observed.get('reboot_required') is True:
            return 'Needs attention', 'Windows requires a restart to finish applying updates.\nWhat to do: Save your work, then use Restart now or Schedule restart in the desktop app.'
        if observed.get('scan_source') in ('cached', 'unavailable'):
            return 'Verification incomplete', 'Showing last-known or cached update information; new update availability is unverified.\nWhat to do: Connect to Windows Update and check again.'
        if 'reboot_required' in observed and observed['reboot_required'] is None:
            return 'Verification incomplete', 'Windows restart requirement could not be verified. Check Windows Update again.'
        if observed.get('status') not in ('up_to_date', 'updates_available'):
            return 'Verification incomplete', 'Windows Update status could not be confirmed.\nWhat to do: Open Settings > Windows Update, select Check for updates, then run this check again.'
        pending = observed.get('pending_count')
        last_scan = observed.get('last_checked_at')
        update_scan = defender_scan_time(last_scan)
        if observed.get('status') == 'up_to_date':
            scan = f' Windows Update last checked: {update_scan}.' if update_scan else ''
            return 'Passed', f'Windows Update reports no pending updates.{scan}'
        required = observed.get('required_update_count')
        optional = observed.get('optional_update_count')
        drivers = observed.get('driver_update_count')
        if isinstance(required, (int, float)):
            count = f'{int(required)} required update(s)'
            if isinstance(optional, (int, float)) and optional:
                count += f', {int(optional)} optional update(s)'
            if isinstance(drivers, (int, float)) and drivers:
                count += f', including {int(drivers)} driver update(s)'
        else:
            count = f'{int(pending)} pending update(s)' if isinstance(pending, (int, float)) else 'updates waiting to install'
        scan = f' Windows Update last checked: {update_scan}.' if update_scan else ''
        return 'Needs attention', f'Windows Update reports {count}.{scan}\nWhat to do: Install the pending updates in Settings > Windows Update, restart if prompted, then run this check again.'
    elif kind == 'screen_lock':
        if type(observed.get('screen_saver_active')) is not bool or type(observed.get('require_logon_on_resume')) is not bool:
            return 'Verification incomplete', 'Screen-lock settings could not be read.\nWhat to do: Open Screen Saver Settings, review the screen saver and sign-in options, then run this check again.'
        timeout = observed.get('timeout_seconds')
        if not isinstance(timeout, int) or isinstance(timeout, bool):
            return 'Verification incomplete', 'The screen-lock timeout could not be read.\nWhat to do: Open Screen Saver Settings, set a timeout, then run this check again.'
        screen_saver_file = observed.get('screen_saver_file')
        if not isinstance(screen_saver_file, str):
            return 'Verification incomplete', 'The selected screen saver could not be read.\nWhat to do: Choose a screen saver in Screen Saver Settings, then run this check again.'
        if observed['screen_saver_active'] and observed['require_logon_on_resume'] and screen_saver_file.strip() and 0 < timeout <= 600:
            minutes = timeout / 60
            shown_timeout = f'{int(minutes)} minute(s)' if minutes.is_integer() else f'{timeout} seconds'
            return 'Passed', f'Screen saver is On, sign-in is required when it resumes, and the timeout is {shown_timeout} (limit 10 minutes).'
        issues = []
        actions = []
        if not observed['screen_saver_active']:
            issues.append('Screen saver is Off.')
            actions.append('Turn on the screen saver in Screen Saver Settings.')
        if not observed['require_logon_on_resume']:
            issues.append('Sign-in is not required when the screen saver resumes.')
            actions.append('Enable On resume, display logon screen in Screen Saver Settings.')
        if not screen_saver_file.strip():
            issues.append('No screen saver is selected; Windows shows (None).')
            actions.append('Select a screen saver in Screen Saver Settings.')
        if timeout <= 0:
            issues.append('A valid screen-lock timeout is not set.')
            actions.append('Set the screen saver wait time to a value above 0 and no more than 10 minutes.')
        elif timeout > 600:
            issues.append(f'The screen-lock timeout is {timeout / 60:g} minutes; the company limit is 10 minutes.')
            actions.append('Set the screen saver wait time to 10 minutes or less.')
        return 'Needs attention', attention_message(issues, actions)
    elif kind == 'filevault':
        if observed.get('enabled') not in (True, False):
            return 'Verification incomplete', 'FileVault state could not be verified.'
        passed = observed.get('enabled') is True
    elif kind == 'mac_firewall':
        if type(observed.get('enabled')) is not bool:
            return 'Verification incomplete', 'macOS firewall state could not be verified.'
        passed = observed['enabled'] is True
    elif kind == 'firmware':
        ref = db.scalar(select(FirmwareReference).where(FirmwareReference.org_id == device.org_id, FirmwareReference.model == device.model))
        if not ref or ref.verified_at < now() - timedelta(days=30):
            return 'Verification incomplete', 'Could not verify. The exact-model firmware reference is missing or older than 30 days.'
        passed = observed.get('firmware') == ref.version
    elif kind == 'confirmed':
        if type(observed.get('confirmed')) is not bool:
            return 'Verification incomplete', 'A confirmation is required.'
        passed = observed['confirmed']
    else:
        return 'Verification incomplete', 'The company requirement is not supported.'
    return ('Passed', 'This setting meets the company requirement.') if passed else ('Needs attention', 'This setting does not meet the company requirement. Review the check instructions and make the required change, then run this check again.')


def overall(checks):
    required = [c for c in checks if c['required']]
    if not required:
        return 'Verification incomplete'
    for status in ('Needs attention', 'Verification incomplete', 'Check outdated'):
        if any(c['outcome'] == status for c in required):
            return status
    return 'Passed required checks'
