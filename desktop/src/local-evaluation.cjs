// Offline feedback is provisional. The API evaluates the saved evidence again.
function evaluateLocal(result, requirement) {
  const value = result.observed || {};
  const incomplete = explanation => ({ outcome: 'Could not check', explanation });
  if (result.check_id === 'updates' && requirement?.condition === 'updates' && requirement.accepted_sources?.includes('automatic')) {
    if (value.reboot_required === true) return { outcome: 'Needs attention', explanation: 'Windows needs a restart to finish applying updates. Save your work, then choose Restart now or Schedule restart.' };
    if (['cached','unavailable'].includes(value.scan_source)) return incomplete(`New update availability is unverified. ${value.scan_source === 'cached' ? `Cached pending updates: ${value.pending_count ?? 'unknown'}.` : 'No usable cached update list.'} Last online check: ${value.last_checked_at || 'unknown'}. ${value.error_detail || 'Connect to Windows Update and check again.'}`);
    if ('reboot_required' in value && value.reboot_required === null) return incomplete('The Windows restart requirement could not be read.');
  }
  if (result.error_code) return incomplete(`Could not check (${result.error_code}). ${result.error_code === 'permission_denied' ? 'Reopen the app as administrator under the same Windows account and check again.' : 'Review the setting in Windows Settings and check again.'}`);
  if (!requirement) return { outcome: 'Informational', explanation: 'Collected for information; no company requirement is configured.' };
  if (!requirement.accepted_sources?.includes('automatic')) return incomplete('Company policy requires other evidence. Review this check on the website.');
  let passed;
  let explanation;
  switch (requirement.condition) {
    case 'defender':
      if (value.antivirus_enabled !== true) return incomplete('Defender protection is unverified. Check whether Windows recognizes your organization’s antivirus.');
      if (typeof value.service_enabled !== 'boolean' || typeof value.real_time_protection !== 'boolean' || !Number.isFinite(value.signature_age_days) || value.signature_age_days < 0) return incomplete('Antivirus protection or definition freshness could not be confirmed.');
      passed = value.service_enabled && value.real_time_protection && value.signature_age_days <= (requirement.max_signature_age_days || 7);
      explanation = passed ? 'Protection is enabled and definitions meet the company age limit.' : 'Open Windows Security, enable antivirus and real-time protection, and update definitions.';
      break;
    case 'firewall':
      if (!['Domain', 'Private', 'Public'].every(key => typeof value.profiles?.[key] === 'boolean')) return incomplete('One or more firewall profiles could not be read.');
      passed = Object.values(value.profiles).every(enabled => enabled === true);
      explanation = passed ? 'Domain, Private and Public firewall profiles are enabled.' : 'Turn on the disabled firewall profiles in Windows Security.';
      break;
    case 'bitlocker':
      if (!['FullyEncrypted', 'FullyDecrypted', 'EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused'].includes(value.volume_status) || !['On', 'Off'].includes(value.protection_status)) return incomplete('Drive encryption state could not be confirmed.');
      passed = value.volume_status === 'FullyEncrypted' && value.protection_status === 'On';
      explanation = passed ? 'System drive is fully encrypted and protection is on.' : 'Open Device encryption or BitLocker settings. Enable or resume protection and let encryption finish.';
      break;
    case 'updates':
      if (!['up_to_date', 'updates_available'].includes(value.status)) return incomplete('Windows Update could not be checked. Connect to the internet and check again.');
      passed = value.status === 'up_to_date';
      explanation = passed ? 'Windows Update reports no pending updates.' : 'Install pending updates in Windows Settings, restart if requested, then check again.';
      break;
    case 'screen_lock':
      if (typeof value.screen_saver_active !== 'boolean' || typeof value.require_logon_on_resume !== 'boolean' || !Number.isInteger(value.timeout_seconds) || typeof value.screen_saver_file !== 'string') return incomplete('Screen-lock settings could not be read.');
      passed = value.screen_saver_active && value.require_logon_on_resume && Boolean(value.screen_saver_file.trim()) && value.timeout_seconds > 0 && value.timeout_seconds <= 600;
      explanation = passed ? 'Screen saver requires sign-in within 10 minutes.' : 'Choose a screen saver, require sign-in on resume, and set the timeout to 10 minutes or less.';
      break;
    case 'filevault':
    case 'mac_firewall':
      if (typeof value.enabled !== 'boolean') return incomplete('The setting could not be confirmed.');
      passed = value.enabled;
      explanation = passed ? 'This setting meets company requirements.' : 'Enable this setting in macOS System Settings or ask IT.';
      break;
    default: return incomplete('This policy requires website evaluation.');
  }
  return { outcome: passed ? 'Passed' : 'Needs attention', explanation };
}
module.exports = { evaluateLocal };
