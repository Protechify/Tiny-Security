import React, { useEffect, useState } from 'react';
import { ActivityIndicator, KeyboardAvoidingView, Linking, Platform, ScrollView, StyleSheet, Text, TextInput, TouchableOpacity, useWindowDimensions, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import * as SecureStore from 'expo-secure-store';
import { StatusBar } from 'expo-status-bar';
import DeviceSecurity from '../modules/device-security';

const VERSION = '1.0.4';
const DEFAULT_WEB_ORIGIN = 'https://tinymagiq-web.onrender.com';
const STORAGE_KEY = 'tinymagiq-helper-credential';
type OS = 'android' | 'ios';
type Pairing = { origin: string; webOrigin: string; credential: string; deviceName: string; platform: OS };
type CheckId = 'screen_lock' | 'os_version' | 'security_patch';
type CheckResult = { check_id: CheckId; observed: Record<string, unknown>; error_code: string };
const ids: CheckId[] = Platform.OS === 'ios' ? ['os_version'] : ['screen_lock', 'os_version', 'security_patch'];
const titles: Record<CheckId, string> = { screen_lock: 'Secure screen lock', os_version: 'Operating system version', security_patch: 'Reported security patch' };
const API_ORIGIN = (process.env.EXPO_PUBLIC_API_ORIGIN || 'https://tinymagiq-api.onrender.com').replace(/\/$/, '');
const nativeModuleHelp = 'Device checks are not available in this app build. Install the TinyMagiq preview APK; Expo Go does not include the required Android module.';
const androidChecks = [
  { id: 'os_version', title: 'Device and Android version' },
  { id: 'security_patch', title: 'Security patch date' },
  { id: 'screen_lock', title: 'Secure screen lock' },
];

function secureOrigin(input: string) {
  let url: URL;
  try { url = new URL(input.trim()); } catch { throw new Error('Enter the complete HTTPS website address.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || !['', '/'].includes(url.pathname)) throw new Error('Use the secure HTTPS website address without a path or sign-in details.');
  return url.origin;
}
function workspaceOrigin(input?: string) {
  try {
    const url = new URL((input || '').trim());
    if (url.protocol === 'https:' && !['localhost', '127.0.0.1'].includes(url.hostname)) return url.origin;
  } catch { /* Use the hosted workspace fallback below. */ }
  return DEFAULT_WEB_ORIGIN;
}
async function api(origin: string, route: string, credential?: string, method = 'GET', body?: unknown) {
  const response = await fetch(origin + '/api' + route, { method, headers: { ...(credential ? { Authorization: 'Bearer ' + credential } : {}), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) }, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error' });
  const data = response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) { const error = new Error(data?.detail || 'The website returned HTTP ' + response.status + '.'); (error as Error & { status?: number }).status = response.status; throw error; }
  return data;
}
const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
function shown(result: CheckResult) {
  if (result.error_code) return 'Could not check (' + result.error_code.replace(/_/g, ' ') + ')';
  if (result.check_id === 'screen_lock') return result.observed.confirmed ? 'Secure lock is configured' : 'No secure lock was confirmed';
  if (result.check_id === 'os_version') return String(result.observed.version || 'Unavailable');
  return String(result.observed.patch_date || 'Unavailable');
}
function Button({ title, onPress, disabled = false, secondary = false, loading = false }: { title: string; onPress: () => void; disabled?: boolean; secondary?: boolean; loading?: boolean }) {
  return <TouchableOpacity accessibilityRole="button" accessibilityState={{ disabled, busy: loading }} style={[styles.button, secondary && styles.secondaryButton, disabled && styles.disabled]} disabled={disabled} onPress={onPress}>
    {loading ? <ActivityIndicator color={secondary ? '#174e42' : '#fff'} /> : <Text style={[styles.buttonText, secondary && styles.secondaryText]}>{title}</Text>}
  </TouchableOpacity>;
}

export default function App() {
  const wide = useWindowDimensions().width >= 760;
  const [code, setCode] = useState('');
  const [pairing, setPairing] = useState<Pairing | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(DeviceSecurity ? 'Enter the six-character code from your device page.' : nativeModuleHelp);
  const [steps, setSteps] = useState<Record<string, string>>({});
  const [results, setResults] = useState<CheckResult[]>([]);

  useEffect(() => {
    let active = true;
    SecureStore.getItemAsync(STORAGE_KEY).then(async saved => {
      if (!saved || !active) return;
      try {
        const value = JSON.parse(saved) as Pairing;
        const migrated = { ...value, webOrigin: workspaceOrigin(value.webOrigin) };
        setPairing(migrated);
        if (!value.webOrigin) await SecureStore.setItemAsync(STORAGE_KEY, JSON.stringify(migrated));
        setMessage(DeviceSecurity ? 'Paired with ' + migrated.deviceName + '.' : nativeModuleHelp);
      }
      catch { void SecureStore.deleteItemAsync(STORAGE_KEY); }
    }).catch(() => setMessage('Secure credential storage is unavailable on this device.'));
    return () => { active = false; };
  }, []);

  async function pairDevice() {
    setBusy(true); setResults([]); setMessage('Pairing this device…');
    try {
      if (!API_ORIGIN) throw new Error('This APK has no website configured. In Expo project settings, set EXPO_PUBLIC_API_ORIGIN to your HTTPS website address, then build a new APK.');
      const origin = secureOrigin(API_ORIGIN);
      if (!/^[A-Z0-9]{6}$/.test(code)) throw new Error('Enter the six-character code shown on the device page.');
      const platform: OS = Platform.OS === 'ios' ? 'ios' : 'android';
      const response = await api(origin, '/helpers/pair', undefined, 'POST', { code, platform });
      const value: Pairing = { origin: response.server || origin, webOrigin: workspaceOrigin(response.web_origin), credential: response.credential, deviceName: response.name, platform };
      try { await SecureStore.setItemAsync(STORAGE_KEY, JSON.stringify(value)); }
      catch (error) { await api(origin, '/helpers/unpair', response.credential, 'POST', {}); throw error; }
      setPairing(value); setCode(''); setMessage('Paired. Checks run only when you start them.');
    } catch (error) { setMessage(error instanceof Error ? error.message : 'Could not pair. Check the address and code.'); }
    finally { setBusy(false); }
  }

  async function checkDevice() {
    if (!pairing || busy) return;
    if (!DeviceSecurity) { setMessage(nativeModuleHelp); return; }
    setBusy(true); setResults([]); setSteps(Object.fromEntries(ids.map(id => [id, 'Waiting'])));
    try {
      setMessage('Requesting a device check…');
      await api(pairing.origin, '/helpers/jobs', pairing.credential, 'POST', {});
      const deadline = Date.now() + 9 * 60 * 1000;
      let job: { id: string; check_ids: CheckId[] } | null = null;
      while (!job && Date.now() < deadline) {
        job = (await api(pairing.origin, '/helpers/jobs/next', pairing.credential)).job;
        if (!job) { setMessage('Waiting for the check request. Keep this app open.'); await pause(1800); }
      }
      if (!job) throw new Error('No check arrived before the request expired. Return to the device page and try again.');
      if (!Array.isArray(job.check_ids) || job.check_ids.length !== ids.length || job.check_ids.some(id => !ids.includes(id)) || ids.some(id => !job!.check_ids.includes(id))) throw new Error('The website requested unsupported checks. No device checks were run.');
      let native: { osVersion?: string; screenLockConfigured?: boolean; securityPatch?: string } = {};
      let failed = false;
      try { native = await DeviceSecurity.getStatus(); } catch { failed = true; }
      const collected: CheckResult[] = [];
      for (const id of job.check_ids) {
        setMessage('Checking ' + titles[id].toLowerCase() + '…');
        setSteps(current => ({ ...current, [id]: 'Checking' }));
        await api(pairing.origin, '/helpers/jobs/' + job.id + '/progress', pairing.credential, 'POST', { check_id: id });
        let value: CheckResult;
        if (failed) value = { check_id: id, observed: {}, error_code: 'unavailable' };
        else if (id === 'screen_lock') value = { check_id: id, observed: { confirmed: native.screenLockConfigured === true }, error_code: '' };
        else if (id === 'os_version') value = { check_id: id, observed: { version: native.osVersion || '' }, error_code: native.osVersion ? '' : 'unavailable' };
        else value = { check_id: id, observed: { patch_date: native.securityPatch || '' }, error_code: native.securityPatch ? '' : 'unavailable' };
        collected.push(value); setSteps(current => ({ ...current, [id]: value.error_code ? 'Could not check' : 'Collected' }));
      }
      const receipt = await api(pairing.origin, '/helpers/jobs/' + job.id + '/results', pairing.credential, 'POST', { collected_at: new Date().toISOString(), helper_version: VERSION, results: collected });
      setResults(collected); setMessage(`Website accepted ${receipt?.accepted_checks || collected.length} checks. Review the result and history in your workspace.`);
    } catch (error) {
      if ((error as Error & { status?: number }).status === 401) { await SecureStore.deleteItemAsync(STORAGE_KEY); setPairing(null); }
      setMessage(error instanceof Error ? error.message : 'The check could not be completed. Try again from the device page.');
    } finally { setBusy(false); }
  }

  async function unpair() {
    if (busy) return;
    setBusy(true);
    try { if (pairing) await api(pairing.origin, '/helpers/unpair', pairing.credential, 'POST', {}); } catch { /* Clear local pairing if the server is offline. */ }
    await SecureStore.deleteItemAsync(STORAGE_KEY); setPairing(null); setResults([]); setSteps({}); setMessage('Device disconnected. Pair it again from the website.'); setBusy(false);
  }

  const deviceType = Platform.OS === 'ios' ? 'iPhone or iPad' : 'Android phone or tablet';
  return <SafeAreaView style={styles.safe}>
    <StatusBar style="dark" />
    <KeyboardAvoidingView style={styles.flex} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <ScrollView contentContainerStyle={[styles.page, wide && styles.pageWide]} keyboardShouldPersistTaps="handled">
        <View style={styles.brand}><View style={styles.mark}><Text style={styles.markText}>T</Text></View><View><Text style={styles.brandTitle}>TinyMagiq</Text><Text style={styles.brandSub}>SECURITY CHECK</Text></View><View style={styles.platformTag}><Text style={styles.platformText}>{deviceType}</Text></View></View>
        <View style={wide ? styles.columns : undefined}>
          <View style={wide ? styles.mainColumn : undefined}>
            <Text style={styles.eyebrow}>DEVICE COMPANION</Text>
            <Text style={styles.title}>{pairing ? 'This device, in view.' : 'Pair this device.'}</Text>
            <Text style={styles.intro}>{pairing ? 'Connected as ' + pairing.deviceName + '. Checks run only when you tap below.' : 'Connect this device to its entry in your TinyMagiq workspace.'}</Text>
            <View style={styles.card}>
              {pairing ? <>
                <View style={styles.connection}><View style={styles.dot} /><Text style={styles.connectionText}>Paired and ready</Text></View>
                <Text style={styles.sectionTitle}>Three Android security checks</Text>
                <View style={styles.list}>{androidChecks.map((item, index) => {
                  const result = results.find(value => value.check_id === item.id);
                  const isGuided = item.id === 'update_status' || item.id === 'encryption';
                  const value = result ? shown(result) : isGuided ? 'Check in Android Settings' : Object.keys(steps).length ? steps[item.id] || 'Waiting' : 'Ready to check';
                  return <View style={styles.checkRow} key={item.id}><View style={styles.checkTitleRow}><Text style={styles.checkNumber}>{String(index + 1).padStart(2, '0')}</Text><Text style={styles.listText}>{item.title}</Text></View><Text style={[styles.checkValue, result?.error_code && styles.errorText, isGuided && styles.guidedText]}>{value}</Text></View>;
                })}</View>
                {Object.keys(steps).length > 0 && <View><Text style={styles.sectionTitle}>Check progress</Text>{ids.map(id => <View style={styles.progressRow} key={id}><Text style={styles.listText}>{titles[id]}</Text><Text style={[styles.progressText, steps[id] === 'Could not check' && styles.errorText]}>{steps[id]}</Text></View>)}</View>}
                {results.length > 0 && <View style={styles.resultCard}><Text style={styles.sectionTitle}>Device-reported results</Text>{results.map(result => <View style={styles.resultRow} key={result.check_id}><Text style={styles.resultLabel}>{titles[result.check_id]}</Text><Text style={[styles.resultValue, result.error_code && styles.errorText]}>{shown(result)}</Text></View>)}<Text style={styles.footnote}>The workspace applies your organization’s requirements to these results.</Text></View>}
                <Button title="Check this device" onPress={checkDevice} disabled={busy} loading={busy} />
                <Button title="Open workspace" onPress={() => pairing && void Linking.openURL(pairing.webOrigin)} disabled={busy} secondary />
                <Button title="Unpair this device" onPress={unpair} disabled={busy} secondary />
              </> : <>
                <Text style={styles.sectionTitle}>Connect to your workspace</Text>
                <Text style={styles.label}>6-character one-time code</Text><TextInput style={[styles.input, styles.codeInput]} value={code} onChangeText={value => setCode(value.replace(/[^a-z0-9]/gi, '').toUpperCase().slice(0, 6))} autoCapitalize="characters" autoCorrect={false} maxLength={6} placeholder="A7K2P9" accessibilityLabel="Six-character one-time pairing code" />
                <Button title="Pair this device" onPress={pairDevice} disabled={busy || code.length !== 6} loading={busy} />
              </>}
              <Text accessibilityLiveRegion="polite" style={styles.message}>{message}</Text>
            </View>
          </View>
          <View style={[styles.privacy, wide && styles.sideCard]}><Text style={styles.privacyTitle}>Private by design</Text><Text style={styles.privacyText}>No files, contacts, messages, location, or background monitoring. Pairing credentials use secure phone storage.</Text><View style={styles.divider} /><Text style={styles.privacyTitle}>How checking works</Text><Text style={styles.privacyText}>Keep this app open while checks run. Results and company status appear in your workspace.</Text></View>
        </View>
        <Text style={styles.footer}>TinyMagiq Security Check · v{VERSION}</Text>
      </ScrollView>
    </KeyboardAvoidingView>
  </SafeAreaView>;
}

const styles = StyleSheet.create({
  safe: { flex: 1, backgroundColor: '#f5f8f6' }, flex: { flex: 1 },
  page: { flexGrow: 1, padding: 22, paddingTop: 20, width: '100%', alignSelf: 'center', maxWidth: 620 },
  pageWide: { maxWidth: 1080, padding: 36, paddingTop: 28 },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 12, marginBottom: 34 },
  mark: { width: 46, height: 46, borderRadius: 14, backgroundColor: '#dcedce', alignItems: 'center', justifyContent: 'center' },
  markText: { color: '#174e42', fontSize: 23, fontWeight: '800' }, brandTitle: { color: '#173f36', fontSize: 18, fontWeight: '800' },
  brandSub: { color: '#6d8178', fontSize: 9, letterSpacing: 2.3, marginTop: 3 },
  platformTag: { marginLeft: 'auto', borderRadius: 18, paddingVertical: 8, paddingHorizontal: 12, backgroundColor: '#e9f0e8' },
  platformText: { color: '#45634f', fontSize: 12, fontWeight: '700' },
  columns: { flexDirection: 'row', alignItems: 'flex-start', gap: 28 }, mainColumn: { flex: 1.4 }, sideCard: { flex: 0.8, marginTop: 28 },
  eyebrow: { color: '#71836e', letterSpacing: 2, fontSize: 11, fontWeight: '700', marginBottom: 12 },
  title: { color: '#173c34', fontSize: 32, lineHeight: 38, fontWeight: '800' },
  intro: { color: '#70847c', fontSize: 16, lineHeight: 24, marginTop: 10, marginBottom: 22 },
  card: { backgroundColor: '#fff', borderColor: '#dce5df', borderWidth: 1, borderRadius: 16, padding: 20 },
  sectionTitle: { color: '#203c35', fontSize: 15, lineHeight: 21, fontWeight: '700', marginTop: 14, marginBottom: 10 },
  connection: { flexDirection: 'row', alignItems: 'center', gap: 9, backgroundColor: '#eef5e7', padding: 12, borderRadius: 9 },
  dot: { width: 9, height: 9, borderRadius: 5, backgroundColor: '#628b47' }, connectionText: { color: '#365d37', fontWeight: '700' },
  list: { backgroundColor: '#f6f8f6', borderRadius: 10, padding: 14, gap: 12 }, listRow: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  checkRow: { paddingVertical: 9, borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: '#e3eae5' }, checkTitleRow: { flexDirection: 'row', alignItems: 'center', gap: 9 }, checkNumber: { color: '#71836e', fontSize: 11, fontWeight: '700' }, checkValue: { color: '#64806e', fontSize: 12, marginLeft: 27, marginTop: 4 }, guidedText: { color: '#8a6a2a' },
  bullet: { width: 7, height: 7, borderRadius: 4, backgroundColor: '#7b9567' }, listText: { color: '#34564c', fontSize: 14, flex: 1 },
  label: { color: '#203c35', fontWeight: '700', marginTop: 5, marginBottom: 8 },
  input: { minHeight: 50, borderWidth: 1, borderColor: '#d6e0da', borderRadius: 10, paddingHorizontal: 14, paddingVertical: 13, color: '#183b33', fontSize: 15, marginBottom: 16, backgroundColor: '#fff' },
  codeInput: { fontSize: 24, letterSpacing: 9, textAlign: 'center', minHeight: 62 },
  button: { minHeight: 50, borderRadius: 10, alignItems: 'center', justifyContent: 'center', paddingHorizontal: 16, marginTop: 10, backgroundColor: '#174e42' },
  secondaryButton: { backgroundColor: '#fff', borderWidth: 1, borderColor: '#d6e0da' }, disabled: { opacity: 0.55 },
  buttonText: { color: '#fff', fontSize: 15, fontWeight: '700' }, secondaryText: { color: '#174e42' },
  progressRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: '#e3eae5', paddingVertical: 10, gap: 10 },
  progressText: { color: '#64806e', fontSize: 12, fontWeight: '700' }, errorText: { color: '#b64d37' },
  resultCard: { marginTop: 14, padding: 14, borderRadius: 10, backgroundColor: '#f6f8f6' },
  resultRow: { paddingVertical: 8, borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: '#dfe7e1' },
  resultLabel: { color: '#71836e', fontSize: 12, marginBottom: 3 }, resultValue: { color: '#203c35', fontSize: 14, fontWeight: '700' },
  footnote: { color: '#70847c', fontSize: 12, lineHeight: 18, marginTop: 10 }, message: { color: '#6f7f78', fontSize: 13, lineHeight: 19, marginTop: 16 },
  privacy: { marginTop: 20, padding: 17, backgroundColor: '#edf3e8', borderRadius: 12 },
  privacyTitle: { color: '#38583f', fontWeight: '700', marginBottom: 6 }, privacyText: { color: '#6f8174', fontSize: 13, lineHeight: 20 },
  divider: { height: StyleSheet.hairlineWidth, backgroundColor: '#d3dfcc', marginVertical: 14 },
  footer: { textAlign: 'center', color: '#9aa69f', fontSize: 12, marginTop: 24, marginBottom: 16 },
});
