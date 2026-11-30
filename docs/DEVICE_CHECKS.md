# What each device check reads

The website's **What we check** page explains what each platform reads. Managers choose which checks are required. Availability does not mean a check is required by the current company rules.

| Device | Information collected | App/method | Limits |
|---|---|---|---|
| Windows | Defender enabled/service/real-time state, definition age and last update, quick/full scan ages and completion times; Domain/Private/Public firewall enabled flags; OS drive BitLocker volume/protection/encryption percentage | Electron main process runs fixed PowerShell commands with no shell and a timeout. | Defender may report blank scan times if a scan has never completed. Defender inactive does not prove no other antivirus. BitLocker fields vary by edition and permission. No recovery keys or raw output are submitted. |
| macOS | macOS product version, FileVault On/Off, built-in application firewall state | Electron main process runs fixed `sw_vers`, `fdesetup`, and `socketfilterfw --getglobalstate` commands. | Firewall collection is best effort and must be verified on supported physical Macs. No settings are changed or recovery key read. |
| Android | Secure lock-screen boolean, Android release, reported security patch date; software update availability and device encryption are guided checks | React Native UI calls a small Kotlin module using `KeyguardManager.isDeviceSecure`, `Build.VERSION.RELEASE`, and `Build.VERSION.SECURITY_PATCH`. | Pairing uses a six-digit, five-minute, single-use code; the APK is configured for the deployment origin, so the user enters no website address. General apps cannot reliably inspect update availability or full-device encryption across Android versions and manufacturers. Patch date alone does not prove every component is fully updated. No device-owner privilege or background monitoring. |
| iPhone/iPad | iOS/iPadOS system version | React Native UI calls a small Swift module using `UIDevice.current.systemVersion`. | Passcode, Find My, other apps, and most management properties remain guided; no private APIs. |
| Apple Watch | Website-guided checks. A sample WatchConnectivity source can share watch version after separate integration. | Employee follows the website instructions. The sample does not yet submit to the API. | No passcode, Activation Lock, or Wrist Detection access. No finished watch app. |
| Wear OS | Guided checks | Employee follows model-specific steps. | No automatic pairing or collection yet. |
| Other smartwatch | Model-specific confirmation or screenshot | Manager-approved instructions. | Generic Bluetooth access does not expose security settings. |
| AirPods | Exact model, manually entered firmware, optional screenshot, manager's exact-model reference | Employee reads the phone settings; server compares exact text to a reference verified within 30 days. | No automatic firmware read, forced update, or Find My API claim. Missing/stale reference is ?Could not verify.? |

All device apps run only while open. They collect only the listed fields and report permission or unsupported-setting errors as incomplete. Results are device-reported evidence, not hardware-backed attestation.

## Windows checks in detail

The helper invokes `powershell.exe` with `-NoProfile -NonInteractive`, passes a fixed command as an argument (no shell), captures output with a timeout, and parses JSON. It submits only the named fields below:

| Check | Read method | Submitted fields | Passing rule in the starter defaults |
|---|---|---|---|
| Defender | `Get-MpComputerStatus` | Protection booleans, `AntivirusSignatureAge`, `AntivirusSignatureLastUpdated`, `QuickScanEndTime`/`QuickScanAge`, `FullScanEndTime`/`FullScanAge` | The rule uses enabled protection and definition age. The report also includes available last-update and quick/full scan times. Missing scan times stay blank and do not imply a scan passed. Inactive Defender is incomplete/unverified to allow for third-party antivirus. |
| Firewall | `Get-NetFirewallProfile` | `Name`, `Enabled` for Domain, Private and Public | All three profiles returned and enabled. Missing profiles are incomplete. |
| BitLocker | `Get-BitLockerVolume -MountPoint $env:SystemDrive` | `VolumeStatus`, `ProtectionStatus`, `EncryptionPercentage` | OS drive fully encrypted and protection On. Percentage is informational. No protector, recovery key, or secret is submitted. |

These are read-only queries; they do not switch protection on or off. Some Windows versions or configurations may not provide a command. Permission failures are reported as **Could not check** and are never counted as a pass. The helper does not elevate itself. If your company decides to run the helper with higher permissions, an administrator must explicitly launch it that way.

## Result meaning

The helper reports device information. The server compares the information against the organization’s current versioned rule. Guided confirmations and screenshots stay labeled as employee evidence; manager review is separate. A “Passed required checks” status means current accepted evidence meets those configured checks. It does not mean the device is completely safe, tamper-proof, or continuously monitored.

The helper must be running and the device must reach the server. Desktop helpers poll about every five seconds; the website refreshes results about every ten seconds. If the helper closes or is offline, no check completes. Jobs expire after ten minutes. Mobile sources run only after the person opens the app; there is no background check claim.
