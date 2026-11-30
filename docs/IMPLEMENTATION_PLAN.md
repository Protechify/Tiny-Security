# Implementation plan

## Shared foundation

- Keep React/Vite, FastAPI, PostgreSQL, SQLAlchemy, Alembic, and openpyxl.
- Keep the current local-only email access for development. The manager is provisioned as `admin@tinymagiq.com`; employees use invited company email accounts. Production authentication remains email-code sign-in with secure sessions, rate limits, CSRF protection, and organization-scoped authorization.
- Preserve the device, rule-version, pairing, job, evidence, review, help-request, audit, and report flows already in the backend.
- Continue local setup with native PostgreSQL, Python, and Node. Docker is not required.

## Client applications

- Electron: one React desktop client for Windows and macOS. The renderer is sandboxed and uses a narrow preload API. The main process runs fixed read-only native checks and stores device credentials using OS secure storage.
- React Native: one Expo app for Android and iPhone/iPad. A small Kotlin module reads Android screen-lock and version fields; a small Swift module reports the iOS version. Device credential storage uses SecureStore. Checks only run while the app is open.
- Website launch buttons use the `tinymagiq-security-check://` app link to open an installed desktop/mobile client. A user still confirms the check in the app; if no app is installed, the device page shows its download/setup instructions.

## Device checks

- Windows: Defender status/freshness, three firewall profiles, OS-drive BitLocker state.
- macOS: OS version, FileVault, and best-effort application firewall state. Confirm the firewall command on physical Macs before a pilot.
- Android: secure screen-lock configuration, OS version, reported patch date.
- iPhone/iPad: OS version; passcode and inaccessible settings remain guided.
- Watch and AirPods workflows stay guided unless a documented public API is verified and tested.

## Manager workflow and reporting

- Retain the current dashboard, filters, evidence review with reasons, company rule editor, help requests, firmware references, audit events, and Excel workbook.
- Add any new platform collector to the versioned rule model and transparent **What we check** capability page.
- Keep screenshot evidence private and scope every record/export to the employee or organization.

## Packaging and pilot gate

- Windows Electron installer: build on Windows, stage at `desktop/releases/TinyMagiqSecurityCheck-Setup.exe`.
- macOS DMG: build/sign/notarize on macOS or a macOS build service, stage at `desktop/releases/TinyMagiqSecurityCheck.dmg`.
- Android APK: use Expo EAS cloud build, stage at `mobile/companion/releases/TinyMagiqSecurityCheck-android-preview.apk`. Local Java/Android Studio are not needed; EAS compiles native code remotely.
- iOS IPA: use EAS and Apple device signing, stage at `mobile/companion/releases/TinyMagiqSecurityCheck-ios-preview.ipa` or distribute via EAS.
- Before a pilot: run authorization, pairing/revocation, collector parsing/permission, status/evidence, and Excel export checks. Verify native behavior on actual Windows, Mac, Android, and iOS devices. Never describe an unbuilt binary or untested collector as verified.

## Current delivery limits

- Local code and UI are added, but Electron/EAS dependencies are not installed in this environment.
- No Expo account/Apple signing session is available here, so Android/iOS native binaries cannot be produced in this checkout.
- No Mac host is available to compile, sign, and notarize the Mac app. Windows/macOS/mobile physical-device verification remains required before a pilot.
