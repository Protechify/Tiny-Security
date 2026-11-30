# React Native Android companion

The shared React Native app targets Android phones and tablets for the current release. Its layout adapts to narrow and tablet-sized screens. Android-specific checks stay in the `DeviceSecurity` native module so the shared app structure can support iOS later.

Pairing asks only for a six-character uppercase alphanumeric code, such as `A7K2P9`. Build the app with `EXPO_PUBLIC_API_ORIGIN` set to this deployment's public HTTPS website origin; do not include `/api` or a path. The code resolves against that configured service. Pairing codes expire after five minutes and work once. The paired credential is stored with Expo SecureStore.

The app automatically reports secure screen-lock configuration, Android version, and Android's reported security patch date. Update availability and device encryption appear as guided checks. Standard Android apps cannot reliably inspect those states across manufacturers and Android versions; employees should confirm them in Android Settings. A patch date is reported evidence, not proof that every update is installed.

Checks run in the foreground when the employee opens the app and taps **Check this device**. The app waits for the website's queued job, submits the supported automatic results, and shows the guided update/encryption reminders. No background polling or unrelated device permissions are used.

## Build an installable APK with Expo EAS

You need Node.js 20.19+ or 22.12+, npm, an Expo account, and network access. EAS compiles the native Android project in the cloud, so Java and Android Studio are not required on Windows.

1. Open PowerShell in the companion folder and install packages:

   ```powershell
   Set-Location C:\Projects\Security_website\mobile\companion
   npm install
   ```

2. Install the EAS command line tool and sign in:

   ```powershell
   npm install --global eas-cli
   eas login
   eas build:configure
   ```

3. In the Expo project dashboard, add the environment variable `EXPO_PUBLIC_API_ORIGIN` to the `preview` environment. Set it to your public HTTPS website origin, for example `https://security.company.com`. Do not add a trailing slash or `/api`. The APK uses this origin for code-only pairing, so the website and APK must target the same deployment.

4. Build the Android APK:

   ```powershell
   eas build --platform android --profile preview
   ```

5. When EAS finishes, download the APK from the build page. To enable the website's Android download button, copy it to:

   `C:\Projects\Security_website\mobile\companion\releases\TinyMagiqSecurityCheck-android-preview.apk`

   Create the `releases` folder if needed, then restart the backend if it was already running.

6. On the website, register an Android phone or tablet and select **Pair companion app**. Install the APK, enter the six-character code, and tap **Pair this device**. For a check, keep the app open and tap **Check this device**.

## Development build

Expo Go does not include the custom Kotlin `DeviceSecurity` module. For native development, create an EAS development APK after setting `EXPO_PUBLIC_API_ORIGIN` in the `development` environment:

```powershell
eas build --platform android --profile development
```

The app configuration retains its iOS identifier and native module registration for future iOS work; this guide covers the current Android release only.
