# TinyMagiq Electron desktop app

One React/Electron app for Windows and macOS. The renderer is sandboxed and has no Node.js or direct operating-system access. The main process exposes only pair, unpair, status and approved check operations over a narrow preload bridge. Operating-system commands are fixed in the main process; server responses can supply check IDs only. The app asks for no administrator elevation.

## Windows build

Run these commands from PowerShell on a Windows build PC with Node.js installed:

```powershell
Set-Location C:\Projects\Security_website\desktop
npm install
npm run dist:win
```

The installer is created in `desktop/release/TinyMagiqSecurityCheck-Setup.exe`. Copy it to `desktop/releases/TinyMagiqSecurityCheck-Setup.exe` for the website download endpoint. A Windows installer/signing certificate is not included, so Windows may show an unverified publisher warning. The installer registers the `tinymagiq-security-check://` link used by the website's **Open helper** action.

## macOS build

Build and sign the Mac package on a Mac or a macOS CI runner:

```sh
cd desktop
npm install
npm run dist:mac
```

The universal DMG is created in `desktop/release/TinyMagiqSecurityCheck.dmg`. Copy it to `desktop/releases/TinyMagiqSecurityCheck.dmg` to enable the website download. Organization signing and notarization are required before broad distribution. The website deep link opens the installed app when the OS has registered it.

## Use the app

1. Register a Windows or Mac device on the website and choose **Pair helper**.
2. Install and open the matching desktop app on that device.
3. Enter the website origin and short-lived pairing code from its device page.
4. Keep the app running. The website can queue checks; the app polls for jobs and reports only the predefined allowlisted checks for its operating system.
5. Use **Unpair** on either the app or website to revoke its device credential.

For this same computer during local development, use `http://localhost:5173`. For another computer, use the organization's reachable HTTPS website address. Credentials are encrypted using Electron `safeStorage`; if operating-system secure storage is unavailable, pairing is rejected. The app does not run checks after its window closes.

## Local UI development

```powershell
npm install
npm run dev
```

The local renderer is served on `127.0.0.1:5174`; FastAPI and Vite still run separately as described in the root README.
