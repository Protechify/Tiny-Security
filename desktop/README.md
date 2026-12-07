# TinyMagiq Electron desktop app

The revised v2.1.0 app adds a desktop **Check device** button, encrypted SQLite results, automatic API upload, and **Fix this setting** actions beside Windows checks that need attention. Setup skips the all-users/current-user question and retains installation-folder selection. Windows Update now supports approved download/install plans, delayed starts, restart scheduling, cancellation, cached offline status and automatic progress reporting. Run the packaged app as administrator under the same Windows account for automation. There is no manual sync button. See [revised desktop behavior and deployment](../docs/REVISED_DESKTOP.md).

One React/Electron app for Windows and macOS. The renderer is sandboxed and has no Node.js or direct operating-system access. The main process exposes only pair, unpair, status and approved check operations over a narrow preload bridge. Operating-system commands are fixed in the main process; server responses can supply check IDs only. The app never self-elevates. On Windows, the employee must manually choose **Run as administrator** when checks require elevated permissions.

## Windows build

Run these commands from PowerShell on a Windows build PC with Node.js installed:

```powershell
Set-Location C:\Projects\Security_website\desktop
npm install
npm run dist:win
```

The installer is created in `desktop/release/Tinymagiq_revised_exe.exe`. Copy it to `desktop/releases/Tinymagiq_revised_exe.exe` for the website download endpoint. A Windows installer/signing certificate is not included, so Windows may show an unverified publisher warning. The website does not remotely start the app; the employee opens it manually.

## macOS build

Build and sign the Mac package on a Mac or a macOS CI runner:

```sh
cd desktop
npm install
npm run dist:mac
```

The universal DMG is created in `desktop/release/TinyMagiqSecurityCheck.dmg`. Copy it to `desktop/releases/TinyMagiqSecurityCheck.dmg` to enable the website download. Organization signing and notarization are required before broad distribution. The website deep link opens the installed app when the OS has registered it.

## Use the app

1. Register a Windows device on the website and choose **Pair helper** to create a short-lived code.
2. Install the Windows app on the employee's computer. The employee signs into their own Windows account, right-clicks the app, and chooses **Run as administrator**.
3. Enter only the pairing code. It contains the configured website origin, so there is no separate server address to type.
4. Click **Check device** in the app. Results save locally and upload automatically while open. Offline checks use the last downloaded policy; network-dependent checks may remain incomplete. Website-requested checks remain supported.
5. Use **Unpair** on either the app or website to revoke its device credential.

The website origin remains necessary for network communication, but it is encoded inside the pairing code instead of entered separately. In local development, a code may contain `http://localhost:5173`; that works only when the helper and website are on the same PC. For another computer, configure the website with a reachable HTTPS origin and create a fresh pairing code there. Credentials are encrypted using Electron `safeStorage`; if operating-system secure storage is unavailable, pairing is rejected. The app stops receiving requests when its window closes.

## Local UI development

```powershell
npm install
npm run dev
```

The local renderer is served on `127.0.0.1:5174`; FastAPI and Vite still run separately as described in the root README.
