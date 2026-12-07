# Revised desktop security checks

Installer: `desktop/release/Tinymagiq_revised_exe.exe`.
Website download copy: `desktop/releases/Tinymagiq_revised_exe.exe`.

Windows setup installs for the current user automatically and opens the installation-folder chooser without asking "all users / only for me". The custom NSIS include skips only that install-mode page; the folder chooser, progress and completion pages remain.

The desktop app shows **Fix this setting** on Windows checks marked Needs attention or Could not check. Antivirus, firewall and screen-lock fixes require an explicit native confirmation describing the change, then re-run all checks, save a fresh report and resume automatic upload. Errors remain visible and never count as a passed check. The app does not automatically elevate. Update and encryption buttons open the corresponding Windows Settings page; complete those actions manually, then check again. Local fixes do not start disk encryption or read recovery keys.

The revised Windows button uses the configured frontend API origin and requests `/api/downloads/windows?release=revised-2.0.0`. This explicitly serves the revised staged file, bypasses legacy installer paths/redirects, and disables download caching. If the revised file is missing on that server, it returns 503 rather than sending the old EXE. The frontend and backend must both be deployed for this versioned button to take effect.

## Employee flow

1. Pair the app with the registered website device while online. The app downloads the device name and versioned company policy.
2. Click **Check device**. Windows runs the five fixed checks: antivirus, updates, firewall, system-drive encryption and screen lock. This button reads settings without changing them.
3. Progress and completed reports save in SQLite under Electron's per-user application data directory, in `security-results.db`. Result payloads and retry metadata are encrypted with operating-system secure storage before writing, including their copies in SQLite's journal. The database is not SQLCipher-encrypted: opaque run UUIDs and hashed device namespaces remain visible.
4. Completed reports upload automatically. There is no **Sync now** button. Temporary failures retry after 5 seconds, increasing up to 5 minutes. A network-online event wakes the queue; reaching the API confirms connectivity.
5. **Synced** appears only after the API acknowledges that report. Reopening the app resumes pending uploads. The app must be open to upload.

Local evaluation is provisional and keeps the policy version used at collection. The server independently evaluates the observations. The website requires a new check when policy changes or evidence expires. Some OS queries, especially Windows Update, need internet access; failures remain **Could not check**, never a fabricated pass. Permission failures remain incomplete. The app does not elevate itself.

Interrupted collections stay local and are never uploaded as completed reports. Run a new check to finish. Revoked access stops uploads and requests pairing again. Pairing the same registered device resumes pending uploads; pairing a different device cannot upload those records. Unpairing retains local records. This version does not automatically delete local history.

## API and deployment

- `GET /api/helpers/config`: authenticated paired identity and current company policy.
- `POST /api/helpers/runs`: authenticated desktop run with original UTC timestamps, cached policy ID, build and stable client UUID. Runs do not need an expiring website job.
- Repeating an identical UUID/payload returns the original acknowledgement; changed content under the same UUID is rejected. A database uniqueness constraint and per-device transaction lock protect concurrent retries.
- Checked and uploaded timestamps remain separate. Delayed reports appear in history without replacing newer device evidence.
- Network, server, throttling and missing-API-version failures retry. Invalid payloads stay saved with **Upload needs attention**; correct the underlying problem and run a new check.

Deploy the revised backend and run `python -m alembic upgrade head` from `backend` using the normal deployment environment. This adds two nullable columns and a uniqueness constraint to `check_runs`, and expands result explanations to text so detailed findings and next actions fit. Existing records and the website job API remain supported. A downgrade returns explanations to the former 500-character limit and truncates longer explanations. Deploy the frontend for revised timestamp labels and pairing instructions.

The installer retains the configured hosted API origin in `desktop/src/main.cjs`. Building the EXE does not deploy the backend. An older API cannot provide the new policy endpoint or accept saved runs; the app reports that deployment is needed. If `WINDOWS_HELPER_URL` redirects to external hosting, update that hosted installer too. If `WINDOWS_HELPER_EXE` explicitly selects an older installer, update it to the revised path; explicit deployment overrides remain honored.

## Build and verification

From `desktop`:

```powershell
npm.cmd test
npm.cmd run dist:win
```

Why: tests cover encrypted persistence, automatic retry, restart recovery, revocation, device separation and offline evaluation. The build creates the installer without changing security settings. `npm.cmd` also works when PowerShell blocks `npm.ps1`.

From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests/test_desktop_offline.py -q
```

Why: API tests cover authentication, duplicate prevention, policy ownership, timestamps and delayed uploads, using an isolated database.

`desktop/tests/ui-smoke.cjs` runs under Electron with a separate project-local profile, fake collectors and a fake API. It verifies five visible rows, an offline saved report, automatic upload after reconnection, no manual sync button, renderer errors and narrow-window overflow. It does not inspect real Windows settings.
