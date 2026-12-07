# Revised desktop security checks

## Current guidance-only behavior - v2.2.0

- The desktop app has **Check device** and, when needed, **Fix all settings**. The latter opens a checkbox dialog so the user chooses which findings to review.
- Software Update and Drive Encryption open their Windows Settings pages and provide manual instructions. They never install updates, change encryption, read recovery keys, or restart automatically.
- The Windows Update scheduling panel and background automation are retired from the desktop UI. After completing a manual action, the user returns and clicks **Check device** again.

## Windows Update automation — v2.1.0

- The Windows Update panel replaces its generic Fix button with update/start-time controls, Open Windows Update, and conditional Restart now. Choose now, after 5/15/30 minutes, or a local date/time. A native confirmation shows the plan and whether automatic restart is approved. Administrator launch under the same Windows account is required for automation; the app does not self-elevate.
- The worker uses Windows Update Agent to search, download and install applicable software updates from the configured Windows update service. It does not silently accept new EULAs, install optional interactive updates, bypass organization policies, or treat a failed installation as success. Such updates require manual action. Multiple update/reboot cycles may require another check and plan.
- A Windows task continues the operation while the app is closed, only while the same user remains signed in. A protected, administrator-owned runtime snapshot is verified before registration and cleaned after the worker exits. Changed/uninstalled app executables and missed schedules do not trigger an unexpected late operation. Temporary worker copies need additional disk space. Development previews use fake tasks; install the packaged EXE to automate real updates.
- Download/installation failures prevent automatic restart. Cancellation during download aborts remaining work; cancellation during installation lets Windows finish safely and suppresses the restart. A 60-second restart warning offers Cancel. Applications are never force-closed. Restart completion is confirmed after a changed boot identity, followed by fresh device checks.
- Offline queries attempt cached Windows update metadata and independently read the local restart requirement. Cached zero pending updates never proves the device is currently up to date. Already downloaded eligible updates can be installed offline; missing downloads need access to the configured update server.
- Encrypted SQLite state is shared between the app and worker with transactional claims, revisioned progress, heartbeat/interruption detection, and cancellation markers. Progress syncs through authenticated `/api/helpers/update-workflows` and appears on the website. This reuses the existing job table as telemetry; it never queues remote commands or needs a new schema migration. Legacy scan-and-timed-restart requests are rejected.
- The API accepts new update fields (`scan_source`, `reboot_required`, `downloaded_count`, `error_detail`). A capability flag avoids sending these fields to an older API and prevents cached data or restart requirements becoming a legacy pass. Progress remains local until the revised backend is deployed.
- No updates, task registrations or restarts are executed by automated development tests. The real adapter smoke checks only administrator-state parsing; COM download/install operations and task execution need controlled end-to-end acceptance testing on a spare Windows device before broad rollout.

Implementation references: [Windows Update Agent](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/searching--downloading--and-installing-updates), [restart requirement](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/nf-wuapi-isysteminformation-get_rebootrequired), [Task Scheduler settings](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasksettingsset), [Windows restart command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/shutdown).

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
