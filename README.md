# TinyMagiq Security Check

The revised installer is **Tinymagiq_revised_exe.exe**. It adds a desktop **Check device** button, encrypted offline results and automatic upload. See [revised desktop behavior and deployment](docs/REVISED_DESKTOP.md); deploy its backend migration before distributing the new app.

A React/Vite + FastAPI + PostgreSQL prototype for a small team. Employees use invited email addresses; managers have separately assigned access, with `admin@tinymagiq.com` as the suggested initial manager. Sign-in uses emailed single-use codes, not passwords. An email name does not grant privileges.

## How the helper actually works

The website cannot read Windows settings directly. Download and open the Windows `.exe` on **the device being checked**; employees do not need Python. Register the device, click **Pair helper**, and enter the five-minute single-use pairing code in the helper. The server returns a device-scoped credential; the helper stores it in Windows Credential Manager, and the server stores only its hash. The website shows these steps on the device page after **Pair helper** is clicked.

When the employee clicks **Check this device**, the server queues a job. The open helper polls over outbound HTTPS every five seconds, receives fixed check identifiers, runs its allowlisted read-only commands, and submits selected JSON fields. The server evaluates the snapshotted company rules. The website polls every ten seconds for actual progress/results. No incoming laptop port, arbitrary remote command endpoint, automatic installation, silent elevation, or device-setting changes are included.

Windows uses `Get-MpComputerStatus`, `Get-NetFirewallProfile`, and `Get-BitLockerVolume` on the OS drive. The Defender report includes definition update time and available quick/full scan completion times. It never reads recovery keys. Inactive Defender is unverified protection, since third-party antivirus may exist. Unsupported commands and permission failures remain incomplete. Closing the helper stops checks; jobs time out after ten minutes. Reopening does not fabricate or resume a completed result.

For the exact fields, commands, default passing rules, evidence methods and limits for every device, see [what each device check reads](docs/DEVICE_CHECKS.md) or open **What we check** after signing in.

The Android phone/tablet companion uses the shared React Native app and pairs with a six-digit, five-minute single-use code. The APK is configured with the website HTTPS origin, so the user enters only the code. Android automatically reports screen-lock configuration, OS version, and the reported patch date. Update availability and device encryption are shown as guided checks because ordinary apps cannot reliably inspect them across Android devices. iOS companion support remains in the shared source for later work. See [device check details](docs/DEVICE_CHECKS.md) for verification limits.

## Run locally

Prerequisites: Python 3.12+, Node.js 20.19+ or 22.12+, npm, and a locally installed PostgreSQL server. React alone cannot run the service: FastAPI handles accounts and device checks, and PostgreSQL stores records. During local development, sign-in codes print in the backend terminal; they are not emailed.

1. Create a project database using your local PostgreSQL administrator account. In PowerShell, run `psql -U postgres`, then enter:

```sql
CREATE ROLE security_dev LOGIN PASSWORD 'choose-a-local-password';
CREATE DATABASE security OWNER security_dev;
```

Use your own local password and keep this database separate from any existing work.

2. From the project root, create the Python environment and install the backend:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements.txt
Copy-Item .env.example backend/.env
```

3. Edit `backend/.env`. Set `SECRET_KEY` to a generated random value and `DATABASE_URL` to `postgresql+psycopg://security_dev:YOUR_PASSWORD@localhost:5432/security`. Keep `ENVIRONMENT=development` and `DEV_EMAIL_MODE=console` for local use.

4. In a PowerShell terminal, start the backend:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m alembic upgrade head
..\.venv\Scripts\python.exe -m app.cli create-manager --email admin@tinymagiq.com --name Administrator --organization TinyMagiq
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

5. In another terminal, from the project root, start React:

```powershell
Set-Location frontend
npm ci
npm run dev
```

6. Open `http://localhost:5173/manager`. Enter `admin@tinymagiq.com` and click **Continue with email** to open the manager workspace. Only `admin@tinymagiq.com` opens manager access. Other users must have an invited `@tinymagiq.com` account. A Gmail address receives ?You?re not on tinymagiq.com.? The email alone selects the existing account in this local development mode; no verification code is sent.

7. Build the Electron installer when you are ready to install the desktop app:

```powershell
Set-Location desktop
npm install
npm run dist:win
```

Copy `desktop/release/Tinymagiq_revised_exe.exe` to `desktop/releases/Tinymagiq_revised_exe.exe`. The website serves this installer from the device setup page. The same-PC local site address is `http://localhost:5173`; another computer needs a reachable HTTPS site. The Mac desktop app must be built on a Mac or macOS build service; see [desktop setup](desktop/README.md). API documentation is at `http://localhost:8000/docs`.

Email login is paused for now and will be implemented later. Local email-only access is available only in development mode, only from the same computer, and should never be exposed to a network. Production must use authenticated SMTP, `ENVIRONMENT=production`, and an HTTPS `WEB_ORIGIN`.

To stop the servers, press Ctrl+C in each terminal. On macOS, use `.venv/bin/python` and `cp`/`cd` equivalents. Open the Vite site using `localhost`, which matches the configured session and CSRF origin.

## Other platforms

- Windows and macOS: use the shared React/Electron desktop client in [desktop](desktop/README.md). It reuses the allowlisted Windows checks and adds macOS version, FileVault, and read-only firewall state.
- Android phones/tablets: use the shared React Native app in [mobile/companion](mobile/companion/README.md). Build the APK with Expo EAS cloud builders; Java/Android Studio are not needed on your PC. Configure the app's HTTPS service origin in EAS before building. The website serves the APK after you stage it in the configured release path. The shared source retains an iOS target for later.
- Apple Watch/Wear OS/other watches: [watch integration notes](watch/README.md). Guided checks work through the website; automatic watch integrations are unfinished.
- AirPods: register the exact model identifier. A manager records the exact-model firmware reference using an official HTTPS Apple URL and its verification date. Reference freshness is 30 days; firmware is compared for exact equality, never alphabetically. Employees enter firmware and submit evidence. Missing/stale references produce â€œCould not verify.â€

## Evidence and rules

Starter rules are explicitly marked as needing company review. Managers can change required flags, evidence freshness, accepted sources, guided-review requirements, and Defender signature-age thresholds. Every save creates a new version; devices need fresh checks under that version. Historical results retain the original rule version.

Screenshots are limited to PNG/JPEG, 5 MB and 16 megapixels; the server decodes/re-encodes them to remove metadata and stores them privately under generated names. Downloads require employee ownership or same-organization manager access. Sources stay automatic, confirmation, or screenshot; manager review is a separate decision with a reason. Helpers provide device-reported evidence, not hardware-backed attestation.

Required evidence defaults to 30-day freshness. File retention defaults to 90 days. Expired files cannot be downloaded. Run the following regularly with your scheduler to remove expired files and authentication records:

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m app.cli purge-expired
```

The command keeps historical evidence metadata. It does not silently schedule itself. Protected results, private uploads and audit records need a company-approved retention policy; database backup and eventual metadata deletion policies remain operational responsibilities.

## Tests and builds

```powershell
.\.venv\Scripts\python.exe -m pytest backend/tests -q
Set-Location frontend
npm run build
```

The fast test suite uses SQLite with foreign keys in memory **only for tests**, fake SMTP, parser fixtures and isolated accounts. It never changes host security settings. For actual PostgreSQL tests, install PostgreSQL tools on PATH, then run from the root:

```powershell
.\.venv\Scripts\python.exe scripts/test_postgres.py
```

That script creates a new authenticated PostgreSQL cluster on a random loopback port under `.runtime`, validates migration upgrade/check/downgrade/upgrade, runs tests, and stops the cluster. It never uses an existing database. Files are retained under the ignored `.runtime` directory for inspection. Do not manually set `TEST_DATABASE_URL` to a valuable database: tests recreate application tables.

Actual verification and limitations are recorded in [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Deployment requirements

Use a real HTTPS reverse proxy and a single origin for frontend and `/api`. Configure `ENVIRONMENT=production`, the exact HTTPS `WEB_ORIGIN`, a securely generated persistent secret, authenticated SMTP with TLS, strong database credentials, private durable storage, backups and a scheduled retention command. The local console email mode must be disabled. Preserve cookie/origin protections and keep PostgreSQL and private evidence storage behind the application.

Production start-up should apply Alembic migrations in a controlled release step. The helper must trust the server certificate; do not disable TLS validation. The Windows helper’s opt-in website-launch protocol requires a rebuilt executable; it opens the helper but still requires user confirmation for pairing and checks. Signed helper installers, OS-specific packaging, native app signing/distribution, background scheduling, company SSO and hardware-backed attestation are not delivered.

No live deployment, external email invitation, or real-device security scan was performed during implementation.



