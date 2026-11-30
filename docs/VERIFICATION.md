# Verification record

Initial implementation: 26 November 2026 (Asia/Calcutta).

- React/Vite production build: passed. No browser visual or interaction verification is claimed: the browser access host was unavailable.
- Initial backend suite: 35 passed using an in-memory SQLite fixture with foreign keys. SQLite is not the application database.
- PostgreSQL migration upgrade, Alembic model comparison, downgrade and re-upgrade: passed on an isolated PostgreSQL 18 cluster. The first full PostgreSQL test attempt encountered Windows temporary-directory permissions; a project-owned temporary directory is used for subsequent runs.
- Windows collectors: fixture parsing, fixed argument lists, unsupported IDs, permission errors and timeouts tested. No real host security commands were run.
- Native Android/iOS/watch builds: not run. JDK/Android SDK/Android Studio and Xcode/watch toolchains were unavailable. Native source is not a verified installable application.
- Local startup instructions use native PostgreSQL, FastAPI and Vite. No deployment was started.
- External SMTP, deployed HTTPS, helper keyring behavior, native app pairing on hardware and signed installers: not verified.

Final verification:

- Expanded PostgreSQL suite: **44 passed** on PostgreSQL 18, including concurrent single-use pairing, Android/iOS/macOS protocol fixtures, private helper-source downloads, guided Windows evidence, exact-model firmware references, request-size rejection and help-request isolation. Native device calls were not part of these fixtures.
- Expanded in-memory test suite: **43 passed, 1 skipped**. The skipped test explicitly requires PostgreSQL row-lock concurrency.
- Alembic upgrade/check/downgrade/re-upgrade passed with no model differences. Every created test cluster was stopped; its ignored files remain available under `.runtime`.
- React production build passed. The manager sign-in path returned HTTP 200 through the local Vite server. Python backend/helper/migration syntax compilation passed.
- One test-client deprecation warning remains: the installed Starlette version warns that its httpx adapter will be replaced by httpx2. No test failures resulted.

No company user accounts were provisioned, no external invitations were sent, and no production service was deployed. Run the documented create-manager command during setup.

## Electron and React Native implementation pass

- Backend tests: **44 passed, 1 skipped** on the in-memory SQLite fixture. The skipped test requires PostgreSQL row-lock behavior. The only warning is the existing Starlette/httpx test-client deprecation.
- Frontend production build: passed with Vite 7.3.8.
- Python backend/helper compile check: passed. Electron main/preload/Vite configuration passed Node syntax checks. Expo package/app/EAS JSON manifests parsed successfully.
- macOS firewall automatic check: covered by backend evaluation and collector parser fixtures. No physical Mac command was run.
- Electron renderer build and JavaScript syntax checks passed. The Windows installer rebuild reached packaging but failed when electron-builder could not access its required download (`connect EACCES ...:443`); the installer already staged in `desktop/releases` is an earlier build and does not include the new Defender scan-time fields.
- Expo dependency installation stalled without output and was stopped. The React Native TSX syntax parsed with esbuild, but the app was not type-checked or built. No Mac DMG, Android APK, or iOS IPA was produced or staged.
- Cleanup of retired Python/Tk and old native app sources was blocked by automatic review because the proposed deletion also removed build outputs and an existing executable. No legacy files were deleted; a narrower removal needs explicit approval.
- No physical Android or iOS device, Apple signing credentials, macOS build host, EAS cloud build, or production deployment was used. Mobile collector behavior therefore remains source-level until those builds are made and tested on devices.
