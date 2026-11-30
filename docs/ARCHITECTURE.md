# Architecture and protocol

```mermaid
flowchart LR
  E[Employee browser] --> W[React / Vite website]
  M[Manager browser] --> W
  W --> A[FastAPI]
  DE[Electron desktop app<br/>Windows + macOS] -->|Pair + outbound job polling| A
  RN[React Native app<br/>Android + iPhone/iPad] -->|Pair + foreground check requests| A
  A --> P[(PostgreSQL)]
  A --> F[Private screenshot storage]
  A --> S[SMTP]
  A --> X[openpyxl Excel reports]
```

The desktop renderer uses context isolation, disabled Node integration, a sandbox, a strict content security policy, and a preload bridge with only pairing, status, and unpair operations. The Electron main process runs a fixed OS-specific collector allowlist and does not elevate. The mobile app has a shared React Native interface with small Kotlin and Swift collectors for platform-supported fields. It runs while open, not as a background service.

Browser sessions use opaque, hashed server-side tokens, HttpOnly SameSite cookies and an origin + per-session CSRF token for writes. Production cookies require HTTPS. Login codes are HMAC-hashed, expire after 10 minutes, permit five guesses, and are consumed transactionally. Persistent email/IP request limits and PostgreSQL advisory locks coordinate limits across workers. No self-registration or role input is accepted.

Device apps redeem a 48-bit single-use pairing code expiring after five minutes. Each receives an independent random credential stored as a hash server-side and encrypted OS-side. Pairing replacement and unpair revoke prior credentials. Native clients do not use browser sessions. The server binds jobs/submissions to the credential's device, owner, and organization.

```mermaid
sequenceDiagram
  participant B as Employee website
  participant A as FastAPI
  participant C as Electron or React Native app
  B->>A: Register device + request one-time code
  A-->>B: Code + expiry
  C->>A: Redeem code + matching platform
  A-->>C: Device-scoped credential
  B->>A: Create allowlisted check job
  C->>A: Poll next job while open
  A-->>C: Job ID + fixed check IDs
  loop Approved checks only
    C->>A: Report progress
    C->>C: Read selected OS fields
  end
  C->>A: Submit exact results + time + app version
  A->>A: Validate + evaluate saved rule version
  B->>A: Refresh device results
  A-->>B: Status, evidence source, timestamps, next steps
```

The API does not accept arbitrary commands. A completed job cannot be resubmitted. Time windows and unique run/job constraints protect against replay and duplicates. Interrupted jobs time out after 10 minutes; no successful result is manufactured. Credentials and device-reported results are not hardware attestation, so a compromised device may report false data.

PostgreSQL is the source of truth for organizations, users, invitations, sessions, devices, pairing codes/credentials, check definitions, versioned rules, jobs, runs/results, evidence/reviews, help, firmware references, and audit events. All stored timestamps are UTC; API timestamps include Z, and the UI formats them in the viewer's timezone.

Each run references its original rule snapshot. The device view selects the latest result for each current check and applies accepted evidence source, review state, and freshness. A rule change requires a new result. Current failed required evidence outranks incomplete evidence, which outranks outdated evidence. Optional checks do not determine overall status. An empty required set is incomplete, not passed.

Primary API families: `/api/auth`, `/api/invitations`, `/api/employees`, `/api/devices`, `/api/helpers`, `/api/reviews`, `/api/evidence`, `/api/rules`, `/api/help`, `/api/firmware`, `/api/reports`. Schemas and errors are available at `/docs`.
