# IPVerity Private Service

This folder is deployed separately from the Windows desktop ZIP. It is not imported by
the desktop build and contains no production credentials.

## What it provides

- Temporary device enrollment using `IPVERITY_ENROLLMENT_CODE`, limited to five attempts per source IP per minute; each installation
  receives a unique random bearer token. Keep the code private and rotate it after
  enrolling the approved PCs. Only a SHA-256 token hash is stored.
- Authenticated support ticket transcript delivery to the configured support recipient. The
  desktop queues the full transcript locally and submits it once when a ticket closes;
  explicit `consent_to_email: true` is required. Ticket IDs are idempotent after successful
  delivery so reopening/retrying a sent ticket does not send a second email.
- Centralized authenticated FFraud IP lookup. The FFraud key remains server-side.
- Request-size limits, per-device in-memory rate limiting, HTTPS expected at the
  reverse proxy/hosting platform, and no-store response headers.

## Required private environment secrets

Set these in the hosting provider's secret manager, never in Git, the desktop app,
a public ZIP, screenshots, or support chat:

- `IPVERITY_ENROLLMENT_CODE`: long random temporary enrollment code; rotate it after enrolling all approved PCs.
- `IPVERITY_SMTP_USERNAME`: `ipverityofficial@gmail.com`.
- `IPVERITY_SMTP_APP_PASSWORD`: Google App Password (not the Gmail account login password).
- `IPVERITY_SUPPORT_RECIPIENT`: `cypherXsamii@gmail.com`.
- `IPVERITY_FFRAUD_API_KEY`: FFraud API key.
- `IPVERITY_DB_PATH`: path on a persistent private volume.

Copy `backend/.env.example` only as a local reference. Do not commit a populated .env.

## Run locally for development

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r backend/requirements.txt
$env:IPVERITY_ENROLLMENT_CODE = "replace-with-a-long-random-value"
$env:IPVERITY_SMTP_USERNAME = "ipverityofficial@gmail.com"
$env:IPVERITY_SMTP_APP_PASSWORD = "set-a-Google-App-Password"
$env:IPVERITY_SUPPORT_RECIPIENT = "cypherXsamii@gmail.com"
$env:IPVERITY_FFRAUD_API_KEY = "set-FFraud-key"
py -m uvicorn backend.app:app --host 127.0.0.1 --port 8080
```

Do not expose this development server directly to the internet. Production must use
HTTPS, a persistent database volume, secret-manager configuration, monitoring, and
a deployment-specific firewall. The in-memory rate limiter is per process; use a
shared rate-limit store before horizontal scaling.

## API

- `GET /health`
- `POST /v1/devices/enroll` with `{"enrollment_code":"...","device_label":"PC 1"}`
- `POST /v1/support/tickets/close` with bearer device token, ticket ID, customer contact,
  close metadata, complete transcript, and `consent_to_email: true`.
- `POST /v1/support/messages` remains as a legacy single-message endpoint; the desktop
  transcript workflow does not use it.
- `POST /v1/ffraud/ip` with bearer device token and `{"ip":"8.8.8.8"}`\n- `POST /v1/ffraud/batch` with bearer device token and `{"ips":["8.8.8.8","1.1.1.1"]}` (maximum 100 public IPs per request).

Enrollment returns a device token once. The desktop client must store it in the
operating-system credential manager. Revoke a device by setting its `revoked`
column to 1 in the service database. Do not email support conversations without
clear user notice and affirmative consent.


## Shared cybersecurity news

- Enrolled desktop clients call `GET /v1/news` with their per-device bearer token.
- The service aggregates public RSS/Atom headlines centrally from The Hacker News, BleepingComputer, CISA Advisories, CISA News, CISA ICS Advisories, and Krebs on Security.
- The shared cache refreshes at most once every 15 minutes when clients request news; the desktop app polls in the background every 15 minutes. All enrolled PCs receive the same cached headline set.
- A feed outage does not erase the last successful cached articles. Feed status is returned separately.
- News is informational only. Article text or an IP address mentioned in an article is never converted into malicious-IP evidence or a risk-score signal.
- The desktop keeps its existing direct public-feed reader as a fallback when this service is not configured or temporarily unavailable.
