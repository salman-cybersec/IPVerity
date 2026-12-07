# IPVerity Cloudflare backend

This backend is separate from the Windows app. The desktop ZIP contains only the public Worker URL; owner credentials remain in Cloudflare Worker Secrets.

## Free-tier expectations

Cloudflare Workers and D1 have usage quotas that can change. Requests may be rejected when quotas are reached. FFraud's own plan and credits are separate and are never bypassed. This is a free-tier starting point, not an unlimited production service.

## 1. Create the D1 database

1. Sign in to Cloudflare.
2. Open **Workers & Pages** → **D1 SQL Database** → **Create database**.
3. Name it `ipverity-private-service`.
4. Open the database, choose **Console**, and run the complete contents of `backend/cloudflare/schema.sql`.
5. Keep the database ID private. Configure the Worker D1 binding with variable name `DB` and this database.

## 2. Create or update the Worker

1. Open **Workers & Pages** and select the existing `ipverity-private-service` Worker (or create it if this is a new setup).
2. Open **Edit code**.
3. Replace the Worker source with the complete current contents of `backend/cloudflare/worker.js` from the repository's `main` branch.
4. Confirm the D1 binding is named `DB` and points to `ipverity-private-service`.
5. Save and deploy. Do not create a second Worker if the existing desktop app is already configured with the current Worker URL.

For a command-line deployment, use Wrangler from the `backend/cloudflare` directory after installing and authenticating Wrangler. Set the real D1 database ID in `wrangler.toml` before running `npx wrangler deploy`. Never commit a real secret or database credential.

## 3. Configure private Worker secrets

In Worker **Settings** → **Variables and Secrets**, add or verify each item as a **Secret**, not a plain-text variable:

| Secret name | Purpose |
|---|---|
| `ENROLLMENT_CODE` | Private enrollment code, at least 32 characters |
| `FFRAUD_API_KEY` | FFraud API key |
| `IPVERITY_SMTP_USERNAME` | `ipverityofficial@gmail.com` |
| `IPVERITY_SMTP_APP_PASSWORD` | Google App Password, not the normal Gmail password |
| `IPVERITY_SUPPORT_RECIPIENT` | `cypherXSamii@gmail.com` |
| `IPVERITY_SMTP_HOST` | `smtp.gmail.com` |

The Worker sends Gmail SMTP over implicit TLS on port 465. Do not put these values in GitHub, source code, the ZIP/EXE, or screenshots. The App Password is not needed by desktop clients.

## 4. Verify the deployed Worker

Open `https://YOUR-WORKER-URL/health`. It should return JSON with `"status":"ok"`.

After deploying a Worker update, verify that health endpoint again, then close a test support ticket from an enrolled app and confirm that the full ticket email arrives at `cypherXSamii@gmail.com`. A successful health response alone does not prove SMTP delivery.

## 5. Support ticket email policy

- The app displays its Privacy Policy and Terms before access and requires acceptance of the current policy version.
- The first time Support is used on an installation, the customer enters their name, Gmail address, and phone/WhatsApp number. The profile is saved locally for that installation and reused for later tickets on that PC.
- Every ticket closure is intended to send the customer details, installation ID, ticket number, opened/closed timestamps, close reason, and complete transcript to `cypherXSamii@gmail.com`, including tickets resolved by the AI or closed after inactivity.
- The separate support-email checkbox has been removed. The current accepted Privacy Policy and Terms version is checked by the app, local outbox, and Worker before transcript delivery.
- Failed delivery attempts remain in the desktop's durable outbox for retry. Actual email delivery must still be verified with a real test ticket.
- A fresh installation collects a new support profile. Keep the app's local data separate between PCs; do not use shared roaming profile storage if installation isolation is required.

## 6. Device and service security

- Each PC receives its own device token, stored in Windows Credential Manager.
- Never embed a universal enrollment code, FFraud key, or Gmail credentials in the EXE. A person can extract them and consume provider quota or send mail as your account.
- Revoke a device by setting its `revoked` value to `1` in the D1 `devices` table.
- GitHub Actions secrets are not runtime secrets for downloaded apps. Cloudflare Worker Secrets are the runtime secrets.
- The Worker centralizes FFraud IP single/batch requests and support transcript delivery. Public-source news uses the desktop fallback. Provider limits and Cloudflare quotas still apply.
