# IPVerity Cloudflare backend (zero-cost starting setup)

This backend is separate from the Windows app. The desktop ZIP contains only the public Worker URL; all owner credentials remain in Cloudflare Worker Secrets.

## Free-tier expectations

Cloudflare Workers Free currently includes up to 100,000 requests/day and D1 includes daily read/write quotas. Limits can change and requests are rejected after quotas are reached. FFraud's own plan/credits remain separate and are never bypassed. This is a small-group/free-tier starting point, not an unlimited production service.

## 1. Create the D1 database

1. Sign in to Cloudflare using your own account.
2. Open **Workers & Pages** → **D1 SQL Database** → **Create database**.
3. Name it `ipverity-private-service`.
4. Open the database, choose **Console**, and run the complete contents of `backend/cloudflare/schema.sql`.
5. Copy the database ID. In `backend/cloudflare/wrangler.toml`, replace `REPLACE_WITH_YOUR_D1_DATABASE_ID` with that ID.

## 2. Create the Worker

1. Open **Workers & Pages** → **Create** → **Worker**.
2. Name it `ipverity-private-service`.
3. Open **Edit code** and replace the starter code with `backend/cloudflare/worker.js`.
4. In Worker **Settings** → **Bindings**, add a D1 database binding:
   - Variable name: `DB`
   - Database: `ipverity-private-service`
5. Deploy. Copy the Worker URL, for example `https://ipverity-private-service.<your-subdomain>.workers.dev`.

## 3. Add private secrets

Open Worker **Settings** → **Variables and Secrets** → **Add**. Add each item as a **Secret**, not a plain-text variable:

| Secret name | Value |
|---|---|
| `ENROLLMENT_CODE` | A new random value at least 32 characters long. Keep it private. |
| `FFRAUD_API_KEY` | Your FFraud API key |
| `IPVERITY_SMTP_USERNAME` | `ipverityofficial@gmail.com` |
| `IPVERITY_SMTP_APP_PASSWORD` | Your Google App Password (not the normal Gmail password) |
| `IPVERITY_SUPPORT_RECIPIENT` | `cypherXSamii@gmail.com` |
| `IPVERITY_SMTP_HOST` | `smtp.gmail.com` |

The Worker uses Gmail SMTP over implicit TLS on port 465. Do not put these values in GitHub, source code, the ZIP/EXE, or a screenshot. The App Password is not needed by the desktop clients.

## 4. Verify deployment

Open `https://YOUR-WORKER-URL/health`. It should return JSON with `"status":"ok"`.

Do not send the enrollment code or any API/password secret in this chat. The code is entered only in the app's Private Service enrollment field. Enroll only PCs you approve. Each PC receives its own device token, stored in Windows Credential Manager.

## 5. Important sharing and security facts

- You can share the same ZIP with multiple people after its default service URL is built into it. Each new PC still needs one-time enrollment using your private enrollment code; the code is not embedded in the ZIP.
- Do not embed a universal enrollment code or FFraud/Gmail credentials in the EXE. A person can extract them and spend your FFraud quota or send mail as your account.
- Limit enrollment-code sharing to trusted people. Revoke a device by setting its `revoked` value to `1` in the D1 `devices` table.
- GitHub Actions secrets are not runtime secrets for downloaded apps. Cloudflare Worker Secrets are the runtime secrets.
- Support transcript emails are sent only when the customer explicitly checks the consent box and closes the ticket. A successful ticket ID is recorded to prevent repeat delivery. Failed attempts release the reservation so the desktop's durable outbox can retry; a rare network failure after Gmail accepted a message may still require checking the mailbox before retrying.
- This Worker currently centralizes FFraud IP single/batch requests and support transcript delivery. Public-source news remains available through the desktop fallback. Other IP providers and bulk limits continue to follow their own integration and provider quotas.
