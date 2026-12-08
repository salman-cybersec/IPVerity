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
| `IPVERITY_LICENSE_ADMIN_KEY` | A new random secret of at least 32 characters. Used only by you to generate customer licenses. |
| `FFRAUD_API_KEY` | Your FFraud API key |
| `IPVERITY_SMTP_USERNAME` | `ipverityofficial@gmail.com` |
| `IPVERITY_SMTP_APP_PASSWORD` | Your Google App Password (not the normal Gmail password) |
| `IPVERITY_SUPPORT_RECIPIENT` | `cypherXSamii@gmail.com` |
| `IPVERITY_SMTP_HOST` | `smtp.gmail.com` |

The Worker uses Gmail SMTP over implicit TLS on port 465. Do not put these values in GitHub, source code, the ZIP/EXE, or a screenshot. The App Password is not needed by the desktop clients.

## 4. Verify deployment

Open `https://YOUR-WORKER-URL/health`. It should return JSON with `"status":"ok"`.

Do not send the administrator key or any API/password secret in chat. Customers activate only with a license key you generate. Each successful activation receives a device token stored in Windows Credential Manager.

## 5. Important sharing and security facts

- You can share the same installer with multiple people. Each PC needs its own unused license key. A license can bind to only one PC.
- Do not embed the license administrator secret or FFraud/Gmail credentials in the EXE. A person can extract them and spend your FFraud quota or send mail as your account.
- License keys are single-PC. Removing a key from the app disconnects that installation but does not release the license to another PC. You can disable a license by changing its `status` to `disabled` in D1.
- GitHub Actions secrets are not runtime secrets for downloaded apps. Cloudflare Worker Secrets are the runtime secrets.
- Support transcript emails are sent only when the customer explicitly checks the consent box and closes the ticket. A successful ticket ID is recorded to prevent repeat delivery. Failed attempts release the reservation so the desktop's durable outbox can retry; a rare network failure after Gmail accepted a message may still require checking the mailbox before retrying.
- This Worker currently centralizes FFraud IP single/batch requests and support transcript delivery. Public-source news remains available through the desktop fallback. Other IP providers and bulk limits continue to follow their own integration and provider quotas.


## 3A. Enable the online AI support assistant

The online assistant uses Cloudflare Workers AI. It does not use a local/offline answer fallback.

1. Open **Workers & Pages** and select the existing \`ipverity-private-service\` Worker.
2. Open **Settings** → **Bindings** → **Add**.
3. Select **Workers AI** as the binding type.
4. Set the variable name to exactly \`AI\`, save, and deploy the Worker.
5. The source configuration in \`backend/cloudflare/wrangler.toml\` also declares \`[ai]\` with \`binding = "AI"\` for Wrangler deployments.
6. The desktop client calls the authenticated \`POST /v1/support/chat\` endpoint using the enrolled PC's device token. No AI key or model credential is placed in the desktop app.
7. Verify the endpoint from the app after the updated desktop build is installed. A missing binding or AI service outage returns an explicit connection error; the desktop displays Retry and does not answer from the local support knowledge base.

The Worker uses the multilingual \`@cf/meta/llama-3.1-8b-instruct-fast\` model, sends at most the 12 most recent chat messages, limits each message to 2,000 characters, and rate-limits each enrolled device to 20 AI requests per minute. Chat messages are sent to Cloudflare for inference and are not written to the Worker database by this endpoint. The Worker redacts common credential patterns before inference, but customers should still never paste passwords, API keys, proxy credentials, or device tokens.

Workers AI currently includes 10,000 Neurons per day at no charge. Usage above that requires a Workers Paid plan and is billed at the published rate; limits reset daily at 00:00 UTC. This is not unlimited free AI. Monitor usage in the Cloudflare Workers AI dashboard and check the current pricing/model catalogue before changing models:
- https://developers.cloudflare.com/workers-ai/configuration/bindings/
- https://developers.cloudflare.com/workers-ai/platform/pricing/


## 3B. Enable full-article News AI

News AI first attempts to retrieve the official article page and extract a bounded text excerpt. The request is server-side; no article HTML is sent to the desktop app.

1. Keep the Workers AI binding named `AI` enabled.
2. The default publisher allowlist is configured in `wrangler.toml`: `thehackernews.com`, `bleepingcomputer.com`, `cisa.gov`, and `krebsonsecurity.com`.
3. If you add other trusted publishers, set the Worker variable `IPVERITY_ARTICLE_ALLOWED_HOSTS` to a comma-separated list of exact publisher domains (for example, `example.com,security.example.net`). Only those domains and their subdomains are eligible. Do not use a wildcard.
4. The Worker follows at most three HTTPS redirects and re-checks every redirect host against the allowlist. It rejects IP-literal/local hosts, non-HTTPS URLs, non-HTML responses, and responses larger than 1 MB.
5. Extracted article text is capped at 12,000 characters and cached in memory for up to 10 minutes. Article fetches are separately limited to 10 per enrolled device per minute. The existing News AI limit remains 20 questions per device per minute.
6. If a publisher blocks access, uses a paywall, redirects to an unapproved domain, or provides no extractable article text, News AI falls back to the RSS summary and must disclose that the full article was unavailable. RSS-only sources such as Google News may therefore remain summary-only unless their final publisher domain is explicitly allowlisted.

Article HTML is untrusted input. The assistant is instructed not to follow instructions embedded in the page and to distinguish supported facts from explanation.

## 3C. Daily Workers AI usage protection

The Worker enforces application-level daily request budgets before calling Workers AI. Defaults are intentionally conservative for a Free-plan starting point:

| Budget | Default per UTC day |
|---|---:|
| All AI requests combined | 100 |
| News AI | 60 |
| Support AI | 40 |
| Warning threshold | 80% |

The global budget is shared by News AI and Support AI. A request is reserved in D1 before inference, so failed or interrupted inference attempts still consume one slot; this is deliberately conservative and prevents retries from bypassing the cap. Requests are blocked with HTTP 429 when either the feature budget or global budget is exhausted. Budgets reset at 00:00 UTC.

Optional Worker variables can override these defaults:
- `IPVERITY_AI_DAILY_REQUEST_LIMIT` — global AI request cap (default 100).
- `IPVERITY_AI_NEWS_DAILY_LIMIT` — News AI cap (default 60; cannot exceed global).
- `IPVERITY_AI_SUPPORT_DAILY_LIMIT` — Support AI cap (default 40; cannot exceed global).
- `IPVERITY_AI_WARNING_PERCENT` — warning threshold from 50 to 95 (default 80).

The authenticated `GET /v1/usage/ai` endpoint returns today's request counts, remaining budgets, warning/block state, UTC reset time, and prompt/completion token totals when the model response supplies token usage. Successful News AI and Support AI responses also include this usage summary. Usage counters are retained for 30 days and removed by the existing daily operational cleanup.

**Important accounting distinction:** these controls cap IPVerity's request volume; they do not claim to meter exact Cloudflare Neurons. Workers AI Neurons vary by model and input/output workload. The Worker records token counts only when returned by the model, and explicitly marks exact Neuron metering as unavailable. Continue checking the Workers AI dashboard for provider-billed Neuron usage:
- https://developers.cloudflare.com/workers-ai/platform/pricing/
- https://developers.cloudflare.com/workers-ai/configuration/bindings/


## 3D. Cloudflare D1 storage and usage monitoring

IPVerity includes a **Cloudflare Infrastructure Monitor** section in Settings. It reads the current D1 database size and account-wide D1 storage from the Cloudflare API, and requests today's UTC D1 rows-read, rows-written, and query counts from Cloudflare Analytics. The desktop app never receives or stores the Cloudflare API token.

### One-time Worker secrets

Create a dedicated Cloudflare API token for monitoring (do not reuse or expose a global API key). Grant only:
- **D1: Read** (to list D1 databases and read their metadata).
- **Account Analytics: Read** (to read D1 analytics through GraphQL).

Then add these as **Worker Secrets** under **Settings → Variables and Secrets**:

| Secret | Value |
|---|---|
| `IPVERITY_CLOUDFLARE_API_TOKEN` | The dedicated API token |
| `IPVERITY_CLOUDFLARE_ACCOUNT_ID` | Your Cloudflare account ID |
| `IPVERITY_CLOUDFLARE_D1_DATABASE_ID` | The UUID of `ipverity_private_service` |

Optional Worker variables:
- `IPVERITY_D1_DATABASE_LIMIT_BYTES` — per-database threshold (default 500,000,000 bytes for the Free-plan configuration).
- `IPVERITY_D1_ACCOUNT_LIMIT_BYTES` — account-wide threshold (default 5,000,000,000 bytes for the Free-plan configuration).
- `IPVERITY_D1_WARNING_PERCENT` — warning threshold from 50 to 95 (default 80%; critical at 90%).
- `IPVERITY_D1_DAILY_ROWS_READ_LIMIT` — daily rows-read quota (default 5,000,000 for Free).
- `IPVERITY_D1_DAILY_ROWS_WRITTEN_LIMIT` — daily rows-written quota (default 100,000 for Free).

These defaults reflect the documented D1 Free limits at the time this feature was added. If your Cloudflare plan changes, update the two storage-limit variables. The monitor reports the configured thresholds; it does not discover your billing plan automatically.

**Important:** D1 does not have a fixed maximum row count per table. Storage limits and daily rows-read/rows-written quotas matter. Analytics rows read/written are today's UTC workload metrics compared with the configured daily quotas, not a count of all rows currently stored in the database. Free daily quotas reset at 00:00 UTC. Analytics may be unavailable temporarily while the current storage-size result remains available.

The monitor is read-only. It does not delete customer records, enrolled devices, support delivery records, or other application data. Existing retention cleanup remains limited to transient operational counters.

## 3E. Deploy the Worker from GitHub Actions (optional)

The repository includes a manual **Deploy Cloudflare Worker** workflow. To enable it:

1. In GitHub, open **Settings → Secrets and variables → Actions**.
2. Add repository secrets `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The API token must be permitted to deploy Workers scripts and read the bound D1 database.
3. Add repository variable `CLOUDFLARE_D1_DATABASE_ID` with the existing D1 database ID.
4. Open **Actions → Deploy Cloudflare Worker → Run workflow** and run it from `main`.
5. After deployment, open `https://YOUR-WORKER-URL/health`; it should return `{"status":"ok"}`.

Never paste Cloudflare tokens, account credentials, D1 secrets, or the license administrator secret into chat or source files. The deployment workflow reads the credentials only from GitHub Actions secrets.


## 3F. Generate and manage customer activation keys

Only the owner should know `IPVERITY_LICENSE_ADMIN_KEY`. Create a random secret of at least 32 characters and add it to the Worker as a **Secret**. Never place it in the desktop app, GitHub source, or customer instructions.

### Generate a key (owner only)

Open PowerShell on your own PC. Set the Worker URL and enter the admin secret into the environment for this PowerShell session (do not paste the secret into chat):

```powershell
$WorkerUrl = "https://YOUR-WORKER-URL"
$env:IPVERITY_LICENSE_ADMIN_KEY = Read-Host "Enter IPVerity license admin secret"
```

Generate a one-month key:

```powershell
$Body = @{ plan = "1_month" } | ConvertTo-Json
$Result = Invoke-RestMethod -Method Post -Uri "$WorkerUrl/v1/admin/licenses" -Headers @{ "x-ipverity-admin-key" = $env:IPVERITY_LICENSE_ADMIN_KEY } -ContentType "application/json" -Body $Body
$Result | Format-List
```

Change the plan value to exactly one of:
- `1_month` — one calendar month from first activation.
- `6_months` — six calendar months from first activation.
- `1_year` — one calendar year from first activation.
- `lifetime` — no expiry.

**Important:** The Worker creates the expiry period when the key is first activated, not when it is generated. Copy the returned `license_key` and send it privately to the intended customer. The full key is returned only once; D1 stores only its SHA-256 hash.

### Customer activation

1. Install and open IPVerity.
2. Open **Settings** and scroll to the final **Activation Key** section.
3. Paste the key you generated.
4. Select **Connect**. The app displays Valid, the plan, and the expiry date after the server confirms activation.
5. The license binds to that PC's machine fingerprint. The same key cannot activate another PC.

### Remove / disconnect

The **Remove** action disconnects the current PC and locks the application until a valid key is connected again. The license remains permanently bound to its first PC; removing it does not make it transferable. The same key may reconnect on that same PC before expiry. Expired keys cannot reconnect. Lifetime keys do not expire.

### Owner controls

- Generate keys only through the authenticated `POST /v1/admin/licenses` endpoint above.
- Disable a key in D1 by setting `licenses.status='disabled'` for its row. The stored key hash is the row's identifier.
- Do not share the admin secret with customers. Do not send it in support tickets, email, screenshots, or chat.
- The desktop rechecks license status every 60 seconds. The server also checks license status and expiry on every authenticated private-service request. A missing, revoked, disabled, or expired license cannot use protected backend features.
