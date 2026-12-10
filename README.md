# IPVerity

**IP Intelligence & Quality Analysis**  
Launched by **CypherX Samii**  
**Check. Analyze. Trust.**

IPVerity is a Windows-first desktop application for IP intelligence and authorized proxy quality analysis. It is designed to keep scan history, investigation case notes, and application settings on the user's device.

## Current development status

The application includes:

- Public IPv4/IPv6 validation and multi-source IP intelligence lookups using ipwho.is and ipapi.co, with an unauthenticated IPinfo fallback when both primary providers fail.
- Optional, non-commercial ip-api.com proxy/hosting flag helper (not a maliciousness reputation source; HTTP transport and service terms limit its suitability for production integration).
- Network ownership, ASN, RDAP registration, geolocation, and privacy/anonymization indicators where sources provide data. The no-token IPinfo fallback is deliberately reserved for primary-provider outages because its public endpoint has a shared 1,000-request/day client-IP limit.
- Explainable heuristic risk scoring with evidence contributions and explicit unavailable/unknown states.
- Read-only AbuseIPDB reputation lookup with secure credential-manager integration and evidence limitations.
- A local SQLite history and SOC-style dashboard with risk trends, risk distribution, network intelligence summaries, security events, risk-change timelines, IP investigation drill-down, and side-by-side IP comparison.
- Per-IP local investigation case notes and status tracking.
- Branded PDF and CSV exports for IP investigations, saved timelines, comparisons, and matching analyst case notes.
- Authorized bulk proxy connectivity checking with bounded concurrency, cancellation, progress reporting, filtering, exact imported/checked counts, and separate authenticated-proxy handling.
- A focused public-source Proxy Detector for proxy, VPN, Tor, hosting, residential-proxy and threat-feed indicators without requiring a paid API key.
- Bulk proxy exit-IP enrichment now checks the Feodo Tracker, Blocklist.de and SANS DShield public feeds in one shared feed pass, displays match counts in the results table, and includes matched-feed evidence in the IPVerity risk estimate.
- Public IP intelligence provider traffic is globally capped at eight concurrent HTTP requests across simultaneous bulk lookups; HTTP 429/503 responses receive one bounded retry (maximum one-second wait), reducing provider overload without hiding unavailable-source states.
- One-click copy and generic TXT export of working proxies in their original input format, with source-line tracking so credential variants are not mixed up.

The bulk proxy checker auto-detects mixed input formats in **Any format** mode:

```text
192.0.2.10:8080
192.0.2.10:8080:username:password
username:password@192.0.2.10:8080
username:password@gw.dataimpulse.com:1155
http://username:password@192.0.2.10:8080
socks4://username:password@proxy.example.net:1080
socks5://username:password@proxy.example.net:1080
https://proxy.example.net:443
[2001:4860:4860::1]:1080
```

Bulk proxy checking automatically selects bounded concurrency, connection timeout, total timeout and retry settings based on batch size. These settings are hidden from the user and prioritize throughput for large imports while retaining a longer verification window for small batches. Timeouts remain Slow/Unverified rather than confirmed dead proxies. Exit-IP country/ISP/ASN and available proxy/VPN/Tor/hosting enrichment is enabled by default so bulk results include intelligence where public sources provide it; it runs automatically for completed exit-IP lookups. Public-provider rate limits and field coverage still apply.

### Free-plan bulk batch limit

- Without a supported provider API key, Bulk Proxy Checker accepts up to **100 proxy entries per run**. After each batch completes, users can start another batch of up to 100 as often as they want. There is no daily, monthly, or lifetime batch quota.
- A configured supported provider key — including an FFraud free-tier key, IPQualityScore, ProxyCheck.io, or AbuseIPDB — raises the per-run application cap to **5,000 entries**. Provider-specific credits, quotas, rate limits, and charges still apply; IPVerity does not bypass them.
- An arbitrary API key cannot be used automatically: each provider must have a real integration and its own authentication/response handling. Scamalytics is not yet integrated and must not be presented as a supported key until its adapter and credential settings are implemented.
- The same limitation and explanation are displayed at the bottom of Bulk Proxy Checker and in the in-app **Terms & Policy** page.
- IP Lookup is not subject to the private-service device-enrollment limit. The five-attempts-per-minute rule applies only to PC enrollment/connection.
- Proxy quality/network analytics, searchable history, and credential-safe reports.
- A Windows installer build workflow with Start Menu and optional Desktop shortcuts.
- Private in-app software updates for active licensed devices, with owner-only publishing/rollback, private Cloudflare R2 storage, SHA-256 verification, and an owner-controlled minimum required version.

Provider data can be incomplete, stale, or inconsistent. Risk scores are heuristic indicators, not proof of malicious activity. Missing reputation evidence is not proof that an IP is safe. Investigation exports contain saved observations and do not trigger a live recheck.

## Requirements

- Windows 10/11 for the primary packaged target.
- Python 3.11 or newer to run from source.
- Internet access for online IP intelligence lookups.
- AbuseIPDB API key only for AbuseIPDB reputation evidence; other lookup features may work without it.

## Run from source

PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
python -m ipverity
```

## Tests

Run locally:

```powershell
python -m compileall -q src tests
python -m pytest -q
```

The **Tests** GitHub Actions workflow runs on GitHub-hosted Ubuntu with Python 3.11 and 3.12 on pushes to `main`, pull requests, and manual dispatch. A workflow run must complete successfully before a test pass can be claimed.

## Additional IP and email intelligence

- **FFraud** supports public IP/email checks and authenticated IP/email intelligence. Its API key is stored in the operating-system credential manager; authenticated bulk IP enrichment is sent in batches of up to 100.
- **ProxyCheck.io v3** provides proxy/VPN/Tor/hosting indicators, network allocation, approximate location, confidence and provider risk signals. Single-IP lookup can use its public allowance; an optional key is securely stored and verified with a real API request.
- Bulk ProxyCheck enrichment requires a saved API key, uses batches of up to 1,000 IPs, and is conservatively capped at 1,000 queries per UTC day in the local database. Provider usage limits still apply; reservations are not refunded after timeouts.
- External provider risk values remain separate evidence and are not treated as proof of malicious activity. IPVerity's consolidated score is an explainable estimate, not a guarantee.

## Windows installer

The **Windows Installer Build** workflow uses GitHub-hosted Windows. It runs for pull requests targeting `main`, pushes to `main`, and manual dispatch.

It builds and validates the packaged desktop application, performs a Windows startup smoke test, compiles the Inno Setup wizard, and uploads two separate artifacts:

- `IPVerity-Windows-Installer-x64` — contains `IPVerity-Setup-Windows-x64.exe`, the per-user Windows installer.
- `IPVerity-Windows-Portable-x64` — contains `IPVerity-Windows-Portable-x64.zip`, the portable application folder. Extract the ZIP to a writable folder and launch `IPVerity.exe`; no installer is required.

Both artifacts are retained for 90 days. They are GitHub Actions artifacts, not permanent GitHub Release assets. The owner can publish the installer artifact through the private Software Update Publisher in the owner License Dashboard; customer update packages are stored in private Cloudflare R2, not public GitHub Releases.

The setup wizard lets the user choose the installation directory, creates a Start Menu shortcut, offers a checked-by-default Desktop shortcut, and can launch IPVerity after setup. Windows registers the app in Installed Apps / Apps & Features with a normal uninstaller. The installer is per-user and does not require administrator privileges by default.

Application data is stored separately under `%LOCALAPPDATA%\\IPVerity`. The installer marks this directory to remain on uninstall, preserving local scan history and preferences across upgrades and uninstall/reinstall. API credentials remain in the Windows credential manager. Removing personal data is a separate manual action.

Closing the main IPVerity window is configured to quit the application rather than leave a hidden tray process. The desktop client checks the private update channel shortly after startup and every ten minutes while running. Active licensed devices can receive owner-published updates; downloaded installers are SHA-256 verified before launch. The owner can also enforce a minimum supported version. Existing 0.1.0 installations require a one-time manual upgrade to updater-enabled version 0.1.1; later updates can be delivered through the private channel.

The Windows build workflow also runs automated fresh-install, in-place-upgrade, shortcut, uninstall, and data-preservation checks against a test profile. It verifies the packaged EXE metadata and performs a startup smoke test. The latest successful build completed these checks and uploaded both artifacts. These CI checks do not replace a real-machine acceptance test on the target Windows PC.

The installer is currently not Authenticode-signed. Windows may therefore display an unknown-publisher or SmartScreen warning. A trusted publisher identity requires a genuine code-signing certificate issued to the publisher and secure handling of its private key; do not treat an unsigned build as signed.

## Privacy and safety

- Lookup history, investigation notes, and preferences are stored locally in the application's data directory.
- Do not commit API keys, credentials, proxy passwords, or personal scan data.
- Proxy testing must be limited to proxies the operator owns or is authorized to test.
- Proxy credentials must be masked in the UI, logs, local history, and exported reports.
- PDF/CSV report generation uses explicit field allowlists; analyst case notes are exported only when they belong to the IP being reported.
- Online provider responses may be incomplete or inaccurate. Show source coverage and lookup time, and do not interpret unavailable data as a clean result.
- Community reputation reports are user-submitted allegations and are not independently verified incidents.

## Release verification status

Completed on the latest main-branch build:
- Ubuntu CI and test workflows passed.
- Windows package build, EXE metadata verification, and startup smoke test passed.
- Installer creation and automated fresh-install, upgrade, shortcut, uninstall, and user-data-preservation checks passed.
- Portable ZIP and installer artifacts were both uploaded successfully.

Still required before broad public distribution:
- Install and launch the installer on a real target Windows PC; verify activation, network lookup, local history, preferences, credential handling, and PDF/CSV exports.
- Test the portable ZIP by extracting it to a writable folder and launching the application.
- Decide whether to obtain and configure a genuine Authenticode code-signing certificate. The current installer is unsigned.
- Publish permanent versioned GitHub Release assets separately; Actions artifacts expire after 90 days.

## Branding

IPVerity — *IP Intelligence & Quality Analysis*  
**Check. Analyze. Trust.**


### Duplicate proxy entries

Bulk Proxy Checker now checks every valid imported line independently, including duplicate proxy endpoints. Each result retains its original input line number, so repeated endpoints and credential variants remain traceable and working-proxy TXT exports map back to the correct original lines. The duplicate count is reported as included entries rather than silently skipped rows.


### Bulk scan cancellation

Stopping a bulk scan now propagates cancellation through both proxy-exit metadata lookups and public threat-feed enrichment. Pending provider tasks are cancelled where possible, while already-running HTTP requests are allowed to unwind under their configured timeouts without delaying the desktop worker. Feed errors are attributed to the individual feed, and feed outages never change a successful proxy connectivity result.


Bulk proxy results also expose the number of live IP intelligence providers that returned data. Hover the **IP data sources** column to inspect per-source availability, field coverage, provider comparison, and concise provider errors. A provider outage does not change a working proxy's connectivity status.


## Optional professional provider integration

- **IPQualityScore Proxy & VPN Detection API** can be configured in Settings. Its private key is stored in the operating system credential manager. When configured, IPVerity displays the provider's actual fraud score and returned proxy/VPN/Tor, abuse, ISP, ASN and location fields separately from IPVerity's own risk estimate.
- The Bulk Proxy Checker includes an explicit **Use IPQualityScore API** opt-in. It is off by default because IPQS requests may consume account credits; enabling it makes one provider request per unique working exit IP, subject to the user's plan and rate limits.
- Provider failures, invalid keys, rate limits and insufficient credits are shown as provider status/errors; IPVerity does not convert them into a zero fraud score.
- Official documentation: https://www.ipqualityscore.com/documentation/proxy-detection-api/overview
- Bulk proxy checking uses automatic batch-size-aware settings. Timeouts are classified as slow/unverified where appropriate, not automatically as confirmed dead proxies.
