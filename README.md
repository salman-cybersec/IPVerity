# IPVerity

**IP Intelligence & Quality Analysis**  
Launched by **CypherX Samii**  
**Check. Analyze. Trust.**

IPVerity is a Windows-first desktop application for IP intelligence and authorized proxy quality analysis. It is designed to keep scan history, investigation case notes, and application settings on the user's device.

## Current development status

The application includes:

- Public IPv4/IPv6 validation and multi-source IP intelligence lookups.
- Network ownership, ASN, RDAP registration, geolocation, and privacy/anonymization indicators where sources provide data.
- Explainable heuristic risk scoring with evidence contributions and explicit unavailable/unknown states.
- Read-only AbuseIPDB reputation lookup with secure credential-manager integration and evidence limitations.
- A local SQLite history and SOC-style dashboard with risk trends, risk distribution, network intelligence summaries, security events, risk-change timelines, IP investigation drill-down, and side-by-side IP comparison.
- Per-IP local investigation case notes and status tracking.
- Branded PDF and CSV exports for IP investigations, saved timelines, comparisons, and matching analyst case notes.
- Authorized bulk proxy connectivity checking with bounded concurrency, cancellation, progress reporting, filtering, and separate authenticated-proxy handling.
- Proxy quality/network analytics, searchable history, and credential-safe reports.
- A Windows portable application build workflow.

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
.\\.venv\\Scripts\\Activate.ps1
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

The **Tests** GitHub Actions workflow is manually dispatched. It runs the test suite on Ubuntu with Python 3.11 and 3.12. Its Windows test jobs use the configured self-hosted Windows runner and are also part of manual dispatch. A workflow run must complete successfully before a test pass can be claimed.

## Windows portable ZIP

The **Windows Portable ZIP Build** workflow is manually dispatched and requires the configured self-hosted Windows x64 runner to be online.

It creates one artifact:

- `IPVerity-Windows-x64` — contains `IPVerity-Windows-x64.zip`. Extract the ZIP and launch `IPVerity/IPVerity.exe`.

The workflow validates the executable's embedded product metadata before creating the ZIP. Workflow artifacts are retained for **90 days**, subject to the repository's artifact-retention policy. Downloaded ZIP files saved on your own computer do not expire.

This project currently targets a **portable ZIP only**. The workflow does not create an installer, publish a GitHub Release, or automatically build on every push. The packaged application still requires runtime verification on the target Windows computer before distribution.

## Privacy and safety

- Lookup history, investigation notes, and preferences are stored locally in the application's data directory.
- Do not commit API keys, credentials, proxy passwords, or personal scan data.
- Proxy testing must be limited to proxies the operator owns or is authorized to test.
- Proxy credentials must be masked in the UI, logs, local history, and exported reports.
- PDF/CSV report generation uses explicit field allowlists; analyst case notes are exported only when they belong to the IP being reported.
- Online provider responses may be incomplete or inaccurate. Show source coverage and lookup time, and do not interpret unavailable data as a clean result.
- Community reputation reports are user-submitted allegations and are not independently verified incidents.

## Current verification gates

1. Run the Ubuntu test matrix and investigate any failures.
2. Run the Windows test matrix using the self-hosted runner.
3. Build the latest portable ZIP on the self-hosted Windows x64 computer.
4. Launch the packaged application on Windows and verify core UI, network lookup, local storage, secure credential handling, and PDF/CSV exports.
5. Only then consider a public distribution/release process.

## Branding

IPVerity — *IP Intelligence & Quality Analysis*  
**Check. Analyze. Trust.**
