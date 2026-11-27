# IPVerity
**IP Intelligence & Quality Analysis**  
Launched by **CypherX Samii**  
**Check. Analyze. Trust.**

IPVerity is a Windows-first desktop application for IP intelligence and authorized proxy quality analysis. It is designed to keep scan history and application settings on the user's device.

## Current development status
This repository includes a PySide6 desktop foundation with validated public IPv4/IPv6 lookup, provider-attributed network/privacy fields, explainable heuristic risk scoring, local SQLite history, bulk authorized proxy connectivity checks, bounded concurrency, live progress, cancellation, searchable/filterable results, and credential-safe CSV/PDF reports. Windows portable packaging and an Inno Setup installer pipeline are configured. The first packaged artifacts still require runtime validation on a Windows machine before public release.

## Requirements
- Windows 10/11 (initial target)
- Python 3.11 or newer to run from source
- Internet connection for online IP intelligence lookups

## Run from source
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
python -m ipverity
```

## Tests
```powershell
pytest
```

## Windows downloads from GitHub Actions
The **Windows Desktop Build** workflow runs on pushes to `main`, version tags matching `v*`, or manual dispatch. It produces two workflow artifacts:
- `IPVerity-Windows-x64.zip` — portable application folder. Extract it and launch `IPVerity/IPVerity.exe`.
- `IPVerity-Setup-Windows-x64.exe` — per-user installer. It installs under the current user's Local AppData Programs folder, creates a Start Menu shortcut, and offers an optional desktop shortcut.

To retrieve a build artifact, open the repository's **Actions** tab, select a successful **Windows Desktop Build** run, and download the artifact from its Artifacts section. The repository is private, so GitHub sign-in and repository access are required. Workflow artifacts expire after 14 days. Creating and pushing a version tag such as `v0.1.0` also publishes a GitHub Release containing both Windows packages and generated release notes. The installer is currently unsigned; Windows SmartScreen may show an unknown-publisher warning. Runtime validation and code signing are required before public distribution.

## Privacy and safety
- Lookup history is stored locally in the user's application data directory.
- Do not commit API keys, credentials, proxy passwords, or personal scan data.
- Proxy testing must be limited to proxies the operator owns or is authorized to test.
- Proxy credentials must be masked in the UI, logs, local history, and exported reports. CSV/PDF report generation uses an explicit field allowlist.
- Online provider responses may be incomplete or inaccurate; always display source and lookup time.

## Planned milestones
1. Desktop foundation, input validation, provider lookup, local history, and explainable heuristic scoring.
2. IP quality enrichment: independent ASN/RDAP sources, network owner context, geolocation, and reputation feeds.
3. Authorized bulk proxy checker with bounded concurrency, cancellation, progress reporting, and secret masking.
4. Searchable/filterable proxy results, local proxy history, and credential-safe CSV/PDF reports.
5. Local preferences and history privacy controls; Windows portable build and installer automation (implemented); packaged-artifact runtime validation, signing, and reproducible release workflow remain planned.

## Branding
IPVerity — *IP Intelligence & Quality Analysis*  
Check. Analyze. Trust.
