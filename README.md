# IPVerity
**IP Intelligence & Quality Analysis**  
Launched by **CypherX Samii**  
**Check. Analyze. Trust.**

IPVerity is a Windows-first desktop application for IP intelligence and authorized proxy quality analysis. It is designed to keep scan history and application settings on the user's device.

## Current development status
This repository includes a PySide6 desktop foundation with validated public IPv4/IPv6 lookup, provider-attributed network/privacy fields, explainable heuristic risk scoring, local SQLite history, bulk authorized proxy connectivity checks, bounded concurrency, live progress, cancellation, searchable/filterable results, and credential-safe CSV/PDF reports. Windows portable packaging is configured with PyInstaller, including Windows product/version metadata. The first packaged-artifact validation and installer automation remain future milestones.

## Requirements
- Windows 10/11 (initial target)
- Python 3.11 or newer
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

## Windows portable build
The GitHub Actions workflow **Windows Desktop Build** can be started manually from the Actions tab or by pushing a version tag matching `v*`. It builds an onedir application and uploads `IPVerity-Windows-x64.zip` as a workflow artifact. The artifact is a portable application folder, not an installer. Extract the ZIP and launch `IPVerity/IPVerity.exe` on a compatible Windows machine. The first Windows artifact still requires runtime validation before public release.

## Privacy and safety
- Lookup history is stored locally in the user's application data directory.
- Do not commit API keys, credentials, proxy passwords, or personal scan data.
- Proxy testing will be limited to proxies the operator owns or is authorized to test.
- Proxy credentials must be masked in the UI, logs, local history, and exported reports. CSV/PDF report generation uses an explicit field allowlist.
- Online provider responses may be incomplete or inaccurate; always display source and lookup time.

## Planned milestones
1. Desktop foundation, input validation, provider lookup, local history, and explainable heuristic scoring.
2. IP quality enrichment: independent ASN/RDAP sources, network owner context, geolocation, and reputation feeds.
3. Authorized bulk proxy checker with bounded concurrency, cancellation, progress reporting, and secret masking.
4. Searchable/filterable proxy results, local proxy history, and credential-safe CSV/PDF reports.
5. Local preferences and history privacy controls (implemented); Windows portable-build configuration and version metadata (implemented); packaged-artifact validation, installer, and signed/reproducible release workflow remain planned.

## Branding
IPVerity — *IP Intelligence & Quality Analysis*  
Check. Analyze. Trust.
