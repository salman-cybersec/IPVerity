# IPVerity
**IP Intelligence & Quality Analysis**  
Launched by **CypherX Samii**  
**Check. Analyze. Trust.**

IPVerity is a Windows-first desktop application for IP intelligence and authorized proxy quality analysis. It is designed to keep scan history and application settings on the user's device.

## Current development status
This repository contains the initial application foundation. The first milestone is a local desktop shell with validated single-IP lookup and local SQLite history. Bulk proxy testing, reputation feeds, exports, and installer automation are planned milestones and are not represented as completed features.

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

## Privacy and safety
- Lookup history is stored locally in the user's application data directory.
- Do not commit API keys, credentials, proxy passwords, or personal scan data.
- Proxy testing will be limited to proxies the operator owns or is authorized to test.
- Proxy credentials must be masked in the UI, logs, and exported reports.
- Online provider responses may be incomplete or inaccurate; always display source and lookup time.

## Planned milestones
1. Desktop foundation, input validation, provider abstraction, local history.
2. IP quality enrichment: ASN, network owner, geolocation, privacy and reputation signals.
3. Authorized bulk proxy checker with bounded concurrency, cancellation, and secret masking.
4. Searchable history, CSV/PDF reports, settings and data-source management.
5. Windows installer, signed/reproducible release workflow, and cross-platform packaging evaluation.

## Branding
IPVerity — *IP Intelligence & Quality Analysis*  
Check. Analyze. Trust.
