# IPVerity
**IP Intelligence & Quality Analysis**  
Launched by **CypherX Samii**  
**Check. Analyze. Trust.**

IPVerity is a Windows-first desktop application for IP intelligence and authorized proxy quality analysis. It is designed to keep scan history and application settings on the user's device.

## Current development status
This repository contains the early desktop application foundation: validated public IPv4/IPv6 lookup, provider-attributed network/privacy fields, an explainable heuristic risk score, and local SQLite history. Bulk proxy testing, independent reputation feeds, exports, and installer automation remain planned milestones and are not represented as completed features.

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
1. Desktop foundation, input validation, provider lookup, local history, and explainable heuristic scoring.
2. IP quality enrichment: independent ASN/RDAP sources, network owner context, geolocation, and reputation feeds.
3. Authorized bulk proxy checker with bounded concurrency, cancellation, and secret masking.
4. Searchable history, CSV/PDF reports, settings and data-source management.
5. Windows installer, signed/reproducible release workflow, and cross-platform packaging evaluation.

## Branding
IPVerity — *IP Intelligence & Quality Analysis*  
Check. Analyze. Trust.
