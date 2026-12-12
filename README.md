# IPVerity

**IP Intelligence & Quality Analysis**  
**Publisher:** CypherX Samii Company  
**Check. Analyze. Trust.**

IPVerity is a Windows desktop application for IP intelligence and authorized proxy quality analysis. It helps users review network information, investigate proxy connectivity, organize findings, and export reports while keeping local scan history and preferences on their device.

## Features

- IPv4 and IPv6 lookups with network ownership, ASN, registration, approximate location, and available privacy indicators.
- Consolidated, explainable risk estimates with supporting evidence and clear unavailable/unknown states.
- Proxy Detector for checking authorized proxy endpoints, connectivity, latency, exit IP, and available proxy/VPN/Tor/hosting indicators.
- Bulk Proxy Checker with mixed-format imports, duplicate-line tracking, progress, cancellation, result filters, and working-proxy exports.
- Bulk checks support up to **5,000 entries per run**, subject to the applicable service and account limits shown in the application.
- Dashboard summaries, risk trends, searchable local history, investigation notes, and IP comparison.
- Branded PDF and CSV reports for supported investigations and analysis.
- Email validation with clear result limitations.
- Security News and in-app Help.
- Light and dark appearance options.
- Windows installer and portable application package.
- Private in-app updates for eligible activated devices. The application automatically checks for available updates every ten minutes while connected to the internet.
- Existing installations require a one-time manual upgrade to updater-enabled version 0.1.1; later eligible updates can be installed through the private in-app update channel.

Risk estimates are indicators, not proof of malicious activity. Location is approximate, and missing or unavailable information must not be interpreted as proof that an IP address is safe. Proxy checks should only be performed on endpoints you own or are authorized to test.

## Windows

IPVerity supports Windows 10 and Windows 11.

Two Windows package types are built and published together for each validated `ipverity-vX.Y.Z` version tag:

- **Installer:** guided per-user setup, Start Menu shortcut, optional Desktop shortcut, and a standard uninstaller.
- **Portable:** `IPVerity-Windows-Portable-x64.zip`; extract it to a writable folder and launch `IPVerity.exe`; no installation wizard is required.

The Windows release workflow builds both packages from the tagged source, runs the Windows test suite and packaged-startup smoke test, verifies the CypherX Samii Company publisher metadata, tests fresh installation, in-place upgrade, shortcuts, and data-preserving uninstall, then attaches both verified packages to the matching GitHub Release. A release tag must match the version in `pyproject.toml`.

Application history and preferences are stored separately from the program files so they can be preserved across supported upgrades and uninstall/reinstall. Removing local data is a separate action.

The installer currently does not include an Authenticode digital signature. Windows may display an unknown-publisher or SmartScreen warning.

## Privacy and safe use

- Local lookup history, investigation notes, and preferences are stored on the user's device.
- Protect activation details and any credentials entered into the application.
- Never include passwords or private credentials in support requests.
- Proxy testing must be limited to systems and endpoints you are authorized to assess.
- Exported reports may contain investigation details; store and share them carefully.
- Treat risk estimates and geolocation as indicators, not definitive facts.

## Support

For installation, activation, or product support:

- **Email:** cypherXSamii@gmail.com
- **WhatsApp:** +92 339 3817860

When contacting support, include the IPVerity version, Windows version, the page where the issue occurred, and the exact error message. Never send passwords, private credentials, or proxy account details.

## Branding

IPVerity — *IP Intelligence & Quality Analysis*  
**CypherX Samii Company**
