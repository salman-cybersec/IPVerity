# API integrations

IPVerity presents 15 built-in provider integrations in a three-column tile layout, plus one **Other API** tile for a user-defined service.

## Built-in providers

| Provider | Credential fields | Setup / API documentation |
|---|---|---|
| IPQualityScore | API key | https://www.ipqualityscore.com/documentation/proxy-detection-api/overview |
| ProxyCheck.io | API key | https://proxycheck.io/api/ |
| AbuseIPDB | API key | https://docs.abuseipdb.com/ |
| BigDataCloud | API key | https://www.bigdatacloud.com/docs/authentication |
| VPNDetection | API key | https://docs.vpndetection.io/get-started/first-lookup |
| Scamalytics | Username + API key | https://docs.scamalytics.com/ip-fraud-risk-api/v3/ |
| IP2Proxy | API key | https://www.ip2location.com/web-service/ip2proxy |
| IP2Location.io | API key | https://www.ip2location.io/ip2location-documentation |
| IPinfo | API token | https://ipinfo.io/developers |
| MaxMind | Account ID + license key | https://dev.maxmind.com/geoip/docs/web-services/requests/ |
| DB-IP | API key | https://db-ip.com/api/doc.php |
| GreyNoise | API key | https://docs.greynoise.io/reference/v3ip |
| VirusTotal | API key | https://docs.virustotal.com/reference/ip-info |
| AlienVault OTX | API key | https://otx.alienvault.com/api |
| CrowdSec CTI | API key | https://docs.crowdsec.net/u/cti_api/enrichment_api/ |

Each provider tile opens a dedicated setup guide with numbered steps and clickable account/API-documentation links. The dialog accepts that provider's credential format, validates it against the provider's documented HTTPS API, and saves it only after successful validation. Connected tiles show a green status dot. The provider detail page shows a masked saved credential, Change API Key, and red Disconnect action.

Scamalytics requires both username and API key. MaxMind requires account ID and license key. Scamalytics validation uses the provider's documented test mode. GreyNoise access may require an active subscription or trial. IP2Proxy's provider page currently notes that new web-service registrations may be unavailable; existing keys can still be tested.

## Other API

The custom tile accepts a service name, HTTPS validation endpoint, API key, and one of four generic authentication styles: Bearer, x-api-key, Key, or query parameter key. The endpoint must return JSON and accept a GET request. The user-defined name and endpoint are stored in local preferences; the API key is stored separately in the OS credential manager.

## Local security and connection semantics

Provider credentials are stored in the current Windows user's OS credential manager. They are not written to preferences, sent to IPVerity's private backend, or synchronized to other IPVerity installations. Custom provider metadata contains no API key.

A tile is marked **Connected** only after the provider-specific authentication check succeeds and the key is saved securely. Existing credentials from older builds must be revalidated before they receive the Connected state. Disconnect removes the saved credential from this PC.

The connection check makes a single low-volume test request using the public test IP 8.8.8.8 (or the provider's documented test mode). This may count against the provider's quota unless its API explicitly provides a free test mode. A successful connection confirms authentication and a valid response; it does not by itself mean that the provider's data is included in IPVerity's consolidated risk score.

## Scan enrichment

Existing scan adapters continue to use their current dedicated credentials and enrichment logic. Newly configurable providers are not silently added to scoring merely because their API key validates. Provider outages, invalid responses, and quota errors must not be converted into fabricated reputation or risk values.

VirusTotal states that queried IP indicators may be scanned and added to its community dataset. Do not connect it if disclosure of queried IP indicators to VirusTotal is not acceptable.
