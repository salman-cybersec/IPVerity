# Optional API providers

IPVerity's optional provider credentials are stored in the current Windows user's OS credential manager. They are not written to preferences, sent to the private backend, or synchronized to other IPVerity installations. Removing a key from one PC does not affect another PC.

## Existing scan integrations

These providers already have scan integrations in IPVerity:

- AbuseIPDB
- IPQualityScore
- ProxyCheck.io

FFraud is separate: the centrally configured FFraud service key is held server-side and is shared only through the enrolled private service. Do not put the central FFraud key in the optional provider list.

## Additional provider connection settings

The following providers have local Save, Test, and Remove controls. Test uses a fixed public test IP (8.8.8.8) and verifies API authentication/response shape. A successful test means the key can access that provider endpoint; it does **not** mean the provider's data is already included in IPVerity's scan result or risk score.

| Provider | Credential entry | API documentation |
|---|---|---|
| BigDataCloud | API key | https://www.bigdatacloud.com/docs/authentication |
| GreyNoise | API key | https://docs.greynoise.io/reference/v3ip |
| VirusTotal | API key | https://docs.virustotal.com/reference/ip-info |
| LevelBlue OTX | API key | https://otx.alienvault.com/api |
| IP-DB.com | API key | https://ip-db.com/en/api-docs |
| IPinfo | API token | https://ipinfo.io/developers |
| ipdata | API key | https://docs.ipdata.co/docs/getting-started |
| IPregistry | API key | https://ipregistry.co/docs/authentication |
| IPGeolocation.io | API key | https://ipgeolocation.io/documentation/ip-geolocation-api.html |
| IP2Location.io | API key | https://www.ip2location.io/ip2location-documentation |
| IP2Proxy | API key | https://www.ip2proxy.com/development |
| ipstack | Access key | https://ipstack.com/documentation |
| Scamalytics | username, then `|`, then API key | https://docs.scamalytics.com/ip-fraud-risk-api/v3/ |

The existing AbuseIPDB, IPQualityScore, and ProxyCheck.io controls remain available, giving 16 optional provider credential entries in total. Provider access, free quotas, and returned fields depend on the provider's current account tier. IPVerity does not advertise a paid endpoint as free.

## Important provider-specific notes

- GreyNoise's current v3 API documentation says API access requires an active subscription or Enterprise Trial.
- BigDataCloud's API-key endpoints have monthly volume limits; its free client-side endpoints are separate and are not used for this key test.
- Scamalytics requires both a username and API key. IPVerity's Test action uses the documented `test=1` mode to avoid consuming a live lookup credit, subject to Scamalytics' test-mode fair-use limit.
- VirusTotal notes that queried IoCs may be scanned and added to its community dataset. Do not test confidential or sensitive IP indicators.
- IP-DB.com currently documents a free daily allowance, but the applicable quota is controlled by IP-DB.com and can change.

## Providers not represented as connected

IPVoid, WHOX, and Maskbreak are not marked as API-connected in this build because a verified, documented public API authentication endpoint has not been established for each one. A website lookup page is not treated as an API integration. No fake Connected state is shown for them.


## Scan enrichment status

The following optional credentials now have best-effort scan adapters for globally
routable proxy exit IPs: GreyNoise, VirusTotal, LevelBlue OTX, IP2Proxy, and
Scamalytics. Their returned evidence is retained with provider attribution in
the consolidated proxy result. IP2Proxy positive proxy classification can
contribute a proxy signal; other provider-specific counters and scores are
exposed as evidence and are not converted into an invented universal score.

The remaining newly listed providers currently support local credential
Save/Test/Remove only. Authentication success does not mean their data is used
in scans. Optional-provider outages, invalid responses, and quota errors do
not change proxy connectivity status. Private, loopback, and non-global IP
addresses are not sent to these optional scan adapters.

VirusTotal lookups send the queried public IP to VirusTotal under its API
terms; do not configure this provider if that disclosure is not acceptable.
