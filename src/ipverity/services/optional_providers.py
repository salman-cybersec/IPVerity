"""Connection checks for optional, per-PC IP intelligence provider keys.

These checks verify authentication only. They do not change scan scores until a
provider has a dedicated, reviewed enrichment adapter.
"""
from __future__ import annotations

from typing import Any
import httpx

TEST_IP = "8.8.8.8"

PROVIDERS = {
    "bigdatacloud": {
        "name": "BigDataCloud",
        "docs": "https://www.bigdatacloud.com/docs/authentication",
        "url": "https://api-bdc.net/data/ip-geolocation",
        "headers": lambda key: {"x-bdc-key": key},
        "params": {"ip": TEST_IP, "localityLanguage": "en"},
    },
    "greynoise": {
        "name": "GreyNoise",
        "docs": "https://docs.greynoise.io/reference/v3ip",
        "url": f"https://api.greynoise.io/v3/ip/{TEST_IP}",
        "headers": lambda key: {"key": key, "Accept": "application/json"},
        "params": {"quick": "true"},
    },
    "virustotal": {
        "name": "VirusTotal",
        "docs": "https://docs.virustotal.com/reference/ip-info",
        "url": f"https://www.virustotal.com/api/v3/ip_addresses/{TEST_IP}",
        "headers": lambda key: {"x-apikey": key, "Accept": "application/json"},
        "params": {},
    },
    "otx": {
        "name": "LevelBlue OTX",
        "docs": "https://otx.alienvault.com/api",
        "url": f"https://otx.alienvault.com/api/v1/indicators/IPv4/{TEST_IP}/general",
        "headers": lambda key: {"X-OTX-API-KEY": key, "Accept": "application/json"},
        "params": {},
    },
    "ipinfo": {
        "name": "IPinfo",
        "docs": "https://ipinfo.io/developers",
        "url": "https://api.ipinfo.io/lite/8.8.8.8",
        "headers": lambda key: {"Authorization": "Bearer " + key, "Accept": "application/json"},
        "params": {},
    },
    "ipdata": {
        "name": "ipdata",
        "docs": "https://docs.ipdata.co/docs/getting-started",
        "url": f"https://api.ipdata.co/{TEST_IP}",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"api-key": "{KEY}"},
    },
    "ipregistry": {
        "name": "IPregistry",
        "docs": "https://ipregistry.co/docs/authentication",
        "url": f"https://api.ipregistry.co/{TEST_IP}",
        "headers": lambda key: {"Authorization": "ApiKey " + key, "Accept": "application/json"},
        "params": {},
    },
    "ipgeolocation": {
        "name": "IPGeolocation.io",
        "docs": "https://ipgeolocation.io/documentation/ip-geolocation-api.html",
        "url": "https://api.ipgeolocation.io/ipgeo",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"apiKey": "{KEY}", "ip": TEST_IP},
    },
    "ip2location": {
        "name": "IP2Location.io",
        "docs": "https://www.ip2location.io/ip2location-documentation",
        "url": "https://api.ip2location.io/",
        "headers": lambda key: {"Authorization": "Bearer " + key, "Accept": "application/json"},
        "params": {"ip": TEST_IP},
    },
    "ip2proxy": {
        "name": "IP2Proxy",
        "docs": "https://www.ip2proxy.com/development",
        "url": "https://api.ip2proxy.com/",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"key": "{KEY}", "ip": TEST_IP, "format": "json"},
    },
    "ipstack": {
        "name": "ipstack",
        "docs": "https://ipstack.com/documentation",
        "url": f"https://api.ipstack.com/{TEST_IP}",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"access_key": "{KEY}"},
    },
    "scamalytics": {
        "name": "Scamalytics",
        "docs": "https://docs.scamalytics.com/ip-fraud-risk-api/v3/",
        "url": "https://api12.scamalytics.com/v3/",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"ip": TEST_IP, "test": "1"},
        "requires_username": True,
    },
    "ipdb": {
        "name": "IP-DB.com",
        "docs": "https://ip-db.com/en/api-docs",
        "url": f"https://api.ip-db.com/v1/check/{TEST_IP}",
        "headers": lambda key: {"Key": key, "Accept": "application/json"},
        "params": {},
    },
    "vpndetection": {
        "name": "VPNDetection",
        "docs": "https://docs.vpndetection.io/get-started/first-lookup",
        "url": f"https://api.vpndetection.io/{TEST_IP}",
        "headers": lambda key: {"Authorization": "Bearer " + key, "Accept": "application/json"},
        "params": {},
    },
    "maxmind": {
        "name": "MaxMind",
        "docs": "https://dev.maxmind.com/geoip/docs/web-services/requests/",
        "url": f"https://geoip.maxmind.com/geoip/v2.1/country/{TEST_IP}",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {},
        "requires_account_id": True,
    },
    "dbip": {
        "name": "DB-IP",
        "docs": "https://db-ip.com/api/doc.php",
        "url": "https://api.db-ip.com/v2/{KEY}",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {},
        "key_in_url": True,
    },
    "crowdsec": {
        "name": "CrowdSec CTI",
        "docs": "https://docs.crowdsec.net/u/cti_api/enrichment_api/",
        "url": f"https://cti.api.crowdsec.net/v2/smoke/{TEST_IP}",
        "headers": lambda key: {"x-api-key": key, "Accept": "application/json"},
        "params": {},
    },
    "ipqualityscore": {
        "name": "IPQualityScore",
        "docs": "https://www.ipqualityscore.com/documentation/proxy-detection-api/overview",
        "url": f"https://www.ipqualityscore.com/api/json/ip/{{KEY}}/{TEST_IP}",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {},
        "key_in_url": True,
    },
    "proxycheck": {
        "name": "ProxyCheck.io",
        "docs": "https://proxycheck.io/api/",
        "url": f"https://proxycheck.io/v3/{TEST_IP}",
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"key": "{KEY}"},
    },
    "abuseipdb": {
        "name": "AbuseIPDB",
        "docs": "https://docs.abuseipdb.com/",
        "url": "https://api.abuseipdb.com/api/v2/check",
        "headers": lambda key: {"Key": key, "Accept": "application/json"},
        "params": {"ipAddress": TEST_IP, "maxAgeInDays": "90"},
    },
}


class ProviderConnectionError(RuntimeError):
    """Provider key could not be verified."""


def test_provider_key(provider_id: str, api_key: str, *, timeout: float = 8.0) -> dict[str, Any]:
    """Perform a low-volume authentication check against a fixed public test IP."""
    provider_id = str(provider_id or "").strip().casefold()
    provider = PROVIDERS.get(provider_id)
    key = str(api_key or "").strip()
    if provider is None:
        raise ValueError("This provider does not have a verified API integration.")
    username = ""
    auth = None
    if provider.get("requires_username") or provider.get("requires_account_id"):
        if "|" not in key:
            label = "MaxMind account ID|license key" if provider.get("requires_account_id") else "Scamalytics username|API-key"
            raise ValueError("Enter " + label + ".")
        username, key = (part.strip() for part in key.split("|", 1))
        if not username or not key:
            raise ValueError("Both credential fields are required.")
    if not key:
        raise ValueError("Enter the provider API key first.")
    url = provider["url"] + username if provider.get("requires_username") else provider["url"]
    if provider.get("key_in_url"):
        url = url.replace("{KEY}", key)
    params = {name: (key if value == "{KEY}" else value) for name, value in provider["params"].items()}
    if provider.get("requires_username"):
        params["key"] = key
    if provider.get("requires_account_id"):
        auth = (username, key)
    try:
        response = httpx.get(
            url,
            params=params,
            headers=provider["headers"](key),
            auth=auth,
            timeout=timeout,
            follow_redirects=False,
        )
    except httpx.TimeoutException as exc:
        raise ProviderConnectionError(f"{provider['name']} connection timed out.") from exc
    except httpx.HTTPError as exc:
        raise ProviderConnectionError(f"{provider['name']} could not be reached.") from exc
    if response.status_code in (401, 403):
        raise ProviderConnectionError(f"{provider['name']} rejected this key or its plan does not allow this endpoint (HTTP {response.status_code}).")
    if response.status_code == 429:
        raise ProviderConnectionError(f"{provider['name']} rate limit reached. The key was not verified.")
    if response.status_code < 200 or response.status_code >= 300:
        raise ProviderConnectionError(f"{provider['name']} returned HTTP {response.status_code}.")
    try:
        payload = response.json()
    except ValueError as exc:
        raise ProviderConnectionError(f"{provider['name']} returned an invalid response.") from exc
    if not isinstance(payload, dict):
        raise ProviderConnectionError(f"{provider['name']} returned an unexpected response.")
    if provider_id == "ipqualityscore" and payload.get("success") is not True:
        raise ProviderConnectionError(str(payload.get("message") or "IPQualityScore rejected this API key or the account has no available credits.")[:180])
    if provider_id == "proxycheck" and payload.get("status") != "ok":
        raise ProviderConnectionError(str(payload.get("message") or "ProxyCheck.io did not verify this API key.")[:180])
    if provider_id == "abuseipdb" and not isinstance(payload.get("data"), dict):
        raise ProviderConnectionError(str((payload.get("errors") or [{}])[0].get("detail") or "AbuseIPDB did not return an authenticated check response.")[:180])
    if provider_id == "vpndetection" and payload.get("ip") != TEST_IP:
        raise ProviderConnectionError("VPNDetection returned an unexpected response.")
    if provider_id == "maxmind" and not (payload.get("country") or payload.get("traits") or payload.get("continent")):
        raise ProviderConnectionError("MaxMind returned no GeoIP country data.")
    if provider_id == "dbip" and payload.get("status") not in {"active", "trial"}:
        raise ProviderConnectionError(str(payload.get("error") or "DB-IP API key is not active.")[:180])
    if provider_id == "crowdsec" and not any(k in payload for k in ("ip", "ip_range_score", "reputation", "behaviors")):
        raise ProviderConnectionError("CrowdSec CTI returned no IP intelligence fields.")
    if provider_id == "bigdatacloud" and not (payload.get("ip") or payload.get("asn") or payload.get("location")):
        raise ProviderConnectionError("BigDataCloud returned no IP geolocation data for the test IP.")
    if provider_id == "greynoise" and payload.get("ip") != TEST_IP:
        raise ProviderConnectionError("GreyNoise response did not match the test IP.")
    if provider_id == "virustotal" and not isinstance(payload.get("data"), dict):
        raise ProviderConnectionError("VirusTotal returned no IP report object.")
    if provider_id == "otx" and not isinstance(payload, dict):
        raise ProviderConnectionError("OTX returned an unexpected response.")
    if provider_id == "scamalytics":
        scamalytics = payload.get("scamalytics")
        if not isinstance(scamalytics, dict) or scamalytics.get("status") != "ok":
            raise ProviderConnectionError("Scamalytics rejected the username/key pair or the account has no available test credits.")
    if provider_id == "ipdb" and not any(k in payload for k in ("ip", "data", "abuseScore", "networkType")):
        raise ProviderConnectionError("IP-DB.com response did not contain expected IP intelligence fields.")
    if provider_id == "ipinfo" and not (payload.get("ip") or payload.get("country")):
        raise ProviderConnectionError("IPinfo returned no IP metadata.")
    if provider_id == "ipdata" and not (payload.get("ip") or payload.get("country_code")):
        raise ProviderConnectionError("ipdata returned no IP metadata.")
    if provider_id == "ipregistry" and not (payload.get("ip") or payload.get("location") or payload.get("connection")):
        raise ProviderConnectionError("IPregistry returned no IP metadata.")
    if provider_id == "ipgeolocation" and not (payload.get("ip") or payload.get("country_code")):
        raise ProviderConnectionError("IPGeolocation.io returned no IP metadata.")
    if provider_id == "ip2location" and not (payload.get("ip") or payload.get("country_code")):
        raise ProviderConnectionError("IP2Location.io returned no IP metadata.")
    if provider_id == "ip2proxy" and not (payload.get("ip") or payload.get("isProxy") is not None or payload.get("proxyType")):
        raise ProviderConnectionError("IP2Proxy returned no proxy intelligence fields.")
    if provider_id == "ipstack" and not (payload.get("ip") or payload.get("country_code")):
        raise ProviderConnectionError("ipstack returned no IP metadata.")
    return {
        "provider": provider["name"],
        "status": "connected",
        "test_ip": TEST_IP,
        "message": "API key authenticated successfully. This test did not add a risk-score signal.",
        "docs": provider["docs"],
    }


def test_custom_provider_key(
    endpoint: str, api_key: str, auth_mode: str = "Bearer", *, timeout: float = 8.0,
) -> dict[str, Any]:
    """Validate a user-defined provider using its supplied test endpoint and auth scheme."""
    from urllib.parse import urlparse

    target = str(endpoint or "").strip()
    key = str(api_key or "").strip()
    parsed = urlparse(target)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("Enter a complete HTTPS validation endpoint URL.")
    if not key:
        raise ValueError("Enter the custom provider API key.")
    mode = str(auth_mode or "Bearer").strip()
    headers = {"Accept": "application/json"}
    params = {}
    if mode == "Bearer":
        headers["Authorization"] = "Bearer " + key
    elif mode == "x-api-key":
        headers["x-api-key"] = key
    elif mode == "Key":
        headers["Key"] = key
    elif mode == "Query parameter":
        params["key"] = key
    else:
        raise ValueError("Select a supported API-key authentication method.")
    try:
        response = httpx.get(target, headers=headers, params=params, timeout=timeout, follow_redirects=False)
    except httpx.TimeoutException as exc:
        raise ProviderConnectionError("Custom API validation timed out.") from exc
    except httpx.HTTPError as exc:
        raise ProviderConnectionError("Custom API endpoint could not be reached.") from exc
    if response.status_code in (401, 403):
        raise ProviderConnectionError("The custom API rejected this key (HTTP %s)." % response.status_code)
    if response.status_code == 429:
        raise ProviderConnectionError("The custom API rate limit was reached; the key was not verified.")
    if response.status_code < 200 or response.status_code >= 300:
        raise ProviderConnectionError("The custom API returned HTTP %s." % response.status_code)
    try:
        payload = response.json()
    except ValueError as exc:
        raise ProviderConnectionError("The custom API did not return JSON; provide a JSON validation endpoint.") from exc
    if not isinstance(payload, (dict, list)):
        raise ProviderConnectionError("The custom API returned an unexpected response.")
    if isinstance(payload, dict) and (
        payload.get("error") or payload.get("success") is False
        or str(payload.get("status", "")).casefold() in {"error", "unauthorized", "invalid"}
    ):
        raise ProviderConnectionError("The custom API response indicates that authentication failed.")
    return {"provider": "Custom API", "status": "connected", "message": "Custom API key authenticated successfully."}
