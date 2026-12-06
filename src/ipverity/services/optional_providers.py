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
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"token": "{KEY}"},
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
        "headers": lambda key: {"Accept": "application/json"},
        "params": {"key": "{KEY}", "ip": TEST_IP},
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
    if provider.get("requires_username"):
        if "|" not in key:
            raise ValueError("Enter Scamalytics credentials as username|API-key.")
        username, key = (part.strip() for part in key.split("|", 1))
        if not username or not key:
            raise ValueError("Both Scamalytics username and API key are required.")
    if not key:
        raise ValueError("Enter the provider API key first.")
    url = provider["url"] + username if provider.get("requires_username") else provider["url"]
    params = {name: (key if value == "{KEY}" else value) for name, value in provider["params"].items()}
    if provider.get("requires_username"):
        params["key"] = key
    try:
        response = httpx.get(
            url,
            params=params,
            headers=provider["headers"](key),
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
