"""Optional per-PC intelligence adapters used during proxy exit-IP enrichment.

Only providers with an implemented adapter are queried. All calls are best-effort,
bounded by a timeout, and limited to globally routable IP addresses.
"""
from __future__ import annotations

import ipaddress
from typing import Any

import httpx

SUPPORTED_SCAN_PROVIDERS = ("greynoise", "virustotal", "otx", "ip2proxy", "scamalytics")


def _get(url: str, *, key: str, headers: dict[str, str], params: dict[str, str],
         timeout: float) -> dict[str, Any] | None:
    try:
        response = httpx.get(
            url, headers=headers, params=params, timeout=timeout,
            follow_redirects=False,
        )
        if response.status_code != 200:
            return None
        payload = response.json()
        return payload if isinstance(payload, dict) else None
    except (httpx.HTTPError, ValueError, TypeError):
        return None


def lookup_optional_provider(provider_id: str, address: str, credential: str,
                             *, timeout: float = 6.0) -> dict[str, Any] | None:
    """Return normalized evidence for one configured provider, or None."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if not ip.is_global or not credential or timeout <= 0:
        return None

    if provider_id == "greynoise":
        data = _get(f"https://api.greynoise.io/v3/ip/{ip}", key=credential,
                    headers={"key": credential, "Accept": "application/json"},
                    params={"quick": "true"}, timeout=timeout)
        if data is None or data.get("ip") != str(ip):
            return None
        return {
            "provider": "GreyNoise", "status": "available",
            "noise": data.get("noise"), "riot": data.get("riot"),
            "classification": data.get("classification"),
            "name": data.get("name"), "message": data.get("message"),
        }

    if provider_id == "virustotal":
        data = _get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    key=credential,
                    headers={"x-apikey": credential, "Accept": "application/json"},
                    params={}, timeout=timeout)
        attrs = (data or {}).get("data", {}).get("attributes")
        if not isinstance(attrs, dict):
            return None
        stats = attrs.get("last_analysis_stats")
        stats = stats if isinstance(stats, dict) else {}
        return {
            "provider": "VirusTotal", "status": "available",
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "harmless": stats.get("harmless"),
            "undetected": stats.get("undetected"),
            "reputation": attrs.get("reputation"),
            "country": attrs.get("country"), "asn": attrs.get("asn"),
            "as_owner": attrs.get("as_owner"), "network": attrs.get("network"),
        }

    if provider_id == "otx":
        family = "IPv6" if ip.version == 6 else "IPv4"
        data = _get(
            f"https://otx.alienvault.com/api/v1/indicators/{family}/{ip}/general",
            key=credential,
            headers={"X-OTX-API-KEY": credential, "Accept": "application/json"},
            params={}, timeout=timeout,
        )
        if data is None:
            return None
        pulse_info = data.get("pulse_info")
        count = pulse_info.get("count") if isinstance(pulse_info, dict) else None
        return {"provider": "LevelBlue OTX", "status": "available",
                "pulse_count": count, "reputation": data.get("reputation"),
                "country": data.get("country_name"), "asn": data.get("asn")}

    if provider_id == "ip2proxy":
        data = _get("https://api.ip2proxy.com/", key=credential,
                    headers={"Accept": "application/json"},
                    params={"key": credential, "ip": str(ip), "format": "json"},
                    timeout=timeout)
        if data is None or not any(k in data for k in ("isProxy", "proxyType", "countryCode")):
            return None
        flag = str(data.get("isProxy", "")).casefold()
        return {
            "provider": "IP2Proxy", "status": "available",
            "is_proxy": True if flag in {"1", "true", "yes"} else (False if flag in {"0", "false", "no"} else None),
            "proxy_type": data.get("proxyType"),
            "country_code": data.get("countryCode"),
            "country": data.get("countryName"), "isp": data.get("isp"),
            "domain": data.get("domain"), "usage_type": data.get("usageType"),
        }

    if provider_id == "scamalytics":
        if "|" not in credential:
            return None
        username, key = (part.strip() for part in credential.split("|", 1))
        if not username or not key:
            return None
        data = _get(f"https://api12.scamalytics.com/v3/{username}",
                    key=key, headers={"Accept": "application/json"},
                    params={"ip": str(ip), "key": key}, timeout=timeout)
        details = (data or {}).get("scamalytics")
        if not isinstance(details, dict) or details.get("status") != "ok":
            return None
        return {
            "provider": "Scamalytics", "status": "available",
            "fraud_score": details.get("score"),
            "risk": details.get("risk"), "scamalytics": details,
        }
    return None


def lookup_optional_provider_batch(addresses: list[str], credentials: dict[str, str],
                                   *, timeout: float = 6.0) -> dict[str, dict[str, Any]]:
    """Query configured adapters concurrently; outages never abort proxy checks."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    tasks = []
    unique_addresses = list(dict.fromkeys(addresses))
    for address in unique_addresses:
        for provider_id in SUPPORTED_SCAN_PROVIDERS:
            key = credentials.get(provider_id)
            if key:
                tasks.append((address, provider_id, key))
    results: dict[str, dict[str, Any]] = {}
    if not tasks:
        return results
    with ThreadPoolExecutor(max_workers=min(12, len(tasks))) as pool:
        futures = {
            pool.submit(lookup_optional_provider, provider_id, address, key, timeout=timeout):
                (address, provider_id)
            for address, provider_id, key in tasks
        }
        for future in as_completed(futures):
            address, provider_id = futures[future]
            try:
                item = future.result()
            except Exception:
                item = None
            if item is not None:
                results.setdefault(address, {})[provider_id] = item
    return results
