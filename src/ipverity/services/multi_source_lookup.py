"""Multi-provider IP intelligence lookup with transparent field comparisons."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

import httpx

from ipverity.services.ip_lookup import IPLookupError, lookup_ip, normalize_ip

IPAPI_BASE = "https://ipapi.co"


def _lookup_ipapi(ip: str, timeout: float) -> dict[str, Any]:
    response = httpx.get(
        f"{IPAPI_BASE}/{ip}/json/",
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "IPVerity/0.1.0"},
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("error"):
        message = payload.get("reason") or payload.get("error_message") if isinstance(payload, dict) else None
        raise IPLookupError(str(message or "ipapi.co returned an unsuccessful response."))
    if payload.get("ip") and payload["ip"] != ip:
        raise IPLookupError("ipapi.co returned data for a different IP address.")
    return {
        "ip": payload.get("ip", ip),
        "country": payload.get("country_name"),
        "country_code": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "postal": payload.get("postal"),
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "timezone": payload.get("timezone"),
        "network": payload.get("network"),
        "version": payload.get("version"),
        "isp": payload.get("org"),
        "asn": payload.get("asn"),
        "source": "ipapi.co",
    }


def _comparison_value(value: Any) -> str:
    return " ".join(str(value).casefold().split())


def lookup_ip_multi_source(value: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Query ipwho.is and ipapi.co concurrently; preserve partial results."""
    ip = normalize_ip(value)
    results: dict[str, dict[str, Any]] = {}
    failures: dict[str, str] = {}

    def fetch_ipwho() -> dict[str, Any]:
        return lookup_ip(ip, timeout=timeout)

    def fetch_ipapi() -> dict[str, Any]:
        return _lookup_ipapi(ip, timeout)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {
            "ipwho.is": pool.submit(fetch_ipwho),
            "ipapi.co": pool.submit(fetch_ipapi),
        }
        for name, future in futures.items():
            try:
                results[name] = future.result()
            except Exception as exc:
                failures[name] = str(exc)[:240]

    if not results:
        reasons = "; ".join(f"{name}: {reason}" for name, reason in failures.items())
        raise IPLookupError(f"All IP intelligence providers failed. {reasons}")

    primary = results.get("ipwho.is") or results.get("ipapi.co") or {}
    comparison_fields = ("country", "region", "city", "postal", "isp", "asn", "network", "timezone", "latitude", "longitude", "version", "is_proxy", "is_vpn", "is_tor", "is_hosting", "is_relay", "is_residential_proxy")
    differences: list[str] = []
    for field in comparison_fields:
        values = [
            (name, data.get(field))
            for name, data in results.items()
            if data.get(field) not in (None, "")
        ]
        if len(values) > 1 and len({_comparison_value(value) for _, value in values}) > 1:
            differences.append(f"{field}: " + " vs ".join(f"{name}={value}" for name, value in values))

    source_status = [
        f"{name}: {'Available' if name in results else 'Unavailable'}"
        for name in ("ipwho.is", "ipapi.co")
    ]

    def merged(field: str, *fallback_fields: str) -> Any:
        """Prefer primary values and fill missing fields from other providers."""
        ordered = [primary, *(data for data in results.values() if data is not primary)]
        for data in ordered:
            for candidate in (field, *fallback_fields):
                value = data.get(candidate)
                if value not in (None, ""):
                    return value
        return None

    def merged_flag(field: str) -> bool | None:
        observations = [data.get(field) for data in results.values() if isinstance(data.get(field), bool)]
        if any(value is True for value in observations):
            return True
        if observations and all(value is False for value in observations):
            return False
        return None

    return {
        "ip": ip,
        "version": merged("version") or ("IPv4" if ":" not in ip else "IPv6"),
        "country": merged("country"),
        "region": merged("region"),
        "city": merged("city"),
        "country_code": merged("country_code"),
        "region_code": merged("region_code"),
        "flag": merged("flag"),
        "capital": merged("capital"),
        "calling_code": merged("calling_code"),
        "postal": merged("postal"),
        "latitude": merged("latitude"),
        "longitude": merged("longitude"),
        "network": merged("network", "range"),
        "ip_range": merged("range", "network"),
        "domain": merged("domain"),
        "continent": merged("continent"),
        "timezone": merged("timezone"),
        "isp": merged("isp", "organization"),
        "organization": merged("organization", "isp"),
        "asn": merged("asn", "asn_number"),
        "asn_number": merged("asn_number", "asn"),
        "is_proxy": merged_flag("is_proxy"),
        "is_vpn": merged_flag("is_vpn"),
        "is_tor": merged_flag("is_tor"),
        "is_relay": merged_flag("is_relay"),
        "is_hosting": merged_flag("is_hosting"),
        "is_residential_proxy": merged_flag("is_residential_proxy"),
        "source": " + ".join(results),
        "provider_count": len(results),
        "provider_results": {
            name: {field: data.get(field) for field in comparison_fields}
            for name, data in results.items()
        },
        "verification_coverage": "Live lookup completed against: " + ", ".join(results) + ". AbuseIPDB is checked separately when an API key is configured; other services are not represented as checked unless an adapter returns data.",
        "provider_status": " | ".join(source_status),
        "source_differences": " | ".join(differences) if differences else "No differences in shared fields",
        "provider_errors": " | ".join(f"{name}: {reason}" for name, reason in failures.items()) or "None",
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
