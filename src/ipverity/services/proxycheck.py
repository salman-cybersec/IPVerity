"""ProxyCheck.io stable v3 IP intelligence adapter."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from typing import Any

import httpx

API_URL = "https://proxycheck.io/v3"
DOCS_URL = "https://proxycheck.io/api/"


def _score(value: Any, field: str) -> int | float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool) or not isinstance(value, (int, float))
        or not math.isfinite(value) or not 0 <= value <= 100
    ):
        raise ValueError(f"ProxyCheck returned an invalid {field}.")
    return value


def _flag(value: Any, field: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"ProxyCheck returned an invalid {field} indicator.")
    return value


def lookup_ip(value: str, *, api_key: str | None = None, timeout: float = 8.0) -> dict[str, Any]:
    """Look up a public IP. Unregistered use is limited by ProxyCheck to 100/day."""
    try:
        address = ipaddress.ip_address(value.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError("Enter a valid IP address.") from exc
    if not address.is_global:
        raise ValueError("ProxyCheck requires a globally routable public IP.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number.")

    ip = str(address)
    base = {
        "provider": "ProxyCheck.io",
        "ip": ip,
        "source_url": DOCS_URL,
        "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "unavailable",
    }
    params = {"tag": "0"}
    key = (api_key or "").strip()
    if key:
        params["key"] = key
    try:
        response = httpx.get(
            f"{API_URL}/{ip}",
            params=params,
            headers={"Accept": "application/json", "User-Agent": "IPVerity/0.1.0"},
            timeout=timeout,
            follow_redirects=False,
        )
        if response.status_code == 429:
            return {**base, "status": "rate_limited", "error_code": "rate_limit"}
        if response.status_code in (401, 403):
            return {**base, "status": "authentication_error", "error_code": f"http_{response.status_code}"}
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return {**base, "status": "unavailable", "error_code": "timeout"}
    except httpx.HTTPStatusError as exc:
        return {**base, "status": "unavailable", "error_code": f"http_{exc.response.status_code}"}
    except httpx.HTTPError:
        return {**base, "status": "unavailable", "error_code": "network_error"}
    except ValueError:
        return {**base, "status": "error", "error_code": "invalid_json"}

    if not isinstance(payload, dict):
        return {**base, "status": "error", "error_code": "invalid_response"}
    api_status = payload.get("status")
    if api_status not in {"ok", "warning"}:
        return {
            **base,
            "status": "rate_limited" if api_status == "denied" else "error",
            "error_code": "quota_or_access_denied" if api_status == "denied" else "provider_error",
            "message": str(payload.get("message") or "ProxyCheck did not return a successful result.")[:180],
        }
    row = payload.get(ip)
    if not isinstance(row, dict):
        # Do not accept a different IP key as evidence for the requested address.
        return {**base, "status": "error", "error_code": "missing_or_mismatched_ip"}

    network = row.get("network") or {}
    location = row.get("location") or {}
    detections = row.get("detections") or {}
    if not all(isinstance(item, dict) for item in (network, location, detections)):
        return {**base, "status": "error", "error_code": "invalid_nested_response"}

    normalized_detection = {str(k).casefold(): v for k, v in detections.items()}
    normalized_network = {str(k).casefold(): v for k, v in network.items()}
    normalized_location = {str(k).casefold(): v for k, v in location.items()}

    try:
        proxy = _flag(normalized_detection.get("proxy"), "proxy")
        vpn = _flag(normalized_detection.get("vpn"), "VPN")
        tor = _flag(normalized_detection.get("tor"), "Tor")
        hosting = _flag(normalized_detection.get("hosting"), "hosting")
        scraper = _flag(normalized_detection.get("scraper"), "scraper")
        compromised = _flag(normalized_detection.get("compromised"), "compromised")
        anonymous = _flag(normalized_detection.get("anonymous"), "anonymous")
        confidence = _score(normalized_detection.get("confidence"), "confidence score")
        raw_risk_score = row.get("risk_score")
        if raw_risk_score is None and isinstance(row.get("risk"), (int, float)) and not isinstance(row.get("risk"), bool):
            raw_risk_score = row.get("risk")
        risk_score = _score(raw_risk_score, "risk score")
        latitude = normalized_location.get("latitude", normalized_location.get("lat"))
        longitude = normalized_location.get("longitude", normalized_location.get("lon"))
        if latitude is not None and (
            isinstance(latitude, bool) or not isinstance(latitude, (int, float))
            or not math.isfinite(latitude) or not -90 <= latitude <= 90
        ):
            raise ValueError("ProxyCheck returned invalid latitude coordinates.")
        if longitude is not None and (
            isinstance(longitude, bool) or not isinstance(longitude, (int, float))
            or not math.isfinite(longitude) or not -180 <= longitude <= 180
        ):
            raise ValueError("ProxyCheck returned invalid longitude coordinates.")
    except ValueError as exc:
        return {**base, "status": "error", "error_code": "invalid_provider_fields", "message": str(exc)[:180]}

    return {
        **base,
        "status": "available",
        "api_status": api_status,
        "warning": str(payload.get("message") or "")[:180] if api_status == "warning" else None,
        "risk_score": risk_score,
        "confidence": confidence,
        "is_proxy": proxy,
        "is_vpn": vpn,
        "is_tor": tor,
        "is_hosting": hosting,
        "is_scraper": scraper,
        "is_compromised": compromised,
        "is_anonymous": anonymous,
        "asn": normalized_network.get("asn"),
        "isp": normalized_network.get("provider"),
        "organization": normalized_network.get("organisation"),
        "network_type": normalized_network.get("type"),
        "hostname": normalized_network.get("hostname"),
        "ip_range": normalized_network.get("range"),
        "country": normalized_location.get("country"),
        "country_code": normalized_location.get("country_iso_code", normalized_location.get("country_code")),
        "region": normalized_location.get("region"),
        "city": normalized_location.get("city"),
        "latitude": latitude,
        "longitude": longitude,
        "operator": row.get("operator") if isinstance(row.get("operator"), dict) else None,
        "detection_history": row.get("detection_history") if isinstance(row.get("detection_history"), dict) else None,
        "attack_history": row.get("attack_history") if isinstance(row.get("attack_history"), dict) else None,
    }


def verify_api_key(api_key: str, *, timeout: float = 8.0) -> dict[str, Any]:
    """Verify a key by making a real authenticated query for a stable public IP."""
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("Enter a ProxyCheck API key.")
    result = lookup_ip("8.8.8.8", api_key=api_key, timeout=timeout)
    if result.get("status") != "available":
        raise ValueError("ProxyCheck key verification failed: " + str(result.get("error_code") or result.get("message") or result.get("status")))
    return result
