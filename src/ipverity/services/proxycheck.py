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



def lookup_ip_batch(
    values: list[str], *, api_key: str, timeout: float = 30.0,
) -> list[dict[str, Any]]:
    """Check up to 1,000 unique public IPs in one authenticated v3 request.

    This method deliberately requires an API key. Callers must enforce the
    account's remaining daily query allowance before submitting a batch.
    """
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("A ProxyCheck API key is required for batch checks.")
    if not isinstance(values, list):
        raise ValueError("Batch IPs must be supplied as a list.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number.")

    normalized: list[str] = []
    for value in values:
        try:
            address = ipaddress.ip_address(value.strip())
        except (AttributeError, ValueError) as exc:
            raise ValueError(f"Invalid IP address: {value}") from exc
        if not address.is_global:
            raise ValueError(f"Only public IP addresses can be checked: {value}")
        ip = str(address)
        if ip not in normalized:
            normalized.append(ip)
    if len(normalized) > 1000:
        raise ValueError("ProxyCheck v3 supports up to 1,000 addresses per request.")
    if not normalized:
        return []

    base = {
        "provider": "ProxyCheck.io",
        "source_url": DOCS_URL,
        "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        response = httpx.post(
            f"{API_URL}/",
            params={"key": api_key.strip(), "tag": "0"},
            data={"ips": ",".join(normalized)},
            headers={"Accept": "application/json", "User-Agent": "IPVerity/0.1.0"},
            timeout=timeout,
            follow_redirects=False,
        )
        if response.status_code == 429:
            return [{**base, "ip": ip, "status": "rate_limited", "error_code": "rate_limit"} for ip in normalized]
        if response.status_code in (401, 403):
            return [{**base, "ip": ip, "status": "authentication_error", "error_code": f"http_{response.status_code}"} for ip in normalized]
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return [{**base, "ip": ip, "status": "unavailable", "error_code": "timeout"} for ip in normalized]
    except httpx.HTTPStatusError as exc:
        return [{**base, "ip": ip, "status": "unavailable", "error_code": f"http_{exc.response.status_code}"} for ip in normalized]
    except httpx.HTTPError:
        return [{**base, "ip": ip, "status": "unavailable", "error_code": "network_error"} for ip in normalized]
    except ValueError:
        return [{**base, "ip": ip, "status": "error", "error_code": "invalid_json"} for ip in normalized]

    if not isinstance(payload, dict):
        return [{**base, "ip": ip, "status": "error", "error_code": "invalid_response"} for ip in normalized]
    api_status = payload.get("status")
    if api_status not in {"ok", "warning"}:
        status = "rate_limited" if api_status == "denied" else "error"
        code = "quota_or_access_denied" if api_status == "denied" else "provider_error"
        message = str(payload.get("message") or "ProxyCheck did not return a successful result.")[:180]
        return [{**base, "ip": ip, "status": status, "error_code": code, "message": message} for ip in normalized]

    output = []
    for ip in normalized:
        row = payload.get(ip)
        if not isinstance(row, dict):
            output.append({**base, "ip": ip, "status": "error", "error_code": "missing_or_mismatched_ip"})
            continue
        single_payload = {"status": api_status, "message": payload.get("message"), ip: row}
        # Reuse the single-IP validator so batch and single lookups apply the
        # same strict field validation and normalization rules.
        output.append(_normalize_payload_result(ip, single_payload, base))
    return output


def _normalize_payload_result(
    ip: str, payload: dict[str, Any], base: dict[str, Any],
) -> dict[str, Any]:
    api_status = payload.get("status")
    row = payload.get(ip)
    if not isinstance(row, dict):
        return {**base, "ip": ip, "status": "error", "error_code": "missing_or_mismatched_ip"}
    network = row.get("network") or {}
    location = row.get("location") or {}
    detections = row.get("detections") or {}
    if not all(isinstance(item, dict) for item in (network, location, detections)):
        return {**base, "ip": ip, "status": "error", "error_code": "invalid_nested_response"}
    nd = {str(k).casefold(): v for k, v in detections.items()}
    nn = {str(k).casefold(): v for k, v in network.items()}
    nl = {str(k).casefold(): v for k, v in location.items()}
    try:
        flags = {
            "is_proxy": _flag(nd.get("proxy"), "proxy"),
            "is_vpn": _flag(nd.get("vpn"), "VPN"),
            "is_tor": _flag(nd.get("tor"), "Tor"),
            "is_hosting": _flag(nd.get("hosting"), "hosting"),
            "is_scraper": _flag(nd.get("scraper"), "scraper"),
            "is_compromised": _flag(nd.get("compromised"), "compromised"),
            "is_anonymous": _flag(nd.get("anonymous"), "anonymous"),
        }
        confidence = _score(nd.get("confidence"), "confidence score")
        raw_risk = row.get("risk_score")
        if raw_risk is None and isinstance(row.get("risk"), (int, float)) and not isinstance(row.get("risk"), bool):
            raw_risk = row.get("risk")
        risk = _score(raw_risk, "risk score")
        latitude = nl.get("latitude", nl.get("lat"))
        longitude = nl.get("longitude", nl.get("lon"))
        if latitude is not None and (isinstance(latitude, bool) or not isinstance(latitude, (int, float)) or not math.isfinite(latitude) or not -90 <= latitude <= 90):
            raise ValueError("ProxyCheck returned invalid latitude coordinates.")
        if longitude is not None and (isinstance(longitude, bool) or not isinstance(longitude, (int, float)) or not math.isfinite(longitude) or not -180 <= longitude <= 180):
            raise ValueError("ProxyCheck returned invalid longitude coordinates.")
    except ValueError as exc:
        return {**base, "ip": ip, "status": "error", "error_code": "invalid_provider_fields", "message": str(exc)[:180]}
    return {
        **base, "ip": ip, "status": "available", "api_status": api_status,
        "warning": str(payload.get("message") or "")[:180] if api_status == "warning" else None,
        "risk_score": risk, "confidence": confidence, **flags,
        "asn": nn.get("asn"), "isp": nn.get("provider"),
        "organization": nn.get("organisation"), "network_type": nn.get("type"),
        "hostname": nn.get("hostname"), "ip_range": nn.get("range"),
        "country": nl.get("country"),
        "country_code": nl.get("country_iso_code", nl.get("country_code")),
        "region": nl.get("region"), "city": nl.get("city"),
        "latitude": latitude, "longitude": longitude,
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
