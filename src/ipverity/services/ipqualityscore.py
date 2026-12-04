"""IPQualityScore Proxy & VPN Detection API adapter."""
from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from typing import Any

import httpx

API_URL = "https://www.ipqualityscore.com/api/json/ip"
DOCS_URL = "https://www.ipqualityscore.com/documentation/proxy-detection-api/overview"


def lookup_ipqualityscore(value: str, *, api_key: str | None, timeout: float = 8.0, strictness: int = 0) -> dict[str, Any]:
    """Return the real IPQS IP reputation response with explicit provider status."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("Enter a valid IP address.") from exc
    if not address.is_global:
        raise ValueError("IPQualityScore lookup requires a globally routable public IP.")
    if not api_key or not api_key.strip():
        return {"provider": "IPQualityScore", "status": "not_configured", "source_url": DOCS_URL}
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number.")
    if isinstance(strictness, bool) or not isinstance(strictness, int) or not 0 <= strictness <= 3:
        raise ValueError("strictness must be an integer between 0 and 3.")
    base = {"provider": "IPQualityScore", "ip": str(address), "source_url": DOCS_URL,
            "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    try:
        response = httpx.get(
            f"{API_URL}/{api_key.strip()}/{address}",
            params={"strictness": strictness, "allow_public_access_points": "true", "lighter_penalties": "true"},
            headers={"Accept": "application/json", "User-Agent": "IPVerity/0.1.0"},
            timeout=timeout, follow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return {**base, "status": "unavailable", "error_code": "timeout"}
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        return {**base, "status": "rate_limited" if status == 429 else "authentication_error" if status in (401, 403) else "unavailable", "error_code": f"http_{status}"}
    except httpx.HTTPError:
        return {**base, "status": "unavailable", "error_code": "network_error"}
    except ValueError:
        return {**base, "status": "error", "error_code": "invalid_json"}
    if not isinstance(payload, dict) or payload.get("success") is not True:
        message = payload.get("message") if isinstance(payload, dict) else "Invalid provider response"
        return {**base, "status": "error", "error_code": "provider_rejected_request", "message": str(message or "Provider rejected request")[:240]}
    returned_ip = payload.get("IP") or payload.get("ip")
    if returned_ip:
        try:
            if ipaddress.ip_address(str(returned_ip)) != address:
                return {**base, "status": "error", "error_code": "ip_mismatch"}
        except ValueError:
            return {**base, "status": "error", "error_code": "invalid_response_ip"}
    score = payload.get("fraud_score")
    if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 100):
        return {**base, "status": "error", "error_code": "invalid_fraud_score"}
    result = {**base, "status": "available", "fraud_score": score}
    mapping = {"is_proxy":"proxy", "is_vpn":"vpn", "is_tor":"tor", "is_hosting":"is_crawler",
               "recent_abuse":"recent_abuse", "bot_status":"bot_status", "frequent_abuser":"frequent_abuser",
               "active_vpn":"active_vpn", "active_tor":"active_tor", "isp":"ISP", "organization":"organization",
               "asn":"ASN", "country":"country_code", "region":"region", "city":"city", "postal":"zip_code",
               "latitude":"latitude", "longitude":"longitude", "connection_type":"connection_type",
               "abuse_velocity":"abuse_velocity", "shared_connection":"shared_connection",
               "dynamic_connection":"dynamic_connection", "security_scanner":"security_scanner", "host":"host"}
    for target, source in mapping.items():
        result[target] = payload.get(source)
    result["source"] = "IPQualityScore"
    return result
