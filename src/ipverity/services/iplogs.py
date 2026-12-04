"""Free, credential-free IPLogs VPN/proxy/Tor intelligence adapter."""
from __future__ import annotations

import ipaddress
from typing import Any

import httpx

API_BASE = "https://iplogs.com/v1/check"


def lookup_iplogs(value: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Fetch an attributed VPN/proxy verdict and matched signals for one public IP."""
    address = ipaddress.ip_address(value.strip())
    if not address.is_global:
        raise ValueError("IPLogs checks require a globally routable public IP.")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("timeout must be a positive number.")
    response = httpx.get(
        f"{API_BASE}/{address}",
        timeout=min(float(timeout), 30.0),
        follow_redirects=True,
        headers={"User-Agent": "IPVerity/0.1.0", "Accept": "application/json"},
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("IPLogs returned an invalid response.")
    ip_info = payload.get("ip_info")
    if ip_info is not None and not isinstance(ip_info, dict):
        raise ValueError("IPLogs returned invalid network details.")
    returned_ip = payload.get("ip") or (ip_info or {}).get("ip")
    if returned_ip:
        try:
            if ipaddress.ip_address(returned_ip) != address:
                raise ValueError("IPLogs returned data for a different IP address.")
        except ValueError as exc:
            raise ValueError("IPLogs returned an invalid or mismatched IP address.") from exc

    normalized = {"ip": str(address), "provider": "iplogs.com", "status": "available"}
    for field in ("is_vpn", "is_proxy", "is_tor", "is_relay", "is_hosting", "is_crawler", "is_satellite"):
        value_flag = payload.get(field)
        normalized[field] = value_flag if isinstance(value_flag, bool) else None
    normalized.update({
        "verdict": payload.get("verdict"),
        "score": payload.get("score") if isinstance(payload.get("score"), (int, float)) and not isinstance(payload.get("score"), bool) else None,
        "vpn_provider": payload.get("vpn_provider") or (ip_info or {}).get("vpn_provider"),
        "proxy_type": payload.get("proxy_type"),
        "asn": payload.get("asn") or (ip_info or {}).get("asn"),
        "organization": payload.get("org") or (ip_info or {}).get("org"),
        "country": payload.get("country") or (ip_info or {}).get("country"),
        "country_code": payload.get("country_code") or (ip_info or {}).get("country_code"),
        "city": payload.get("city") or (ip_info or {}).get("city"),
        "reputation": payload.get("reputation"),
        "request_id": payload.get("request_id"),
        "details_url": payload.get("details"),
    })
    signals = payload.get("signals")
    normalized_signals = []
    if isinstance(signals, list):
        for signal in signals:
            if not isinstance(signal, dict) or signal.get("matched") is not True:
                continue
            normalized_signals.append({
                "type": str(signal.get("type") or "matched signal")[:100],
                "detail": str(signal.get("detail") or "")[:300],
                "weight": signal.get("weight") if isinstance(signal.get("weight"), (int, float)) and not isinstance(signal.get("weight"), bool) else None,
                "last_seen": signal.get("last_seen"),
            })
    normalized["signals"] = normalized_signals
    return normalized
