"""FFraud IP and email intelligence adapter.

Uses the documented public endpoints by default. An optional account key
unlocks authenticated single/batch checks. Keys are never included in results.
"""
from __future__ import annotations

import ipaddress
import math
from typing import Any

import httpx

BASE_URL = "https://api.ffraud.com"
IP_DOCS = "https://ffraud.com/docs/ip-intelligence"
EMAIL_DOCS = "https://ffraud.com/docs/email"


class FFraudError(RuntimeError):
    """Raised for invalid input or an unusable FFraud response."""


_FIELD_ALIASES = {
    "is_proxy": ("is_proxy", "proxy"),
    "is_vpn": ("is_vpn", "vpn"),
    "is_tor": ("is_tor", "tor"),
    "is_relay": ("is_relay", "relay"),
    "is_hosting": ("is_hosting", "hosting"),
    "is_residential_proxy": ("is_residential_proxy", "residential_proxy"),
    "is_abuser": ("is_abuser", "abuser"),
    "latitude": ("latitude", "lat"),
    "longitude": ("longitude", "lon", "lng"),
    "organization": ("organization", "org"),
}


def _normalize_ip_payload(payload: dict[str, Any], ip: str) -> dict[str, Any]:
    """Expose documented short provider fields under IPVerity's canonical names."""
    result = dict(payload)
    for canonical, aliases in _FIELD_ALIASES.items():
        if canonical not in result:
            for alias in aliases:
                if alias in payload:
                    result[canonical] = payload[alias]
                    break
    result["ip"] = ip
    result["provider"] = "FFraud"
    result["status"] = "available"
    result["source_url"] = IP_DOCS
    return result


def _request(method: str, path: str, *, api_key: str | None = None,
             json: dict[str, Any] | None = None, timeout: float = 8.0) -> dict[str, Any]:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number.")
    headers = {"Accept": "application/json", "User-Agent": "IPVerity/0.2.0"}
    if json is not None:
        headers["Content-Type"] = "application/json"
    if api_key and api_key.strip():
        headers["X-API-Key"] = api_key.strip()
    try:
        response = httpx.request(method, BASE_URL + path, headers=headers, json=json,
                                 timeout=timeout, follow_redirects=False)
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException as exc:
        raise FFraudError("FFraud request timed out.") from exc
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status == 401 or status == 403:
            raise FFraudError("FFraud rejected the API key or account permission.") from exc
        if status == 429:
            raise FFraudError("FFraud rate limit reached. Wait briefly and retry.") from exc
        raise FFraudError(f"FFraud returned HTTP {status}.") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise FFraudError("FFraud could not be reached or returned invalid JSON.") from exc
    if not isinstance(payload, dict):
        raise FFraudError("FFraud returned an invalid response.")
    if payload.get("success") is False:
        raise FFraudError(str(payload.get("message") or payload.get("error") or "FFraud rejected the request.")[:240])
    return payload


def lookup_ip(value: str, *, api_key: str | None = None, timeout: float = 8.0) -> dict[str, Any]:
    try:
        address = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError) as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 address.") from exc
    if not address.is_global:
        raise ValueError("FFraud online lookup requires a globally routable public IP.")
    ip = str(address)
    if api_key and api_key.strip():
        payload = _request("POST", "/v1/ip/check", api_key=api_key,
                           json={"ip": ip}, timeout=timeout)
    else:
        payload = _request("GET", f"/public/ip/{ip}", timeout=timeout)
    returned_ip = payload.get("ip") or payload.get("IP")
    if returned_ip:
        try:
            if ipaddress.ip_address(str(returned_ip)) != address:
                raise FFraudError("FFraud response IP did not match the requested address.")
        except ValueError as exc:
            raise FFraudError("FFraud returned an invalid IP address.") from exc
    score = payload.get("fraud_score")
    if score is not None and (isinstance(score, bool) or not isinstance(score, (int, float))
                              or not math.isfinite(score) or not 0 <= score <= 100):
        raise FFraudError("FFraud returned an invalid fraud score.")
    return _normalize_ip_payload(payload, ip)


def lookup_ip_batch(values: list[str], *, api_key: str, timeout: float = 12.0) -> list[dict[str, Any]]:
    if not api_key or not api_key.strip():
        raise ValueError("An FFraud API key is required for batch IP checks.")
    normalized: list[str] = []
    for value in values:
        try:
            address = ipaddress.ip_address(value.strip())
        except (ValueError, AttributeError) as exc:
            raise ValueError(f"Invalid IP address: {value}") from exc
        if not address.is_global:
            raise ValueError(f"Only public IP addresses can be checked: {value}")
        normalized.append(str(address))
    if not normalized:
        return []
    if len(normalized) > 100:
        raise ValueError("FFraud supports up to 100 IP addresses per batch request.")
    payload = _request("POST", "/v1/ip/batch", api_key=api_key,
                       json={"ips": normalized}, timeout=timeout)
    rows = payload.get("results")
    if not isinstance(rows, list) or len(rows) != len(normalized):
        raise FFraudError("FFraud batch response did not match the submitted IP count.")
    output = []
    for ip, row in zip(normalized, rows):
        if not isinstance(row, dict):
            raise FFraudError("FFraud returned a malformed batch result.")
        output.append(_normalize_ip_payload(row, ip))
    return output


def lookup_email(value: str, *, api_key: str | None = None, timeout: float = 8.0) -> dict[str, Any]:
    email = value.strip()
    if "@" not in email or email.count("@") != 1 or any(ch.isspace() for ch in email):
        raise ValueError("Enter a valid email address.")
    endpoint = "/v1/email/check" if api_key and api_key.strip() else "/public/email/check"
    payload = _request("POST", endpoint, api_key=api_key,
                       json={"email": email}, timeout=timeout)
    payload["provider"] = "FFraud"
    payload["status"] = "available"
    payload["source_url"] = EMAIL_DOCS
    return payload


def verify_api_key(api_key: str, *, timeout: float = 8.0) -> dict[str, Any]:
    if not api_key or not api_key.strip():
        raise ValueError("Enter an FFraud API key.")
    # Authenticated endpoint verifies the key and returns a real provider response.
    result = lookup_ip("8.8.8.8", api_key=api_key, timeout=timeout)
    return {"provider": "FFraud", "status": "available",
            "test_ip": "8.8.8.8", "fraud_score": result.get("fraud_score")}
