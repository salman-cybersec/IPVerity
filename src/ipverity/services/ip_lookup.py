"""Validated IP intelligence lookup using the ipwho.is HTTPS endpoint."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from typing import Any

import httpx

API_BASE = "https://ipwho.is"


class IPLookupError(RuntimeError):
    """Raised when an IP lookup cannot be completed."""


def normalize_ip(value: str) -> str:
    """Return a canonical public IP address or raise ValueError."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 or IPv6 address.") from exc

    if not address.is_global:
        raise ValueError("For this online lookup, enter a globally routable public IP.")
    return str(address)


def lookup_ip(value: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Look up a public IP and return normalized, source-attributed data."""
    ip = normalize_ip(value)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")
    try:
        response = httpx.get(
            f"{API_BASE}/{ip}",
            params={"fields": "success,message,ip,type,continent,country,capital,country_code,region,region_code,city,postal,latitude,longitude,timezone,connection,security,flag,calling_code"},
            timeout=timeout,
            follow_redirects=False,
            headers={"User-Agent": "IPVerity/0.1.0"},
        )
        response.raise_for_status()
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise IPLookupError(f"IP intelligence provider request failed: {exc}") from exc

    if not isinstance(payload, dict) or payload.get("success") is not True:
        reason = payload.get("message", "Provider returned an unsuccessful response.") if isinstance(payload, dict) else "Invalid provider response."
        raise IPLookupError(str(reason))

    reported_ip = payload.get("ip")
    if reported_ip is not None:
        if not isinstance(reported_ip, str):
            raise IPLookupError("Provider returned an invalid IP address for this lookup.")
        try:
            normalized_reported_ip = normalize_ip(reported_ip)
        except ValueError as exc:
            raise IPLookupError("Provider returned an invalid IP address for this lookup.") from exc
        if normalized_reported_ip != ip:
            raise IPLookupError("Provider response IP does not match the requested address.")

    connection = payload.get("connection")
    security = payload.get("security")
    timezone_data = payload.get("timezone")
    if connection is None:
        connection = {}
    if security is None:
        security = {}
    if timezone_data is None:
        timezone_data = {}
    if not isinstance(connection, dict) or not isinstance(security, dict):
        raise IPLookupError("Provider returned malformed network or security details.")

    for flag in ("proxy", "vpn", "tor", "relay", "hosting"):
        flag_value = security.get(flag)
        if flag_value is not None and not isinstance(flag_value, bool):
            raise IPLookupError(f"Provider returned an invalid security flag: {flag}.")

    latitude = payload.get("latitude")
    longitude = payload.get("longitude")
    if latitude is not None and (
        isinstance(latitude, bool)
        or not isinstance(latitude, (int, float))
        or not math.isfinite(latitude)
        or not -90 <= latitude <= 90
    ):
        raise IPLookupError("Provider returned invalid latitude coordinates.")
    if longitude is not None and (
        isinstance(longitude, bool)
        or not isinstance(longitude, (int, float))
        or not math.isfinite(longitude)
        or not -180 <= longitude <= 180
    ):
        raise IPLookupError("Provider returned invalid longitude coordinates.")

    return {
        "ip": payload.get("ip", ip),
        "version": payload.get("type", "Unknown"),
        "country": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "postal": payload.get("postal"),
        "country_code": payload.get("country_code"),
        "region_code": payload.get("region_code"),
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "capital": payload.get("capital"),
        "calling_code": payload.get("calling_code"),
        "flag": (payload.get("flag") or {}).get("emoji") if isinstance(payload.get("flag"), dict) else None,
        "continent": payload.get("continent"),
        "timezone": timezone_data.get("id") if isinstance(timezone_data, dict) else timezone_data,
        "isp": connection.get("isp"),
        "organization": connection.get("org"),
        "network": connection.get("domain"),
        "asn_number": connection.get("asn"),
        "asn": connection.get("asn"),
        "is_proxy": security.get("proxy"),
        "is_vpn": security.get("vpn"),
        "is_tor": security.get("tor"),
        "is_relay": security.get("relay"),
        "is_hosting": security.get("hosting"),
        "is_residential_proxy": None,
        "range": connection.get("range"),
        "source": "ipwho.is",
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
