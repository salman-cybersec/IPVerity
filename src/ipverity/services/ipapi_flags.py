"""Free, non-commercial ip-api.com proxy/hosting flags, not maliciousness reputation."""
from __future__ import annotations
import ipaddress
from typing import Any
import httpx

API_URL = "http://ip-api.com/json/"


def lookup_ipapi_flags(ip: str, *, timeout: float = 4.0) -> dict[str, Any]:
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        return {"status": "skipped"}
    response = httpx.get(
        f"{API_URL}{address}",
        params={"fields": "status,message,query,proxy,hosting"},
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "IPVerity/0.1.0"},
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise ValueError("ip-api returned an unsuccessful response")
    returned = payload.get("query")
    if returned:
        try:
            if ipaddress.ip_address(returned) != address:
                raise ValueError("IP mismatch")
        except ValueError as exc:
            raise ValueError("IP mismatch") from exc
    for field in ("proxy", "hosting"):
        if payload.get(field) is not None and not isinstance(payload[field], bool):
            raise ValueError("Invalid boolean flag")
    return {"status": "available", "is_proxy": payload.get("proxy"),
            "is_hosting": payload.get("hosting"), "source": "ip-api.com"}
