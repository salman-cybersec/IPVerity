"""Multi-provider IP intelligence lookup with transparent field comparisons."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import math
import re
from datetime import datetime, timezone
import time
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx

from ipverity.services.ip_lookup import IPLookupError, lookup_ip, normalize_ip
from ipverity.services.provider_http import provider_get

IPAPI_BASE = "https://ipapi.co"
RDAP_BASE = "https://rdap.org/ip"


def _get_with_rate_limit_retry(url: str, **kwargs: Any) -> httpx.Response:
    """Compatibility wrapper for the shared bounded provider HTTP client."""
    return provider_get(url, **kwargs)


def _rdap_vcard_value(entity: dict[str, Any], field_name: str) -> str | None:
    vcard = entity.get("vcardArray")
    if vcard is None:
        return None
    if (
        not isinstance(vcard, list)
        or len(vcard) != 2
        or vcard[0] != "vcard"
        or not isinstance(vcard[1], list)
    ):
        raise IPLookupError("RDAP returned an invalid vCard value.")
    for item in vcard[1]:
        if not isinstance(item, list) or len(item) < 4 or not isinstance(item[0], str):
            raise IPLookupError("RDAP returned an invalid vCard property.")
        if item[0] != field_name:
            continue
        value = item[3]
        if isinstance(value, str):
            normalized = value.strip()
        elif isinstance(value, list) and all(isinstance(part, str) for part in value):
            normalized = " ".join(part.strip() for part in value if part.strip())
        elif value is None:
            normalized = ""
        else:
            raise IPLookupError(f"RDAP returned an invalid vCard {field_name} value.")
        if normalized:
            return normalized
    return None


def _lookup_rdap(ip: str, timeout: float) -> dict[str, Any]:
    """Fetch the authoritative RDAP registration record for a public IP."""
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        return {"rdap_status": "Skipped — non-public IP address"}
    response = _get_with_rate_limit_retry(
        f"{RDAP_BASE}/{ip}",
        timeout=min(timeout, 6.0),
        follow_redirects=True,
        headers={
            "User-Agent": "IPVerity/0.1.0",
            "Accept": "application/rdap+json, application/json",
        },
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise IPLookupError("RDAP returned an invalid registration record.")

    for field in ("name", "handle", "type", "parentHandle", "port43"):
        if payload.get(field) is not None and not isinstance(payload[field], str):
            raise IPLookupError(f"RDAP returned an invalid {field} value.")

    start = payload.get("startAddress")
    end = payload.get("endAddress")
    if (start is None) != (end is None):
        raise IPLookupError("RDAP returned an incomplete IP range.")
    if start is not None:
        if not isinstance(start, str) or not isinstance(end, str):
            raise IPLookupError("RDAP returned an invalid IP range.")
        try:
            first, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
            if first.version != address.version or last.version != address.version or first > last:
                raise IPLookupError("RDAP returned an invalid IP range.")
            if not first <= address <= last:
                raise IPLookupError("RDAP returned a network range that does not contain the requested IP.")
            start, end = str(first), str(last)
        except ValueError as exc:
            raise IPLookupError("RDAP returned an invalid IP range.") from exc

    cidrs: list[str] = []
    raw_cidrs = payload.get("cidr0_cidrs", [])
    if raw_cidrs is not None and not isinstance(raw_cidrs, list):
        raise IPLookupError("RDAP returned an invalid CIDR collection.")
    for item in raw_cidrs or []:
        if not isinstance(item, dict):
            raise IPLookupError("RDAP returned an invalid CIDR entry.")
        v4prefix, v6prefix = item.get("v4prefix"), item.get("v6prefix")
        if v4prefix is not None and v6prefix is not None:
            raise IPLookupError("RDAP returned an ambiguous CIDR entry.")
        prefix = v4prefix if v4prefix is not None else v6prefix
        length = item.get("length")
        if prefix is None or not isinstance(prefix, str) or not isinstance(length, int) or isinstance(length, bool):
            raise IPLookupError("RDAP returned an incomplete CIDR entry.")
        try:
            network = ipaddress.ip_network(f"{prefix}/{length}", strict=False)
        except ValueError as exc:
            raise IPLookupError("RDAP returned an invalid CIDR entry.") from exc
        if (v4prefix is not None and network.version != 4) or (v6prefix is not None and network.version != 6):
            raise IPLookupError("RDAP returned a CIDR with a mismatched prefix family.")
        if network.version != address.version:
            raise IPLookupError("RDAP returned a CIDR for a different IP version.")
        cidrs.append(str(network))
    if cidrs and not any(address in ipaddress.ip_network(cidr) for cidr in cidrs):
        raise IPLookupError("RDAP returned CIDR data that does not contain the requested IP.")

    owner = None
    entities = payload.get("entities")
    if entities is not None and not isinstance(entities, list):
        raise IPLookupError("RDAP returned an invalid entity collection.")
    if isinstance(entities, list):
        preferred = {"registrant", "administrative", "technical"}
        for entity in entities:
            if not isinstance(entity, dict):
                raise IPLookupError("RDAP returned an invalid entity entry.")
            roles = entity.get("roles")
            if roles is not None and (
                not isinstance(roles, list)
                or any(not isinstance(role, str) for role in roles)
            ):
                raise IPLookupError("RDAP returned invalid entity roles.")
            vcard = entity.get("vcardArray")
            if vcard is not None and (
                not isinstance(vcard, list)
                or len(vcard) != 2
                or vcard[0] != "vcard"
                or not isinstance(vcard[1], list)
                or any(
                    not isinstance(item, list)
                    or len(item) < 4
                    or not isinstance(item[0], str)
                    for item in vcard[1]
                )
            ):
                raise IPLookupError("RDAP returned an invalid vCard value.")
        ordered = sorted(
            entities,
            key=lambda entity: 0 if preferred.intersection(entity.get("roles", [])) else 1,
        )
        for entity in ordered:
            owner = _rdap_vcard_value(entity, "org") or _rdap_vcard_value(entity, "fn")
            if owner:
                break

    events = {}
    raw_events = payload.get("events", [])
    if raw_events is not None and not isinstance(raw_events, list):
        raise IPLookupError("RDAP returned an invalid event collection.")
    for event in raw_events or []:
        if not isinstance(event, dict):
            raise IPLookupError("RDAP returned an invalid event entry.")
        action, event_date = event.get("eventAction"), event.get("eventDate")
        if action is not None and not isinstance(action, str):
            raise IPLookupError("RDAP returned an invalid event action.")
        if event_date is not None:
            if not isinstance(event_date, str):
                raise IPLookupError("RDAP returned an invalid event date.")
            try:
                parsed_date = datetime.fromisoformat(
                    event_date[:-1] + "+00:00" if event_date.endswith("Z") else event_date
                )
            except ValueError as exc:
                raise IPLookupError("RDAP returned an invalid event date.") from exc
            if parsed_date.tzinfo is None or parsed_date.utcoffset() is None:
                raise IPLookupError("RDAP returned an event date without a timezone.")
        normalized_action = action.strip().casefold() if action else ""
        if normalized_action and event_date:
            events[normalized_action] = event_date

    return {
        "rdap_status": "Available",
        "network_name": payload.get("name"),
        "network_owner": owner,
        "network_handle": payload.get("handle"),
        "network_type": payload.get("type"),
        "network_start_address": start,
        "network_end_address": end,
        "rdap_cidr": ", ".join(cidrs) if cidrs else None,
        "rdap_ip_range": f"{start} – {end}" if start and end else None,
        "parent_network": payload.get("parentHandle"),
        "allocation_date": events.get("registration"),
        "last_network_update": events.get("last changed"),
        "rdap_registry": payload.get("port43"),
    }


def _lookup_ipapi(ip: str, timeout: float) -> dict[str, Any]:
    response = _get_with_rate_limit_retry(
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
    returned_ip = payload.get("ip")
    if returned_ip not in (None, ""):
        if not isinstance(returned_ip, str):
            raise IPLookupError("ipapi.co returned an invalid IP address.")
        try:
            matches = ipaddress.ip_address(returned_ip) == ipaddress.ip_address(ip)
        except ValueError:
            matches = False
        if not matches:
            raise IPLookupError("ipapi.co returned data for a different or invalid IP address.")

    for field in ("country_name", "country", "region", "city", "postal", "timezone", "network", "org"):
        field_value = payload.get(field)
        if field_value is not None and not isinstance(field_value, str):
            raise IPLookupError(f"ipapi.co returned an invalid {field} value.")

    for field, lower, upper in (("latitude", -90, 90), ("longitude", -180, 180)):
        coordinate = payload.get(field)
        if coordinate is not None and (
            isinstance(coordinate, bool)
            or not isinstance(coordinate, (int, float))
            or not math.isfinite(coordinate)
            or not lower <= coordinate <= upper
        ):
            raise IPLookupError(f"ipapi.co returned invalid {field} coordinates.")

    asn = payload.get("asn")
    if asn is not None:
        if isinstance(asn, bool) or not isinstance(asn, (int, str)):
            raise IPLookupError("ipapi.co returned an invalid ASN value.")
        asn_text = str(asn).strip()
        if asn != "" and (
            not asn_text or not asn_text.upper().removeprefix("AS").isdigit()
        ):
            raise IPLookupError("ipapi.co returned an invalid ASN value.")
    version = payload.get("version")
    normalized_version = None
    if version is not None:
        if isinstance(version, bool) or version not in (4, 6, "4", "6", "IPv4", "IPv6"):
            raise IPLookupError("ipapi.co returned an invalid IP version.")
        normalized_version = 6 if str(version).casefold() in {"6", "ipv6"} else 4
        if normalized_version != ipaddress.ip_address(ip).version:
            raise IPLookupError("ipapi.co returned an IP version that does not match the requested address.")

    normalized_network = None
    if payload.get("network") not in (None, ""):
        try:
            network = ipaddress.ip_network(payload["network"], strict=False)
        except ValueError as exc:
            raise IPLookupError("ipapi.co returned an invalid network range.") from exc
        if network.version != ipaddress.ip_address(ip).version or ipaddress.ip_address(ip) not in network:
            raise IPLookupError("ipapi.co returned a network range that does not contain the requested IP.")
        normalized_network = str(network)

    return {
        "ip": ip,
        "country": payload.get("country_name"),
        "country_code": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "postal": payload.get("postal"),
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "timezone": payload.get("timezone"),
        "network": normalized_network,
        "version": f"IPv{normalized_version}" if normalized_version is not None else None,
        "isp": payload.get("org"),
        "asn": payload.get("asn"),
        "source": "ipapi.co",
    }


def _comparison_value(value: Any, field: str = "") -> str:
    """Canonicalize equivalent provider representations before flagging conflicts."""
    text = " ".join(str(value).casefold().split())
    if field in {"latitude", "longitude"}:
        try:
            number = Decimal(text).quantize(Decimal("0.0001"))
            return format(number, "f")
        except (InvalidOperation, ValueError):
            return text
    if field == "asn":
        return text.removeprefix("as").strip()
    if field == "network":
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return text
    if field == "version":
        return text.replace("ipv", "")
    return text


def _lookup_ipinfo(ip: str, timeout: float) -> dict[str, Any]:
    """Last-resort no-token IPinfo lookup for country, city and ASN coverage.

    IPinfo's unauthenticated public endpoint is shared-limited (currently
    1,000 requests/day per client IP); use it only when both primary sources
    fail so it remains a resilience fallback rather than a routine third hit.
    """
    response = _get_with_rate_limit_retry(
        f"https://ipinfo.io/{ip}/json",
        timeout=min(timeout, 6.0),
        follow_redirects=False,
        headers={"User-Agent": "IPVerity/0.1.0", "Accept": "application/json"},
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise IPLookupError("IPinfo returned an invalid response.")
    returned_ip = payload.get("ip")
    if returned_ip not in (None, ""):
        try:
            if ipaddress.ip_address(returned_ip) != ipaddress.ip_address(ip):
                raise IPLookupError("IPinfo returned data for a different IP address.")
        except ValueError as exc:
            raise IPLookupError("IPinfo returned an invalid IP address.") from exc
    for field in ("city", "region", "country", "org", "hostname", "timezone"):
        if payload.get(field) is not None and not isinstance(payload[field], str):
            raise IPLookupError(f"IPinfo returned an invalid {field} value.")
    location = payload.get("loc")
    latitude = longitude = None
    if location:
        if not isinstance(location, str) or location.count(",") != 1:
            raise IPLookupError("IPinfo returned invalid location coordinates.")
        try:
            latitude, longitude = (float(part) for part in location.split(",", 1))
        except ValueError as exc:
            raise IPLookupError("IPinfo returned invalid location coordinates.") from exc
        if not math.isfinite(latitude) or not math.isfinite(longitude) or not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
            raise IPLookupError("IPinfo returned out-of-range location coordinates.")
    org = payload.get("org")
    asn = None
    organization = org
    if isinstance(org, str):
        match = re.match(r"^(AS[0-9]+)\s*(.*)$", org.strip(), re.IGNORECASE)
        if match:
            asn = match.group(1).upper()
            organization = match.group(2).strip() or org
    return {
        "ip": ip,
        "version": f"IPv{ipaddress.ip_address(ip).version}",
        "country": payload.get("country"),
        "country_code": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "latitude": latitude,
        "longitude": longitude,
        "isp": organization,
        "organization": organization,
        "asn": asn,
        "asn_number": asn,
        "network": payload.get("hostname"),
        "domain": payload.get("hostname"),
        "timezone": payload.get("timezone"),
        "is_proxy": None,
        "is_vpn": None,
        "is_tor": None,
        "is_hosting": None,
        "is_relay": None,
        "is_residential_proxy": None,
        "source": "ipinfo.io (public fallback)",
    }


def lookup_ip_multi_source(value: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Query ipwho.is and ipapi.co concurrently; preserve partial results."""
    ip = normalize_ip(value)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")
    results: dict[str, dict[str, Any]] = {}
    failures: dict[str, str] = {}

    def fetch_ipwho() -> dict[str, Any]:
        data = lookup_ip(ip, timeout=timeout)
        returned_ip = data.get("ip")
        if returned_ip not in (None, ""):
            if not isinstance(returned_ip, str):
                raise IPLookupError("ipwho.is returned an invalid IP address.")
            try:
                parsed_returned_ip = ipaddress.ip_address(returned_ip)
                matches = parsed_returned_ip == ipaddress.ip_address(ip)
            except ValueError:
                matches = False
            if not matches:
                raise IPLookupError("ipwho.is returned data for a different or invalid IP address.")
        reported_version = data.get("version")
        if reported_version is not None:
            if isinstance(reported_version, bool) or reported_version not in (4, 6, "4", "6", "IPv4", "IPv6"):
                raise IPLookupError("ipwho.is returned an invalid IP version.")
            normalized_version = 6 if str(reported_version).casefold() in {"6", "ipv6"} else 4
            if normalized_version != ipaddress.ip_address(ip).version:
                raise IPLookupError("ipwho.is returned an IP version that does not match the requested address.")
            data["version"] = f"IPv{normalized_version}"
        data["ip"] = ip
        return data

    def fetch_ipapi() -> dict[str, Any]:
        return _lookup_ipapi(ip, timeout)

    def fetch_rdap() -> dict[str, Any]:
        return _lookup_rdap(ip, timeout)

    rdap_data: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {
            "ipwho.is": pool.submit(fetch_ipwho),
            "ipapi.co": pool.submit(fetch_ipapi),
            "RDAP": pool.submit(fetch_rdap),
        }
        for name, future in futures.items():
            try:
                data = future.result()
                if name == "RDAP":
                    rdap_data = data
                else:
                    results[name] = data
            except Exception as exc:
                failures[name] = str(exc)[:240]

    if not results:
        try:
            results["ipinfo.io"] = _lookup_ipinfo(ip, timeout)
        except Exception as exc:
            failures["ipinfo.io"] = str(exc)[:240]
    if not results:
        reasons = "; ".join(f"{name}: {reason}" for name, reason in failures.items())
        raise IPLookupError(f"All IP intelligence providers failed. {reasons}")

    primary = results.get("ipwho.is") or results.get("ipapi.co") or {}
    comparison_fields = ("country", "region", "city", "postal", "isp", "asn", "network", "timezone", "latitude", "longitude", "version", "is_proxy", "is_vpn", "is_tor", "is_hosting", "is_relay", "is_residential_proxy")
    differences: list[str] = []
    source_labels = {
        name: f"Check {'A' if index == 0 else 'B'}"
        for index, name in enumerate(("ipwho.is", "ipapi.co"))
    }
    for field in comparison_fields:
        values = [
            (source_labels.get(name, "Independent check"), data.get(field))
            for name, data in results.items()
            if data.get(field) not in (None, "")
        ]
        if len(values) > 1 and len({_comparison_value(value, field) for _, value in values}) > 1:
            differences.append(f"{field}: " + " vs ".join(f"{label}={value}" for label, value in values))

    source_status = [
        f"{source_labels[name]}: {'Available' if name in results else 'Unavailable'}"
        for name in ("ipwho.is", "ipapi.co")
    ]
    provider_field_coverage: dict[str, dict[str, Any]] = {}
    for name, data in results.items():
        available_fields = [
            field for field in comparison_fields
            if data.get(field) not in (None, "")
        ]
        missing_fields = [
            field for field in comparison_fields
            if data.get(field) in (None, "")
        ]
        provider_field_coverage[name] = {
            "available_count": len(available_fields),
            "total_fields": len(comparison_fields),
            "coverage_percent": round(
                len(available_fields) / len(comparison_fields) * 100
            ),
            "available_fields": available_fields,
            "missing_fields": missing_fields,
        }

    if len(results) < 2:
        comparison_status = "Not comparable — fewer than two IP intelligence providers returned data."
        difference_summary = comparison_status
    elif differences:
        comparison_status = "Differences detected"
        difference_summary = " | ".join(differences)
    else:
        comparison_status = "Providers agree on shared fields"
        difference_summary = "No differences in shared fields"
    available_total = sum(item["available_count"] for item in provider_field_coverage.values())
    total_possible = sum(item["total_fields"] for item in provider_field_coverage.values())
    field_coverage_summary = (
        f"IPVerity consolidated coverage: {available_total}/{total_possible} observed field values"
        if total_possible else "No verified field values returned"
    )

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
        "ip_range": rdap_data.get("rdap_cidr") or merged("range", "network"),
        "domain": merged("domain"),
        **rdap_data,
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
        "source": "IPVerity consolidated intelligence",
        "provider_count": len(results),
        "provider_results": {
            name: {field: data.get(field) for field in comparison_fields}
            for name, data in results.items()
        },
        "provider_field_coverage": provider_field_coverage,
        "comparison_status": comparison_status,
        "provider_field_coverage_summary": field_coverage_summary,
        "verification_coverage": (
            "Live lookup completed using IPVerity's consolidated public intelligence. "
            + f"{sum(1 for name in results if name in {'ipwho.is', 'ipapi.co'})} of 2 primary IP intelligence providers returned data. "
            + ("The no-token IPinfo fallback supplied additional baseline details. " if "ipinfo.io" in results else "")
            + "Missing fields are not treated as negative findings. "
            + "Optional reputation evidence is included when configured."
        ),
        "provider_status": " | ".join(source_status) + (" | IPinfo fallback: Available" if "ipinfo.io" in results else "") + " | RDAP: " + str(rdap_data.get("rdap_status") or ("Unavailable" if "RDAP" in failures else "Available")),
        "source_differences": difference_summary,
        "provider_errors": (f"{len(failures)} supporting lookup(s) did not return data." if failures else "None"),
        "rdap_error": failures.get("RDAP"),
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
