"""AbuseIPDB reputation lookup adapter (read-only check endpoint)."""

from __future__ import annotations

import os
import math
from datetime import datetime, timezone
from typing import Any

import httpx

from ipverity.services.ip_lookup import normalize_ip


def _is_iso_timestamp(value: str) -> bool:
    """Accept only parseable ISO-8601 timestamps from provider evidence."""
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True

API_URL = "https://api.abuseipdb.com/api/v2/check"
DOCS_URL = "https://docs.abuseipdb.com/"
PROVIDER = "AbuseIPDB"


def lookup_abuseipdb(
    value: str,
    *,
    api_key: str | None = None,
    timeout: float = 10.0,
    max_age_days: int = 90,
) -> dict[str, Any]:
    """Return source-attributed reputation evidence; never submit reports."""
    ip = normalize_ip(value)
    if (
        not isinstance(max_age_days, int)
        or isinstance(max_age_days, bool)
        or not 1 <= max_age_days <= 365
    ):
        raise ValueError("max_age_days must be an integer between 1 and 365.")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite positive number.")

    key = (api_key or os.getenv("ABUSEIPDB_API_KEY", "")).strip()
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    base: dict[str, Any] = {
        "provider": PROVIDER,
        "status": "not_configured",
        "queried_at": checked_at,
        "source_url": DOCS_URL,
        "attribution": "AbuseIPDB",
        "ip": ip,
        "evidence_count": None,
        "abuse_confidence_score": None,
        "last_reported_at": None,
        "categories": [],
        "reports": [],
        "error_code": None,
    }
    if not key:
        return base

    try:
        response = httpx.get(
            API_URL,
            params={"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": ""},
            headers={"Key": key, "Accept": "application/json", "User-Agent": "IPVerity/0.1.0"},
            timeout=timeout,
            follow_redirects=False,
        )
        if response.status_code == 429:
            return {**base, "status": "rate_limited", "error_code": "rate_limit"}
        response.raise_for_status()
        payload = response.json()
    except httpx.TimeoutException:
        return {**base, "status": "unavailable", "error_code": "timeout"}
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        return {
            **base,
            "status": "error",
            "error_code": "authentication" if status in (401, 403) else f"http_{status}",
        }
    except httpx.HTTPError:
        return {**base, "status": "unavailable", "error_code": "network_error"}
    except ValueError:
        return {**base, "status": "error", "error_code": "invalid_json"}

    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return {**base, "status": "error", "error_code": "invalid_response"}

    data = payload["data"]
    returned_ip = data.get("ipAddress")
    if returned_ip is not None:
        if not isinstance(returned_ip, str):
            return {**base, "status": "error", "error_code": "invalid_response_ip"}
        try:
            normalized_returned_ip = normalize_ip(returned_ip)
        except ValueError:
            return {**base, "status": "error", "error_code": "invalid_response_ip"}
        if normalized_returned_ip != ip:
            return {**base, "status": "error", "error_code": "ip_mismatch"}

    score = data.get("abuseConfidenceScore")
    count = data.get("totalReports")
    if score is not None and (not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100):
        return {**base, "status": "error", "error_code": "invalid_score"}
    if count is not None and (not isinstance(count, int) or isinstance(count, bool) or count < 0):
        return {**base, "status": "error", "error_code": "invalid_evidence_count"}

    last_reported_at = data.get("lastReportedAt")
    if last_reported_at is not None and (
        not isinstance(last_reported_at, str) or not _is_iso_timestamp(last_reported_at)
    ):
        return {**base, "status": "error", "error_code": "invalid_last_reported_at"}

    reports = data.get("reports", [])
    if not isinstance(reports, list) or any(not isinstance(report, dict) for report in reports):
        return {**base, "status": "error", "error_code": "invalid_reports"}
    for report in reports:
        reported_at = report.get("reportedAt")
        if reported_at is not None and (
            not isinstance(reported_at, str) or not _is_iso_timestamp(reported_at)
        ):
            return {**base, "status": "error", "error_code": "invalid_reported_at"}
        categories = report.get("categories", [])
        if not isinstance(categories, list) or any(
            isinstance(category, bool) or not isinstance(category, (str, int))
            for category in categories
        ):
            return {**base, "status": "error", "error_code": "invalid_report_categories"}

    return {
        **base,
        "status": "available",
        "evidence_count": count,
        "abuse_confidence_score": score,
        "last_reported_at": last_reported_at,
        "categories": sorted({
            str(category)
            for report in reports
            for category in report.get("categories", [])
            if isinstance(category, (str, int)) and not isinstance(category, bool)
        }),
        "reports": [
            {
                "reported_at": report.get("reportedAt"),
                "categories": [str(category) for category in (report.get("categories") or []) if isinstance(category, (str, int))],
                "reporter_id": report.get("reporterId"),
                "reporter_country_code": report.get("reporterCountryCode"),
                "reporter_country_name": report.get("reporterCountryName"),
                "comment": str(report.get("comment") or "")[:500],
            }
            for report in reports[:100]
        ] if isinstance(data.get("reports", []), list) else [],
    }
